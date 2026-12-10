//! The vault — spine + tract + HAMT composed into a crash-proof keyed object store. VAULT.md write path; host-profile resolutions in the README.
//!
//! Commit-per-write by default: `put`/`delete` return durable (a spine entry references the new state on at least one verified mirror). Everything between spine commits is provisional — orphans are reaped as garbage when their window retires.
//!
//! Open ladder (the genesis rule — README "Security posture"):
//! 1. Bootstrap: ring exponent from slot 0 (walks past killswitch damage).
//! 2. Found → head search → geometry/index/live-set from the committed head.
//! 3. Nothing → WHOLE-FILE scan, both mirrors. Any sealed block anywhere = real vault → refuse to format (recovery ladder, v0 refuses loudly). Zero sealed blocks = trash or fresh → zero the ring, genesis.

use crate::block::{Block, BlockDev, ZERO_BLOCK};
use crate::error::{Error, Result};
use crate::hamt::{DanglingPointer, Delta, Hamt, StalePointer};
use crate::mirror::Mirror;
use crate::ring::{any_sealed_block, append_root, read_root, read_root_mirrored, zero_ring, zero_ring_at, Ring, RootEntry, RootGeometry, SpineEntry, FENCE_K};
use crate::tract::{Liveness, Tract};
// `Box` imported by name: without the `std` feature (ferros builds manifestus no_std) there is no prelude to bring it in — lazy open's `Settling` box broke the kernel build (2026-10-25).
use alloc::{boxed::Box, format, vec::Vec};
use hashbrown::HashMap;

/// The vault's knowledge of what is referenced: tract lba → sealing hash. Rebuilt from the committed HAMT at open; maintained by deltas afterward. This IS the reap's liveness oracle.
///
/// A direct index by position, in pages (2026-11-13, ferros's vault process on the 8a), as `Visited` is a bitset: a tract position is a dense number below the tract's length (the walk refuses a pointer past it, `doc_of`; appends are taken modulo it), so a position's entry is found by arithmetic, with no hash, no probe and no rehash.
/// Until then it was one hashbrown `HashMap<u64, [u8; 32]>` and a `HashSet<u64>` (consented 2026-06-12 against a linear scan), and each doubling allocated the whole new table beside the old one.
/// At 2^19 buckets that is 21,495,816 bytes at once (2^19 × 40 + 2^19 + 8) beside the old 10,747,912, and the vault process (a 56 MiB heap) died on it twice: "serving a delete" 2026-11-12 and "serving a set" 2026-11-13, while Mahere stowed and wrote its cells.
/// A page covers LIVE_PAGE positions: two bitmaps (live with a hash, live by position alone) and the hashes of its hashed positions packed in position order, a position's at the count of hashed positions below it in the page (a popcount over at most LIVE_PAGE / 64 words).
/// The largest allocation is one page's hashes, LIVE_PAGE × 32 bytes (32 KiB); a page with nothing live is given back.
/// Memory: 32 bytes a hashed block (and its vector's slack), a bit a position for one by position alone, 304 bytes a page in use; hashbrown's table is 41 bytes a bucket at a load of 7/16 to 7/8 (47 to 94 bytes an entry), and 9 bytes a bucket for each by position alone.
/// Measured on the host against the two hashbrown tables (tests/live_memory.rs `live_lookup_cost`, 2^19 + 2^17 hashed and 2^17 by position alone in a 2^20-block tract, as the 8a grew past its deaths): 21.2 MB held against 45.4 MB, the largest allocation 32 KiB against 43 MB, built in 7 to 8 ms against 54 to 61, 2^23 lookups in 77 to 138 ms against 188 to 191. As an open leaves it (one block in 18 hashed, the rest by position alone, 786,432 live): 1.8 MB against 12.1 MB.
///
/// TODO(scale): this index (RAM ∝ live blocks) and the open-time walk_live that rebuilds it are the two caches standing between the on-disk format (petabyte-ready: EWE fields, constant-fragment extents, size-independent spine) and a petabyte-practical implementation. Both are retirable: blocks self-address, so `is_live` can be answered by walking the index for the block's own key (O(log) reads, zero RAM) and resume can skip the walk entirely. Not pressing at photon/cairn scale — do this with the kernel-profile port.
#[derive(Default)]
pub struct LiveSet {
    /// Page k covers positions k × LIVE_PAGE to (k + 1) × LIVE_PAGE − 1; None while none of them is live. Grown by insertion to the highest page reached.
    pages: Vec<Option<Box<LivePage>>>,
    /// Live blocks with a recorded hash, and by position alone.
    hashed: usize,
    tree: usize,
}

/// Positions a page covers (`LiveSet`): its hashes are at most LIVE_PAGE × 32 bytes, 32 KiB.
pub const LIVE_PAGE_LOG2: u32 = 10;
pub const LIVE_PAGE: usize = 1 << LIVE_PAGE_LOG2;
const WORDS: usize = LIVE_PAGE >> 6;

/// One page of the live set: which of its positions are live with a hash and which by position alone (a position is at most one of the two), how many by position alone, and the hashed positions' hashes in position order.
struct LivePage {
    hashed: [u64; WORDS],
    /// The hashed positions in the words before each word: a rank is one of these and one popcount.
    below: [u16; WORDS],
    tree: [u64; WORDS],
    n_tree: u32,
    hashes: Vec<[u8; 32]>,
}

impl LivePage {
    /// Where the hash of the position at word `w`, bit `bit` lies in `hashes`: the hashed positions below it in the page.
    fn rank(&self, w: usize, bit: u64) -> usize {
        self.below[w] as usize + (self.hashed[w] & (bit - 1)).count_ones() as usize
    }

    /// The position at word `w`, bit `bit` hashed (`up`) or no longer: its bit and the counts of the words after it.
    fn mark_hashed(&mut self, w: usize, bit: u64, up: bool) {
        if up {
            self.hashed[w] |= bit;
        } else {
            self.hashed[w] &= !bit;
        }
        for b in self.below[w + 1..].iter_mut() {
            *b = if up { *b + 1 } else { *b - 1 };
        }
    }
}

/// A position's page, its word in the page's bitmaps, and its bit.
fn place(lba: u64) -> (usize, usize, u64) {
    let slot = (lba as usize) & (LIVE_PAGE - 1);
    ((lba >> LIVE_PAGE_LOG2) as usize, slot >> 6, 1u64 << (slot & 63))
}

impl LiveSet {
    /// The page holding `lba`, if one exists.
    fn page(&self, lba: u64) -> Option<&LivePage> {
        // WHY the get: pages exist up to the highest one an insertion reached; a position past them is one no entry ever reached, which is "not live" (the answer, not a guard).
        self.pages.get((lba >> LIVE_PAGE_LOG2) as usize).and_then(|p| p.as_deref())
    }

    /// The page holding `lba`, made (and the directory grown to it) if need be.
    fn page_mut(&mut self, lba: u64) -> &mut LivePage {
        let k = (lba >> LIVE_PAGE_LOG2) as usize;
        if k >= self.pages.len() {
            self.pages.resize_with(k + 1, || None);
        }
        self.pages[k].get_or_insert_with(|| Box::new(LivePage { hashed: [0; WORDS], below: [0; WORDS], tree: [0; WORDS], n_tree: 0, hashes: Vec::new() }))
    }

    /// ADDED FIRST, THEN REMOVED — the order is load-bearing (field 2026-09-08, photon: "relocation repointed nothing for block at 2078" ×3 on a fresh phone vault mid history-restore). A block can be added AND retired inside ONE delta: a key written twice in the same batch appends leaf L1, then the rewrite retires L1 and appends L2. Applying `removed` first found L1 absent (a no-op) and `added` then inserted it anyway, leaving L1 live in this map with no index route — bytes intact, "live", unrouted — which the plow moved and the repoint guard refused, forever, wedging every later window at that block. Added-then-removed is exactly right because the tract is append-only within a delta: an lba is added at most once per commit and any removal of it must come after its add, so a block that is both ends removed.
    pub fn apply(&mut self, delta: Delta) {
        for (lba, hp) in delta.added {
            self.insert(lba, hp);
        }
        for (lba, hp) in delta.removed {
            self.remove(lba, &hp);
        }
    }

    /// A block retired: its hashed entry if `hp` is the hash recorded for it, its entry by position alone whatever `hp` (the leaf that referenced it is being removed, so the block goes with it); the page given back once nothing in it is live.
    fn remove(&mut self, lba: u64, hp: &[u8; 32]) {
        let (k, w, bit) = place(lba);
        // WHY the get: as `page`, a position no entry reached has nothing to remove.
        let Some(Some(p)) = self.pages.get_mut(k) else { return };
        if p.hashed[w] & bit != 0 {
            let r = p.rank(w, bit);
            if p.hashes[r] == *hp {
                p.hashes.remove(r);
                p.mark_hashed(w, bit, false);
                self.hashed -= 1;
                // Space given back as a page empties (a reap retires whole windows): kept at no more than twice what is held.
                if p.hashes.len() << 2 <= p.hashes.capacity() {
                    let keep = p.hashes.len() << 1;
                    p.hashes.shrink_to(keep);
                }
            }
        }
        if p.tree[w] & bit != 0 {
            p.tree[w] &= !bit;
            p.n_tree -= 1;
            self.tree -= 1;
        }
        if p.hashes.is_empty() && p.n_tree == 0 {
            self.pages[k] = None;
        }
    }

    /// Mark a block live with its recorded hash (it is no longer live by position alone).
    pub fn insert(&mut self, lba: u64, hp: [u8; 32]) {
        let (_, w, bit) = place(lba);
        let p = self.page_mut(lba);
        let r = p.rank(w, bit);
        if p.hashed[w] & bit != 0 {
            p.hashes[r] = hp;
            return;
        }
        let was_tree = p.tree[w] & bit != 0;
        p.tree[w] &= !bit;
        p.n_tree -= was_tree as u32;
        p.mark_hashed(w, bit, true);
        p.hashes.insert(r, hp);
        self.tree -= was_tree as usize;
        self.hashed += 1;
    }

    /// The hash recorded for a live block; None for one not live, or live by position alone.
    pub fn hash_at(&self, lba: u64) -> Option<&[u8; 32]> {
        let (_, w, bit) = place(lba);
        let p = self.page(lba)?;
        if p.hashed[w] & bit == 0 {
            return None;
        }
        Some(&p.hashes[p.rank(w, bit)])
    }

    /// Whether a block is live by position alone (tree-only).
    pub fn tree_only(&self, lba: u64) -> bool {
        let (_, w, bit) = place(lba);
        self.page(lba).is_some_and(|p| p.tree[w] & bit != 0)
    }

    /// Mark a block live by position alone — the tree-only open's form for furrows and extent runs.
    pub fn mark_referenced(&mut self, lba: u64) {
        let (_, w, bit) = place(lba);
        let p = self.page_mut(lba);
        if (p.hashed[w] | p.tree[w]) & bit == 0 {
            p.tree[w] |= bit;
            p.n_tree += 1;
            self.tree += 1;
        }
    }

    /// Live blocks with a recorded hash, and live by position alone.
    pub fn counts(&self) -> (usize, usize) {
        (self.hashed, self.tree)
    }

    /// Bytes the set holds: the directory, the pages and their hashes (display-grade: the allocator's own overhead not counted).
    pub fn bytes(&self) -> usize {
        let pages = self.pages.iter().flatten();
        self.pages.capacity() * core::mem::size_of::<Option<Box<LivePage>>>() + pages.map(|p| core::mem::size_of::<LivePage>() + p.hashes.capacity() * 32).sum::<usize>()
    }

    pub fn len(&self) -> usize {
        self.hashed + self.tree
    }

    /// Blocks the live entries occupy (each map value is a block position; referenced runs count one block each — the tree-only open's coarse view). Display-grade, not accounting-grade.
    pub fn live_blocks(&self) -> u64 {
        self.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The positions set in one bitmap of each page (`pick` chooses which), in order, each with its page.
    fn set_bits<'a>(&'a self, pick: fn(&LivePage) -> &[u64; WORDS]) -> impl Iterator<Item = (u64, &'a LivePage)> + 'a {
        self.pages.iter().enumerate().filter_map(|(k, p)| p.as_deref().map(|p| (k, p))).flat_map(move |(k, p)| {
            (0..WORDS).flat_map(move |w| {
                let word = pick(p)[w];
                (0..64u64).filter(move |b| word >> b & 1 != 0).map(move |b| (((k << LIVE_PAGE_LOG2) + (w << 6)) as u64 + b, p))
            })
        })
    }

    /// Every live position with its recorded hash.
    pub fn hashed(&self) -> impl Iterator<Item = (u64, &[u8; 32])> + '_ {
        self.set_bits(|p| &p.hashed).map(|(lba, p)| {
            let (_, w, bit) = place(lba);
            (lba, &p.hashes[p.rank(w, bit)])
        })
    }

    /// Every position live by position alone.
    pub fn tree_positions(&self) -> impl Iterator<Item = u64> + '_ {
        self.set_bits(|p| &p.tree).map(|(lba, _)| lba)
    }

    /// Every live position, hashed or tree-only.
    pub fn positions(&self) -> impl Iterator<Item = u64> + '_ {
        self.hashed().map(|(l, _)| l).chain(self.tree_positions())
    }
}

impl Liveness for LiveSet {
    fn is_live(&self, lba: u64, hp: &[u8; 32]) -> bool {
        // A tree-only entry answers by position: the caller holds the block and read `hp` off its seal, which is the hash the leaf would have recorded.
        self.hash_at(lba) == Some(hp) || self.tree_only(lba)
    }
    fn is_referenced(&self, lba: u64) -> bool {
        let (_, w, bit) = place(lba);
        self.page(lba).is_some_and(|p| (p.hashed[w] | p.tree[w]) & bit != 0)
    }
}

/// What `Vault::open_repairing` pruned: stale pointers (target zeroed — the deleted-but-never-unlinked legal state, no data behind them) and dangling pointers (target reused/corrupt — the referenced value is LOST).
#[derive(Debug, Default)]
pub struct RepairReport {
    pub stale: Vec<StalePointer>,
    pub dangling: Vec<DanglingPointer>,
}

/// Proactive reap trigger: dead > 25% of the tract → one window after the commit.
/// Window size scales with the tract (len/64, floor 16) so huge values fragment into at most ~64 runs crossing a full lap — far under the extent leaf's capacity.
const REAP_WINDOW_MIN: u64 = 1 << 4;

/// Clean blocks every reap leaves for its retiring commit's index rewrite (the four always kept).
const REAP_COMMIT_BLOCKS: u64 = 4;

/// The idle-edge reclaim's window ceiling (1 MiB of blocks): small enough that an op arriving mid-step barely waits, large enough that a lap is a few hundred steps.
const RECLAIM_WINDOW_MAX: u64 = 1 << 8;

/// What one [`Vault::reclaim_ahead`] step found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reclaim {
    /// Clean space is at target and dead space under the inline trigger: nothing to do.
    Comfortable,
    /// One window reaped and committed; call again while still idle.
    Reaped,
    /// Short of clean space with more than three quarters live — reaping cannot pay its way, growth is the honest fix, and the choice is the embedder's.
    LiveHeavy,
    /// Short, but no window can stage right now (clean or fence too tight); the next commit changes that.
    Stuck,
}

/// The engine's physique for a stats page: block-denominated, display-grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultStats {
    /// Spine generation at the committed head — how many commits this vault has lived.
    pub generation: u64,
    /// Tract capacity in blocks.
    pub tract_blocks: u64,
    /// Absolute append position (monotonic, wraps modulo the tract for the physical block).
    pub plow: u64,
    /// Absolute reap position — plow − reap = occupied blocks.
    pub reap: u64,
    /// Live logical entries (keys the HAMT answers for).
    pub live_entries: u64,
    /// Blocks those entries pin (coarse for tree-only referenced runs).
    pub live_blocks: u64,
    /// Bytes per block.
    pub block_bytes: u64,
}

pub struct Vault<A: BlockDev, B: BlockDev> {
    ring: Ring<A, B>,
    tract: Tract,
    hamt: Hamt,
    live: LiveSet,
    /// Migrating profile (RING.md "Migrating Rings"): the newest root entry. None on the legacy/host layout (spine fixed at block 0, R = ∞).
    root: Option<RootEntry>,
    /// What delete physically does (see [`crate::DeletePolicy`]) — a required open parameter, stored for the life of the handle.
    policy: crate::DeletePolicy,
    /// A reaped window awaiting its retiring commit: the cursor value the reap reached, held back from `tract.reap` until that commit's flush has landed.
    /// The window's originals are what the COMMITTED head still references, so counting them as clean before the retiring entry exists let the flush plow straight into them whenever the fence was waived (rescue) — the lap guard caught it, which is the confession Emma's phone logged as "LIVE-LAP AVERTED at lba 19" inside a 3.3 s commit, and the TractFull it raised sent the put into a full grow barrier (fuzz repro 2026-10-21).
    pending_reap: Option<u64>,
    /// A paying reap (`reap_paying_window`) left less clean space than it found: no more of them until a removal lands (`apply_items`), so a live-dense vault never reaps its deletes' room away window by window (Photon's review of 06bafbc).
    paying_stalled: bool,
    /// A lazy open's walk, still to finish ([`Vault::open_lazy`]); None once settled. Every write finishes it first.
    settling: Option<Box<Settling>>,
}

/// The open's walk of the committed index, resumable: the pointers still to read and what the read ones gave.
struct Settling {
    todo: Vec<crate::hamt::WalkItem>,
    /// The positions the walk has reached across its steps: a second arrival at one is the refusal of LIB-05.
    visited: crate::hamt::Visited,
    /// One step's finds, drained into `live` after each step: held whole to the walk's end, the positions alone (8 bytes each) asked for one 16 MiB block at about two million live blocks, which a fragmented heap could not give (ferros's Pro, 2026-11-23: its vault process died at every first write after a boot, 205 stills in the vault).
    live_blocks: Vec<(u64, [u8; 32])>,
    referenced: Vec<u64>,
    live: LiveSet,
    stale: Vec<StalePointer>,
}

impl<A: BlockDev, B: BlockDev> Vault<A, B> {
    /// Open an existing vault or genesis a fresh one, per the open ladder above. `default_tract_blocks` sizes genesis only — an existing vault's geometry comes from its head entry, never from arguments.
    pub fn open(mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        Self::open_with(mirror, ring_log2, now, policy, false)
    }

    /// [`Self::open`] returning before the walk of the index that finds what is live: reads are served at once, and the walk is the caller's to step ([`Self::settle_step`]) between them — every write finishes it first, so writes behave exactly as after an eager open. Its refusals (a torn or reused block behind a committed pointer) arrive from the walk, not from here. Open cost becomes the head search, whatever the vault holds (2026-10-25: the walk read one leaf per entry, 1.3 s at eight thousand on a desktop SSD). A migrating-layout vault opens eagerly.
    pub fn open_lazy(mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        Self::open_with(mirror, ring_log2, now, policy, true)
    }

    fn open_with(mut mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy, lazy: bool) -> Result<Self> {
        // The host profile only: a vault of the migrating profile is opened with its root ring's geometry (`open_migrating`), which no device can be asked for. Met here, its root entries are no spine, nothing bootstraps, and the whole-file scan below finds its sealed blocks and refuses to format.
        match Ring::bootstrap_n(&mut mirror)? {
            Some(r) if lazy => {
                let ring = Ring::open(mirror, r)?;
                Self::resume_unsettled(ring, 1u64 << r, None, policy)
            }
            Some(r) => Self::resume(mirror, r, policy),
            None => {
                // Nothing bootstrappable: trash-vs-real decided by the WHOLE file, both sides — a valid block is its own proof (2^-256 false positive).
                let (a, b) = mirror.devices();
                let mut found = false;
                if let Some(a) = a {
                    found |= any_sealed_block(a)?;
                }
                if let Some(b) = b {
                    found |= any_sealed_block(b)?;
                }
                if found {
                    return Err(Error::Corrupt(
                        "sealed blocks exist but no spine bootstraps: real vault needing recovery — refusing to format".into(),
                    ));
                }
                Self::genesis(mirror, ring_log2, now, policy)
            }
        }
    }

    fn genesis(mut mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        let n = 1u64 << ring_log2;
        let total = mirror.block_count();
        if total <= n {
            return Err(Error::Corrupt(format!(
                "device too small: {total} blocks ≤ ring {n}"
            )));
        }
        zero_ring(&mut mirror, ring_log2)?;
        let mut ring = Ring::open(mirror, ring_log2)?;
        let tract_blocks = total - n;
        let entry = SpineEntry {
            gen: 0,
            prev_hash: [0u8; 32],
            ring_log2,
            tract_blocks,
            hamt_hash: [0u8; 32],
            hamt_lba: 0,
            plow: 0,
            reap: Some(0),
            live: 0,
            eagle_time: now,
        };
        ring.append(&entry)?;
        let tract = Tract {
            base: n,
            len: tract_blocks,
            plow: 0,
            reap: 0,
            fence_limit: None,
            reserve_waived: false,
        };
        Ok(Self {
            ring,
            tract,
            hamt: Hamt::empty(),
            live: LiveSet::default(),
            root: None,
            policy,
            pending_reap: None,
            paying_stalled: false,
            settling: None,
        })
    }

    /// Open or genesis a MIGRATING vault (RING.md "Migrating Rings"): the root ring of `geometry` at block 0, a band of `residences` spine residences after it, tract beyond the band. The spine hops to the next residence every `residency` rotations. `geometry` is the board's value, needed at every open; resuming an existing vault ignores the other layout parameters, which its newest root entry carries.
    pub fn open_migrating(
        mut mirror: Mirror<A, B>,
        geometry: RootGeometry,
        ring_log2: u8,
        residences: u64,
        residency: u64,
        now: i64,
        policy: crate::DeletePolicy,
    ) -> Result<Self> {
        if let Some(root) = read_root_mirrored(&mut mirror, geometry)? {
            return Self::resume_migrating(mirror, root, policy);
        }
        if Ring::bootstrap_n(&mut mirror)?.is_some() {
            return Err(Error::Corrupt(
                "legacy fixed-ring vault: cannot adopt the migrating layout in place".into(),
            ));
        }
        {
            let (a, b) = mirror.devices();
            let mut found = false;
            if let Some(a) = a {
                found |= any_sealed_block(a)?;
            }
            if let Some(b) = b {
                found |= any_sealed_block(b)?;
            }
            if found {
                return Err(Error::Corrupt(
                    "sealed blocks exist but nothing bootstraps: real vault needing recovery — refusing to format".into(),
                ));
            }
        }
        if residences < 2 || residency == 0 {
            return Err(Error::Corrupt("migrating layout needs ≥2 residences and residency ≥1".into()));
        }
        let n = 1u64 << ring_log2;
        let tract_base = geometry.pages() + residences * n;
        let total = mirror.block_count();
        if total <= tract_base {
            return Err(Error::Corrupt(format!(
                "device too small: {total} blocks ≤ root + band {tract_base}"
            )));
        }
        // The root ring's every erase block and the first residence erased, then the root entry naming it, then spine genesis.
        mirror.erase(0, geometry.pages())?;
        zero_ring_at(&mut mirror, ring_log2, geometry.pages())?;
        let root = RootEntry {
            gen: 0,
            prev_hash: [0u8; 32],
            geometry,
            ring_log2,
            at: geometry.pages(),
            was: geometry.pages(),
            since: 0,
            residences,
            residency,
            eagle_time: now,
        };
        append_root(&mut mirror, geometry, &root)?;
        let mut ring = Ring::open_at(mirror, ring_log2, geometry.pages())?;
        let tract_blocks = total - tract_base;
        let entry = SpineEntry {
            gen: 0,
            prev_hash: [0u8; 32],
            ring_log2,
            tract_blocks,
            hamt_hash: [0u8; 32],
            hamt_lba: 0,
            plow: 0,
            reap: Some(0),
            live: 0,
            eagle_time: now,
        };
        ring.append(&entry)?;
        let tract = Tract {
            base: tract_base,
            len: tract_blocks,
            plow: 0,
            reap: 0,
            fence_limit: None,
            reserve_waived: false,
        };
        Ok(Self {
            ring,
            tract,
            hamt: Hamt::empty(),
            live: LiveSet::default(),
            root: Some(root),
            policy,
            pending_reap: None,
            paying_stalled: false,
            settling: None,
        })
    }

    /// Open with DANGLING-POINTER REPAIR — the recovery entry point for vaults bricked by the pre-fix tombstone bug (a fast-deleted key's pointer surviving into a reused slot). Walks the committed index tolerantly, prunes every pointer whose target is stale (zeroed) or dangling (reused/corrupt), COMMITS the pruned index, and reports exactly what was dropped. The values behind dangling pointers are unrecoverable by construction (their blocks were overwritten); everything else is preserved byte-for-byte. NEVER the default open: a strict open must keep refusing damage loudly — this is the explicitly-invoked salvage.
    pub fn open_repairing(mut mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy) -> Result<(Self, RepairReport)> {
        let mut report = RepairReport::default();
        let Some(r) = Ring::bootstrap_n(&mut mirror)? else {
            return Err(Error::Corrupt("nothing bootstraps: not a vault (repair needs an existing spine)".into()));
        };
        let ring = Ring::open(mirror, r)?;
        let n = 1u64 << r;
        let _ = ring_log2;
        let mut vault = Self::resume_common_with(ring, n, None, Some(&mut report), policy)?;
        vault.commit(now)?;
        Ok((vault, report))
    }

    /// [`Self::open_repairing`] for a vault of the migrating profile, whose root ring's `geometry` the embedder gives as at every open.
    pub fn open_migrating_repairing(mut mirror: Mirror<A, B>, geometry: RootGeometry, now: i64, policy: crate::DeletePolicy) -> Result<(Self, RepairReport)> {
        let mut report = RepairReport::default();
        let Some(root) = read_root_mirrored(&mut mirror, geometry)? else {
            return Err(Error::Corrupt("no root entry: not a vault of the migrating profile (repair needs an existing root)".into()));
        };
        let mut ring = Ring::open_at(mirror, root.ring_log2, root.at)?;
        if ring.head().is_none() && root.was != root.at {
            let mirror = ring.into_mirror();
            ring = Ring::open_at(mirror, root.ring_log2, root.was)?;
        }
        let tract_base = root.geometry.pages() + root.residences * (1u64 << root.ring_log2);
        let mut vault = Self::resume_common_with(ring, tract_base, Some(root), Some(&mut report), policy)?;
        vault.commit(now)?;
        Ok((vault, report))
    }

    /// Resume a migrating vault: spine at the root's current residence, falling back to the previous residence when the current one is empty (crash between the root update and the first commit at the new base — the A/B pattern).
    fn resume_migrating(mirror: Mirror<A, B>, root: RootEntry, policy: crate::DeletePolicy) -> Result<Self> {
        let mut ring = Ring::open_at(mirror, root.ring_log2, root.at)?;
        if ring.head().is_none() && root.was != root.at {
            let mirror = ring.into_mirror();
            ring = Ring::open_at(mirror, root.ring_log2, root.was)?;
        }
        let tract_base = root.geometry.pages() + root.residences * (1u64 << root.ring_log2);
        Self::resume_common(ring, tract_base, Some(root), policy)
    }

    fn resume(mirror: Mirror<A, B>, ring_log2: u8, policy: crate::DeletePolicy) -> Result<Self> {
        let ring = Ring::open(mirror, ring_log2)?;
        let n = 1u64 << ring_log2;
        Self::resume_common(ring, n, None, policy)
    }

    fn resume_common(ring: Ring<A, B>, tract_base: u64, root: Option<RootEntry>, policy: crate::DeletePolicy) -> Result<Self> {
        Self::resume_common_with(ring, tract_base, root, None, policy)
    }

    fn resume_common_with(ring: Ring<A, B>, tract_base: u64, root: Option<RootEntry>, repair: Option<&mut RepairReport>, policy: crate::DeletePolicy) -> Result<Self> {
        let mut v = Self::resume_unsettled(ring, tract_base, root, policy)?;
        match repair {
            None => v.settle()?,
            Some(report) => {
                // A repair open walks everything (that one exists to find what is broken), in one go.
                v.settling = None;
                let mut live = LiveSet::default();
                let mut stale = Vec::new();
                let mut dangling = Vec::new();
                {
                    let Self { ring, tract, hamt, .. } = &mut v;
                    hamt.walk_live_repair(ring.mirror(), tract, &mut live, &mut stale, &mut dangling)?;
                }
                v.finish_open_live(live, stale, dangling, Some(report))?;
            }
        }
        Ok(v)
    }

    /// The committed head as a vault that can read but not yet write: the index from the head's root, the tract's geometry, and the walk that will know what is live still to do ([`Self::settle_step`]).
    fn resume_unsettled(mut ring: Ring<A, B>, tract_base: u64, root: Option<RootEntry>, policy: crate::DeletePolicy) -> Result<Self> {
        let head = ring
            .head()
            .ok_or_else(|| Error::Corrupt("bootstrap found entries but head search found none".into()))?
            .clone();
        let tract = Tract {
            base: tract_base,
            len: head.tract_blocks,
            plow: head.plow,
            reap: 0, // derived when the walk is done, once the live set is known
            fence_limit: None,
            reserve_waived: false,
        };
        // Host-only truncation guard: the device must hold the committed geometry. The fs is a witness, never the authority.
        // WHY/PROOF: `tract_blocks` is a field of the head entry; `tract_base + tract_blocks` wrapped for a value near u64::MAX and passed this guard, and the walk's bitset was then sized by the claim.
        let need = tract_base.checked_add(head.tract_blocks).ok_or_else(|| {
            Error::Corrupt(format!("committed geometry {} + {} overflows the device address", tract_base, head.tract_blocks))
        })?;
        if ring.mirror().block_count() < need {
            return Err(Error::Corrupt(format!(
                "device truncated: committed geometry needs {need} blocks"
            )));
        }
        let hamt = Hamt::from_root(head.hamt_hash, head.hamt_lba);
        // TREE-ONLY OPEN (2026-09-12): the ordinary open reads the INDEX — nodes and leaves — and marks each leaf's furrows and extent runs live by position without reading them. It used to read every data block of every value to take its seal hash (a full read of the vault: 6 s on a phone with a season of kept waves, growing with each one).
        let settling = Some(Box::new(Settling { todo: hamt.walk_start(), visited: crate::hamt::Visited::new(tract.len), live_blocks: Vec::new(), referenced: Vec::new(), live: LiveSet::default(), stale: Vec::new() }));
        Ok(Self {
            ring,
            tract,
            hamt,
            live: LiveSet::default(),
            root,
            policy,
            pending_reap: None,
            paying_stalled: false,
            settling,
        })
    }

    /// Whether the open's walk is done: the live set known, the vault writable without waiting.
    pub fn settled(&self) -> bool {
        self.settling.is_none()
    }

    /// One step of a lazy open's walk ([`Self::open_lazy`]): a chunk of the index read; the last step finishes the open (the live set, the derived reap, the fence, the stale-pointer repair, the wedge probe — what the eager open does before it returns). True when settled. An error leaves the vault unsettled and readable; a Seal or Corrupt one is the eager open's refusal, met later — reopen with [`Self::open_repairing`].
    pub fn settle_step(&mut self) -> Result<bool> {
        let Some(mut s) = self.settling.take() else {
            return Ok(true);
        };
        if !s.todo.is_empty() {
            let r = {
                let Self { ring, tract, .. } = &mut *self;
                Hamt::walk_tree_step(ring.mirror(), tract, &mut s.todo, &mut s.visited, &mut s.live_blocks, &mut s.referenced, &mut s.stale)
            };
            if let Err(e) = r {
                self.settling = Some(s);
                return Err(e);
            }
            drain_into(&mut s.live, &mut s.live_blocks, &mut s.referenced);
            if !s.todo.is_empty() {
                self.settling = Some(s);
                return Ok(false);
            }
        }
        let Settling { live, stale, .. } = *s;
        self.finish_open_live(live, stale, Vec::new(), None)?;
        Ok(true)
    }

    /// The open's walk to its end: what every write waits for, so a lazily opened vault writes exactly as an eagerly opened one.
    pub fn settle(&mut self) -> Result<()> {
        while !self.settle_step()? {}
        Ok(())
    }

    /// The open's tail (the live set built as each walk goes: the lazy one step by step, the repair one as it finds blocks), once the walk has found what is live: prune the stale and dangling pointers, build the live set, derive the reap and the fence, land a repair, probe for the wedge.
    fn finish_open_live(&mut self, live: LiveSet, stale: Vec<StalePointer>, dangling: Vec<DanglingPointer>, repair: Option<&mut RepairReport>) -> Result<()> {
        // Pre-fix vaults (and a crash between a delete's zero and its retiring commit) leave stale pointers at zeroed slots. They are time bombs: the reap retires the slot, the plow reuses it, and the pointer flips from "reads as deleted" to Seal-on-open. Unlink them now, in RAM — the next commit persists the pruned index; a session that never commits changes nothing.
        {
            let Self { ring, tract, hamt, .. } = &mut *self;
            for s in &stale {
                hamt.prune(ring.mirror(), tract, &s.route, (s.hash, s.lba))?;
            }
            for d in &dangling {
                hamt.prune(ring.mirror(), tract, &d.route, (d.hash, d.lba))?;
            }
        }
        let pruned_any = !stale.is_empty() || !dangling.is_empty();
        // The reap is DERIVED, not trusted: the maximal monotone value whose clean region [plow, reap + len) is verifiably live-free right now. Works identically for legacy (pre-reap) vaults, whose mixed layout simply derives near-zero clean space — ordinary cleaning then migrates them, no format break.
        self.tract.reap = derive_reap(self.tract.plow, self.tract.len, &live);
        self.live = live;
        let fences = self.ring.recent_fences(FENCE_K)?;
        self.tract.fence_limit = fence_from(&fences);
        // Rescue commits stamp head-time+1 — resume has no wall clock, and monotonicity over the head is all the spine asks of a generation's eagle_time.
        let rescue_now = self.ring.head().map(|h| h.eagle_time + 1).unwrap_or(1);
        let migrating = self.root.is_some();
        let v = self;
        // REPAIR COMMIT FIRST (field 2026-08-25, the boot that re-pruned the same 84 danglings forever): every rescue's opening move is rolling the index back to the COMMITTED head (the survivor law), so prunes still in RAM evaporate the moment the wedge probe below fires — and a broken vault is USUALLY wedge-shaped, which is why the repair open kept "succeeding" while the disk never changed. Commit the pruned index NOW so the pruned head is the one every later rollback restores. A refused commit (a broken vault is usually FULL-shaped too) gets one grow — and because grow is a barrier that reloads the committed (unpruned) head, the recorded routes are re-pruned before the retry. If even that fails, skip the probe: the prunes then survive in RAM until the session's first successful commit lands them.
        let mut probe_allowed = true;
        if pruned_any {
            // FENCE WAIVER (rescue's own privilege, same reasoning): the fence preserves rollback to older generations — but the generations a repairing vault would roll back TO are the broken ones being replaced, and the commit's heartbeat ladder can't raise a fence whose head still carries the pre-repair geometry. Waive, land, recompute from the ring.
            v.tract.fence_limit = None;
            let mut committed = v.commit(rescue_now).is_ok();
            if !committed {
                // A broken vault is usually FULL-shaped too — grow WITHOUT the barrier reload (the reload would resurrect the danglings and then fail Seal on them); the pruned index rides across and the grow's own commit lands it.
                committed = v.grow_preserving(v.tract.len * 2, rescue_now + 1).is_ok();
            }
            let fences = v.ring.recent_fences(FENCE_K)?;
            v.tract.fence_limit = fence_from(&fences);
            if !committed {
                probe_allowed = false;
            }
        }
        if let Some(report) = repair {
            report.stale = stale;
            report.dangling = dangling;
        }
        // WEDGE PROBE (field 2026-08-21/23/24): a head restored with less budget than one reap window + reserve is the fence deadlock arriving — nothing the ladders do can slide it. Rescue NOW, before any caller writes; best-effort, because a genuinely live-full tract must still open readable (the wedged field boxes served every boot load). NEVER on a migrating-era vault (root present): its legacy mixed layout derives near-zero clean space and looks wedge-shaped by definition — the migration sweep owns that state.
        let wedged = probe_allowed
            && !migrating
            && v.tract.fence_limit.map_or(false, |l| {
                l.saturating_sub(v.tract.plow) < v.reap_window() + 8
            });
        if wedged {
            // Dead-heavy → the rescue reaps its way out; live-full (rescue says TractFull) → grow, the spine-only move no fence refuses. Best-effort both ways: a vault that can't heal still opens readable.
            if let Err(Error::TractFull) = v.rescue(rescue_now) {
                let _ = v.grow(v.tract.len * 2, rescue_now);
            }
        }
        Ok(())
    }

    // ======================================================================== KV API =================================================================

    /// Every live entry key — the enumeration a full-fidelity migration walks (`for k in live_keys { dest.put(k, src.get(k)) }`). Committed state only.
    pub fn live_keys(&mut self) -> Result<Vec<[u8; 32]>> {
        let Self { ring, tract, hamt, .. } = self;
        let mut out = Vec::new();
        hamt.walk_keys(ring.mirror(), tract, &mut out)?;
        Ok(out)
    }

    pub fn get(&mut self, key: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let Self { ring, tract, hamt, .. } = self;
        hamt.lookup(ring.mirror(), tract, key)
    }

    /// [`Self::get`]'s index walk alone ([`Hamt::locate`]): where the value lies, its furrows not read. With [`Self::read_tract_run`] and the pure [`crate::hamt::check_furrows`] a reader checks the furrows on other threads, every check [`Self::get`] makes kept.
    pub fn locate(&mut self, key: &[u8; 32]) -> Result<crate::hamt::Located> {
        let Self { ring, tract, hamt, .. } = self;
        hamt.locate(ring.mirror(), tract, key)
    }

    /// [`Self::locate`] for several keys at once ([`crate::hamt::Hamt::locate_many`]): the walks a level at a time, each level's reads in flight together where the device can.
    pub fn locate_many(&mut self, keys: &[[u8; 32]]) -> Result<Vec<crate::hamt::Located>> {
        let Self { ring, tract, hamt, .. } = self;
        hamt.locate_many(ring.mirror(), tract, keys)
    }

    /// Scattered tract positions into `out` (`out[i]` from `lbas[i]`), unchecked, with the reads in flight together where the device can ([`BlockDev::read_many`]; staged blocks read as staged): several located values' furrows at once, for [`crate::hamt::check_furrows`].
    pub fn read_tract_many(&mut self, lbas: &[u64], out: &mut [Block]) -> Result<()> {
        let Self { ring, tract, .. } = self;
        tract.read_many(ring.mirror(), lbas, out)
    }

    /// Consecutive tract positions from `lba` into `out` as one read, unchecked (staged blocks read as staged): a located value's furrows, for [`crate::hamt::check_furrows`].
    pub fn read_tract_run(&mut self, lba: u64, out: &mut [Block]) -> Result<()> {
        let Self { ring, tract, .. } = self;
        tract.read_run(ring.mirror(), lba, out)
    }

    /// Insert/overwrite, durable on return (commit-per-write). A refused append has no side effects, so the ladder simply makes room and retries: Fenced → commit generations to slide the K-window (heartbeats inside commit if the flush itself is fenced); TractFull → reap windows until space exists. Only a tract that stays full after a complete reap lap surfaces TractFull to the caller — grow or refuse.
    /// True iff `value` is already the COMMITTED value at `key` — the identical-overwrite skip's gate. Committed matters: matching a provisional copy and skipping would claim durability a crash could revoke. One index read against ~1s of flushes; same-value churn (fstate ping-pong, phonebook re-adoption) was pure plow pressure toward the fence cliff (field 2026-08-24/25).
    fn holds_committed(&mut self, key: &[u8; 32], value: &[u8]) -> Result<bool> {
        let leaf = {
            let Self { ring, tract, hamt, .. } = self;
            hamt.find_leaf(ring.mirror(), tract, key)?
        };
        let Some((lba, hash)) = leaf else {
            return Ok(false);
        };
        if self.live.hash_at(lba) != Some(&hash) {
            return Ok(false);
        }
        // A committed value that can no longer be READ is a value the vault does not hold — full stop. Field 2026-08-25: a reused furrow passes the repair walk (its own seal is valid, just someone else's content), then this get propagated the Seal and killed every subsequent put of that key BEFORE its write — the one operation that would have healed the key by overwriting it. Unreadable = not held = let the put proceed.
        match self.get(key) {
            Ok(stored) => Ok(stored.as_deref() == Some(value)),
            Err(Error::Seal) | Err(Error::Corrupt(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn put(&mut self, key: &[u8; 32], value: &[u8], now: i64) -> Result<()> {
        // A one-entry batch: the identical-overwrite skip, the ladder, and the grow-and-replay law (a commit whose FLUSH finds no room surfaces TractFull raw; we still hold the item, so the barrier grows and the item replays from pristine) all live in apply_batch.
        self.apply_batch(&[(key, Some(value))], now)
    }

    /// The put ladder WITHOUT the final commit — the entry sits provisional in the arena until the next [`commit`](Self::commit) (which [`put`](Self::put) and [`put_batch`](Self::put_batch) supply). A Fenced retry still commits mid-ladder (that IS how the fence rises), so a tight window degrades toward commit-per-write, never past it.
    fn put_no_commit(&mut self, key: &[u8; 32], value: &[u8], now: i64) -> Result<()> {
        // One growth per call: repeated doubling inside the retry loop would balloon the device on a vault whose real ailment is something else. The growth verdict is BOUND EXHAUSTION, not any single error: a ladder that reaped and rescued a full lap and still never landed the put is a working set that has outgrown its tract (field-shaped test, 2026-08-25: a 64-block tract thrashed at budget≈0 forever because every rescue helped a little and nothing ever concluded "too small").
        let mut grew = false;
        loop {
        // Bound: cleaning advances the reap every iteration, so a full lap of windows plus the fence ladder is guaranteed to terminate.
        for _ in 0..(FENCE_K + 3 + (self.tract.len / self.reap_window()) + 8) {
            let attempt = {
                let Self { ring, tract, hamt, live, .. } = self;
                hamt.put(ring.mirror(), tract, live, key, value)
            };
            match attempt {
                Ok(()) => return Ok(()),                Err(Error::Fenced(_)) => {
                    // Slides old entries out of the K-window → fence rises. A commit that is ITSELF fenced past the heartbeat ladder is the terminal deadlock — the rescue is the exit, but ONLY against a pristine index: the field's 214 lost blocks (2026-08-24) were relocations whose repoint descents hunted pointers thru THIS put's own half-mutated arena and missed silently. Roll the in-flight put back to the committed root (its provisional appends become orphans a later window reaps), rescue clean, and let the loop retry the put from scratch.
                    if let Err(Error::Fenced(_)) = self.commit(now) {
                        self.rollback_to_head(now, true)?;
                        match self.rescue(now) {
                            Ok(_) => {}
                            Err(Error::TractFull) if !grew => {
                                self.grow_in_ladder(now)?;
                                grew = true;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(Error::TractFull) if self.bounded_live_heavy() => {
                    // Live-heavy on a fixed device: grow into what is left (none: full), never reap (2026-11-23, ferros's Pro: the ladder's reaps of live-dense windows spent the last clean blocks, and then nothing, not even a delete, could land).
                    if grew {
                        return Err(Error::TractFull);
                    }
                    self.grow_in_ladder(now)?;
                    grew = true;
                }
                Err(Error::TractFull) => {
                    // The ordinary reap first; when IT can't move (fence-clamped or airlocked), the same rescue ladder as the Fenced arm — physical fullness and fence exhaustion are one disease at the terminal stage, and this arm returning bare TractFull was the last way churn could still die (the new-law test caught it).
                    if !self.reap_one_window(now)? {
                        self.rollback_to_head(now, false)?;
                        match self.rescue(now) {
                            Ok(_) => {}
                            Err(Error::TractFull) if !grew => {
                                self.grow_in_ladder(now)?;
                                grew = true;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if grew {
            return Err(Error::TractFull);
        }
        self.grow_in_ladder(now)?;
        grew = true;
        }
    }

    /// GROUP COMMIT: insert/overwrite MANY entries, durable on return, under ONE spine commit instead of one per write. The commit's flush is the dominant per-op cost in the field (~900ms per put on a busy BTRFS desktop, SIZE-INDEPENDENT — 53 bytes cost the same as 22KB, 2026-08-21), and callers arrive in bursts (kete's librarian drains a queue): N puts under one commit turn N flushes into one. Failure is all-or-nothing from the caller's view — no batch entry is spine-referenced until the single commit lands (a mid-batch Fenced heartbeat-commit can land earlier entries early, which is harmless: durability sooner, never later).
    pub fn put_batch(&mut self, items: &[(&[u8; 32], &[u8])], now: i64) -> Result<()> {
        // apply_batch IS this with every op a put: one item pass, one ladder, one replay law.
        // The old upfront identical-overwrite filter checked every entry against the committed index before any landed, so a key written twice whose LATER value matched the committed one dropped that write and left the earlier value in place.
        let ops: Vec<(&[u8; 32], Option<&[u8]>)> = items.iter().map(|&(key, value)| (key, Some(value))).collect();
        self.apply_batch(&ops, now)
    }

    /// The put ladder's own grow — a barrier that reloads the committed head and discards the arena, so it may run only while the arena holds nothing but this put's failed attempts.
    /// With earlier batch entries still uncommitted it surfaces TractFull instead: the batch callers grow and replay every entry they hold, where this grow would have dropped them while the batch reported success.
    fn grow_in_ladder(&mut self, now: i64) -> Result<()> {
        if self.hamt.has_uncommitted() {
            return Err(Error::TractFull);
        }
        self.grow(self.tract.len * 2, now)
    }

    /// Roll the in-flight index back to the committed head so the rescue works against a pristine index — but NEVER over uncommitted batch work.
    /// Earlier entries of the same batch live only in the arena: discarding them here while apply_batch went on to report success was silent loss (fuzz repro 2026-10-21: an entry the batch acknowledged read back absent).
    /// Land them first; when that commit cannot land (or `commit_failed` says one just didn't), surface TractFull, whose caller law (put_batch/apply_batch replay, kete's apply_growing) is grow-and-replay with every item still in hand.
    fn rollback_to_head(&mut self, now: i64, commit_failed: bool) -> Result<()> {
        if self.hamt.has_uncommitted() {
            if commit_failed {
                return Err(Error::TractFull);
            }
            match self.commit(now) {
                Ok(()) => {}
                Err(Error::TractFull) | Err(Error::Fenced(_)) => return Err(Error::TractFull),
                Err(e) => return Err(e),
            }
        }
        let (h, l) = {
            let head = self
                .ring
                .head()
                .ok_or_else(|| Error::Corrupt("rescue on pre-genesis vault".into()))?;
            (head.hamt_hash, head.hamt_lba)
        };
        self.hamt = Hamt::from_root(h, l);
        self.pending_reap = None;
        Ok(())
    }

    /// The fence deadlock's exit for a BATCH: reload the committed head (discarding the provisional arena — the caller still holds every item and replays), then the same rescue ladder as put()'s Fenced arm, growing once if the rescue itself finds the tract genuinely full.
    fn rescue_from_committed_head(&mut self, now: i64) -> Result<()> {
        let (h, l) = {
            let head = self
                .ring
                .head()
                .ok_or_else(|| Error::Corrupt("rescue on pre-genesis vault".into()))?;
            (head.hamt_hash, head.hamt_lba)
        };
        self.hamt = Hamt::from_root(h, l);
        // A staged reap belongs to the arena just discarded: its relocations are gone, so its window must stay occupied.
        self.pending_reap = None;
        match self.rescue(now) {
            Ok(_) => Ok(()),
            Err(Error::TractFull) => self.grow(self.tract.len * 2, now),
            Err(e) => Err(e),
        }
    }

    /// GROUP COMMIT with deletes: apply MANY put-or-delete ops IN ORDER, durable on return, under ONE spine commit (put_batch's law extended to mixed ops — a rarangi transaction's apply phase is [row puts + catalog put + superroot put + WAL retire-delete], and each riding its own commit was the 4-5x amplification behind the field's 40s message sends, 2026-09-02). `Some(value)` = put (identical-overwrite skipped), `None` = delete (absent key skipped). Order is preserved, which is load-bearing for callers whose LAST op is their visibility/cleanup edge (rarangi puts the WAL retire last): a mid-ladder Fenced heartbeat commit can land a PREFIX of the batch early — durability sooner, never out of order — so an op only ever lands after everything before it. NOT atomic under that heartbeat window: a caller needing all-or-nothing must anchor on its own journal (rarangi's WAL put precedes this and replays the full set on crash).
    pub fn apply_batch(&mut self, items: &[(&[u8; 32], Option<&[u8]>)], now: i64) -> Result<()> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        if items.is_empty() {
            return Ok(());
        }
        // An entry's ladder that cannot land without discarding earlier entries says TractFull: grow (the barrier drops the arena) and replay the whole batch — the same law as the commit arm below.
        let dirty = match self.apply_items(items, now) {
            Ok(d) => d,
            Err(Error::TractFull) => {
                self.grow(self.tract.len * 2, now)?;
                self.apply_items(items, now)?;
                true
            }
            Err(e) => return Err(e),
        };
        if !dirty {
            return Ok(());
        }
        // The replay law: commit's TractFull means grow-the-barrier (reloads the committed head, arena pristine) and re-run the whole batch — holds_committed skips whatever a mid-ladder commit already landed; a FENCED commit takes the rescue exit and replays the same way.
        let replay = match self.commit(now) {
            Ok(()) => false,
            Err(Error::TractFull) => {
                self.grow(self.tract.len * 2, now)?;
                true
            }
            Err(Error::Fenced(_)) => {
                self.rescue_from_committed_head(now)?;
                true
            }
            Err(e) => return Err(e),
        };
        if replay {
            self.apply_items(items, now)?;
            self.commit(now)?;
        }
        self.maybe_reap(now)?;
        Ok(())
    }

    /// apply_batch's item pass, provisional (no final commit): every op in order, puts skipped when already committed, deletes skipped when absent — so a replay after a barrier re-lands exactly what the barrier dropped.
    /// Returns whether anything changed.
    fn apply_items(&mut self, items: &[(&[u8; 32], Option<&[u8]>)], now: i64) -> Result<bool> {
        let mut dirty = false;
        for &(key, value) in items {
            match value {
                Some(v) => {
                    if self.holds_committed(key, v)? {
                        continue;
                    }
                    self.put_no_commit(key, v, now)?;
                    dirty = true;
                }
                None => {
                    // The delete ladder: deletion mutates index nodes (arena appends), so it can be Fenced like a put — commit to slide the fence and retry. A commit Fenced past its own heartbeat ladder propagates, same as vault::delete today.
                    let existed = loop {
                        let attempt = {
                            let Self { ring, tract, hamt, policy, .. } = self;
                            hamt.delete(ring.mirror(), tract, key, *policy)
                        };
                        match attempt {
                            Ok(e) => break e,
                            Err(Error::Fenced(_)) => self.commit(now)?,
                            Err(e) => return Err(e),
                        }
                    };
                    dirty |= existed;
                    // A removal: dead blocks the paying reap may find worth it again.
                    self.paying_stalled &= !existed;
                }
            }
        }
        Ok(dirty)
    }

    /// Delete, durable on return. Returns false if the key was absent.
    pub fn delete(&mut self, key: &[u8; 32], now: i64) -> Result<bool> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let existed = {
            let Self { ring, tract, hamt, policy, .. } = self;
            hamt.delete(ring.mirror(), tract, key, *policy)?
        };
        // A removal: dead blocks the paying reap may find worth it again.
        self.paying_stalled &= !existed;
        if existed {
            self.commit(now)?;
            self.maybe_reap(now)?;
        }
        Ok(existed)
    }

    /// Grow the tract to `new_tract_blocks` (never shrinks; equal length is a no-op). Space first, geometry second: devices are extended (zeroed, preallocated) BEFORE the spine entry carrying the new length lands — power loss between the two leaves unclaimed zeros, which is harmless.
    ///
    /// The plow is re-aligned to the smallest monotone value ≥ the current plow whose wrapped position under the NEW length equals the current wrapped position, so the sweep continues from the same physical block. With that continuity, any position's revisit gap stays ≥ the tract length at its previous visit, and the per-generation fence (min of plow_i + tract_blocks_i) keeps every pre-grow generation in the K-window fully restorable. The alignment jump only burns fence budget, never adds any — strictly conservative; the put/commit heartbeat ladders absorb a tight window.
    pub fn grow(&mut self, new_tract_blocks: u64, now: i64) -> Result<()> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let old_len = self.tract.len;
        // A target at or below the current length is a NO-OP, never an error (field 2026-08-27): callers compute their target from a tract_blocks() read, and between that read and this call other queued work may have grown the tract past it — the request isn't wrong, it's already satisfied. Erroring here failed every chains persist on the Mac with "grow cannot shrink 35072 -> 18752" while the vault was perfectly healthy at 35072.
        if new_tract_blocks <= old_len {
            return Ok(());
        }
        let new_tract_blocks = self.grow_room(new_tract_blocks)?;
        let need = self.tract.base + new_tract_blocks;
        // The devices told the old extent, so a device larger than its extent zeroes only the new blocks (`BlockDev::grow_from`).
        self.ring.mirror().grow_from(self.tract.base + old_len, need)?;

        // Grow is a barrier: the usual caller just hit TractFull/Fenced mid-put, leaving a dirty arena and half-applied liveness. Discard all provisional state by reloading the committed head — exactly resume's path. Orphaned blocks the wedged op placed classify dead and are reclaimed by the sweep.
        let head = self
            .ring
            .head()
            .ok_or_else(|| Error::Corrupt("grow on pre-genesis vault".into()))?
            .clone();
        self.hamt = Hamt::from_root(head.hamt_hash, head.hamt_lba);
        self.tract.plow = head.plow;
        self.pending_reap = None;
        // TREE-ONLY rewalk, the open's own (2026-09-12): nodes and leaves read and verified, furrows and extent runs marked live by position unread.
        // The full walk read and hashed every data block of the vault — most likely the bulk of the field's 3.3 s and 5.7 s single-chunk commits on a phone holding hundreds of MB of attachments (2026-10-21), a grow the put ladder ran inside the caller's commit.
        // Each step's finds drained into the live set as the walk goes (see `Settling`): never one vector of every live position.
        let (mut live_blocks, mut referenced, mut stale) = (Vec::new(), Vec::new(), Vec::new());
        let mut live = LiveSet::default();
        {
            let Self { ring, tract, hamt, .. } = self;
            let mut todo = hamt.walk_start();
            let mut visited = crate::hamt::Visited::new(tract.len);
            while !todo.is_empty() {
                Hamt::walk_tree_step(ring.mirror(), tract, &mut todo, &mut visited, &mut live_blocks, &mut referenced, &mut stale)?;
                drain_into(&mut live, &mut live_blocks, &mut referenced);
            }
        }
        self.live = live;

        // Re-align the cursors so the CLEAN region is exactly the appended zeros and the OCCUPIED region is exactly the old tract: plow' ≡ old_len (appends start at the first new block), reap' = plow' − old_len (≡ 0 — the whole old region awaits the reap, which migrates its live blocks and retires its dead ones window by window).
        // Monotone order is preserved (plow' ≥ plow), so fence comparisons stay sound; pre-grow entries keep their smaller budgets until they age out of the K-window.
        let plow = self.tract.plow;
        let delta = (old_len + new_tract_blocks - plow % new_tract_blocks) % new_tract_blocks;
        self.tract.plow = plow + delta;
        self.tract.reap = self.tract.plow - old_len;
        self.tract.len = new_tract_blocks;
        self.commit(now)
    }

    /// `f` run on `ctx` with the put reserve of the vault that `vault` reaches in it waived (`Tract::put_reserve`), and the reserve as it was before however `f` ends: an early return inside `f` cannot leave it waived, and a nested scope leaves it waived until the outermost one ends. A removal runs its writes (its index pages, its lists) in one: removals are what the reserve is kept for. `ctx` is whatever holds the vault (ferros_store's Store), so the scope covers the holder's own work between the vault's calls.
    pub fn with_reserve_waived<C, R>(ctx: &mut C, vault: fn(&mut C) -> &mut Self, f: impl FnOnce(&mut C) -> R) -> R {
        let was = vault(ctx).tract.reserve_waived;
        vault(ctx).tract.reserve_waived = true;
        let r = f(ctx);
        vault(ctx).tract.reserve_waived = was;
        r
    }

    /// [`Self::with_reserve_waived`] for a caller holding the vault itself.
    pub fn waived<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        Self::with_reserve_waived(self, |v| v, f)
    }

    /// Whether the vault's devices are of a fixed size (ferros's windows and regions); a host file grows.
    fn bounded(&self) -> bool {
        self.ring.mirror_ref().max_blocks() != u64::MAX
    }

    /// The clean blocks a reap's survivors leave: the four its retiring commit's index rewrite was always kept, and on a fixed device the put reserve too (`Tract::put_reserve`), the deletes' room, which a reap may not spend (Photon's review of 06bafbc, and tests/full.rs `deletes_in_a_dense_full_vault`: the put ladder's reaps spent all of it and the first delete of a full vault failed). Once removals have spent it, only a window that pays may reap (`reap_paying_window`).
    fn reap_reserve(&self) -> u64 {
        if self.bounded() { REAP_COMMIT_BLOCKS + self.tract.put_reserve() } else { REAP_COMMIT_BLOCKS }
    }

    /// Whether this vault is on devices of a fixed size with more than three quarters of its tract live: reaping cannot pay its way there (each relocated survivor rewrites its index path, making about as much garbage as it frees: `reclaim_ahead`'s LiveHeavy), so the put ladder stops reaping and says full while the deletes' room is still clean.
    fn bounded_live_heavy(&self) -> bool {
        self.bounded() && (self.live.len() as u64) * 4 > self.tract.len * 3
    }

    /// One window at the reap that pays for itself, for a fixed device whose clean space removals have taken under the put reserve: the longest window from the reap whose survivors fit in the clean space less the retiring commit's blocks and whose dead blocks are at least half its survivors (what a window frees is its dead blocks; what it costs past the staging is the index rewritten for the survivors' owners, a leaf and its path an owner, well under half its survivors for values of more than a block; a window of few dead in many survivors is left). Reaped and committed: true; none such: false.
    fn reap_paying_window(&mut self, now: i64) -> Result<bool> {
        if self.pending_reap.is_some() {
            self.commit(now)?;
        }
        let occupied = self.tract.plow - self.tract.reap;
        let clean = self.tract.clean_blocks();
        let mut best = 0u64;
        let mut surv = 0u64;
        for i in 0..self.reap_window().min(occupied) {
            surv += self.live.is_referenced((self.tract.reap + i) % self.tract.len) as u64;
            if surv + REAP_COMMIT_BLOCKS > clean {
                break;
            }
            let dead = i + 1 - surv;
            if dead > 0 && dead * 2 >= surv {
                best = i + 1;
            }
        }
        if best == 0 {
            return Ok(false);
        }
        // The fence's room for the survivors, as reap_one_window_capped asks it.
        if let Some(l) = self.tract.fence_limit {
            if l.saturating_sub(self.tract.plow) < best + REAP_COMMIT_BLOCKS {
                return Ok(false);
            }
        }
        self.reap_staged(best)?;
        self.commit(now)?;
        // Judged by what it did: the index rewritten for the survivors' owners can outweigh the window's dead blocks, and no count before the reap says so exactly.
        if self.tract.clean_blocks() < clean {
            self.paying_stalled = true;
        }
        Ok(true)
    }

    /// A grow's length, held to what the devices can hold past the tract's base ([`Mirror::max_blocks`]): the asked length when it fits, else every block left, and TractFull when none is left (the vault is full: the caller frees space or refuses, and says so).
    fn grow_room(&mut self, asked: u64) -> Result<u64> {
        // WHY: the base lies inside every device (the ring and the tract start there), so the subtraction holds; a device that says less than its base holds no tract room at all.
        let most = self.ring.mirror().max_blocks().saturating_sub(self.tract.base);
        let len = asked.min(most);
        // A grow re-aligns the cursors so its clean space is exactly the blocks it adds (the old tract all awaits the reap): one that adds no more than is clean now loses room, so the vault is full (tests/full.rs `deletes_in_a_dense_full_vault`: a grow into a device's last 64 blocks turned 518 clean blocks into 64).
        if len <= self.tract.len || len - self.tract.len <= self.tract.clean_blocks() {
            return Err(Error::TractFull);
        }
        Ok(len)
    }

    /// Grow WITHOUT the barrier reload — for the one caller whose in-RAM index is MORE authoritative than the committed head: the repair open, whose prunes exist only in RAM. The normal grow discards RAM state and re-walks the committed head STRICTLY, which on a vault mid-repair (a) resurrects the pruned danglings and (b) fails Seal on them — the 2026-08-25 loop where the "repaired" vault re-pruned the same 84 pointers every boot while the disk never changed. Here the pruned hamt + its live set ride across the grow untouched; the trailing commit flushes them into the fresh clean region, landing the repair durably. Sound ONLY when the caller guarantees the RAM state is clean-by-construction (no half-applied put) — the repair open is exactly that.
    pub(crate) fn grow_preserving(&mut self, new_tract_blocks: u64, now: i64) -> Result<()> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let old_len = self.tract.len;
        if new_tract_blocks <= old_len {
            return Ok(());
        }
        let new_tract_blocks = self.grow_room(new_tract_blocks)?;
        let need = self.tract.base + new_tract_blocks;
        // The devices told the old extent, so a device larger than its extent zeroes only the new blocks (`BlockDev::grow_from`).
        self.ring.mirror().grow_from(self.tract.base + old_len, need)?;
        // The realign below re-derives the reap from scratch; a staged window's cursor would overwrite it at the commit.
        self.pending_reap = None;
        let plow = self.tract.plow;
        let delta = (old_len + new_tract_blocks - plow % new_tract_blocks) % new_tract_blocks;
        self.tract.plow = plow + delta;
        self.tract.reap = self.tract.plow - old_len;
        self.tract.len = new_tract_blocks;
        self.commit(now)
    }

    /// Flush the index, append the next generation, recompute the fence. The transaction commit point — everything before this is provisional.
    ///
    /// Fence deadlock escape: flushing needs tract appends; appends can be fenced; raising the fence needs generations. HEARTBEAT generations break the cycle — spine entries re-asserting the committed head, written into the (unfenced) ring region, sliding old entries out of the K-window.
    pub fn commit(&mut self, now: i64) -> Result<()> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let mut attempts = 0u64;
        let (root_hash, root_lba) = loop {
            let r = {
                let Self { ring, tract, hamt, live, .. } = self;
                hamt.flush(ring.mirror(), tract, live)
            };
            match r {
                Ok(x) => {
                    let Self { hamt, live, .. } = self;
                    live.apply(hamt.take_delta());
                    break x;
                }
                Err(Error::Fenced(_)) if attempts <= FENCE_K + 2 => {
                    attempts += 1;
                    self.append_heartbeat(now)?;
                }
                // TractFull exits RAW on purpose: grow is a barrier that reloads the committed head, which would silently discard the very state this commit is flushing. The too-small verdict belongs to callers still holding their items — put/put_batch grow and REPLAY (2026-08-25).
                Err(e) => return Err(e),
            }
        };
        // The staged reap retires its window only now: the flush above landed in clean space that still excluded the window's originals, and the entry below records the advanced cursor.
        if let Some(r) = self.pending_reap.take() {
            self.tract.reap = r;
        }
        let head = self
            .ring
            .head()
            .ok_or_else(|| Error::Corrupt("commit on pre-genesis vault".into()))?;
        let entry = SpineEntry {
            gen: head.gen + 1,
            prev_hash: head.body_hash(),
            ring_log2: self.ring.ring_log2(),
            tract_blocks: self.tract.len,
            hamt_hash: root_hash,
            hamt_lba: root_lba,
            plow: self.tract.plow,
            reap: Some(self.tract.reap),
            live: self.live.len() as u64,
            eagle_time: now,
        };
        self.ring.append(&entry)?;

        // Fence: the last K generations stay fully restorable.
        let fences = self.ring.recent_fences(FENCE_K)?;
        self.tract.fence_limit = fence_from(&fences);

        // Migrating profile: hop to the next residence after `residency` rotations here.
        if let Some(root) = &self.root {
            let n_gens = root.residency << self.ring.ring_log2();
            if entry.gen.saturating_sub(root.since) >= n_gens {
                self.migrate_ring(now)?;
            }
        }
        Ok(())
    }

    /// Move the spine to the next residence in the band (RING.md "Migrating Rings").
    /// Ordering is the A/B pattern: zero the next residence, record the move in the root ring (current + previous), then let commits land at the new base — the generation chain rides across via prev_hash. Crash anywhere: boot scans `at`, falls back to `was`, and finds exactly one committed head.
    fn migrate_ring(&mut self, now: i64) -> Result<()> {
        let Some(root) = self.root.clone() else {
            return Ok(());
        };
        let n = 1u64 << root.ring_log2;
        // Compute from where the ring ACTUALLY is (a crash-fallback session may still be at `was`), so the new entry's fallback pointer is always truthful.
        let cur = self.ring.base();
        let first = root.geometry.pages();
        let idx = (cur - first) / n;
        let next = first + ((idx + 1) % root.residences) * n;
        zero_ring_at(self.ring.mirror(), root.ring_log2, next)?;
        let head_gen = self.ring.head().map(|h| h.gen).unwrap_or(0);
        let new_root = RootEntry {
            gen: root.gen + 1,
            prev_hash: root.body_hash(),
            geometry: root.geometry,
            ring_log2: root.ring_log2,
            at: next,
            was: cur,
            since: head_gen + 1,
            residences: root.residences,
            residency: root.residency,
            eagle_time: now,
        };
        append_root(self.ring.mirror(), root.geometry, &new_root)?;
        self.ring.set_base(next);
        self.root = Some(new_root);
        Ok(())
    }

    /// One reap window per commit while dead space exceeds 25% of the tract — incremental, bounded amplification, never stop-the-world. Skipped when the fence or clean headroom cannot host the window's survivors; ordinary commits raise both.
    fn maybe_reap(&mut self, now: i64) -> Result<()> {
        let used = (self.tract.plow - self.tract.reap).min(self.tract.len);
        let dead = used.saturating_sub(self.live.len() as u64);
        if dead << 2 > self.tract.len && self.reap_one_window(now)? {
            return Ok(());
        }
        // On a fixed device, also while clean space is under the put reserve and anything is dead (2026-11-23): removals from a full vault spend that reserve on their index paths, and only the reap gives it back; left until the dead quarter, the reserve was gone first and no window could stage its survivors. Only a window that pays (`reap_paying_window`), so a live-dense vault never spends more of the reserve than it returns (Photon's review of 06bafbc).
        if self.bounded() && !self.paying_stalled && self.tract.clean_blocks() < self.tract.put_reserve() && dead > 0 {
            self.reap_paying_window(now)?;
        }
        Ok(())
    }

    fn reap_window(&self) -> u64 {
        (self.tract.len >> 6).max(REAP_WINDOW_MIN)
    }

    /// A display-grade snapshot of the engine's physique — the Settings vault page reads this thru kete's librarian (one message, no I/O beyond what RAM already holds).
    pub fn engine_stats(&self) -> VaultStats {
        let head = self.ring.head();
        VaultStats {
            generation: head.map_or(0, |h| h.gen),
            tract_blocks: self.tract.len,
            plow: self.tract.plow,
            reap: self.tract.reap,
            live_entries: self.live.len() as u64,
            live_blocks: self.live.live_blocks(),
            block_bytes: crate::BLOCK as u64,
        }
    }

    /// EMERGENCY UN-WEDGE — the fence deadlock's exit (field 2026-08-21/23/24: plows 422745, 307312, 1110637 across three vaults). The terminal state: a committed head whose budget cannot stage even one reap window — cleaning needs budget, budget needs cleaning, and the head faithfully restores the wedge at every reopen. Two waivers break the cycle, both safe by the tract's clean-invariant (reap targets only verifiably live-free space, originals stay sealed until their retiring commit):
    /// 1. The FENCE is waived per window (fence_limit = None) — what that sacrifices is rollback to OLDER generations, never the current committed state; after a wedge that trade is the whole point.
    /// 2. The all-survive worst-case sizing is replaced by ACTUAL survivor counts from the LiveSet (no device I/O) — a dead-heavy window stages nearly nothing, so even clean ≈ 0 makes progress.
    /// Returns the windows reaped. Err(TractFull) = a live block sits hard against the reap with no staging room — genuinely full of live data: grow or refuse (the rescue only ever helps dead-heavy occupancy). Each retiring commit re-fences honestly, so the loop's comfort check reads the true post-rescue budget.
    pub fn rescue(&mut self, now: i64) -> Result<u64> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        // Survivors leave the retiring commit's few blocks clean (`reap_reserve`).
        let reserve = self.reap_reserve();
        let mut windows = 0u64;
        let mut airlock_grown = false;
        let bound = (self.tract.len / REAP_WINDOW_MIN).max(8);
        for _ in 0..bound {
            let occupied = self.tract.plow - self.tract.reap;
            if occupied == 0 {
                break;
            }
            let comfortable = self.tract.fence_limit.map_or(true, |l| {
                l.saturating_sub(self.tract.plow) >= self.reap_window() + reserve * 2
            });
            if comfortable && windows > 0 {
                break;
            }
            let clean = self.tract.clean_blocks();
            let max_w = self.reap_window().min(occupied);
            let mut w = 0u64;
            let mut surv = 0u64;
            for i in 0..max_w {
                let pos = (self.tract.reap + i) % self.tract.len;
                // Any referenced position is a survivor, hashed or tree-only: counting the map alone sized windows full of a tree-only open's furrows as pure-dead, whose relocations then ran out of room mid-window.
                surv += self.live.is_referenced(pos) as u64;
                // The reserve is charged only when something actually stages: a pure-dead window appends NOTHING, so even clean-of-zero reaps it whole — without this guard the field vault (91% dead, clean 3) was refused at its very first block and ground forward in 4-block bites (2026-08-24).
                if surv > 0 && surv + reserve > clean {
                    break;
                }
                w = i + 1;
            }
            if w == 0 {
                // THE AIRLOCK (field geometry, 2026-08-24): the clean boundary is BY DEFINITION where live blocks start, so a wedge parks the reap head ON the live index cluster — survivors to move, no room to stage them (clean=3 on the Mac). A modest grow is the key that fits: spine-only, no fence consent needed, and the fresh lap of clean space lets the reap run normally from here. Once per rescue; a second stall is genuinely full.
                if airlock_grown {
                    return Err(Error::TractFull);
                }
                // Size the key to the disease (field 2026-09-03, Leviathan: 7.5 HOURS of failing writes). A dead-heavy wedge needs only staging room — the modest 4-window grow. But a LIVE-heavy tract (>50% live) has genuinely outgrown itself, and the modest grow is a token: its fresh lap is consumed at once and the vault re-enters the wedge, looping grow→wedge→grow for hours while every put fails. Every other grow site doubles; when the working set is the problem, double here too — disk is cheap, hours of refused writes are not.
                let target = if self.live.len() as u64 * 2 > self.tract.len {
                    self.tract.len * 2
                } else {
                    self.tract.len + self.reap_window() * 4
                };
                self.grow(target, now)?;
                airlock_grown = true;
                continue;
            }
            self.tract.fence_limit = None;
            self.reap_staged(w)?;
            self.commit(now)?;
            windows += 1;
        }
        let fences = self.ring.recent_fences(FENCE_K)?;
        self.tract.fence_limit = fence_from(&fences);
        Ok(windows)
    }

    /// RECLAIM AHEAD — the reap an embedder runs at its own idle edge, so callers' commits stop paying for it.
    /// The inline ladders (put's TractFull arm, maybe_reap after each commit) reclaim INSIDE whichever caller's commit meets the shortage: field 2026-10-21, a device taking in 256 KiB attachment chunks saw single-chunk commits of 3.3 s and 5.7 s while the ladder reaped, rescued and grew under them.
    /// One bounded window per call (at most RECLAIM_WINDOW_MAX blocks, and at most half the clean space so the retiring flush always has room), so an op arriving mid-step waits for one small window; the embedder calls again only while it stays idle.
    /// Wants clean space of at least an eighth of the tract, and dead space under the quarter that maybe_reap acts on inline.
    pub fn reclaim_ahead(&mut self, now: i64) -> Result<Reclaim> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let len = self.tract.len;
        let clean = self.tract.clean_blocks();
        let occupied = self.tract.plow - self.tract.reap;
        let dead = occupied.saturating_sub(self.live.len() as u64);
        let target = len >> 3;
        let short = clean < target;
        if !short && dead << 2 <= len {
            return Ok(Reclaim::Comfortable);
        }
        // Short with more than three quarters live: reaping cannot pay its way — each relocated survivor rewrites its index path, so a live-dense window makes about as much new garbage as it frees (fuzz 2026-10-21: two thousand windows at 78% live never restored the eighth).
        // The working set has outgrown the tract; growth is the honest fix.
        if short && (self.live.len() as u64) * 4 > len * 3 {
            return Ok(Reclaim::LiveHeavy);
        }
        let cap = RECLAIM_WINDOW_MAX.min(clean >> 1);
        if cap == 0 {
            return Ok(Reclaim::Stuck);
        }
        Ok(if self.reap_one_window_capped(now, cap)? { Reclaim::Reaped } else { Reclaim::Stuck })
    }

    /// Clean one window at the reap and commit the retiring generation. Returns false when no progress is possible right now (nothing occupied, or not even a one-block window can stage its survivors — the caller's ladder commits/grows and comes back).
    pub fn reap_one_window(&mut self, now: i64) -> Result<bool> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        self.reap_one_window_capped(now, u64::MAX)
    }

    /// [`reap_one_window`](Self::reap_one_window) with the window held to at most `cap` blocks — the idle-edge reclaim's bounded step.
    fn reap_one_window_capped(&mut self, now: i64, cap: u64) -> Result<bool> {
        // One staged window at a time: a window whose retiring commit failed is still in the arena, and re-scanning it before it lands would relocate its survivors twice.
        if self.pending_reap.is_some() {
            self.commit(now)?;
        }
        let occupied = self.tract.plow - self.tract.reap;
        if occupied == 0 {
            return Ok(false);
        }
        // Reserve a few clean blocks for the retiring commit's index rewrite (`reap_reserve`); size the window to what the clean region can stage (worst case: every block survives).
        let reserve = self.reap_reserve();
        let mut w = self
            .reap_window()
            .min(cap)
            .min(occupied)
            .min(self.tract.clean_blocks().saturating_sub(reserve));
        if w == 0 {
            return Ok(false);
        }
        // Fence room for the survivor appends; slide the window first if it is tight.
        let budget = |t: &Tract| t.fence_limit.map(|l| l.saturating_sub(t.plow));
        if let Some(b) = budget(&self.tract) {
            if b < w + reserve {
                self.commit(now)?;
            }
        }
        if let Some(b) = budget(&self.tract) {
            w = w.min(b.saturating_sub(reserve));
            if w == 0 {
                return Ok(false);
            }
        }
        self.reap_staged(w)?;
        self.commit(now).map(|_| true)
    }

    /// Run one reap window and STAGE its retirement: survivors are copied and repointed in the arena, but the reap cursor moves only inside the retiring commit (see `pending_reap`).
    /// Until then the window's originals are what the committed head references, so they must not count as clean space for the commit's own flush.
    fn reap_staged(&mut self, w: u64) -> Result<()> {
        let start = self.tract.reap;
        {
            let Self { ring, tract, hamt, live, .. } = self;
            hamt.reap_window(ring.mirror(), tract, live, w)?;
        }
        self.pending_reap = Some(self.tract.reap);
        self.tract.reap = start;
        Ok(())
    }

    /// A generation that changes nothing    /// A generation that changes nothing    /// A generation that changes nothing: the head's root, geometry, and plow under a new generation number. Exists to slide OLDER entries out of the fence window when the tract is too tight to flush — budget rises to one lap past the last real commit, never further. Recording the tract's in-flight plow here would be a lie: the head's root still references originals the in-flight passes swept past, and a fence raised past them lets the retrying flush tramp blocks the committed index needs (Seal on resume). A tract still wedged at the head's own lap is genuinely full — grow or refuse.
    fn append_heartbeat(&mut self, now: i64) -> Result<()> {
        let head = self
            .ring
            .head()
            .ok_or_else(|| Error::Corrupt("heartbeat on pre-genesis vault".into()))?
            .clone();
        let entry = SpineEntry {
            gen: head.gen + 1,
            prev_hash: head.body_hash(),
            ring_log2: self.ring.ring_log2(),
            tract_blocks: head.tract_blocks,
            hamt_hash: head.hamt_hash,
            hamt_lba: head.hamt_lba,
            plow: head.plow,
            reap: head.reap,
            live: self.live.len() as u64,
            eagle_time: now,
        };
        self.ring.append(&entry)?;
        let fences = self.ring.recent_fences(FENCE_K)?;
        self.tract.fence_limit = fence_from(&fences);
        Ok(())
    }

    /// TEST/MIGRATION AID — write a value in the LEGACY per-lba direct format and commit it, exactly as pre-extent engines did. Exists so migration tests can build old-format state inside a modern vault.
    #[doc(hidden)]
    pub fn put_legacy_direct_for_tests(&mut self, key: &[u8; 32], value: &[u8], now: i64) -> Result<()> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        {
            let Self { ring, tract, hamt, live, .. } = self;
            hamt.put_legacy_direct_for_tests(ring.mirror(), tract, live, key, value)?;
        }
        self.commit(now)
    }

    // ======================================================================== introspection ==========================================================

    pub fn generation(&self) -> Option<u64> {
        self.ring.head().map(|h| h.gen)
    }

    pub fn live_blocks(&self) -> usize {
        self.live.len()
    }

    /// The live set's entries: blocks with a recorded hash, and blocks live by position alone, for an embedder's memory report.
    pub fn live_counts(&self) -> (usize, usize) {
        self.live.counts()
    }

    /// Bytes the live set holds (`LiveSet::bytes`), for an embedder's memory report.
    pub fn live_bytes(&self) -> usize {
        self.live.bytes()
    }

    /// TEST AID — the live map against the index, block for block: (in the map but unreachable from the root, reachable but not in the map). Both empty = the two agree, which is the invariant every commit must keep and the plow's classification depends on. Walks the whole index; test scale only.
    #[doc(hidden)]
    pub fn live_map_divergence(&mut self) -> Result<(Vec<u64>, Vec<u64>)> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let mut walked: Vec<(u64, [u8; 32])> = Vec::new();
        {
            let Self { ring, tract, hamt, .. } = self;
            hamt.walk_live(ring.mirror(), tract, &mut walked)?;
        }
        let index: HashMap<u64, [u8; 32]> = walked.into_iter().collect();
        // A tree-only entry has no recorded hash: it agrees with the index when the index holds that position at all.
        let mut unrouted: Vec<u64> = self.live.hashed().filter(|(lba, hp)| index.get(lba) != Some(*hp)).map(|(lba, _)| lba).chain(self.live.tree_positions().filter(|lba| !index.contains_key(lba))).collect();
        let mut missing: Vec<u64> = index.iter().filter(|(lba, hp)| self.live.hash_at(**lba) != Some(*hp) && !self.live.tree_only(**lba)).map(|(lba, _)| *lba).collect();
        unrouted.sort_unstable();
        missing.sort_unstable();
        Ok((unrouted, missing))
    }

    pub fn tract_blocks(&self) -> u64 {
        self.tract.len
    }

    /// Where the tract starts on the device: past the root slots and the ring's band. The device's committed extent is `tract_base() + tract_blocks()`, the point a device that grows itself zeroes from (ferros's vault process: its window is larger than its first extent).
    pub fn tract_base(&self) -> u64 {
        self.tract.base
    }

    /// Monotone append total — laps = plowed / tract_blocks.
    pub fn tract_blocks_plowed(&self) -> u64 {
        self.tract.plow
    }

    /// Monotone cleaning total.
    pub fn tract_blocks_reaped(&self) -> u64 {
        self.tract.reap
    }

    pub fn degraded(&mut self) -> bool {
        self.ring.mirror().degraded()
    }
}

/// min over the window of each generation's fence budget (reap_i + tract_blocks_i):
/// appends stay inside space that was already clean at every windowed generation, and clean space contains nothing those generations reference (Vault_CleanInvariant) — so the last K generations are fully restorable. Legacy entries without a reap contribute plow_i (zero budget) and age out over K generations.
/// A walk step's finds into the live set, the vectors left empty for the next step.
fn drain_into(live: &mut LiveSet, live_blocks: &mut Vec<(u64, [u8; 32])>, referenced: &mut Vec<u64>) {
    for (lba, hp) in live_blocks.drain(..) {
        live.insert(lba, hp);
    }
    for lba in referenced.drain(..) {
        live.mark_referenced(lba);
    }
}

fn fence_from(budgets_newest_first: &[u64]) -> Option<u64> {
    if budgets_newest_first.len() < FENCE_K as usize {
        return None; // genesis era: fewer than K generations exist
    }
    budgets_newest_first.iter().copied().min()
}

/// The maximal monotone reap whose clean region [plow, reap + len) holds no live block:
/// walk the live set for the nearest live position downstream of the plow. Sound for any layout — a legacy mixed tract simply derives little or no clean space.
fn derive_reap(plow: u64, len: u64, live: &LiveSet) -> u64 {
    // `len` is never zero here: SpineEntry::decode refuses a tract of zero blocks, so no head carries one.
    let pos = plow % len;
    let mut clean = len;
    for lba in live.positions() {
        let d = (lba + len - pos) % len;
        clean = clean.min(d);
    }
    (plow + clean).saturating_sub(len)
}

// ============================================================================ verified replication ===================================================

/// Outcome of a replication pass.
#[derive(Debug, Default, PartialEq)]
pub struct Replicated {
    pub spine_copied: u64,
    pub tract_copied: u64,
}

/// What a replication pass found before it copied anything: each side's newest valid generation and its size in blocks, and which way the copy went.
/// The embedder logs it, so a log of a healed open says which copy was behind and by how much (2026-12-08: a phone healed its whole vault at two opens in a row and the log could not say which copy lost).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReplicaSides {
    pub gen_a: Option<u64>,
    pub gen_b: Option<u64>,
    pub blocks_a: u64,
    pub blocks_b: u64,
    /// True when the first device won and was copied into the second.
    pub a_into_b: bool,
}

/// A device's resolved layout: where its spine lives and where its tract begins.
struct DeviceLayout {
    spine_base: u64,
    tract_base: u64,
    /// The spine's exponent: the caller's on the host profile, the root entry's on the migrating one.
    ring_log2: u8,
    /// The root ring's geometry on the migrating profile.
    root: Option<RootGeometry>,
}

/// Resolve a single device's layout: root entry (migrating profile, active residence decided by which base actually holds the higher committed generation) or legacy fixed ring at block 0.
fn resolve_layout<D: BlockDev>(dev: &mut D, ring_log2: u8, geometry: Option<RootGeometry>) -> Result<(DeviceLayout, Option<u64>, u64)> {
    let n = 1u64 << ring_log2;
    let root = match geometry {
        Some(g) => read_root(dev, g)?,
        None => None,
    };
    if let Some(root) = root {
        let n = 1u64 << root.ring_log2;
        let ring_log2 = root.ring_log2;
        let band = root.geometry.pages() + root.residences * n;
        let (gen_at, slot_at) = best_gen(dev, n, ring_log2, root.at)?;
        let (gen_was, slot_was) = best_gen(dev, n, ring_log2, root.was)?;
        let (gen, slot, base) = if gen_at >= gen_was {
            (gen_at, slot_at, root.at)
        } else {
            (gen_was, slot_was, root.was)
        };
        return Ok((
            DeviceLayout { spine_base: base, tract_base: band, ring_log2, root: Some(root.geometry) },
            gen,
            slot,
        ));
    }
    let (gen, slot) = best_gen(dev, n, ring_log2, 0)?;
    Ok((DeviceLayout { spine_base: 0, tract_base: n, ring_log2, root: None }, gen, slot))
}

/// Mirror resync — NEVER a file copy. Block-level, hash-compare-skip, write-verified, idempotent; I/O proportional to live + diverged data. Decides the winner by the highest valid generation found in either spine (each device resolved thru its OWN root, so a crash mid-migration on one mirror converges correctly), then converges the loser: root slots, spine slots, then the winner's committed live set.
pub fn verified_replicate<A: BlockDev, B: BlockDev>(
    a: &mut A,
    b: &mut B,
    ring_log2: u8,
) -> Result<Replicated> {
    verified_replicate_reporting(a, b, ring_log2).map(|(copied, _)| copied)
}

/// [`verified_replicate`] for two copies of a vault of the migrating profile: `geometry` is the board's root ring geometry, as at every open; the spine's exponent is the root entry's.
pub fn verified_replicate_migrating<A: BlockDev, B: BlockDev>(
    a: &mut A,
    b: &mut B,
    geometry: RootGeometry,
) -> Result<(Replicated, Option<ReplicaSides>)> {
    replicate_reporting(a, b, 0, Some(geometry))
}

/// [`verified_replicate`], and what it found on each side when the two were not already converged (`None` on the converged fast path).
pub fn verified_replicate_reporting<A: BlockDev, B: BlockDev>(
    a: &mut A,
    b: &mut B,
    ring_log2: u8,
) -> Result<(Replicated, Option<ReplicaSides>)> {
    replicate_reporting(a, b, ring_log2, None)
}

fn replicate_reporting<A: BlockDev, B: BlockDev>(
    a: &mut A,
    b: &mut B,
    ring_log2: u8,
    geometry: Option<RootGeometry>,
) -> Result<(Replicated, Option<ReplicaSides>)> {
    let (la, gen_a, slot_a) = resolve_layout(a, ring_log2, geometry)?;
    let (lb, gen_b, slot_b) = resolve_layout(b, ring_log2, geometry)?;

    // CONVERGED FAST PATH (2026-09-10, photon on Android: the live walk below read every live block of BOTH mirrors at every open — 72 MB a side, five seconds on the screen thread, Android's ANR threshold to the second). Same generation in the same slot of the same residence, byte-identical head block (it carries the Merkle root, so a same-gen split brain reads as different) and equal extents ⇒ the committed state is the same on both sides, and every live block reached both devices before that head was committed (a secondary that failed a data write is dropped for the session and never receives the commit, so its generation lags and the walk runs). Nothing to reconcile.
    if gen_a.is_some() && gen_a == gen_b && slot_a == slot_b && la.spine_base == lb.spine_base && a.block_count() == b.block_count() {
        let (mut ha, mut hb) = (ZERO_BLOCK, ZERO_BLOCK);
        a.read(la.spine_base + slot_a, &mut ha)?;
        b.read(lb.spine_base + slot_b, &mut hb)?;
        if ha == hb {
            return Ok((Replicated::default(), None));
        }
    }

    let sides = ReplicaSides { gen_a, gen_b, blocks_a: a.block_count(), blocks_b: b.block_count(), a_into_b: gen_a >= gen_b };
    let copied = if sides.a_into_b { replicate_into(a, b, ring_log2, geometry)? } else { replicate_into(b, a, ring_log2, geometry)? };
    Ok((copied, Some(sides)))
}

/// Highest valid generation in one spine residence (full N-read scan — cheaper and simpler than a solo bisect, and replication is rare).
fn best_gen<D: BlockDev>(dev: &mut D, n: u64, ring_log2: u8, base: u64) -> Result<(Option<u64>, u64)> {
    use crate::ring::{classify, Classified};
    let mut best: Option<u64> = None;
    let mut slot_of_best = 0u64;
    let mut buf = ZERO_BLOCK;
    let count = dev.block_count().saturating_sub(base).min(n);
    for slot in 0..count {
        dev.read(base + slot, &mut buf)?;
        if let Classified::Valid(e) = classify(&buf, slot, Some(ring_log2)) {
            if best.is_none() || Some(e.gen) > best {
                best = Some(e.gen);
                slot_of_best = slot;
            }
        }
    }
    Ok((best, slot_of_best))
}

fn replicate_into<S: BlockDev, D: BlockDev>(
    src: &mut S,
    dst: &mut D,
    ring_log2: u8,
    geometry: Option<RootGeometry>,
) -> Result<Replicated> {
    let mut out = Replicated::default();
    let mut sbuf = ZERO_BLOCK;
    let mut dbuf = ZERO_BLOCK;

    // Geometry first: a winner that grew while the loser was absent (crash between device grows, or a mid-session drop) is larger — extend the loser before comparing blocks. Zeros beyond the loser's old end are unclaimed space, harmless if we crash after this.
    if dst.block_count() < src.block_count() {
        dst.grow(src.block_count())?;
    }

    let (layout, _, _) = resolve_layout(src, ring_log2, geometry)?;
    let ring_log2 = layout.ring_log2;
    let n = 1u64 << ring_log2;

    // Root ring (migrating profile): an erase block at a time. A block with any page that differs is erased on the loser and the winner's written pages copied in order, write-verified: a page cannot be rewritten in place on the flash this ring is shaped for.
    if let Some(g) = layout.root {
        let mut block = 0;
        while block < g.pages() {
            let mut differs = false;
            for slot in block..block + g.block_pages() {
                src.read(slot, &mut sbuf)?;
                dst.read(slot, &mut dbuf)?;
                differs |= sbuf != dbuf;
            }
            if differs {
                dst.erase(block, g.block_pages())?;
                dst.flush()?;
                for slot in block..block + g.block_pages() {
                    src.read(slot, &mut sbuf)?;
                    if sbuf != ZERO_BLOCK {
                        write_verified_one(dst, slot, &sbuf)?;
                        out.spine_copied += 1;
                    }
                }
            }
            block += g.block_pages();
        }
    }

    // Spine: every slot of the ACTIVE residence where the bytes differ, write-verified.
    for slot in 0..n {
        let addr = layout.spine_base + slot;
        src.read(addr, &mut sbuf)?;
        dst.read(addr, &mut dbuf)?;
        if sbuf != dbuf {
            write_verified_one(dst, addr, &sbuf)?;
            out.spine_copied += 1;
        }
    }

    // Tract: the winner's committed live set, via its head entry. A solo Mirror over a reborrowed device reuses the existing machinery; the borrow ends with the scope.
    let (live, tract_base) = {
        let solo: Mirror<&mut S, &mut S> = Mirror::from_parts(Some(&mut *src), None)?;
        let mut ring = Ring::open_at(solo, ring_log2, layout.spine_base)?;
        let Some(head) = ring.head().cloned() else {
            return Ok(out);
        };
        // The same truncation guard as the open's: the winner's device must hold the geometry its head commits to, or the walk below sizes its bitset by a claim.
        // WHY/PROOF: `tract_blocks` is a field of the head entry; the sum wraps for a value near u64::MAX.
        let need = layout.tract_base.checked_add(head.tract_blocks).ok_or_else(|| {
            Error::Corrupt(format!("committed geometry {} + {} overflows the device address", layout.tract_base, head.tract_blocks))
        })?;
        if ring.mirror().block_count() < need {
            return Err(Error::Corrupt(format!(
                "winner truncated: committed geometry needs {need} blocks"
            )));
        }
        let tract = Tract {
            base: layout.tract_base,
            len: head.tract_blocks,
            plow: head.plow,
            reap: head.reap.unwrap_or(head.plow),
            fence_limit: None,
            reserve_waived: false,
        };
        let mut hamt = Hamt::from_root(head.hamt_hash, head.hamt_lba);
        // The tree walk: the index's own blocks read, the values' furrows and extent runs by position, unread — the compare below reads every one of them on both sides anyway (2026-10-25: walk_live read every data block of the winner a block at a time first, and a diverged desktop vault took 42 s to open).
        let (mut nodes, mut referenced, mut stale) = (Vec::new(), Vec::new(), Vec::new());
        hamt.walk_tree_collect(ring.mirror(), &tract, &mut nodes, &mut referenced, &mut stale)?;
        let mut live: Vec<u64> = nodes.into_iter().map(|(l, _)| l).chain(referenced).collect();
        live.sort_unstable();
        live.dedup();
        (live, layout.tract_base)
    };

    // Every live block compared, consecutive positions as one read a side (in runs of at most a step), the differing ones copied a batch at a time: written, one flush, read back and compared — the discipline of write_verified_one, its flush shared.
    const STEP: usize = 1 << 8;
    let mut fix: Vec<(u64, crate::block::Block)> = Vec::new();
    let (mut sbufs, mut dbufs): (Vec<crate::block::Block>, Vec<crate::block::Block>) = (Vec::new(), Vec::new());
    let mut start = 0;
    for i in 1..=live.len() {
        if i < live.len() && live[i] == live[i - 1] + 1 && i - start < STEP {
            continue;
        }
        let at = tract_base + live[start];
        let n = i - start;
        sbufs.clear();
        sbufs.resize(n, ZERO_BLOCK);
        dbufs.clear();
        dbufs.resize(n, ZERO_BLOCK);
        src.read_run(at, &mut sbufs)?;
        dst.read_run(at, &mut dbufs)?;
        for k in 0..n {
            // Only what verifies on the winner crosses: a torn block there must not overwrite a sound copy on the loser (walk_live left unsealed furrows out the same way).
            if sbufs[k] != dbufs[k] && crate::tract::sealed_hp(&sbufs[k]).is_some() {
                fix.push((at + k as u64, sbufs[k]));
            }
        }
        if fix.len() >= STEP {
            out.tract_copied += write_verified_batch_solo(dst, &fix)?;
            fix.clear();
        }
        start = i;
    }
    out.tract_copied += write_verified_batch_solo(dst, &fix)?;
    Ok(out)
}

/// write_verified_one for many blocks: each written, ONE flush, each read back and compared, a mismatch retried alone. Returns how many were written.
fn write_verified_batch_solo<D: BlockDev>(dev: &mut D, blocks: &[(u64, crate::block::Block)]) -> Result<u64> {
    if blocks.is_empty() {
        return Ok(0);
    }
    for (lba, b) in blocks {
        dev.write(*lba, b)?;
    }
    dev.flush()?;
    let mut check = ZERO_BLOCK;
    for (lba, b) in blocks {
        dev.read(*lba, &mut check)?;
        if &check != b {
            write_verified_one(dev, *lba, b)?;
        }
    }
    Ok(blocks.len() as u64)
}

/// write → flush → read back → compare → retry once. The file-discipline rule: an unverified byte is not a written byte.
fn write_verified_one<D: BlockDev>(dev: &mut D, lba: u64, buf: &crate::block::Block) -> Result<()> {
    let mut check = ZERO_BLOCK;
    for attempt in 0..2 {
        dev.write(lba, buf)?;
        dev.flush()?;
        dev.read(lba, &mut check)?;
        if &check == buf {
            return Ok(());
        }
        if attempt == 0 {
            continue;
        }
    }
    Err(Error::Verify(lba))
}
