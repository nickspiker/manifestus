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
use crate::hamt::{DanglingPointer, Delta, Hamt, RawExtent, StalePointer};
use crate::mirror::Mirror;
use crate::ring::{any_sealed_block, append_root, kernel_key, is_signature, KernelPlace, Kernels, TryOnceMark, KERNEL_ROOM, read_root, read_root_mirrored, zero_ring, Ring, RootEntry, RootGeometry, SpineEntry, FENCE_K};
use crate::tract::{Liveness, Tract};
// `Box` imported by name: without the `std` feature (ferros builds manifestus no_std) there is no prelude to bring it in — lazy open's `Settling` box broke the kernel build (2026-10-25).
use alloc::{boxed::Box, format, vec::Vec};
use hashbrown::HashMap;

mod extents;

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

/// What a position of the live set was before a delta touched it.
enum Was {
    Absent,
    Tree,
    Hashed([u8; 32]),
}

/// What [`LiveSet::apply_kept`] changed, for [`LiveSet::unapply`]: each position touched, in order, with what it was.
pub struct Unapply(Vec<(u64, Was)>);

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

    /// [`Self::apply`], keeping what each position it touches was before: the commit applies its delta before the spine entry is written (the entry records the live count), and a spine write that fails hands this back to [`Self::unapply`].
    pub fn apply_kept(&mut self, delta: Delta) -> Unapply {
        let mut was = Vec::with_capacity(delta.added.len() + delta.removed.len());
        for (lba, hp) in delta.added {
            was.push((lba, self.was(lba)));
            self.insert(lba, hp);
        }
        for (lba, hp) in delta.removed {
            was.push((lba, self.was(lba)));
            self.remove(lba, &hp);
        }
        Unapply(was)
    }

    /// The set as it was before the [`Self::apply_kept`] that gave `kept`: each position put back, the last touched first, so a position touched twice ends as it began.
    pub fn unapply(&mut self, kept: Unapply) {
        for (lba, was) in kept.0.into_iter().rev() {
            // Emptied whatever it holds now (its own recorded hash takes the hashed entry out, and `remove` takes an entry by position alone whatever the hash), then made what it was.
            let now = self.hash_at(lba).copied().unwrap_or([0u8; 32]);
            self.remove(lba, &now);
            match was {
                Was::Absent => {}
                Was::Tree => self.mark_referenced(lba),
                Was::Hashed(hp) => self.insert(lba, hp),
            }
        }
    }

    fn was(&self, lba: u64) -> Was {
        match self.hash_at(lba) {
            Some(hp) => Was::Hashed(*hp),
            None if self.tree_only(lba) => Was::Tree,
            None => Was::Absent,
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
    /// What the last commit did about the spine's residence ([`Self::migration`]).
    migration: Migration,
    /// What delete physically does (see [`crate::DeletePolicy`]) — a required open parameter, stored for the life of the handle.
    policy: crate::DeletePolicy,
    /// A reaped window awaiting its retiring commit: the cursor value the reap reached, held back from `tract.reap` until that commit's flush has landed.
    /// The window's originals are what the COMMITTED head still references, so counting them as clean before the retiring entry exists let the flush plow straight into them whenever the fence was waived (rescue) — the lap guard caught it, which is the confession Emma's phone logged as "LIVE-LAP AVERTED at lba 19" inside a 3.3 s commit, and the TractFull it raised sent the put into a full grow barrier (fuzz repro 2026-10-21).
    pending_reap: Option<u64>,
    /// Whether the reap packs neighbouring lone values into shared blocks ([`Self::set_packing`]).
    packing: bool,
    /// A paying reap (`reap_paying_window`) left less clean space than it found: no more of them until a removal lands (`apply_items`), so a live-dense vault never reaps its deletes' room away window by window (Photon's review of 06bafbc).
    paying_stalled: bool,
    /// A lazy open's walk, still to finish ([`Vault::open_lazy`]); None once settled. Every write finishes it first.
    settling: Option<Box<Settling>>,
    /// The kernels the next commit's entry is to place, where a call has changed them ([`Self::activate_kernel`], [`Self::prove_kernel`]); None between such calls, and a commit then carries the head's forward.
    pending_kernels: Option<Kernels>,
    /// Set for the length of [`Self::store_kernel`]'s put: the value goes down as furrows whatever its size (`Hamt::put_furrows`).
    furrows_always: bool,
    /// The bytes of a spine entry the kernels' fields may take: [`KERNEL_ROOM`], less in a test of what happens when they do not fit.
    kernel_room: usize,
    /// The tract extents of the committed head (`vault/extents.rs`): the standing ones and the removed ones the rollback fence still covers. Known once the open's walk is done.
    extents: Vec<RawExtent>,
    /// The runs of the tract held for extents, as (tract position, blocks): every run of `extents`, and a run being reserved before its leaf is committed. Joined to the residences' runs in `tract.held` (`Self::rehold`).
    ext_held: Vec<(u64, u64)>,
    /// The names of the extents reserved in this session while both copies were present: every block of theirs went to both copies or the call failed, so a seal of one has nothing to make the same.
    ext_fresh: Vec<[u8; 32]>,
    /// Whether this session, running on one copy, has committed a generation for its extent writes (`Self::extent_write`).
    ext_solo: bool,
    /// The reap cursor and the fence limit as the committed head has them: set when the open's walk is done and at every spine entry that lands, and what [`Self::restore_head`] puts back.
    /// The entry records the reap, but an open derives its own (`derive_reap`), so the head's field is not always the session's.
    head_reap: u64,
    head_fence: Option<u64>,
    /// The stale and dangling pointers the open unlinked in RAM (`finish_open_live`), as (route, hash, position), until a commit has landed the index without them.
    /// A reload of the committed head (a grow's barrier, a rescue, a restore) brings them back into the index, and the next commit unlinks them again (`unlinked_applied`: whether the index in RAM is without them now).
    unlinked: Vec<([u8; 32], [u8; 32], u64)>,
    unlinked_applied: bool,
    /// Puts going before the open's walk is done ([`Self::puts_early`]); None once the walk is done, and on a vault whose head did not allow it.
    early: Option<Early>,
}

/// Puts before the open's walk is done (the owner, 2026-12-28: an open that waits seconds for a walk before its first write is not good).
/// What a put needs of the walk is where it may append, and the head's entry says that: the clean space from its plow to its reap plus the tract's length, which holds no live block in any committed generation (the tract's own invariant, which every append already rests on), less the runs held for the spine's residences (the root's) and for extents (the entry's `held`).
/// So while the walk goes on, puts append there, under the fence, and commit. What reads the live set waits for the walk as before: a removal, a reap, a grow, a rescue, an extent's or a kernel's change.
/// The walk reads the index as the head had it at the open. Early commits change nothing of that on the devices (they append into clean space, they move no block and zero none), and each one's delta is kept here and applied, in order, to the set the walk ends with.
/// The price: until the walk is done the lap guard knows only the live blocks the walk has reached (`Vault::live` holds them as it goes), so an entry whose recorded reap was wrong is found when the walk ends, not before the append. Found then, with an early append on a live block, the open refuses as it does for any block the index names and cannot read.
struct Early {
    /// The plow and the reap of the head the open found: early appends went between this plow and `top`, inside this reap's clean space.
    plow: u64,
    reap: u64,
    /// The furthest the plow went in an early put, landed or not.
    top: u64,
    /// The extents' runs as the head's entries have said them: what a restore of the head holds until the walk has found the leaves.
    held: Vec<(u64, u64)>,
    /// The deltas of the commits that landed early, in order.
    deltas: Vec<crate::hamt::Delta>,
    /// The live blocks as the head now counts them: the entry found at the open's count, moved by each early commit.
    live: u64,
    /// The room an early commit must leave ([`Vault::early_begin`]): less, and the put goes the ordinary way.
    floor: u64,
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
        Self::open_with(mirror, ring_log2, now, policy, false, false, false)
    }

    /// [`Self::open`] for a WOVEN vault: one copy of the tract, with row and column parity in it ([`crate::parity`]), on a mirror of one device or two (the spine ring is written to each as ever).
    /// A fresh device is made a woven vault; an existing woven vault is opened (as [`Self::open`] opens it too: the profile is the vault's, said by its spine entries); an existing mirrored vault is refused, since nothing here converts one.
    /// A woven vault unlinks what it deletes and writes over it later: [`crate::DeletePolicy::ZeroIsErase`] is refused, a zeroed block being a write in place that its row's and its column's parity would not follow.
    pub fn open_woven(mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        Self::open_with(mirror, ring_log2, now, policy, false, true, true)
    }

    /// [`Self::open_woven`] returning before the walk, as [`Self::open_lazy`] does.
    pub fn open_woven_lazy(mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        Self::open_with(mirror, ring_log2, now, policy, true, true, true)
    }

    /// [`Self::open_lazy`] where a fresh device is made a WOVEN vault: a vault already there is opened as what it is, mirrored or woven, and nothing is converted.
    /// For an embedder whose new vaults are woven while the ones it already has stay as they are until they are made afresh (ferros's vault process; the owner, 2026-12-28: a device converts by a reset and a restore).
    pub fn open_lazy_new_woven(mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        Self::open_with(mirror, ring_log2, now, policy, true, true, false)
    }

    /// [`Self::open`] returning before the walk of the index that finds what is live: reads are served at once, and the walk is the caller's to step ([`Self::settle_step`]) between them — every write finishes it first, so writes behave exactly as after an eager open. Its refusals (a torn or reused block behind a committed pointer) arrive from the walk, not from here. Open cost becomes the head search, whatever the vault holds (2026-10-25: the walk read one leaf per entry, 1.3 s at eight thousand on a desktop SSD). The migrating profile's is [`Self::open_migrating_lazy`].
    pub fn open_lazy(mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        Self::open_with(mirror, ring_log2, now, policy, true, false, false)
    }

    fn open_with(mut mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy, lazy: bool, woven: bool, woven_only: bool) -> Result<Self> {
        // The host profile only: a vault of the migrating profile is opened with its root ring's geometry (`open_migrating`), which no device can be asked for. Met here, its root entries are no spine, nothing bootstraps, and the whole-file scan below finds its sealed blocks and refuses to format.
        match Ring::bootstrap_n(&mut mirror)? {
            Some(r) => {
                let v = if lazy {
                    let ring = Ring::open(mirror, r)?;
                    Self::resume_unsettled(ring, 1u64 << r, None, policy)?
                } else {
                    Self::resume(mirror, r, policy)?
                };
                if woven_only && v.tract.weave.is_none() {
                    return Err(Error::Corrupt("a mirrored vault: a woven open converts nothing".into()));
                }
                Ok(v)
            }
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
                Self::genesis(mirror, ring_log2, now, policy, woven)
            }
        }
    }

    fn genesis(mut mirror: Mirror<A, B>, ring_log2: u8, now: i64, policy: crate::DeletePolicy, woven: bool) -> Result<Self> {
        let n = 1u64 << ring_log2;
        // A woven vault given two devices lays its one copy over both, block by block; given one, on that one.
        let layout: u8 = match (woven, mirror.has_a() && mirror.has_b()) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => 2,
        };
        if layout == 2 {
            mirror.alternate_from(n)?;
        }
        let total = mirror.block_count();
        if total <= n {
            return Err(Error::Corrupt(format!(
                "device too small: {total} blocks ≤ ring {n}"
            )));
        }
        // A woven tract is whole spans (a position's row and column are its low bits), and at least four: the plow enters a span only when it is clean whole, so a tract of fewer has no room to turn in.
        let tract_blocks = if woven { (total - n) & !(crate::parity::SPAN - 1) } else { total - n };
        if woven {
            if tract_blocks < 4 * crate::parity::SPAN {
                return Err(Error::Corrupt(format!("device too small for a woven vault: {tract_blocks} tract blocks, fewer than four spans")));
            }
            if policy == crate::DeletePolicy::ZeroIsErase {
                return Err(Error::Corrupt("a woven vault unlinks what it deletes: ZeroIsErase writes in place, which its parity would not follow".into()));
            }
        }
        zero_ring(&mut mirror, ring_log2)?;
        let mut ring = Ring::open(mirror, ring_log2)?;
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
            kernels: Kernels::default(),
            held: Some(Vec::new()),
            woven: layout,
        };
        ring.append(&entry)?;
        let tract = Tract {
            base: n,
            len: tract_blocks,
            plow: 0,
            reap: 0,
            fence_limit: None,
            reserve_waived: false,
            held: Vec::new(),
            back: false,
            weave: woven.then(crate::tract::Weave::default),
        };
        Ok(Self {
            ring,
            tract,
            hamt: Hamt::empty(),
            live: LiveSet::default(),
            root: None,
            migration: Migration::Fixed,
            policy,
            pending_reap: None,
            packing: false,
            paying_stalled: false,
            pending_kernels: None,
            furrows_always: false,
            kernel_room: KERNEL_ROOM,
            extents: Vec::new(),
            ext_held: Vec::new(),
            ext_fresh: Vec::new(),
            ext_solo: false,
            head_reap: 0,
            head_fence: None,
            unlinked: Vec::new(),
            unlinked_applied: false,
            settling: None,
            early: None,
        })
    }

    /// Open or genesis a vault of the MIGRATING profile (RING.md "Migrating Rings"): the root ring of `geometry` at block 0 of each device and the tract right after it, the spine living in a run of the tract's own clean space (a residence) that the newest root entry names and moving to a fresh one every `residency` rotations (the owner, 2026-12-10: residences come from the tract, no band).
    /// `geometry` is the board's value and is needed at every open. `ring_log2` and `residency` are used at genesis only: an existing vault's are in its newest root entry.
    /// At genesis the spine's exponent must give at least FENCE_K slots, and where the erase block is more than a page (raw NAND) a residence must be a whole number of erase blocks and at least two, with the fence's look back clear of the block being erased.
    pub fn open_migrating(mirror: Mirror<A, B>, geometry: RootGeometry, ring_log2: u8, residency: u64, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        Self::open_migrating_with(mirror, geometry, ring_log2, residency, now, policy, false)
    }

    /// [`Self::open_migrating`] returning before the walk of the index that finds what is live, as [`Self::open_lazy`] does for the host profile: reads are served at once, the walk is the caller's to step ([`Self::settle_step`]) between them, and every write finishes it first, so writes behave exactly as after the eager open.
    /// Everything the eager open does before its walk is done here before returning: the root ring's two copies brought level, the newest root entry read, the spine's head found at the residence the root names, a move the power cut before its first commit finished (the residence erased again, the root told where its entries begin), and the residences held (the plow steps over them from the first append).
    /// What waits for the walk's last step is what needs the live set: the reap's place, the fence, the unlinking of stale pointers, and the walk's own refusals (a torn or reused block behind a committed pointer), which arrive from [`Self::settle_step`] or from the first write, where the eager open refuses at once.
    /// A genesis (a blank device, or one whose genesis the power cut) has nothing to walk and comes back settled.
    pub fn open_migrating_lazy(mirror: Mirror<A, B>, geometry: RootGeometry, ring_log2: u8, residency: u64, now: i64, policy: crate::DeletePolicy) -> Result<Self> {
        Self::open_migrating_with(mirror, geometry, ring_log2, residency, now, policy, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn open_migrating_with(mut mirror: Mirror<A, B>, geometry: RootGeometry, ring_log2: u8, residency: u64, now: i64, policy: crate::DeletePolicy, lazy: bool) -> Result<Self> {
        heal_root(&mut mirror, geometry)?;
        if let Some(root) = read_root_mirrored(&mut mirror, geometry)? {
            // A genesis the power cut between its root entry and its first spine entry: the first root entry, its residence holding no entry, and nothing sealed anywhere past the root ring. Nothing was ever committed, so the genesis is made again. Anything sealed past the root ring is a real vault, opened (or refused) as one.
            let unfinished = root.gen == 0 && root.was == root.at && {
                let ring = Ring::open_at(mirror, root.ring_log2, root.at)?;
                let empty = ring.head().is_none();
                mirror = ring.into_mirror();
                empty && !sealed_from(&mut mirror, geometry.pages())?
            };
            if !unfinished {
                return Self::resume_migrating(mirror, root, None, policy, lazy);
            }
        } else {
            if Ring::bootstrap_n(&mut mirror)?.is_some() {
                return Err(Error::Corrupt(
                    "legacy fixed-ring vault: cannot adopt the migrating layout in place".into(),
                ));
            }
            if sealed_from(&mut mirror, 0)? {
                return Err(Error::Corrupt(
                    "sealed blocks exist but nothing bootstraps: real vault needing recovery — refusing to format".into(),
                ));
            }
        }
        // WHY/PROOF: the exponent is the caller's and is shifted by; 0 is a ring of one slot (every commit would overwrite the head) and past 32 no device holds the ring.
        if ring_log2 == 0 || ring_log2 > 32 {
            return Err(Error::Corrupt(format!("spine ring exponent {ring_log2}")));
        }
        let n = 1u64 << ring_log2;
        if residency == 0 {
            return Err(Error::Corrupt("a residency of no rotations: the spine would move at every commit".into()));
        }
        // WHY/PROOF: the rollback fence reads the last FENCE_K entries; a ring of fewer slots has overwritten some of them, their budgets read as zero, and every append is refused.
        if n < FENCE_K {
            return Err(Error::Corrupt(format!("spine ring of {n} slots is shorter than the fence's look back of {FENCE_K}")));
        }
        // Raw NAND (an erase block of more than a page): a residence is erased an erase block at a time as the spine comes round (`Ring::append`), so it must be whole erase blocks, more than one (the block being erased never holds the head), and the erased block's entries must lie behind the fence's look back.
        let block_pages = geometry.block_pages();
        if block_pages > 1 && (n % block_pages != 0 || n == block_pages || n - block_pages < FENCE_K) {
            return Err(Error::Corrupt(format!(
                "a residence of {n} blocks on erase blocks of {block_pages}: it must be a whole number of them, at least two, with {FENCE_K} entries clear of the one being erased"
            )));
        }
        let tract_base = geometry.pages();
        let total = mirror.block_count();
        // WHY/PROOF: the device's size is the embedder's; the tract must hold the first residence and at least a block beside it, and the subtraction below needs the root ring to fit.
        if total <= tract_base || total - tract_base <= n {
            return Err(Error::Corrupt(format!(
                "device too small: {total} blocks for a root ring of {tract_base} and a residence of {n}"
            )));
        }
        let tract_blocks = total - tract_base;
        // The root ring's every erase block and the first residence (the tract's first blocks) erased; then the root entry naming the residence and the one reserved after it; then spine genesis.
        mirror.erase(0, geometry.pages())?;
        mirror.erase(tract_base, n)?;
        let mut tract = Tract {
            base: tract_base,
            len: tract_blocks,
            plow: 0,
            reap: 0,
            fence_limit: None,
            reserve_waived: false,
            held: alloc::vec![(0, n)],
            back: false, weave: None,
        };
        let bounded = mirror.max_blocks() != u64::MAX;
        let next = reserve_run(&tract, n, block_pages, residence_floor(&tract, bounded));
        if let Some(s) = next {
            tract.held.push((s, n));
        }
        let mut root = RootEntry {
            gen: 0,
            prev_hash: [0u8; 32],
            geometry,
            ring_log2,
            at: tract_base,
            was: tract_base,
            next: next.map(|s| tract_base + s),
            since: 0,
            residency,
            eagle_time: now,
            tried: None,
        };
        append_root(&mut mirror, geometry, &mut root)?;
        let mut ring = Ring::open_residence(mirror, ring_log2, tract_base, geometry.block_pages_log2(), 0, None)?;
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
            kernels: Kernels::default(),
            held: Some(Vec::new()),
            woven: 0,
        };
        ring.append(&entry)?;
        Ok(Self {
            ring,
            tract,
            hamt: Hamt::empty(),
            live: LiveSet::default(),
            root: Some(root),
            migration: Migration::Resident,
            policy,
            pending_reap: None,
            packing: false,
            paying_stalled: false,
            pending_kernels: None,
            furrows_always: false,
            kernel_room: KERNEL_ROOM,
            extents: Vec::new(),
            ext_held: Vec::new(),
            ext_fresh: Vec::new(),
            ext_solo: false,
            head_reap: 0,
            head_fence: None,
            unlinked: Vec::new(),
            unlinked_applied: false,
            settling: None,
            early: None,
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
        heal_root(&mut mirror, geometry)?;
        let Some(root) = read_root_mirrored(&mut mirror, geometry)? else {
            return Err(Error::Corrupt("no root entry: not a vault of the migrating profile (repair needs an existing root)".into()));
        };
        let mut vault = Self::resume_migrating(mirror, root, Some(&mut report), policy, false)?;
        vault.commit(now)?;
        Ok((vault, report))
    }

    /// Resume a migrating vault: the spine at the root's current residence, or, when that one holds no entry, at the one before (a crash between the root entry of a move and the first commit at the new residence: the A/B pattern).
    /// In that second case the move is finished here: the new residence is erased again (a first commit torn there leaves a page that cannot be written twice on raw NAND) and the spine arrives in it, so the next commit lands where the root says the spine lives and the root is never left naming an empty residence.
    /// `lazy` leaves the walk of the index to the caller's steps ([`Self::open_migrating_lazy`]); everything above is done either way.
    fn resume_migrating(mirror: Mirror<A, B>, mut root: RootEntry, repair: Option<&mut RepairReport>, policy: crate::DeletePolicy, lazy: bool) -> Result<Self> {
        let erase = root.geometry.block_pages_log2();
        let n = 1u64 << root.ring_log2;
        let moved = root.was != root.at;
        let mut ring = Ring::open_residence(mirror, root.ring_log2, root.at, erase, root.since, moved.then_some(root.was))?;
        if ring.head().is_none() {
            if !moved {
                return Err(Error::Corrupt("the root names a residence that holds no spine entry, and none before it".into()));
            }
            // The residence being left served its residency, a whole rotation at least, before the move: every slot of it is written, and a full ring is searched from any slot.
            let mirror = ring.into_mirror();
            ring = Ring::open_residence(mirror, root.ring_log2, root.was, erase, 0, None)?;
            let Some(head_gen) = ring.head().map(|h| h.gen) else {
                return Err(Error::Corrupt("neither residence the root names holds a spine entry".into()));
            };
            ring.mirror().erase(root.at, n)?;
            // The root says which slot the new residence's entries begin at (`since`), and every later open searches from there. Where the head found is not the generation before it (the entry the move left as head was lost, and the search fell back further), the root is told before anything is written there.
            if head_gen + 1 != root.since {
                root = RootEntry { gen: root.gen + 1, prev_hash: root.body_hash(), since: head_gen + 1, ..root };
                append_root(ring.mirror(), root.geometry, &mut root)?;
            }
            ring.arrive(root.at);
        }
        let tract_base = root.geometry.pages();
        if lazy {
            return Self::resume_unsettled(ring, tract_base, Some(root), policy);
        }
        Self::resume_common_with(ring, tract_base, Some(root), repair, policy)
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
                v.early = None;
                let mut live = LiveSet::default();
                let mut stale = Vec::new();
                let mut dangling = Vec::new();
                {
                    let Self { ring, tract, hamt, .. } = &mut v;
                    v.extents = hamt.walk_live_repair(ring.mirror(), tract, &mut live, &mut stale, &mut dangling)?;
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
        // The layout is the vault's, and the devices must be the ones it was laid over: a copy alternating over two is on neither alone, and one device's copy is not to be read as alternating because a second device is there.
        match (head.woven, ring.mirror().has_a() && ring.mirror().has_b()) {
            (2, true) => ring.mirror().alternate_from(tract_base)?,
            (2, false) => return Err(Error::Corrupt("a woven vault laid over two devices, opened with one".into())),
            (1, true) => return Err(Error::Corrupt("a woven vault of one device, opened with two".into())),
            _ => {}
        }
        let mut tract = Tract {
            base: tract_base,
            len: head.tract_blocks,
            plow: head.plow,
            reap: 0, // derived when the walk is done, once the live set is known
            fence_limit: None,
            reserve_waived: false,
            held: Vec::new(),
            back: false,
            weave: (head.woven != 0).then(crate::tract::Weave::default),
        };
        if head.woven != 0 && policy == crate::DeletePolicy::ZeroIsErase {
            return Err(Error::Corrupt("a woven vault unlinks what it deletes: ZeroIsErase writes in place, which its parity would not follow".into()));
        }
        if head.woven != 0 && root.is_some() {
            return Err(Error::Corrupt("a woven vault of the migrating profile: its residences have no place in a woven tract yet".into()));
        }
        // Migrating profile: the spine's residences are runs of this tract, held before anything is appended.
        if let Some(root) = &root {
            tract.held = held_of(root, head.gen, tract_base, head.tract_blocks)?;
        }
        let migration = if root.is_some() { Migration::Resident } else { Migration::Fixed };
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
        let mut v = Self {
            ring,
            tract,
            hamt,
            live: LiveSet::default(),
            root,
            migration,
            policy,
            pending_reap: None,
            packing: false,
            paying_stalled: false,
            pending_kernels: None,
            furrows_always: false,
            kernel_room: KERNEL_ROOM,
            extents: Vec::new(),
            ext_held: Vec::new(),
            ext_fresh: Vec::new(),
            ext_solo: false,
            head_reap: 0,
            head_fence: None,
            unlinked: Vec::new(),
            unlinked_applied: false,
            settling,
            early: None,
        };
        v.early_begin(&head)?;
        Ok(v)
    }

    /// A whole pass over a woven vault's parity, when asked (settings or the cable; the owner, 2026-12-28): every span the plow has written and left is checked against its own parity with no hash, and what the parity can place is written back ([`Tract::scrub_span`]).
    /// It finds what no read finds: a lost parity block, and a lost block nothing names any more, either of which would leave the live blocks beside it with one line of parity where they had two.
    /// A mirrored vault has no parity and answers with nothing checked.
    pub fn scrub(&mut self) -> Result<Scrub> {
        let mut out = Scrub::default();
        let Self { ring, tract, .. } = &mut *self;
        let mut span = 0;
        while span < tract.len {
            match tract.scrub_span(ring.mirror(), span)? {
                None => {}
                Some(crate::parity::Scrubbed::Clean) => out.clean += 1,
                Some(crate::parity::Scrubbed::Mended(writes)) => {
                    out.mended += 1;
                    out.written += writes.len() as u64;
                }
                Some(crate::parity::Scrubbed::Unplaced) => out.unplaced.push(span),
            }
            span += crate::parity::SPAN;
        }
        Ok(out)
    }

    /// The layout a spine entry of this vault says ([`SpineEntry::woven`]): 0 mirrored, 1 woven on one device, 2 woven and alternating over two.
    pub fn woven_layout(&self) -> u8 {
        match (self.tract.weave.is_some(), self.ring.mirror_ref().alternating()) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => 2,
        }
    }

    /// Whether the open's walk is done: the live set known, every write going without waiting.
    pub fn settled(&self) -> bool {
        self.settling.is_none()
    }

    /// Whether a put (a batch of puts too) goes now without waiting for the open's walk ([`Early`]): true while the walk is still to finish on a vault whose head says where its clean space is and which runs are held.
    /// An embedder pacing the walk between requests lets puts thru while this holds and steps the walk in its idle time; every other write finishes the walk first, as before.
    /// A put that finds no room this way (the fence, a full tract), or that comes when the spine's residence wants tending, finishes the walk itself and goes on as it always did.
    pub fn puts_early(&self) -> bool {
        self.early.is_some() && self.settling.is_some()
    }

    /// Early puts begun, where `head` (the committed head, just read) allows: it records its reap and its held runs.
    /// An entry with no reap is of the format before the reap existed, and one with no held runs was written before that field or had no room for it: either way the walk is the only way to know, and nothing is begun.
    fn early_begin(&mut self, head: &SpineEntry) -> Result<()> {
        let (Some(reap), Some(held)) = (head.reap, head.held.clone()) else {
            return Ok(());
        };
        // Nothing to walk (a genesis): settled at the first step, nothing to go early for.
        if self.settling.as_ref().is_none_or(|s| s.todo.is_empty()) {
            return Ok(());
        }
        // The entry's runs joined, and held against the residences: the plow's stepping over held runs counts each block once (`Tract::runs_in`), so no two may share a block.
        // WHY/PROOF: the runs are read off the block. An entry may list a run its own commit let go (`SpineEntry::held`), and where the generation after it reserved a residence inside that run and was then lost, the open falls back to this entry with the root still naming the residence: the two share blocks, an append meeting them would count those blocks twice, and its arithmetic would wrap or it would place more blocks than it was given. Nothing is begun then, and the walk rebuilds the runs from the index.
        let held = held_joined(&held);
        let residences = match &self.root {
            Some(root) => held_of(root, head.gen, self.tract.base, self.tract.len)?,
            None => Vec::new(),
        };
        if held.iter().any(|&(s, n)| residences.iter().any(|&(h, hn)| s < h + hn && h < s + n)) {
            return Ok(());
        }
        self.tract.reap = reap;
        self.head_reap = reap;
        self.ext_held = held.clone();
        self.rehold()?;
        self.refence()?;
        // Early puts reap nothing (a reap reads the live set), so they only spend clean space, and what they leave is what the ordinary ladder has to make room with once the walk is done.
        // They leave half of what the open found, and never less than a reap needs to stage a window and land its commit (the window, the reap's reserve, and the 8 blocks the wedge probe of `finish_open_live` adds): a tract found with less than that takes no early put at all.
        // Measured before the rule (tests/migrating_lazy.rs, a tract of 1024 blocks, 600 puts in one session): the early puts ran the clean space to nothing and the ordinary ladder that followed had no block to reap into; the put failed TractFull on a tract that was mostly dead blocks.
        // WHY max: the larger of the two rooms is the one that must stay, not a limit on either.
        let floor = (self.tract.clean_blocks() >> 1).max(self.reap_window() + self.reap_reserve() + 8);
        self.early = Some(Early { plow: head.plow, reap, top: head.plow, held, deltas: Vec::new(), live: head.live, floor });
        Ok(())
    }

    /// The live blocks the next entry records: the live set's count, or while puts go early the head's own count as the early commits have moved it.
    fn live_count(&self) -> u64 {
        match &self.early {
            Some(e) => e.live,
            None => self.live.len() as u64,
        }
    }

    /// One step of a lazy open's walk ([`Self::open_lazy`]): a chunk of the index read; the last step finishes the open (the live set, the derived reap, the fence, the stale-pointer repair, the wedge probe — what the eager open does before it returns). True when settled. An error leaves the vault unsettled and readable; a Seal or Corrupt one is the eager open's refusal, met later — reopen with [`Self::open_repairing`].
    pub fn settle_step(&mut self) -> Result<bool> {
        self.settle_step_of(crate::hamt::WALK_STEP)
    }

    /// [`Self::settle_step`] reading at most `most` blocks of the index ([`Hamt::walk_tree_step_of`]); `most` of zero would never end the walk, so it is taken as one.
    pub fn settle_step_of(&mut self, most: usize) -> Result<bool> {
        // WHY max: a step of no pointers leaves the work list as it was, and the caller's loop would never end.
        let most = most.max(1);
        let Some(mut s) = self.settling.take() else {
            return Ok(true);
        };
        if !s.todo.is_empty() {
            let r = {
                let Self { ring, tract, .. } = &mut *self;
                Hamt::walk_tree_step_of(ring.mirror(), tract, &mut s.todo, &mut s.visited, &mut s.live_blocks, &mut s.referenced, &mut s.stale, most)
            };
            if let Err(e) = r {
                self.settling = Some(s);
                // A block of the index that does not read: the refusal every write met before early puts existed. They stop here, and the walk is to do again from the head as it now stands (the early commits' deltas belonged to the walk given up).
                if self.early.is_some() {
                    self.unsettle()?;
                }
                return Err(e);
            }
            // While puts go early the finds go to the vault's own set, which is the lap guard's oracle: every live block the walk has reached is one no early append can take.
            let into = if self.early.is_some() { &mut self.live } else { &mut s.live };
            drain_into(into, &mut s.live_blocks, &mut s.referenced);
            if !s.todo.is_empty() {
                self.settling = Some(s);
                return Ok(false);
            }
        }
        let Settling { mut live, stale, visited, .. } = *s;
        if let Some(early) = self.early.take() {
            live = core::mem::take(&mut self.live);
            if let Err(e) = self.early_end(early, &mut live) {
                self.unsettle()?;
                return Err(e);
            }
        }
        self.extents = visited.extents;
        if let Err(e) = self.finish_open_live(live, stale, Vec::new(), None) {
            // The open's tail refused or failed (an extent over a residence, a read): the vault is unsettled again, its walk to do from the start, as the doc above says.
            // Until 2026-12-11 it was left counted as settled with whatever the tail had reached, which before the live set is in place is an empty one: the next write would have been let onto live blocks.
            self.unsettle()?;
            return Err(e);
        }
        Ok(true)
    }

    /// The walk is done on a vault whose puts went early: `live` is what the head found at the open had live, held here to the clean space those puts were let into, and then moved by each early commit's delta to what the head has live now.
    /// The positions checked are those from the open's plow to the furthest an early put reached: every early append is a forward one, since appends are placed at the back of the clean stretch only while a clip is open (`Tract::back`), and every extent call finishes the walk first.
    /// A live block inside that clean space means the entry's reap was wrong. With no early append on such a block nothing is lost, and it is said as an event; with one, the block's content is gone and the open refuses, as it does for any block the index names and cannot read (`Vault::open_repairing` is the way on).
    fn early_end(&mut self, early: Early, live: &mut LiveSet) -> Result<()> {
        let len = self.tract.len;
        let derived = derive_reap(early.plow, len, live);
        // Every position an early put reached, whatever the derived reap says: on a tract still in its first lap the derived reap is zero like the recorded one, and the comparison below alone would pass a live block ahead of the plow.
        for p in early.plow..early.top {
            if live.is_referenced(p % len) {
                return Err(Error::Corrupt(format!("a put before the open's walk was appended at tract position {} on a block the index names: the head's entry recorded a reap of {} where the index allows {derived}", p % len, early.reap)));
            }
        }
        if derived < early.reap {
            self.ring.mirror().emit(crate::events::StorageEvent::EarlyReapShort { recorded: early.reap, derived });
        }
        for delta in early.deltas {
            live.apply(delta);
        }
        Ok(())
    }

    /// The vault as [`Self::resume_unsettled`] makes it from the committed head, in place: nothing staged, the index at the head's root, the cursors the head's, no live set, the walk to do from the start.
    fn unsettle(&mut self) -> Result<()> {
        self.ring.mirror().unstage();
        let head = self.ring.head().ok_or_else(|| Error::Corrupt("a vault with no head".into()))?.clone();
        self.hamt = Hamt::from_root(head.hamt_hash, head.hamt_lba);
        self.tract.plow = head.plow;
        self.tract.len = head.tract_blocks;
        self.tract.reap = 0;
        self.tract.fence_limit = None;
        self.tract.held = match &self.root {
            Some(root) => held_of(root, head.gen, self.tract.base, head.tract_blocks)?,
            None => Vec::new(),
        };
        self.live = LiveSet::default();
        self.early = None;
        self.extents = Vec::new();
        self.ext_held = Vec::new();
        self.pending_reap = None;
        self.pending_kernels = None;
        self.unlinked = Vec::new();
        self.unlinked_applied = false;
        self.settling = Some(Box::new(Settling { todo: self.hamt.walk_start(), visited: crate::hamt::Visited::new(self.tract.len), live_blocks: Vec::new(), referenced: Vec::new(), live: LiveSet::default(), stale: Vec::new() }));
        Ok(())
    }

    /// The open engine put back at its committed head, as far as any reader or later writer can tell: what a write call that failed leaves.
    /// Nothing staged (the failed call's appends are named by no committed generation); the index at the head's root; the plow and the tract's length the head's; the reap and the fence as they stood when the head landed; the held runs the root's and the committed extents'; no staged reap window, no kernels waiting for an entry.
    /// The live set needs nothing: it moves only as a spine entry lands ([`Self::commit`]).
    /// No device is read or written, so a restore cannot itself meet the fault it answers.
    /// The pointers the open unlinked and no commit has landed yet come back with the head's root; the next commit unlinks them again.
    fn restore_head(&mut self) -> Result<()> {
        self.ring.mirror().unstage();
        let head = self.ring.head().ok_or_else(|| Error::Corrupt("a vault with no head".into()))?;
        self.hamt = Hamt::from_root(head.hamt_hash, head.hamt_lba);
        self.tract.plow = head.plow;
        self.tract.len = head.tract_blocks;
        self.tract.reap = self.head_reap;
        self.tract.fence_limit = self.head_fence;
        self.unlinked_applied = false;
        self.pending_reap = None;
        self.pending_kernels = None;
        self.rehold_committed()
    }

    /// The end of a write call that is one whole thing to its caller (a put, a batch, a removal, a grow, an extent's reserve): any error leaves the engine at its committed head.
    /// A vault whose open's walk is not done has written nothing and has nothing to put back, unless its puts go early.
    fn whole<T>(&mut self, r: Result<T>) -> Result<T> {
        if r.is_err() && (self.settling.is_none() || self.early.is_some()) {
            self.restore_head()?;
        }
        r
    }

    /// The end of a step the ladders call (a commit, a reap window, a rescue): Fenced and TractFull are refusals made before a byte is staged, whose callers go on from the index as it stands (a commit to slide the fence, a reap, a grow and a replay), so those two leave it; any other error is a device's or a broken block's, and leaves the engine at its committed head.
    fn whole_unless_refused<T>(&mut self, r: Result<T>) -> Result<T> {
        match r {
            Err(Error::Fenced(_)) | Err(Error::TractFull) => r,
            r => self.whole(r),
        }
    }

    /// The open's walk to its end: what every write waits for, so a lazily opened vault writes exactly as an eagerly opened one.
    pub fn settle(&mut self) -> Result<()> {
        while !self.settle_step()? {}
        Ok(())
    }

    /// The open's tail (the live set built as each walk goes: the lazy one step by step, the repair one as it finds blocks), once the walk has found what is live: prune the stale and dangling pointers, build the live set, derive the reap and the fence, land a repair, probe for the wedge.
    fn finish_open_live(&mut self, live: LiveSet, stale: Vec<StalePointer>, dangling: Vec<DanglingPointer>, repair: Option<&mut RepairReport>) -> Result<()> {
        // The tract extents the walk met (`self.extents`, set by the caller) are held before anything below appends a block: the plow steps over their runs from here on.
        self.adopt_extents()?;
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
        // Kept until a commit lands the index without them: a commit that fails, or a barrier that reloads the head, brings them back, and the next commit unlinks them again.
        self.unlinked = stale.iter().map(|s| (s.route, s.hash, s.lba)).chain(dangling.iter().map(|d| (d.route, d.hash, d.lba))).collect();
        self.unlinked_applied = true;
        // The reap is DERIVED, not trusted: the maximal monotone value whose clean region [plow, reap + len) is verifiably live-free right now. Works identically for legacy (pre-reap) vaults, whose mixed layout simply derives near-zero clean space — ordinary cleaning then migrates them, no format break.
        self.tract.reap = derive_reap(self.tract.plow, self.tract.len, &live);
        self.head_reap = self.tract.reap;
        self.live = live;
        self.refence()?;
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
                // The waiver again: a commit a device failed has put the fence back with the rest of the committed head (`restore_head`), and the grow's commit is the same repair's.
                v.tract.fence_limit = None;
                // A broken vault is usually FULL-shaped too — grow WITHOUT the barrier reload (the reload would resurrect the danglings and then fail Seal on them); the pruned index rides across and the grow's own commit lands it.
                committed = v.grow_preserving(v.tract.len * 2, rescue_now + 1).is_ok();
            }
            v.refence()?;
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
            && v.tract.fence_room().is_some_and(|room| room < v.reap_window() + 8);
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
                let Self { ring, tract, hamt, live, furrows_always, .. } = self;
                if *furrows_always {
                    hamt.put_furrows(ring.mirror(), tract, live, key, value)
                } else {
                    hamt.put(ring.mirror(), tract, live, key, value)
                }
            };
            match attempt {
                Ok(()) => return Ok(()),                Err(Error::Fenced(_)) => {
                    // Slides old entries out of the K-window → fence rises. A commit that is ITSELF fenced past the heartbeat ladder is the terminal deadlock — the rescue is the exit, but ONLY against a pristine index: the field's 214 lost blocks (2026-08-24) were relocations whose repoint descents hunted pointers thru THIS put's own half-mutated arena and missed silently. Roll the in-flight put back to the committed root (its provisional appends become orphans a later window reaps), rescue clean, and let the loop retry the put from scratch.
                    match self.commit(now) {
                        Err(Error::Fenced(_)) => {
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
                        // Landed, or refused for want of room with the index as it stood: the loop tries the put again, as it always did.
                        Ok(()) | Err(Error::TractFull) => {}
                        // A device's error, and the engine back at its committed head (`commit`): the batch's earlier entries went with the index, so the batch fails here. Passed over, the put would have been tried again on the restored index and the batch reported whole without them.
                        Err(e) => return Err(e),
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
        self.unlinked_applied = false;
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
        self.unlinked_applied = false;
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
        // Whole or not at all in RAM, as on the device: an error leaves the engine at its committed head (`whole`), which holds the prefix a ladder's commit landed and nothing else of the batch.
        let r = self.apply_batch_unmended(items, now);
        self.whole(r)
    }

    fn apply_batch_unmended(&mut self, items: &[(&[u8; 32], Option<&[u8]>)], now: i64) -> Result<()> {
        // Puts alone, on a vault whose puts go before the walk ([`Early`]): tried so first, unless the spine's residence wants tending (`residence_quiet`), which the walk comes before.
        if self.puts_early() && self.residence_quiet() && items.iter().all(|(_, value)| value.is_some()) {
            let r = self.apply_puts_early(items, now);
            if let Some(e) = &mut self.early {
                // WHY max: the furthest any early put reached, this one's reach kept even where it is rolled back below.
                e.top = e.top.max(self.tract.plow);
            }
            match r {
                Ok(()) => return Ok(()),
                // No room this way (the fence, the clean space): the head as it was, and the batch goes the ordinary way below, whose ladder reaps, rescues and grows with the live set the walk gives it.
                Err(Error::Fenced(_)) | Err(Error::TractFull) => self.restore_head()?,
                Err(e) => return Err(e),
            }
        }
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

    /// Whether the commits of a put now would leave the spine's residence as it is: always on the host profile; on the migrating profile while a residence is reserved ahead and the move is not yet due.
    /// A reservation takes a run from clean space and a move erases one, and neither is done on the head's word alone (`tend_residence`), so a put that would bring either on finishes the walk first. Both are rare: one reservation and one move a residency, which is whole rotations of the ring.
    /// A put's commit can write heartbeats before its own entry, FENCE_K + 3 at most (`commit_unmended`), so the move is taken as due that many generations early.
    fn residence_quiet(&self) -> bool {
        let Some(root) = &self.root else { return true };
        if root.next.is_none() {
            return false;
        }
        let head_gen = self.ring.head().map_or(0, |h| h.gen);
        // WHY/PROOF: `since` and `residency` are fields of a root entry, sealed by an unkeyed hash, as in `tend_residence`: a head below `since` has served nothing here, and a residency whose slot count passes a u64 is never served; the plain arithmetic would wrap on either.
        let ahead = head_gen.checked_add(FENCE_K + 5).and_then(|g| g.checked_sub(root.since));
        match (ahead, root.residency.checked_mul(1u64 << root.ring_log2)) {
            (Some(served), Some(stay)) => served < stay,
            (None, _) => true,
            (_, None) => true,
        }
    }

    /// A batch of puts on a vault whose puts go before the walk: each one appended (one already the committed value is skipped, as ever), then one commit. No ladder: a refusal for want of room comes back as it is, nothing landed, and the caller finishes the walk and takes the ordinary way.
    fn apply_puts_early(&mut self, items: &[(&[u8; 32], Option<&[u8]>)], now: i64) -> Result<()> {
        let mut dirty = false;
        for &(key, value) in items {
            let Some(value) = value else { continue };
            if self.holds_committed(key, value)? {
                continue;
            }
            let Self { ring, tract, hamt, live, furrows_always, .. } = self;
            if *furrows_always {
                hamt.put_furrows(ring.mirror(), tract, live, key, value)?;
            } else {
                hamt.put(ring.mirror(), tract, live, key, value)?;
            }
            dirty = true;
        }
        if dirty {
            self.commit_told(now).1?;
        }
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
        let r = self.delete_unmended(key, now);
        self.whole(r)
    }

    fn delete_unmended(&mut self, key: &[u8; 32], now: i64) -> Result<bool> {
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
        // A grow is a barrier (below): whatever was provisional is gone once it starts, so one that fails at any step leaves the committed head, the tract's old length with it (the devices may be longer: unclaimed zeros).
        let r = self.grow_unmended(new_tract_blocks, now);
        self.whole(r)
    }

    fn grow_unmended(&mut self, new_tract_blocks: u64, now: i64) -> Result<()> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let old_len = self.tract.len;
        // A target at or below the current length is a NO-OP, never an error (field 2026-08-27): callers compute their target from a tract_blocks() read, and between that read and this call other queued work may have grown the tract past it — the request isn't wrong, it's already satisfied. Erroring here failed every chains persist on the Mac with "grow cannot shrink 35072 -> 18752" while the vault was perfectly healthy at 35072.
        if new_tract_blocks <= old_len {
            return Ok(());
        }
        // A woven tract stays whole spans: the asked length taken up to one, and what the devices grant taken down to one, which is full where that is no more than the tract has.
        let woven = self.tract.weave.is_some();
        let new_tract_blocks = if woven { new_tract_blocks.next_multiple_of(crate::parity::SPAN) } else { new_tract_blocks };
        let new_tract_blocks = self.grow_room(new_tract_blocks)?;
        let new_tract_blocks = if woven { new_tract_blocks & !(crate::parity::SPAN - 1) } else { new_tract_blocks };
        if new_tract_blocks <= old_len {
            return Err(Error::TractFull);
        }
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
        self.unlinked_applied = false;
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
        if let Some(room) = self.tract.fence_room() {
            if room < best + REAP_COMMIT_BLOCKS {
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
        // One that fails at any step leaves the committed head, as a grow does: what the open unlinked is kept apart from the index (`unlinked`) and the next commit unlinks it again, so nothing of the repair is lost with the index in RAM, and no length is left in RAM that no entry records.
        let r = self.grow_preserving_unmended(new_tract_blocks, now);
        self.whole(r)
    }

    fn grow_preserving_unmended(&mut self, new_tract_blocks: u64, now: i64) -> Result<()> {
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
    ///
    /// All or nothing in RAM as on the device. A commit refused for want of room (Fenced, TractFull) leaves the index as it stood, for its caller's ladder. One that fails any other way (a device that refuses or fails a write, a block that does not read) leaves the engine at the committed head (`restore_head`): the newest entry that landed, which is this commit's own where it was the upkeep after it that failed (a residence's erase, a root entry).
    /// Until 2026-12-11 a failed write left the index in RAM naming the blocks that never landed, and every read failed until the vault was opened again.
    pub fn commit(&mut self, now: i64) -> Result<()> {
        if self.puts_early() {
            // A commit asked for by itself while puts go before the walk: an early one where it leaves the room (`Early::floor`), else the walk finished and the ordinary one. Nothing is provisional here (every write call commits its own), so the head is the state either way.
            match self.commit_told(now).1 {
                Err(Error::Fenced(_)) | Err(Error::TractFull) => {
                    self.restore_head()?;
                    self.settle()?;
                }
                r => return r,
            }
        }
        self.commit_told(now).1
    }

    /// [`Self::commit`], and whether its spine entry landed. An error after the entry landed is the upkeep's (the fence's read back, a residence's erase, a root entry): the generation is committed all the same, and a caller that keeps something in RAM beside the index (the extents' table) must take it as committed.
    fn commit_told(&mut self, now: i64) -> (bool, Result<()>) {
        // A lazy open's walk first, unless puts go before it ([`Early`]): a write needs the live set (see open_lazy).
        if !self.puts_early() {
            if let Err(e) = self.settle() {
                return (false, Err(e));
            }
        }
        let mut landed = false;
        let r = self.commit_unmended(now, &mut landed);
        if let Some(e) = &mut self.early {
            // WHY max: the furthest any early put reached (`Early::top`), kept before a failed commit's restore takes the plow back.
            e.top = e.top.max(self.tract.plow);
        }
        (landed, self.whole_unless_refused(r))
    }

    fn commit_unmended(&mut self, now: i64, landed: &mut bool) -> Result<()> {
        // The pointers the open unlinked, where a reload of the head has brought them back.
        if !self.unlinked_applied && !self.unlinked.is_empty() {
            let Self { ring, tract, hamt, unlinked, .. } = &mut *self;
            for (route, hash, lba) in unlinked.iter() {
                hamt.prune(ring.mirror(), tract, route, (*hash, *lba))?;
            }
            self.unlinked_applied = true;
        }
        // Where the kernels lie now, before the flush: a rewrite of one (see `kernels_for_commit`) is flushed with everything else.
        let kernels = self.kernels_for_commit()?;
        let mut attempts = 0u64;
        let (root_hash, root_lba) = loop {
            let r = {
                let Self { ring, tract, hamt, live, .. } = self;
                hamt.flush(ring.mirror(), tract, live)
            };
            match r {
                Ok(x) => break x,
                Err(Error::Fenced(_)) if attempts <= FENCE_K + 2 => {
                    attempts += 1;
                    self.append_heartbeat(now)?;
                }
                // TractFull exits RAW on purpose: grow is a barrier that reloads the committed head, which would silently discard the very state this commit is flushing. The too-small verdict belongs to callers still holding their items — put/put_batch grow and REPLAY (2026-08-25).
                Err(e) => return Err(e),
            }
        };
        // A woven tract's commit ends in its parity: the block that makes the row at the plow XOR to zero up to it, staged after everything the commit appended and before the reach is taken (`Tract::close_woven`).
        {
            let Self { ring, tract, .. } = &mut *self;
            tract.close_woven(ring.mirror());
        }
        // How far this commit's appends reached, kept before the entry's write: that write is what puts the staged blocks on the devices, and one that fails after some of them landed takes the plow back to the head's (`restore_head`) with those blocks written.
        if let Some(e) = &mut self.early {
            // WHY max: the furthest any early put reached (`Early::top`).
            e.top = e.top.max(self.tract.plow);
        }
        // An early commit leaves the room the ordinary ladder will need (`Early::floor`): refused here, flushed and with no entry written, it is nothing on the devices that any generation names.
        if let Some(e) = &self.early {
            let clean = self.tract.clean_blocks();
            // WHY min: an append needs both, the clean space and the fence's room, so the room there is to spend is the lesser.
            let room = self.tract.fence_room().map_or(clean, |f| f.min(clean));
            if room < e.floor {
                return Err(Error::TractFull);
            }
        }
        // The staged reap retires its window only now: the flush above landed in clean space that still excluded the window's originals, and the entry below records the advanced cursor.
        if let Some(r) = self.pending_reap.take() {
            self.tract.reap = r;
        }
        let (head_gen, head_hash) = {
            let head = self
                .ring
                .head()
                .ok_or_else(|| Error::Corrupt("commit on pre-genesis vault".into()))?;
            (head.gen, head.body_hash())
        };
        // The delta applied only now, with every refusal and every staging behind it and the entry's write next: the entry records the live count, and what each position was is kept for a write that fails.
        // While puts go early the live set is the walk's, still filling: the delta is kept for the walk's end ([`Early`]) once the entry has landed, and the count is the head's moved by it.
        let delta = self.hamt.take_delta();
        let (applied, kept, live_now) = match &self.early {
            Some(e) => {
                // Every block a put retires was live and counted, so on a sound head the count less the retired is never below zero. On a head whose own count was wrong this is wrong with it, and in a release build wraps: it is the entry's record and nothing in the engine decides from it, and the first commit after the walk records the live set's own count.
                let n = e.live + delta.added.len() as u64 - delta.removed.len() as u64;
                (None, Some(delta), n)
            }
            None => {
                let applied = self.live.apply_kept(delta);
                (Some(applied), None, self.live.len() as u64)
            }
        };
        let entry = SpineEntry {
            gen: head_gen + 1,
            prev_hash: head_hash,
            ring_log2: self.ring.ring_log2(),
            tract_blocks: self.tract.len,
            hamt_hash: root_hash,
            hamt_lba: root_lba,
            plow: self.tract.plow,
            reap: Some(self.tract.reap),
            live: live_now,
            eagle_time: now,
            kernels,
            // The extents' runs held now: every run the index being committed names, and at most a run its commit lets go (the table follows the commit, `vault/extents.rs`).
            held: Some(held_joined(&self.ext_held)),
            woven: self.woven_layout(),
        };
        if let Err(e) = self.ring.append(&entry) {
            // The entry did not land: the live set is the head's again, and the rest of the engine with it, whatever kind of error the device gave.
            if let Some(applied) = applied {
                self.live.unapply(applied);
            }
            self.restore_head()?;
            return Err(e);
        }
        // Landed: this is the committed head from here.
        *landed = true;
        if let (Some(e), Some(delta)) = (&mut self.early, kept) {
            e.deltas.push(delta);
            e.live = live_now;
        }
        self.head_reap = self.tract.reap;
        self.pending_kernels = None;
        self.unlinked = Vec::new();

        // Fence: the last K generations stay fully restorable.
        self.refence()?;

        // Migrating profile: the residences' upkeep, and the move when the residency is served.
        self.tend_residence(now)
    }

    /// The kernels the next entry places, each one's runs as its furrows lie now.
    /// The reap moves a kernel's furrows like any value's, so the runs are read off the index afresh at every commit of a vault that places a kernel (two index walks; a vault that places none pays nothing).
    /// Where the fields would not fit the entry (a kernel in very many runs: the reap split it window after window with other writes between), the kernel in the most runs is written again whole, which the plow lays down in one run, or a few where it meets the tract's end or a held run. A rewrite the tract has no room for fails the commit with the tract's own refusal (Fenced, TractFull), nothing written.
    fn kernels_for_commit(&mut self) -> Result<Kernels> {
        let mut k = match &self.pending_kernels {
            Some(k) => k.clone(),
            None => self.ring.head().map(|h| h.kernels.clone()).unwrap_or_default(),
        };
        if k.active.is_none() {
            return Ok(k);
        }
        self.place_kernels(&mut k)?;
        if k.encoded_len() > self.kernel_room {
            let mut worst = k.active.as_ref().expect("checked above");
            if let Some(b) = &k.before {
                if b.runs.len() > worst.runs.len() {
                    worst = b;
                }
            }
            let key = kernel_key(&worst.hash);
            let value = self.get(&key)?.ok_or_else(|| Error::Corrupt("a kernel the spine places is not in the vault".into()))?;
            {
                let Self { ring, tract, hamt, live, .. } = self;
                // As furrows whatever its size: a kernel of one furrow written as a lone leaf would have no run to place.
                hamt.put_furrows(ring.mirror(), tract, live, &key, &value)?;
            }
            self.place_kernels(&mut k)?;
            if k.encoded_len() > self.kernel_room {
                return Err(Error::Corrupt("the kernels' runs do not fit a spine entry, even written afresh".into()));
            }
        }
        Ok(k)
    }

    fn place_kernels(&mut self, k: &mut Kernels) -> Result<()> {
        for place in [k.active.as_mut(), k.before.as_mut()].into_iter().flatten() {
            place.runs = self.kernel_runs(&place.hash, Some(place.size))?.1;
        }
        Ok(())
    }

    /// The size and the furrow runs of the kernel stored under `hash`, off the index.
    fn kernel_runs(&mut self, hash: &[u8; 32], size_was: Option<u64>) -> Result<(u64, Vec<(u64, u64)>)> {
        match self.locate(&kernel_key(hash))? {
            crate::hamt::Located::Furrows { size, furrows } if size_was.is_none() || size_was == Some(size) => Ok((size, crate::hamt::compress_runs(&furrows, self.tract.weave.is_some()))),
            _ => Err(Error::Corrupt("no kernel is stored under this hash".into())),
        }
    }

    /// Store a kernel: an ordinary value of the vault under [`kernel_key`] of its BLAKE3, which is returned. Durable on return, and nothing more: no spine entry places it until [`Self::activate_kernel`].
    /// Always as furrows, whatever its size: a spine entry places a kernel by its furrow runs, and a value small enough to lie inside its leaf would have none, so a kernel of a single furrow is laid down as one furrow and an extent leaf like any larger one.
    /// A kernel of no bytes is refused: there is nothing to start.
    pub fn store_kernel(&mut self, kernel: &[u8], now: i64) -> Result<[u8; 32]> {
        if kernel.is_empty() {
            return Err(Error::Corrupt("a kernel of no bytes".into()));
        }
        let hash = *blake3::hash(kernel).as_bytes();
        self.furrows_always = true;
        let stored = self.put(&kernel_key(&hash), kernel, now);
        self.furrows_always = false;
        stored?;
        Ok(hash)
    }

    /// Make the stored kernel of `hash` the active one, unproven, with `sig` its signature (one of VSF's signature types): durable on return, in one spine entry.
    /// - The active kernel, if it has proven itself, becomes the one before, and the one that was before it is deleted from the vault by a second commit (a crash between the two leaves that kernel a value no entry places: space, never harm).
    /// - An active kernel that never proved itself is not kept: it is the one deleted, and the proven one before it stays where it is. Two unproven kernels would leave a boot nothing known to work.
    /// - Activating the kernel that is the one before swaps the two back; it was proven when it was active and stays so.
    /// - Activating the active kernel changes nothing in the spine.
    /// - A try-once mark naming `hash` ([`RootEntry::tried`]) is dropped in every case above, the last too: activating a kernel a boot tried and gave up on is how it is tried again.
    pub fn activate_kernel(&mut self, hash: &[u8; 32], sig: vsf::types::VsfType, now: i64) -> Result<()> {
        let r = self.activate_kernel_unmended(hash, sig, now);
        self.whole(r)
    }

    fn activate_kernel_unmended(&mut self, hash: &[u8; 32], sig: vsf::types::VsfType, now: i64) -> Result<()> {
        if !is_signature(&sig) {
            return Err(Error::Corrupt("a kernel's signature must be one of VSF's signature types".into()));
        }
        self.settle()?;
        // A kernel being activated is to be tried: a try-once mark that names it, left by a boot that tried these same bytes before, is dropped first, by one root entry. A crash after it and before the commit below leaves no mark and the kernels as they were.
        if let Some(root) = self.root.clone().filter(|r| r.tried == Some(*hash)) {
            let mut clear = RootEntry { gen: root.gen + 1, prev_hash: root.body_hash(), tried: None, eagle_time: now, ..root.clone() };
            append_root(self.ring.mirror(), root.geometry, &mut clear)?;
            self.root = Some(clear);
        }
        let old = self.kernels().cloned().unwrap_or_default();
        if old.active.as_ref().is_some_and(|a| a.hash == *hash) {
            return Ok(());
        }
        let mut reclaim = None;
        let new = if let Some(b) = old.before.clone().filter(|b| b.hash == *hash) {
            // Back to the one before: the active one takes its place if it proved itself, and goes if it never did.
            if !old.proven {
                reclaim = old.active.as_ref().map(|a| a.hash);
            }
            Kernels { active: Some(b), proven: true, before: old.active.filter(|_| old.proven) }
        } else {
            let (size, runs) = self.kernel_runs(hash, None)?;
            let place = KernelPlace { hash: *hash, sig, size, runs };
            if old.proven {
                reclaim = old.before.as_ref().map(|b| b.hash);
                Kernels { active: Some(place), proven: false, before: old.active }
            } else {
                reclaim = old.active.as_ref().map(|a| a.hash);
                Kernels { active: Some(place), proven: false, before: old.before }
            }
        };
        self.pending_kernels = Some(new);
        if let Err(e) = self.commit(now) {
            self.pending_kernels = None;
            return Err(e);
        }
        // The kernel no entry places any more: deleted only now, so no committed entry ever names furrows a delete has touched.
        if let Some(gone) = reclaim {
            self.delete(&kernel_key(&gone), now)?;
        }
        Ok(())
    }

    /// Mark the active kernel proven: durable on return. Refused where there is no active kernel.
    pub fn prove_kernel(&mut self, now: i64) -> Result<()> {
        self.settle()?;
        let mut k = self.kernels().cloned().unwrap_or_default();
        if k.active.is_none() {
            return Err(Error::Corrupt("no active kernel to mark proven".into()));
        }
        if k.proven {
            return Ok(());
        }
        k.proven = true;
        self.pending_kernels = Some(k);
        self.commit(now).inspect_err(|_| self.pending_kernels = None)
    }

    /// The kernels the committed head places.
    pub fn kernels(&self) -> Option<&Kernels> {
        self.ring.head().map(|h| &h.kernels)
    }

    /// Which kernel a boot should start, from the committed head's entry alone ([`Kernels::to_start`]).
    pub fn kernel_to_start(&self, mark: TryOnceMark) -> Option<&KernelPlace> {
        self.kernels().and_then(|k| k.to_start(mark))
    }

    /// The try-once mark as a boot reads it: `Tried` where the newest root entry names the active kernel ([`RootEntry::tried`]). `Untried` on the host profile, which has no root ring, and where there is no active kernel.
    /// It matters only while the active kernel is unproven; [`Kernels::to_start`] never asks it otherwise.
    pub fn try_once_mark(&self) -> TryOnceMark {
        let active = self.kernels().and_then(|k| k.active.as_ref()).map(|a| a.hash);
        match (active, self.root.as_ref().and_then(|r| r.tried)) {
            (Some(a), Some(t)) if a == t => TryOnceMark::Tried,
            _ => TryOnceMark::Untried,
        }
    }

    #[doc(hidden)]
    pub fn set_kernel_room_for_tests(&mut self, room: usize) {
        self.kernel_room = room;
    }

    /// The migrating profile's upkeep, run after every commit has landed: hand the residence before this one back to the tract once the fence no longer reaches it, reserve the next residence if none is reserved, and move the spine when its residency is served.
    ///
    /// **Reserving.** A residence is a run of `1 << ring_log2` blocks of the tract's clean space, held so that the plow steps over it and the reap leaves it ([`Tract::held`]). It is taken from clean space under the fence limit ([`reserve_run`]): clean space holds nothing the head references, and space under the fence limit held nothing any of the last FENCE_K generations reference; nothing is ever appended into a held run, so no later generation references anything there either, and the run can be erased and written whenever the move comes, however much later.
    /// The next residence is reserved when the spine arrives in the current one (and at genesis), and recorded in the same root entry, so a move never has to find a run. Where the tract has no room for one, the arrival stands with `next` absent, every later commit tries again, and a reservation made then is recorded by one root entry of its own.
    ///
    /// **Moving** (the A/B ordering): the new residence is erased whole; a root entry is appended naming it `at`, the one being left `was`, and the residence reserved after it `next`; commits then land at the new base, the chain of generations unbroken. A crash before the root entry leaves the old root, whose `next` (still held) was erased and nothing more. A crash after it and before the first commit there is found at the next open, which finishes the move (`resume_migrating`).
    /// A move that comes due with no residence reserved and none to be had is put off: [`Migration::PutOff`], one event, the spine staying where it is and every commit still landing; never an error and never a half-made move.
    ///
    /// **Handing back, and the fence.** The residence being left holds the last FENCE_K generations' entries at the moment of the move, and the fence's promise is that those generations stay restorable: an entry is part of its generation. So the old residence stays held, exactly as a retired reap window stays unwritable, until FENCE_K generations have been committed at the new one (`was_held`); the first commit verifying there is not enough. From then every entry the look back reads lies in the new residence, the old one drops out of the held runs with no write at all, and it is ordinary tract space again: dead blocks the reap passes over if the reap has yet to reach it, clean space the plow writes into if it lies ahead of the plow. No root entry records the hand-back: at open the held runs are worked out from the newest root entry and the head's generation (`held_of`).
    fn tend_residence(&mut self, now: i64) -> Result<()> {
        let Some(mut root) = self.root.clone() else {
            return Ok(());
        };
        let head_gen = self.ring.head().map_or(0, |h| h.gen);
        let n = 1u64 << root.ring_log2;
        let base = self.tract.base;
        let block_pages = root.geometry.block_pages();
        self.tract.held = held_of(&root, head_gen, base, self.tract.len)?;
        self.tract.held.extend_from_slice(&self.ext_held);
        // WHY/PROOF: `since` and `residency` are fields of a root entry, sealed by an unkeyed hash. A head below `since` (the entry it names was lost and the open fell back further) has served nothing here, and a residency whose slot count passes a u64 is never served; either is "not due", where the plain arithmetic would wrap.
        let served = (head_gen + 1).checked_sub(root.since);
        let due = match (served, root.residency.checked_mul(n)) {
            (Some(served), Some(stay)) => served >= stay,
            _ => false,
        };
        let floor = residence_floor(&self.tract, self.bounded());
        // No run is reserved while puts go before the walk ([`Early`]): a reserved run is erased whole when its move comes, however much later, and the clean space it would be taken from is the head's word until the walk has checked it. The walk's end checks the positions early puts appended at and nothing else, so a run taken here would be outside that check. A residence already reserved (by a commit of a settled vault) is moved to as ever; the one after it is reserved by a later commit, and a move due with none reserved is put off, as the tract having no room puts it off.
        let may_reserve = self.early.is_none();
        let reserved = match root.next {
            Some(x) => Some(x),
            None if may_reserve => reserve_run(&self.tract, n, block_pages, floor).map(|s| base + s),
            None => None,
        };
        if !due {
            if let (None, Some(x)) = (root.next, reserved) {
                let mut found = RootEntry { gen: root.gen + 1, prev_hash: root.body_hash(), next: Some(x), eagle_time: now, ..root.clone() };
                append_root(self.ring.mirror(), root.geometry, &mut found)?;
                self.tract.held.push((x - base, n));
                self.root = Some(found);
            }
            self.migration = Migration::Resident;
            return Ok(());
        }
        let Some(to) = reserved else {
            if self.migration != Migration::PutOff {
                self.ring.mirror().emit(crate::events::StorageEvent::MigrationPutOff { generation: head_gen });
            }
            self.migration = Migration::PutOff;
            return Ok(());
        };
        // The destination held before the one after it is looked for, so the two cannot be the same run.
        if root.next.is_none() {
            self.tract.held.push((to - base, n));
        }
        let from = self.ring.base();
        // The residence being left joins the held runs now, so the one reserved ahead cannot be taken from it; the one before it is released by the root entry below, and may be.
        let next = if may_reserve { reserve_run(&self.tract, n, block_pages, floor).map(|s| base + s) } else { None };
        self.ring.mirror().erase(to, n)?;
        root = RootEntry {
            gen: root.gen + 1,
            prev_hash: root.body_hash(),
            geometry: root.geometry,
            ring_log2: root.ring_log2,
            at: to,
            was: from,
            next,
            since: head_gen + 1,
            residency: root.residency,
            eagle_time: now,
            tried: root.tried,
        };
        append_root(self.ring.mirror(), root.geometry, &mut root)?;
        self.ring.arrive(to);
        self.tract.held = held_of(&root, head_gen, base, self.tract.len)?;
        self.tract.held.extend_from_slice(&self.ext_held);
        self.root = Some(root);
        self.migration = Migration::Moved { from, to };
        self.ring.mirror().emit(crate::events::StorageEvent::SpineMoved { from, to });
        Ok(())
    }

    /// One reap window per commit while dead space exceeds 25% of the tract — incremental, bounded amplification, never stop-the-world. Skipped when the fence or clean headroom cannot host the window's survivors; ordinary commits raise both.
    fn maybe_reap(&mut self, now: i64) -> Result<()> {
        // The removed extents the fence has let go of, first: their runs are room. A tract too tight for that commit keeps them one commit longer, never an error of the caller's own write, which has landed.
        match self.extent_tend(now) {
            Ok(_) | Err(Error::TractFull) | Err(Error::Fenced(_)) => {}
            Err(e) => return Err(e),
        }
        let dead = self.dead_blocks();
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

    /// The blocks of the occupied stretch that are neither live nor an extent's: what the reap gives back.
    /// A tract extent the plow has stepped over is not dead space: counted as such, one extent of a quarter of the tract would have every commit reap a window for nothing.
    /// The spine's residences are counted as they always were (a residence is a few blocks, and a vault with no extents reaps exactly when it did before extents were built).
    fn dead_blocks(&self) -> u64 {
        // WHY the min: a grow's realign can leave the cursors more than a lap apart until its commit, and a lap is all the tract holds (as `maybe_reap` always took it).
        let used = (self.tract.plow - self.tract.reap).min(self.tract.len);
        // WHY the saturating_sub: the live set is the committed one while the cursors are the session's (a staged window, a grow's realign), so for a moment it can count more blocks than the stretch.
        // PROOF: a plain subtraction would then wrap to a dead count past the tract and send every commit into a reap (the form `maybe_reap` and `reclaim_ahead` had before the extents' runs were taken off).
        used.saturating_sub(self.live.len() as u64 + self.tract.runs_in(&self.ext_held, self.tract.reap, used))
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
        let r = self.rescue_unmended(now);
        self.whole_unless_refused(r)
    }

    fn rescue_unmended(&mut self, now: i64) -> Result<u64> {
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
            let comfortable = self.tract.fence_room().map_or(true, |room| room >= self.reap_window() + reserve * 2);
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
        self.refence()?;
        Ok(windows)
    }

    /// RECLAIM AHEAD — the reap an embedder runs at its own idle edge, so callers' commits stop paying for it.
    /// The inline ladders (put's TractFull arm, maybe_reap after each commit) reclaim INSIDE whichever caller's commit meets the shortage: field 2026-10-21, a device taking in 256 KiB attachment chunks saw single-chunk commits of 3.3 s and 5.7 s while the ladder reaped, rescued and grew under them.
    /// One bounded window per call (at most RECLAIM_WINDOW_MAX blocks, and at most half the clean space so the retiring flush always has room), so an op arriving mid-step waits for one small window; the embedder calls again only while it stays idle.
    /// Wants clean space of at least an eighth of the tract, and dead space under the quarter that maybe_reap acts on inline.
    pub fn reclaim_ahead(&mut self, now: i64) -> Result<Reclaim> {
        let r = self.reclaim_ahead_unmended(now);
        self.whole_unless_refused(r)
    }

    fn reclaim_ahead_unmended(&mut self, now: i64) -> Result<Reclaim> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let len = self.tract.len;
        let clean = self.tract.clean_blocks();
        let dead = self.dead_blocks();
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
    /// Whether the reap writes lone values that are leaves of one index node into shared blocks (`manifestus.pack`), as many whole entries as fit: off when a vault is opened, and the embedder's to turn on at each open.
    /// A writer whose values should pack names them with [`crate::ordered_key`], which makes consecutive entries such neighbours; hashed keys are neighbours only by chance (in a small vault, where every leaf hangs off the root).
    /// Turned on, the vault comes to hold blocks an engine from before the packs refuses ("unknown tract schema"), so it is on only where every engine that will open the vault knows them. Turned off again, the packs that exist stay packs and no lone value joins one.
    pub fn set_packing(&mut self, on: bool) {
        self.packing = on;
    }

    pub fn reap_one_window(&mut self, now: i64) -> Result<bool> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        let r = self.reap_one_window_capped(now, u64::MAX);
        self.whole_unless_refused(r)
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
        let budget = |t: &Tract| t.fence_room();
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
            let Self { ring, tract, hamt, live, packing, .. } = self;
            hamt.packing = *packing;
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
            live: self.live_count(),
            eagle_time: now,
            // The head's root, so the head's kernels where the head's root has them.
            kernels: head.kernels.clone(),
            // And the head's held runs: the root is the head's, so the extents are.
            held: head.held.clone(),
            woven: self.woven_layout(),
        };
        self.ring.append(&entry)?;
        self.refence()
    }

    /// The fence from the ring's newest entries, and kept as the head's (`head_fence`): called as each entry lands and when the open's walk is done.
    fn refence(&mut self) -> Result<()> {
        let fences = self.ring.recent_fences(FENCE_K)?;
        self.tract.fence_limit = fence_from(&fences);
        self.head_fence = self.tract.fence_limit;
        Ok(())
    }

    /// TEST/MIGRATION AID — write a value in the LEGACY per-lba direct format and commit it, exactly as pre-extent engines did. Exists so migration tests can build old-format state inside a modern vault.
    #[doc(hidden)]
    pub fn put_legacy_direct_for_tests(&mut self, key: &[u8; 32], value: &[u8], now: i64) -> Result<()> {
        // A lazy open's walk first: a write needs the live set (see open_lazy).
        self.settle()?;
        {
            let Self { ring, tract, hamt, live, .. } = self;
            let r = hamt.put_legacy_direct_for_tests(ring.mirror(), tract, live, key, value);
            self.whole(r)?;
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

    /// What the last commit did about the spine's residence: [`Migration::Fixed`] on the host profile; on the migrating one whether the spine stayed, moved, or had a due move put off for want of a residence.
    pub fn migration(&self) -> Migration {
        self.migration
    }

    /// The newest root entry (migrating profile): where the spine lives, lived, and goes next. None on the host profile.
    pub fn root(&self) -> Option<&RootEntry> {
        self.root.as_ref()
    }

    /// The runs of the tract held for the spine's residences, as (tract position, blocks): what the plow steps over and the reap leaves. Empty on the host profile.
    pub fn held_runs(&self) -> &[(u64, u64)] {
        &self.tract.held
    }

    /// Where the tract starts on the device: past the spine ring on the host profile, right after the root ring on the migrating one (whose spine lives inside the tract). The device's committed extent is `tract_base() + tract_blocks()`, the point a device that grows itself zeroes from (ferros's vault process: its window is larger than its first extent).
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

/// What the last commit did about the spine's residence ([`Vault::migration`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Migration {
    /// The host profile: the spine is fixed at block 0 and never moves.
    Fixed,
    /// The spine has more of its residency to serve where it is.
    Resident,
    /// The spine moved at this commit, between these residences (their first blocks on the device).
    Moved { from: u64, to: u64 },
    /// A move is due and was put off: no residence is reserved and the tract has no clean run for one. The spine stays where it is, every commit still lands, and each later commit tries again (deleting, or growing the tract, makes the room).
    PutOff,
}

/// Whether the residence before the current one is still held: until FENCE_K generations have been committed at the current one, the fence's look back reads entries there (`Vault::tend_residence`, "Handing back").
fn was_held(head_gen: u64, since: u64) -> bool {
    // A head below `since` is the fallback open's: the spine has yet to commit at the new residence at all.
    head_gen < since || head_gen - since + 1 < FENCE_K
}

/// The held runs of the tract (tract positions) that a root entry and the head's generation imply: the current residence, the one reserved ahead, and the one before while the fence still reaches it.
/// Each is held to the tract: the root entry's blocks are read off the device.
fn held_of(root: &RootEntry, head_gen: u64, tract_base: u64, tract_len: u64) -> Result<Vec<(u64, u64)>> {
    let n = 1u64 << root.ring_log2;
    let block_pages = root.geometry.block_pages();
    let mut held: Vec<(u64, u64)> = Vec::new();
    let was = (root.was != root.at && was_held(head_gen, root.since)).then_some(root.was);
    // WHY/PROOF: the spine's move erases the residence `next` names. A crafted root whose `next` is the residence the spine lives in, or the one before while the fence still reads it, would have the move erase live spine entries; a sound root never says so (`reserve_run` takes no held block).
    if root.next == Some(root.at) || (was.is_some() && root.next == was) {
        return Err(Error::Corrupt("the root reserves a residence the spine still needs".into()));
    }
    for at in [Some(root.at), root.next, was].into_iter().flatten() {
        // WHY/PROOF: a root entry's seal is an unkeyed hash, so its blocks can be crafted: one below the tract is the root ring itself, one past the tract's end is another region's blocks, and one off an erase block's edge would have a neighbour's pages erased with it. The subtraction form forms no sum that can wrap.
        if at < tract_base || (at - tract_base) % block_pages != 0 || at - tract_base >= tract_len || tract_len - (at - tract_base) < n {
            return Err(Error::Corrupt(format!("the root names a residence at block {at}, outside a tract of {tract_len} blocks from {tract_base}")));
        }
        let s = at - tract_base;
        // WHY/PROOF: two residences that overlap would have the spine's move erase the entries it is moving from; a sound root never names such a pair (`reserve_run` takes no held block).
        if held.iter().any(|&(h, _)| h != s && h.abs_diff(s) < n) {
            return Err(Error::Corrupt(format!("the root names overlapping residences at block {at}")));
        }
        if !held.iter().any(|&(h, _)| h == s) {
            held.push((s, n));
        }
    }
    Ok(held)
}

/// The clean blocks a reservation leaves: a reap window and its retiring commit's blocks, and on a device of a fixed size the put reserve with them (the deletes' room). Under that, the tract is too full to give a residence away.
fn residence_floor(tract: &Tract, bounded: bool) -> u64 {
    // The max is the reap window's own floor (`Vault::reap_window`), repeated so the two agree: not a clamp on a computed value.
    let window = (tract.len >> 6).max(REAP_WINDOW_MIN);
    window + REAP_COMMIT_BLOCKS + if bounded { tract.put_reserve() } else { 0 }
}

/// A run of `n` blocks for a residence, as a tract position: the first run at or after the plow that starts on an erase block's edge (`align` pages; the tract's base is such an edge), does not pass the tract's end, takes no held block, and lies wholly in clean space under the fence limit, leaving `keep_clean` clean blocks beside it. None when there is no such run.
/// Why clean space under the fence: see `Vault::tend_residence`, "Reserving".
fn reserve_run(tract: &Tract, n: u64, align: u64, keep_clean: u64) -> Option<u64> {
    if tract.clean_blocks() < n + keep_clean {
        return None;
    }
    let gross = tract.len - (tract.plow - tract.reap);
    // The stretch from the plow a residence may lie in: the clean space, and no further than the fence limit (a plow already at or past the limit has none).
    // WHY the min: a residence must satisfy two limits at once, the clean space and the fence, and the smaller is the one that binds.
    // WHY the saturating_sub: the limit can lie behind the plow (see `Tract::fence_room`), and the stretch is then empty.
    // PROOF: a wrapped difference would be a huge stretch, and a residence would be erased over blocks the last K generations still name: a rollback to one of them would read zeros.
    let avail = match tract.fence_limit {
        Some(l) => gross.min(l.saturating_sub(tract.plow)),
        None => gross,
    };
    let edge = |x: u64| x.div_ceil(align) * align;
    let p = tract.plow % tract.len;
    let mut s = edge(p);
    let mut wrapped = false;
    // It ends: a pass either goes round the tract's end (once) or moves `s` past a held run, of which there are a few.
    loop {
        if s + n > tract.len {
            if wrapped {
                return None;
            }
            wrapped = true;
            s = 0;
            continue;
        }
        if let Some(&(h, hn)) = tract.held.iter().find(|&&(h, hn)| s < h + hn && h < s + n) {
            s = edge(h + hn);
            continue;
        }
        // The run's distance from the plow, the way the plow travels.
        let d = if wrapped { tract.len - p + s } else { s - p };
        return (d + n <= avail).then_some(s);
    }
}

/// Whether any block from `from` on, on either copy, is a sealed document: the genesis rule's whole-device scan, past the blocks a caller knows about.
fn sealed_from<A: BlockDev, B: BlockDev>(mirror: &mut Mirror<A, B>, from: u64) -> Result<bool> {
    fn scan<D: BlockDev>(dev: &mut D, from: u64) -> Result<bool> {
        let mut buf = ZERO_BLOCK;
        for lba in from..dev.block_count() {
            dev.read(lba, &mut buf)?;
            if crate::ring::block_is_sealed(&buf) {
                return Ok(true);
            }
        }
        Ok(false)
    }
    let (a, b) = mirror.devices();
    let mut found = false;
    if let Some(a) = a {
        found |= scan(a, from)?;
    }
    if let Some(b) = b {
        found |= scan(b, from)?;
    }
    Ok(found)
}

/// The root ring's two copies brought level before an open reads them: where one copy's newest entry is older than the other's (an append that reached one copy before a power cut, or a copy that sat out a session), the older copy's ring is made the newer one's, an erase block at a time.
/// Left alone, the lagging copy keeps a page it never wrote in the middle of its ring, later appends land past it on both copies, and the binary search of that copy alone stops at the gap: an old root, naming a residence long handed back.
fn heal_root<A: BlockDev, B: BlockDev>(mirror: &mut Mirror<A, B>, geometry: RootGeometry) -> Result<()> {
    let (Some(a), Some(b)) = mirror.devices() else {
        return Ok(());
    };
    let (ga, gb) = (read_root(a, geometry)?.map(|e| e.gen), read_root(b, geometry)?.map(|e| e.gen));
    if ga > gb {
        copy_ring(a, b, 0, geometry.pages(), geometry.block_pages())?;
    } else if gb > ga {
        copy_ring(b, a, 0, geometry.pages(), geometry.block_pages())?;
    }
    Ok(())
}

/// `count` blocks of a ring from `base` made on `dst` what they are on `src`, write-verified, an erase block (`block_pages` pages) at a time. Returns the blocks written.
/// Where a page rewrites in place (`block_pages` of 1) each differing block is written over. Otherwise an erase block with any page that differs is erased on `dst` and the pages `src` has written are written in order: a page cannot be programmed twice on the flash such a ring is shaped for.
fn copy_ring<S: BlockDev, D: BlockDev>(src: &mut S, dst: &mut D, base: u64, count: u64, block_pages: u64) -> Result<u64> {
    let (mut sbuf, mut dbuf) = (ZERO_BLOCK, ZERO_BLOCK);
    let mut copied = 0;
    let mut block = base;
    while block < base + count {
        let mut differs = false;
        for at in block..block + block_pages {
            src.read(at, &mut sbuf)?;
            dst.read(at, &mut dbuf)?;
            if sbuf != dbuf {
                differs = true;
                if block_pages == 1 {
                    write_verified_one(dst, at, &sbuf)?;
                    copied += 1;
                }
            }
        }
        if differs && block_pages > 1 {
            dst.erase(block, block_pages)?;
            dst.flush()?;
            for at in block..block + block_pages {
                src.read(at, &mut sbuf)?;
                if sbuf != ZERO_BLOCK {
                    write_verified_one(dst, at, &sbuf)?;
                    copied += 1;
                }
            }
        }
        block += block_pages;
    }
    Ok(copied)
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

/// Runs in order of position with neighbours and overlaps joined: the fewest runs that name the same blocks, for a spine entry's `held`.
fn held_joined(runs: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = runs.iter().copied().filter(|&(_, n)| n != 0).collect();
    sorted.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (s, n) in sorted {
        match out.last_mut() {
            // WHY max: two runs that share blocks end where the longer of them ends. The runs are the vault's own, each inside the tract, so the sums hold.
            Some((ls, ln)) if s <= *ls + *ln => *ln = (*ln).max(s + n - *ls),
            _ => out.push((s, n)),
        }
    }
    out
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
    /// The device's newest root entry on the migrating profile.
    root: Option<RootEntry>,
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
        // The residence the root names, or the one before when that one holds no entry (a move whose first commit never landed): the open's own rule. A residence handed back long ago may still hold its old entries, so the higher generation alone would not do.
        let (gen_at, slot_at) = best_gen(dev, n, ring_log2, root.at)?;
        let (gen, slot, base) = if gen_at.is_some() || root.was == root.at {
            (gen_at, slot_at, root.at)
        } else {
            let (gen_was, slot_was) = best_gen(dev, n, ring_log2, root.was)?;
            (gen_was, slot_was, root.was)
        };
        return Ok((
            DeviceLayout { spine_base: base, tract_base: root.geometry.pages(), ring_log2, root: Some(root) },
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

    // A woven vault alternating over two devices is one copy: the two devices are its halves, never copies of each other.
    // WHY/PROOF: the head entry is read off the device, and nothing else says the two are halves; a half whose ring is one commit behind would otherwise be written over with the other half's blocks, and every block it alone holds would be lost.
    for (side, layout, gen, slot) in [(0u8, &la, gen_a, slot_a), (1, &lb, gen_b, slot_b)] {
        if gen.is_none() {
            continue;
        }
        let mut head = ZERO_BLOCK;
        if side == 0 { a.read(layout.spine_base + slot, &mut head)? } else { b.read(layout.spine_base + slot, &mut head)? };
        if let crate::ring::Classified::Valid(e) = crate::ring::classify(&head, slot, Some(layout.ring_log2)) {
            if e.woven == 2 {
                return Err(Error::Corrupt("a woven vault alternating over two devices has no second copy to be made the same".into()));
            }
        }
    }

    // CONVERGED FAST PATH (2026-09-10, photon on Android: the live walk below read every live block of BOTH mirrors at every open — 72 MB a side, five seconds on the screen thread, Android's ANR threshold to the second). Same generation in the same slot of the same residence, byte-identical head block (it carries the Merkle root, so a same-gen split brain reads as different) and equal extents ⇒ the committed state is the same on both sides, and every live block reached both devices before that head was committed (a secondary that failed a data write is dropped for the session and never receives the commit, so its generation lags and the walk runs). Nothing to reconcile.
    // The newest root entry of each side (None on the host profile): a side one root entry behind is not converged, whatever its spine says.
    let (root_a, root_b) = (la.root.as_ref().map(|r| r.gen), lb.root.as_ref().map(|r| r.gen));
    if gen_a.is_some() && gen_a == gen_b && slot_a == slot_b && la.spine_base == lb.spine_base && root_a == root_b && a.block_count() == b.block_count() {
        let (mut ha, mut hb) = (ZERO_BLOCK, ZERO_BLOCK);
        a.read(la.spine_base + slot_a, &mut ha)?;
        b.read(lb.spine_base + slot_b, &mut hb)?;
        if ha == hb {
            return Ok((Replicated::default(), None));
        }
    }

    // The winner: the higher spine generation, and between equal ones the newer root entry (always equal on the host profile, where the first device wins a tie as before).
    let sides = ReplicaSides { gen_a, gen_b, blocks_a: a.block_count(), blocks_b: b.block_count(), a_into_b: (gen_a, root_a) >= (gen_b, root_b) };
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

    // Geometry first: a winner that grew while the loser was absent (crash between device grows, or a mid-session drop) is larger — extend the loser before comparing blocks. Zeros beyond the loser's old end are unclaimed space, harmless if we crash after this.
    if dst.block_count() < src.block_count() {
        dst.grow(src.block_count())?;
    }

    let (layout, head_gen, _) = resolve_layout(src, ring_log2, geometry)?;
    // Asked for the migrating profile and the winner has no root entry: neither side holds such a vault, and there is nothing to make the same.
    if geometry.is_some() && layout.root.is_none() {
        return Ok(out);
    }
    let ring_log2 = layout.ring_log2;
    let n = 1u64 << ring_log2;
    let block_pages = layout.root.as_ref().map_or(1, |r| r.geometry.block_pages());

    // Root ring (migrating profile), then the spine: every slot of the ACTIVE residence where the bytes differ, write-verified (`copy_ring`: on the host profile a differing slot written over, as ever).
    if let Some(root) = &layout.root {
        out.spine_copied += copy_ring(src, dst, 0, root.geometry.pages(), block_pages)?;
    }
    out.spine_copied += copy_ring(src, dst, layout.spine_base, n, block_pages)?;
    // The other residence the root names, while it matters: the new one a move erased and has yet to commit in (the loser's must be as empty), and the one before while the fence's look back still reads entries there.
    if let Some(root) = &layout.root {
        if root.at != layout.spine_base {
            out.spine_copied += copy_ring(src, dst, root.at, n, block_pages)?;
        }
        if root.was != layout.spine_base && head_gen.is_some_and(|g| was_held(g, root.since)) {
            out.spine_copied += copy_ring(src, dst, root.was, n, block_pages)?;
        }
    }

    // Tract: the winner's committed live set, via its head entry. A solo Mirror over a reborrowed device reuses the existing machinery; the borrow ends with the scope.
    let raw: Vec<(u64, u64)>;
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
            held: Vec::new(),
            back: false, weave: None,
        };
        let mut hamt = Hamt::from_root(head.hamt_hash, head.hamt_lba);
        // The tree walk: the index's own blocks read, the values' furrows and extent runs by position, unread — the compare below reads every one of them on both sides anyway (2026-10-25: walk_live read every data block of the winner a block at a time first, and a diverged desktop vault took 42 s to open).
        let (mut nodes, mut referenced, mut stale) = (Vec::new(), Vec::new(), Vec::new());
        let mut visited = crate::hamt::Visited::new(tract.len);
        hamt.walk_tree_collect_with(ring.mirror(), &tract, &mut visited, &mut nodes, &mut referenced, &mut stale)?;
        let mut live: Vec<u64> = nodes.into_iter().map(|(l, _)| l).chain(referenced).collect();
        live.sort_unstable();
        live.dedup();
        // The standing tract extents' runs, as runs: an extent is as many blocks as a writer asked for, never expanded to positions.
        raw = visited.extents.iter().filter(|x| x.gone.is_none()).map(|x| (x.extent.first, x.extent.blocks)).collect();
        (live, layout.tract_base)
    };

    // The tract extents' blocks, every one that differs: they are raw, with no seal to say which copy is sound, so the winner's (the copy with the newer generation, or the first) is the one kept.
    // A step's blocks at a time on each side, as the live blocks below.
    {
        const STEP: usize = 1 << 8;
        let (mut sbufs, mut dbufs): (Vec<crate::block::Block>, Vec<crate::block::Block>) = (Vec::new(), Vec::new());
        let mut fix: Vec<(u64, crate::block::Block)> = Vec::new();
        for &(first, blocks) in &raw {
            let mut done = 0u64;
            while done < blocks {
                // WHY the min: a read is the run's rest, at most a step of blocks (the buffers' size).
                let n = ((blocks - done) as usize).min(STEP);
                let at = tract_base + first + done;
                sbufs.clear();
                sbufs.resize(n, ZERO_BLOCK);
                dbufs.clear();
                dbufs.resize(n, ZERO_BLOCK);
                src.read_run(at, &mut sbufs)?;
                dst.read_run(at, &mut dbufs)?;
                fix.clear();
                for k in 0..n {
                    if sbufs[k] != dbufs[k] {
                        fix.push((at + k as u64, sbufs[k]));
                    }
                }
                out.tract_copied += write_verified_batch_solo(dst, &fix)?;
                done += n as u64;
            }
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    const LEN: u64 = 1 << 10;
    const N: u64 = 1 << 4;

    fn tract(plow: u64, reap: u64) -> Tract {
        Tract { base: 0, len: LEN, plow, reap, fence_limit: None, reserve_waived: false, held: Vec::new(), back: false, weave: None }
    }

    /// A residence is reserved at the first erase block edge at or after the plow.
    #[test]
    fn reserve_run_starts_on_an_edge() {
        assert_eq!(reserve_run(&tract(0, 0), N, 1, 0), Some(0));
        assert_eq!(reserve_run(&tract(5, 0), N, 1, 0), Some(5));
        assert_eq!(reserve_run(&tract(5, 0), N, 4, 0), Some(8));
        assert_eq!(reserve_run(&tract(8, 0), N, 4, 0), Some(8));
        // A lap on, the position is what counts.
        assert_eq!(reserve_run(&tract(LEN + 5, LEN), N, 4, 0), Some(8));
    }

    /// It steps over a held run, to the next edge after it.
    #[test]
    fn reserve_run_steps_over_held_runs() {
        let mut t = tract(5, 0);
        t.held = alloc::vec![(8, N)];
        assert_eq!(reserve_run(&t, N, 4, 0), Some(24));
        t.held = alloc::vec![(8, N), (26, N)];
        assert_eq!(reserve_run(&t, N, 4, 0), Some(44));
        // A held run that only touches the candidate's last block still turns it away.
        t.held = alloc::vec![(23, 3)];
        assert_eq!(reserve_run(&t, N, 4, 0), Some(28));
    }

    /// A run never passes the tract's end: it goes round to the start, where that is clean.
    #[test]
    fn reserve_run_goes_round_the_end() {
        // Live content from 200 before the end to 8 before it: the clean space is the last 8 blocks and everything before the reap.
        let t = tract(LEN - 8, LEN - 200);
        assert_eq!(reserve_run(&t, N, 1, 0), Some(0));
        // With nothing clean at the start there is no run: the last 8 blocks cannot hold one.
        let t = tract(LEN - 8, 0);
        assert_eq!(reserve_run(&t, N, 1, 0), None);
        // A run that would reach round into live content is refused.
        let t = tract(LEN + LEN - 8, LEN + 10);
        assert_eq!(reserve_run(&t, N, 1, 0), None);
        let t = tract(LEN + LEN - 8, LEN + N);
        assert_eq!(reserve_run(&t, N, 1, 0), Some(0));
    }

    /// It lies under the fence limit, and leaves the clean blocks asked for.
    #[test]
    fn reserve_run_keeps_the_fence_and_the_floor() {
        let mut t = tract(100, 0);
        t.fence_limit = Some(100 + N - 1);
        assert_eq!(reserve_run(&t, N, 1, 0), None);
        t.fence_limit = Some(100 + N);
        assert_eq!(reserve_run(&t, N, 1, 0), Some(100));
        // An edge further on needs the limit further on.
        assert_eq!(reserve_run(&t, N, 8, 0), None);
        t.fence_limit = Some(104 + N);
        assert_eq!(reserve_run(&t, N, 8, 0), Some(104));
        // A limit behind the plow gives no room at all.
        t.fence_limit = Some(90);
        assert_eq!(reserve_run(&t, N, 1, 0), None);
        // The floor: the clean space must hold the run and what is to stay clean.
        let t = tract(LEN - 40, 0);
        assert_eq!(reserve_run(&t, N, 1, 24), Some(LEN - 40));
        assert_eq!(reserve_run(&t, N, 1, 25), None);
    }
}

/// What a whole pass over a woven vault's parity found ([`Vault::scrub`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scrub {
    /// Spans that check against their own parity.
    pub clean: u64,
    /// Spans that did not and were brought back to it.
    pub mended: u64,
    /// Blocks written doing so.
    pub written: u64,
    /// Spans that do not check and whose parity does not say which blocks are at fault, by first tract position: nothing was written in them, and their live blocks are still mended at their reads.
    pub unplaced: Vec<u64>,
}
