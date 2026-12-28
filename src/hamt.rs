//! COW Hash Array Mapped Trie — HAMT.md mechanics. The object index; it lives inside the tract and is plowed like everything else.
//!
//! 32-way branching, 5 bits of the key per level. Every edit copies the touched path (2-4 nodes) and produces a new root; old roots remain intact and readable — the HAMT root in a spine entry IS the version identifier.
//!
//! Engine deviation from HAMT.md's leaf header (this doc is the flag, per the README's Specs section): every block is sealed by hp = BLAKE3(body) — the crate's ONE verification rule (plow scan, whole-file scan, ring entries, here). The provenance key lives as a FIELD inside the leaf rather than as the header hash, so lookup compares keys explicitly and the seal stays uniform.
//!
//! Self-addressing blocks: internal nodes carry (depth, route — any key beneath them), leaves carry their key, furrows their owner key + index. A relocated block read back from its new position names its own repair path — no reverse-pointer maps, nothing to lose in a crash.

use crate::block::{Block, BlockDev, BLOCK, ZERO_BLOCK};
use crate::error::{Error, Result};
use crate::mirror::Mirror;
use crate::ring::MAGIC;
use crate::tract::{sealed_hp, Liveness, Reloc, Tract};
use crate::extent::Extent;
use vsf::decoding::parse::parse;
use vsf::types::{EtType, VsfType};

pub const SCHEMA_NODE: &str = "manifestus.hamt";
pub const SCHEMA_LONE: &str = "manifestus.lone";
/// Several small values in one block ([`TractDoc::Pack`]): the reap's rewrite of lone values that are neighbours under one index node, as many whole entries as fit, the block blank after the last.
/// Named by that one node alone, from each slot whose key it holds, so the index stays a tree.
pub const SCHEMA_PACK: &str = "manifestus.pack";
pub const SCHEMA_EXTENT: &str = "manifestus.extent";
/// Legacy per-lba leaf format — decoded for migration, never written. The reap rewrites such values into extent form the first time it touches one of their blocks.
pub const SCHEMA_DIRECT: &str = "manifestus.direct";
pub const SCHEMA_FURROW: &str = "manifestus.furrow";
/// A tract extent's leaf ([`RawExtent`]): one run of the tract whose blocks are raw (no seal of their own), with the name, the owner tag, the time and, once sealed, the content's length and BLAKE3.
pub const SCHEMA_RAW: &str = "manifestus.raw";

use alloc::{format, vec, vec::Vec};
use hashbrown::HashMap;

/// Levels a 256-bit key can route: 256 / 5 rounded up, so depths 0..MAX_DEPTH exist and a node at MAX_DEPTH cannot.
/// `chunk` at MAX_DEPTH would index byte 32 of the key, and two distinct keys always diverge before it.
const MAX_DEPTH: u8 = ((32 * 8 + 4) / 5) as u8;

/// 5-bit chunk of the key at `depth`. 256 bits / 5 = 51 full levels — two distinct keys always diverge within 52.
fn chunk(key: &[u8; 32], depth: u8) -> u8 {
    let bit = depth as usize * 5;
    let byte = bit / 8;
    let off = bit % 8;
    let hi = (key[byte] as u16) << 8;
    let lo = if byte + 1 < 32 { key[byte + 1] as u16 } else { 0 };
    (((hi | lo) >> (11 - off)) & 0x1F) as u8
}

/// The key of entry `n` of the ordered sequence `family` names (a hash of the sequence's name, the writer's): consecutive entries are leaves of one index node, so the reap packs them into shared blocks ([`SCHEMA_PACK`]).
/// A key is routed five bits a level from its top, so this lays `n` out there: one chunk of the family, one chunk that says how many base-32 digits `n` has less one, the digits from the highest, and the family's own chunks after them.
/// Entries with the same count of digits share every chunk but the last digit's, so 32 in a row sit under one node, and the path is as deep as `n` is long (two nodes for the first 32 entries, one more each time the count grows 32-fold), never the 13 a fixed-width number would cost every entry.
/// The family's chunks after the digits keep two sequences apart as keys: they part at the first chunk past the digits where their names differ. Two families whose first chunk is the same share their digit nodes, each slot then a node parting the two, and neither packs; they stay correct.
pub fn ordered_key(family: &[u8; 32], n: u64) -> [u8; 32] {
    // The base-32 digits of `n` less one: 0 for n under 32, 12 at most (64 bits are 13 digits).
    let mut last = 0u8;
    while last < 12 && n >> (5 * (last as u32 + 1)) != 0 {
        last += 1;
    }
    let mut key = route_with_chunk([0u8; 32], 0, chunk(family, 0));
    key = route_with_chunk(key, 1, last);
    for i in 0..=last {
        key = route_with_chunk(key, 2 + i, ((n >> (5 * (last - i) as u32)) & 0x1F) as u8);
    }
    // The family's chunks from its second, as far as the key has whole chunks left (the 52nd is one bit of the key and is left zero).
    let mut from = 1u8;
    for depth in 3 + last..MAX_DEPTH - 1 {
        key = route_with_chunk(key, depth, chunk(family, from));
        from += 1;
    }
    key
}

/// (lba, hp) pairs the vault must add to / remove from its live map. Accumulated across operations, drained by `take_delta`.
#[derive(Debug, Default)]
pub struct Delta {
    pub added: Vec<(u64, [u8; 32])>,
    pub removed: Vec<(u64, [u8; 32])>,
}

/// A tract extent as its leaf records it ([`SCHEMA_RAW`]): a run of the tract a large writer reserved, whose blocks are raw.
/// The run is held (`Tract::held`): the plow steps over it and the reap leaves it, so the leaf names it for as long as the extent stands and for a while after ([`Self::gone`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawExtent {
    /// The leaf's key in the index: the extent's name while it stands, a key of the tombstone's own once it is removed.
    pub key: [u8; 32],
    /// `first` is a tract position.
    pub extent: Extent,
    /// Set once the extent is removed (or, for the tail a seal gave back, cut off): the generation the removal was written for.
    /// The run stays held until the rollback fence no longer covers a generation that still had the extent (`Vault::extent_tend`), exactly as a retired reap window stays unwritable; only then is the leaf deleted and the run ordinary tract space.
    pub gone: Option<u64>,
}

/// A pointer the tree walk has still to read: its target's position and hash, the route to it, its depth.
pub type WalkItem = (u64, [u8; 32], [u8; 32], u8);

/// Pointers a tree-walk step reads together: a lazy open's reader waits for at most one step (about 30 ms at 0.1 ms a read on a desktop SSD).
pub const WALK_STEP: usize = 1 << 8;

/// Blocks a value read takes at once: a furrow run longer than this is read in steps, so the bounce buffer is one step (1 MiB) however large the value.
const RUN_STEP: usize = 1 << 8;

/// Survivors a reap copies before writing them out (`Hamt::reap_window`): the window is a sixty-fourth of the tract, so without this bound a reap held up to twice the window in memory, its survivors read and their staged copies, and the memory a reap needs grew with the tract (2 MiB at most now, whatever the tract).
const REAP_CHUNK: usize = 1 << 8;

/// Live blocks the repair walk holds before it puts them in the live set (`Hamt::walk_live_repair`): 160 KiB of them.
const REPAIR_DRAIN: usize = 1 << 12;

/// A committed pointer whose target reads as all-zero: a fast-deleted leaf whose index unlink never landed. `route` is a key that descends to the pointer (path chunks set, rest zero).
#[derive(Debug, Clone, PartialEq)]
pub struct StalePointer {
    pub route: [u8; 32],
    pub hash: [u8; 32],
    pub lba: u64,
}

/// A committed pointer whose target no longer holds the block it names — the reap retired the slot and the plow reused it while the pointer survived (pre-fix tombstone damage), or the target decodes but its furrows are gone. Whatever it referenced is LOST; repair prunes the pointer and reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct DanglingPointer {
    pub route: [u8; 32],
    pub hash: [u8; 32],
    pub lba: u64,
    /// The leaf's own key when the leaf still decodes (furrow loss); None when the block itself is foreign/corrupt.
    pub key: Option<[u8; 32]>,
    pub reason: alloc::string::String,
}

/// `base` with the 5-bit chunk at `depth` set to `slot` — threads the descent path down to children so a stale pointer can be routed back to.
fn route_with_chunk(mut base: [u8; 32], depth: u8, slot: u8) -> [u8; 32] {
    let bit = depth as usize * 5;
    let byte = bit / 8;
    let off = bit % 8;
    let window = ((base[byte] as u16) << 8) | if byte + 1 < 32 { base[byte + 1] as u16 } else { 0 };
    let shift = 11 - off;
    let mask = 0x1Fu16 << shift;
    let new = (window & !mask) | ((slot as u16) << shift);
    base[byte] = (new >> 8) as u8;
    if byte + 1 < 32 {
        base[byte + 1] = (new & 0xFF) as u8;
    }
    base
}

/// The walk's record of the tract positions it has reached, one bit a block.
/// A bitset rather than a map or a sorted list: its size is fixed by the tract's geometry (one bit a block, 1/32768 of the device), a mark is O(1), and a linear scan over the reached list would be quadratic in the index.
pub struct Visited {
    bits: Vec<u64>,
    /// The reached positions that hold a pack, one bit a block: a pack is arrived at once for each slot of its node that names it ([`Self::reach_pack`]).
    packs: Vec<u64>,
    /// The tract extents the walk has met, each one's run marked reached: what the vault holds its table and the tract's held runs from.
    pub extents: Vec<RawExtent>,
}

impl Visited {
    pub fn new(tract_len: u64) -> Self {
        Self { bits: alloc::vec![0; (tract_len as usize).div_ceil(1 << 6)], packs: alloc::vec![0; (tract_len as usize).div_ceil(1 << 6)], extents: Vec::new() }
    }

    /// A tract extent met by the walk: every block of its run marked reached, and the extent recorded.
    /// A block of the run already reached (an index block, a furrow, another extent's) is Corrupt, and the marks this call made are taken back.
    fn reach_extent(&mut self, x: &RawExtent) -> Result<()> {
        for i in 0..x.extent.blocks {
            if let Err(e) = self.reach(x.extent.first + i) {
                for j in 0..i {
                    self.unreach(x.extent.first + j);
                }
                return Err(e);
            }
        }
        self.extents.push(*x);
        Ok(())
    }

    /// Mark `lba` reached; Corrupt when it already was.
    /// A healthy COW HAMT is a tree, every block with exactly one parent, so a second arrival is corruption by definition — and without this the walk re-explores a shared subtree once per parent, 32^k over k levels (the audit's LIB-05, the inspector's 2026-09-03 wedge).
    /// The index is in bounds by the caller's order: every lba here was either read thru the tract (which refuses lba ≥ len) or checked against the tract by `doc_of` before it was offered.
    fn reach(&mut self, lba: u64) -> Result<()> {
        let word = (lba >> 6) as usize;
        let mask = 1u64 << (lba & ((1 << 6) - 1));
        if self.bits[word] & mask != 0 {
            return Err(Error::Corrupt(format!(
                "tract lba {lba} reached twice: a block with two parents cannot exist in a healthy tree"
            )));
        }
        self.bits[word] |= mask;
        Ok(())
    }

    /// An arrival at the pack at `lba`: true at the first, which marks it reached (Corrupt when something else already reached the position); false at each later one.
    /// The one exception to a block having one pointer: a pack is named from several slots of one node, and the caller holds each arrival to that node's path ([`pack_entry_at`]), so no second node can arrive here unnoticed.
    fn reach_pack(&mut self, lba: u64) -> Result<bool> {
        let word = (lba >> 6) as usize;
        let mask = 1u64 << (lba & ((1 << 6) - 1));
        if self.packs[word] & mask != 0 {
            return Ok(false);
        }
        self.reach(lba)?;
        self.packs[word] |= mask;
        Ok(true)
    }

    /// An arrival at the block a pointer names: [`Self::reach_pack`] for a pack, [`Self::reach`] (always the first, or Corrupt) for anything else, a zeroed block too.
    fn arrive(&mut self, lba: u64, doc: Option<&TractDoc>) -> Result<bool> {
        match doc {
            Some(TractDoc::Pack { .. }) => self.reach_pack(lba),
            _ => self.reach(lba).map(|()| true),
        }
    }

    /// Take back a mark [`Self::reach`] made: a walk step that refused undoes its own marks, so the same step asked again meets the same refusal and no other (`Hamt::walk_tree_step`).
    fn unreach(&mut self, lba: u64) {
        self.bits[(lba >> 6) as usize] &= !(1u64 << (lba & ((1 << 6) - 1)));
        self.packs[(lba >> 6) as usize] &= !(1u64 << (lba & ((1 << 6) - 1)));
    }
}

/// A node read at path depth `depth` must say so itself: its stored depth is the self-address the reap repoints by, and a chain of nodes claiming other depths is how a crafted tree runs the walk past the key's 52 levels (`chunk` would index byte 32).
fn node_at_depth(node: &Node, lba: u64, depth: u8) -> Result<()> {
    if node.depth != depth {
        return Err(Error::Corrupt(format!(
            "node at tract lba {lba} claims depth {} on a path at depth {depth}",
            node.depth
        )));
    }
    Ok(())
}

/// The entry of the pack at `lba` that the pointer at `route`, `depth` names: the pack must say it lies at that depth, under the node that path leads to, and hold a key for the slot the pointer is in.
/// This is what keeps the index a tree with a pack in it: every pointer at a pack is proven to sit in the one node on the pack's own path, so no other node can name it.
fn pack_entry_at<'a>(entries: &'a [([u8; 32], Vec<u8>)], pack_depth: u8, lba: u64, route: &[u8; 32], depth: u8) -> Result<&'a ([u8; 32], Vec<u8>)> {
    if pack_depth != depth {
        return Err(Error::Corrupt(format!("pack at tract lba {lba} claims depth {pack_depth} on a path at depth {depth}")));
    }
    // `depth` is 1 or more here: a pack's own depth is (decode_doc), and the two are equal.
    entries
        .iter()
        .find(|e| (0..depth).all(|d| chunk(&e.0, d) == chunk(route, d)))
        .ok_or_else(|| Error::Corrupt(format!("a slot names the pack at tract lba {lba}, which holds no key of that slot")))
}

#[derive(Debug, Clone, PartialEq)]
enum Child {
    /// On-disk, verified by hash before trust.
    Committed { hash: [u8; 32], lba: u64 },
    /// In the dirty arena, awaiting flush.
    Dirty(usize),
}

/// In-memory internal node (dirty). Committed nodes are decoded into this on COW touch.
#[derive(Debug, Clone)]
struct Node {
    depth: u8,
    /// Any key beneath this node — the self-address: descending `depth` chunks of `route` from the root lands here.
    route: [u8; 32],
    children: Vec<Option<Child>>, // exactly 32
}

impl Node {
    fn new(depth: u8, route: [u8; 32]) -> Self {
        Self { depth, route, children: vec![None; 32] }
    }
}

/// Decoded tract block, by schema.
enum TractDoc {
    Node(Node),
    Lone { key: [u8; 32], value: Vec<u8> },
    /// Several lone values the reap wrote into one block ([`SCHEMA_PACK`]), each the leaf of its own slot of the one node at `depth - 1` on its key's path.
    /// An entry is the value under its key for as long as that node's slot for the key names this block; an entry whose slot names something else, or nothing, is a value since written again or deleted, and is dropped when the reap next moves the block.
    Pack { depth: u8, entries: Vec<([u8; 32], Vec<u8>)> },
    /// Extent leaf: the value's furrows as (start, count) runs — any size, one block.
    Extent { key: [u8; 32], size: u64, runs: Vec<(u64, u64)> },
    /// Legacy per-lba leaf. Read-only; rewritten as Extent by the reap.
    Direct { key: [u8; 32], size: u64, furrows: Vec<u64> },
    Furrow { key: [u8; 32], index: u64, payload: Vec<u8> },
    /// A tract extent's leaf: its runs name raw blocks.
    Raw(RawExtent),
}

pub struct Hamt {
    root: Option<Child>,
    arena: Vec<Node>,
    delta: Delta,
    /// Swaps performed by repoint since construction. A relocation that repoints NOTHING is a lost parent — the silent no-op behind the 2026-08-24 field loss (214 live blocks, danglings at reused positions); callers compare before/after and refuse to orphan.
    repoint_hits: u64,
    /// A pack whose pointer the step below has just taken out of a slot (a put over one of its keys, a delete of one): the node that held the slot checks, as the step returns to it, whether any other slot of it still names the pack, and records the pack as no longer live when none does ([`Self::pack_unnamed`]).
    pack_left: Option<([u8; 32], u64)>,
    /// [`Self::pack_unnamed`] found the pack's last pointer gone.
    pack_dropped: bool,
    /// Whether the reap writes neighbouring lone values into shared blocks ([`Self::reap_small`]); off unless the vault's embedder asks ([`crate::Vault::set_packing`]).
    /// Off, the reap writes no pack that was not one already, so a vault nobody asked to pack stays readable by engines from before the packs; a pack is read, written over, deleted from and moved the same either way.
    pub packing: bool,
}

impl Hamt {
    pub fn empty() -> Self {
        Self { root: None, arena: Vec::new(), delta: Delta::default(), repoint_hits: 0, pack_left: None, pack_dropped: false, packing: false }
    }

    /// Resume from a committed root (spine entry's hamt_root). All-zero hash = empty index (genesis convention).
    pub fn from_root(hash: [u8; 32], lba: u64) -> Self {
        let root = if hash == [0u8; 32] {
            None
        } else {
            Some(Child::Committed { hash, lba })
        };
        Self { root, arena: Vec::new(), delta: Delta::default(), repoint_hits: 0, pack_left: None, pack_dropped: false, packing: false }
    }

    pub fn is_dirty(&self) -> bool {
        matches!(self.root, Some(Child::Dirty(_)))
    }

    /// Whether this index holds work no committed generation has: a dirty path, or recorded liveness changes (a delete that emptied the trie leaves no dirty root, but its removals still sit in the delta).
    pub fn has_uncommitted(&self) -> bool {
        self.is_dirty() || !self.delta.added.is_empty() || !self.delta.removed.is_empty()
    }

    pub fn take_delta(&mut self) -> Delta {
        core::mem::take(&mut self.delta)
    }

    // ======================================================================== lookup =================================================================

    pub fn lookup<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        key: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        match self.locate(mirror, tract, key)? {
            Located::Absent => Ok(None),
            Located::Lone(value) => Ok(Some(value)),
            Located::Furrows { size, furrows } => Ok(Some(read_furrows(mirror, tract, key, size, &furrows)?)),
        }
    }

    /// [`Self::lookup`]'s index walk alone: where the value under `key` lies, every node and the leaf checked on the way; its furrows, if any, not read. A reader that checks the furrows itself, on other threads, reads their blocks ([`Tract::read_run`]) and holds each to [`check_furrows`], the whole to [`furrows_fit`] first and [`furrows_whole`] last, exactly as [`Self::lookup`] does (ferros's vault process, 2026-11-11: the furrows' BLAKE3 guards were most of a large read's time on one core).
    pub fn locate<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        key: &[u8; 32],
    ) -> Result<Located> {
        let mut current = match &self.root {
            None => return Ok(Located::Absent),
            Some(c) => c.clone(),
        };
        let mut depth = 0u8;
        loop {
            match current {
                Child::Dirty(idx) => {
                    let node = &self.arena[idx];
                    debug_assert_eq!(node.depth, depth);
                    match &node.children[chunk(key, depth) as usize] {
                        None => return Ok(Located::Absent),
                        Some(c) => {
                            current = c.clone();
                            depth += 1;
                        }
                    }
                }
                Child::Committed { hash, lba } => {
                    let doc = match read_doc(mirror, tract, lba, &hash)? {
                        None => return Ok(Located::Absent), // zeroed: fast-deleted target
                        Some(d) => d,
                    };
                    match doc {
                        TractDoc::Node(node) => {
                            node_at_depth(&node, lba, depth)?;
                            match &node.children[chunk(key, depth) as usize] {
                                None => return Ok(Located::Absent),
                                Some(c) => {
                                    current = c.clone();
                                    depth += 1;
                                }
                            }
                        }
                        TractDoc::Lone { key: k, value } => {
                            return Ok(if &k == key { Located::Lone(value) } else { Located::Absent });
                        }
                        // The slot led here, so the pack's entry under the key, if it holds one, is the value: an entry written over or deleted since has no slot that leads here.
                        TractDoc::Pack { entries, .. } => {
                            return Ok(pack_value(&entries, key).map_or(Located::Absent, Located::Lone));
                        }
                        TractDoc::Direct { key: k, size, furrows } => {
                            if &k != key {
                                return Ok(Located::Absent);
                            }
                            furrows_fit(size, furrows.len())?;
                            return Ok(Located::Furrows { size, furrows });
                        }
                        TractDoc::Extent { key: k, size, runs } => {
                            if &k != key {
                                return Ok(Located::Absent);
                            }
                            let furrows = expand_runs(&runs, size, tract.len)?;
                            furrows_fit(size, furrows.len())?;
                            return Ok(Located::Furrows { size, furrows });
                        }
                        TractDoc::Furrow { .. } => {
                            return Err(Error::Corrupt("furrow reached via index walk".into()));
                        }
                        TractDoc::Raw(x) => {
                            return if &x.key == key { Err(raw_not_a_value()) } else { Ok(Located::Absent) };
                        }
                    }
                }
            }
        }
    }

    /// [`Self::locate`] for several keys at once, `out[i]` for `keys[i]`: the walks step together a level at a time, each level's blocks read in one [`Tract::read_cached_many`] (the index cache's misses in flight together where the device can), and each distinct block checked and decoded once for every key it carries.
    /// Every check `locate` makes is made: each block's seal against the pointer that named it, its positions inside the tract, its depth, the leaf's key, the furrows' fit and their runs.
    /// One key's walk reads its nodes one after another, a device round trip each, and a large value's pieces are keys spread over the whole tree, so its read walked to a fresh leaf and a node or two below the cached top at every piece (ferros's Pro, 2026-11-28: about two thousand single-block reads in a 49 MB kist's 526 ms launch).
    /// Any key's walk failing fails the whole call, as the caller's read of those pieces fails at the first.
    pub fn locate_many<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        keys: &[[u8; 32]],
    ) -> Result<Vec<Located>> {
        let mut out: Vec<Located> = (0..keys.len()).map(|_| Located::Absent).collect();
        let Some(root) = self.root.clone() else { return Ok(out) };
        // The keys still walking: (the key's index, the pointer it is at, its depth there).
        let mut walking: Vec<(usize, Child, u8)> = (0..keys.len()).map(|i| (i, root.clone(), 0)).collect();
        while !walking.is_empty() {
            // Dirty nodes are in memory: each key goes down thru them to its first committed pointer, or to its end (absent).
            let mut at: Vec<(usize, [u8; 32], u64, u8)> = Vec::with_capacity(walking.len());
            for (i, mut c, mut depth) in walking.drain(..) {
                loop {
                    match c {
                        Child::Dirty(idx) => {
                            let node = &self.arena[idx];
                            debug_assert_eq!(node.depth, depth);
                            match &node.children[chunk(&keys[i], depth) as usize] {
                                None => break,
                                Some(next) => {
                                    c = next.clone();
                                    depth += 1;
                                }
                            }
                        }
                        Child::Committed { hash, lba } => {
                            at.push((i, hash, lba, depth));
                            break;
                        }
                    }
                }
            }
            if at.is_empty() {
                break;
            }
            // Each distinct pointer read and decoded once: the root and the nodes near it carry many keys.
            let mut ptrs: Vec<(u64, [u8; 32])> = at.iter().map(|&(_, hash, lba, _)| (lba, hash)).collect();
            ptrs.sort_unstable();
            ptrs.dedup();
            let lbas: Vec<u64> = ptrs.iter().map(|p| p.0).collect();
            let mut blocks: Vec<Block> = vec![ZERO_BLOCK; lbas.len()];
            tract.read_cached_many(mirror, &lbas, &mut blocks)?;
            let mut docs: Vec<Option<TractDoc>> = Vec::with_capacity(ptrs.len());
            for (p, b) in ptrs.iter().zip(&blocks) {
                docs.push(doc_of(b, p.0, &p.1, tract.len)?);
            }
            for (i, hash, lba, depth) in at {
                // Found: `ptrs` holds every pointer of `at`, sorted and deduplicated above.
                let k = ptrs.binary_search(&(lba, hash)).unwrap();
                match &docs[k] {
                    // Zeroed: a fast-deleted target, absent.
                    None => {}
                    Some(TractDoc::Node(node)) => {
                        node_at_depth(node, lba, depth)?;
                        if let Some(c) = &node.children[chunk(&keys[i], depth) as usize] {
                            walking.push((i, c.clone(), depth + 1));
                        }
                    }
                    Some(TractDoc::Lone { key, value }) => {
                        if key == &keys[i] {
                            out[i] = Located::Lone(value.clone());
                        }
                    }
                    Some(TractDoc::Pack { entries, .. }) => {
                        if let Some(v) = pack_value(entries, &keys[i]) {
                            out[i] = Located::Lone(v);
                        }
                    }
                    Some(TractDoc::Direct { key, size, furrows }) => {
                        if key == &keys[i] {
                            furrows_fit(*size, furrows.len())?;
                            out[i] = Located::Furrows { size: *size, furrows: furrows.clone() };
                        }
                    }
                    Some(TractDoc::Extent { key, size, runs }) => {
                        if key == &keys[i] {
                            let furrows = expand_runs(runs, *size, tract.len)?;
                            furrows_fit(*size, furrows.len())?;
                            out[i] = Located::Furrows { size: *size, furrows };
                        }
                    }
                    Some(TractDoc::Furrow { .. }) => {
                        return Err(Error::Corrupt("furrow reached via index walk".into()));
                    }
                    Some(TractDoc::Raw(x)) => {
                        if x.key == keys[i] {
                            return Err(raw_not_a_value());
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    // ======================================================================== put ====================================================================

    /// Insert or overwrite. Leaf (and furrow) blocks are appended to the tract IMMEDIATELY (VAULT.md write path: object first, index second); the index path goes dirty in RAM until `flush`. A refused append (Fenced/TractFull) leaves no side effects — the delta is rolled back to its entry state.
    pub fn put<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        live: &dyn Liveness,
        key: &[u8; 32],
        value: &[u8],
    ) -> Result<()> {
        self.put_rolled_back(mirror, tract, live, key, value, false)
    }

    /// [`Self::put`] with the value laid down as furrows and an extent leaf whatever its size, where a value that fits a lone leaf would otherwise lie inside it.
    /// For a kernel: a spine entry places it by its furrow runs, so that a boot reads it with no index walk, and a lone leaf has none to name.
    /// The value must not be empty: no furrows would carry it.
    pub fn put_furrows<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        live: &dyn Liveness,
        key: &[u8; 32],
        value: &[u8],
    ) -> Result<()> {
        if value.is_empty() {
            return Err(Error::Corrupt("a value of no bytes has no furrows".into()));
        }
        self.put_rolled_back(mirror, tract, live, key, value, true)
    }

    fn put_rolled_back<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        live: &dyn Liveness,
        key: &[u8; 32],
        value: &[u8],
        furrows_always: bool,
    ) -> Result<()> {
        let added_mark = self.delta.added.len();
        let removed_mark = self.delta.removed.len();
        let r = self.put_inner(mirror, tract, live, key, value, furrows_always);
        self.pack_left = None;
        if r.is_err() {
            self.delta.added.truncate(added_mark);
            self.delta.removed.truncate(removed_mark);
        }
        r
    }

    fn put_inner<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        live: &dyn Liveness,
        key: &[u8; 32],
        value: &[u8],
        furrows_always: bool,
    ) -> Result<()> {
        // A lone leaf where the value fits one, unless the caller asked for furrows whatever the size ([`Self::put_furrows`]).
        let lone = value.len() <= lone_capacity() && !furrows_always;
        // On devices of a fixed size, the value's blocks (a lone leaf, or its furrows and leaf) leave the reserve clean (`Tract::put_reserve`): refused as full before a byte is staged, so the ladder reaps or grows, and a vault that stays full says TractFull with its deletes still possible. The reserve pays for the index path each delete rewrites (and the spine's commit), which no full vault could land otherwise. A device that grows (a host file) keeps none: growing is its answer.
        if mirror.max_blocks() != u64::MAX && !tract.reserve_waived {
            let need = if lone { 1 } else { value.len().div_ceil(furrow_capacity()) as u64 + 1 };
            if need + tract.put_reserve() > tract.clean_blocks() {
                return Err(Error::TractFull);
            }
        }
        let (leaf_lba, leaf_hash) = if lone {
            let leaf = encode_lone(key, value);
            let lba = tract.append(mirror, live, core::slice::from_ref(&leaf))?[0];
            let hash = sealed_hp(&leaf).unwrap();
            self.delta.added.push((lba, hash));
            (lba, hash)
        } else {
            // Furrows first (the leaf references their positions, so they must land first).
            // One contiguous append — the runs come back as one extent, two at a ring wrap.
            // Each furrow encoded as it is staged (Tract::append_with), its hash kept for the delta: the value is held once, in the staging, not first as a vector of every furrow too (2026-10-26).
            let per = furrow_capacity();
            let count = value.len().div_ceil(per) as u64;
            let mut hashes = Vec::with_capacity(count as usize);
            let placed = tract.append_with(mirror, live, count, |i| {
                let lo = i as usize * per;
                let (b, h) = encode_furrow_sealed(key, i, &value[lo..(lo + per).min(value.len())]);
                hashes.push(h);
                b
            })?;
            for (lba, h) in placed.iter().zip(hashes) {
                self.delta.added.push((*lba, h));
            }
            let runs = compress_runs(&placed);
            let leaf = encode_extent(key, value.len() as u64, &runs)?;
            let lba = tract.append(mirror, live, core::slice::from_ref(&leaf))?[0];
            let hash = sealed_hp(&leaf).unwrap();
            self.delta.added.push((lba, hash));
            (lba, hash)
        };

        // Thread the new leaf into the trie (COW path).
        let root = self.root.clone();
        let new_root = self.insert_child(mirror, tract, live, root, 0, key, Child::Committed { hash: leaf_hash, lba: leaf_lba })?;
        self.root = Some(new_root);
        Ok(())
    }

    /// COW insert: returns the (dirty) replacement for `slot`.
    fn insert_child<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        live: &dyn Liveness,
        slot: Option<Child>,
        depth: u8,
        key: &[u8; 32],
        leaf: Child,
    ) -> Result<Child> {
        match slot {
            None => Ok(leaf),
            Some(Child::Dirty(idx)) => {
                let c = chunk(key, depth) as usize;
                let sub = self.arena[idx].children[c].clone();
                let new_sub = self.insert_child(mirror, tract, live, sub, depth + 1, key, leaf)?;
                self.arena[idx].children[c] = Some(new_sub);
                self.pack_unnamed(idx);
                Ok(Child::Dirty(idx))
            }
            Some(Child::Committed { hash, lba }) => {
                let Some(doc) = read_doc(mirror, tract, lba, &hash)? else {
                    // Stale pointer at a fast-deleted (zeroed) leaf: the new leaf simply replaces it — resurrection after delete.
                    return Ok(leaf);
                };
                match doc {
                    TractDoc::Node(node) => {
                        node_at_depth(&node, lba, depth)?;
                        // COW: committed node enters the arena, then recurse.
                        let idx = self.arena.len();
                        self.arena.push(node);
                        let c = chunk(key, depth) as usize;
                        let sub = self.arena[idx].children[c].clone();
                        let new_sub = self.insert_child(mirror, tract, live, sub, depth + 1, key, leaf)?;
                        self.arena[idx].children[c] = Some(new_sub);
                        self.pack_unnamed(idx);
                        // The committed version is superseded once we flush; record now (flush commits the batch).
                        self.delta.removed.push((lba, hash));
                        Ok(Child::Dirty(idx))
                    }
                    TractDoc::Lone { key: k, .. }
                    | TractDoc::Direct { key: k, .. }
                    | TractDoc::Extent { key: k, .. } => {
                        if &k == key {
                            // Overwrite: the old leaf (and its furrows) become dead.
                            self.remove_leaf_blocks(mirror, tract, lba, &hash)?;
                            return Ok(leaf);
                        }
                        // Key collision on the path so far: split — push internals until the chunks diverge.
                        Ok(self.split(depth, (k, Child::Committed { hash, lba }), (*key, leaf)))
                    }
                    // A pack in the slot: this slot's pointer at it goes either way, and the node above settles whether the pack is still named ([`Self::pack_unnamed`]).
                    TractDoc::Pack { depth: pack_depth, entries } => {
                        let (k, v) = pack_entry_at(&entries, pack_depth, lba, key, depth)?.clone();
                        if &k == key {
                            // Written over: the entry stands in the pack, named by nothing, until the reap moves the pack without it.
                            self.pack_left = Some((hash, lba));
                            return Ok(leaf);
                        }
                        // Another key of this slot: the pack's entry here becomes a lone value of its own, so the node that parts the two keys names a block nothing else names, and the pack keeps its one node.
                        let lone = encode_lone(&k, &v);
                        let at = tract.append(mirror, live, core::slice::from_ref(&lone))?[0];
                        let h = sealed_hp(&lone).unwrap();
                        self.delta.added.push((at, h));
                        self.pack_left = Some((hash, lba));
                        Ok(self.split(depth, (k, Child::Committed { hash: h, lba: at }), (*key, leaf)))
                    }
                    // A tract extent under the key: never overwritten by a put (its blocks are held or live by the vault's table, which a put knows nothing of); `raw_put` replaces one extent's leaf by another's before it comes here.
                    TractDoc::Raw(x) if &x.key == key => Err(raw_not_a_value()),
                    TractDoc::Raw(x) => Ok(self.split(depth, (x.key, Child::Committed { hash, lba }), (*key, leaf))),
                    TractDoc::Furrow { .. } => Err(Error::Corrupt("furrow in index position".into())),
                }
            }
        }
    }

    /// The step below took a pack's pointer out of a slot of the node at `idx` ([`Self::pack_left`]): with no other slot of the node naming it, the pack is no longer live.
    /// Only this node can name it (a pack has one node, [`pack_entry_at`]), so its slots are the whole count.
    fn pack_unnamed(&mut self, idx: usize) {
        let Some((hash, lba)) = self.pack_left.take() else { return };
        let named = self.arena[idx].children.iter().flatten().any(|c| matches!(c, Child::Committed { hash: h, lba: l } if *h == hash && *l == lba));
        if !named {
            self.delta.removed.push((lba, hash));
            self.pack_dropped = true;
        }
    }

    /// Create the internal chain separating two keys from `depth` down.
    fn split(&mut self, depth: u8, a: ([u8; 32], Child), b: ([u8; 32], Child)) -> Child {
        let ca = chunk(&a.0, depth) as usize;
        let cb = chunk(&b.0, depth) as usize;
        let mut node = Node::new(depth, a.0);
        if ca == cb {
            let sub = self.split(depth + 1, a, b);
            node.children[ca] = Some(sub);
        } else {
            node.children[ca] = Some(a.1);
            node.children[cb] = Some(b.1);
        }
        let idx = self.arena.len();
        self.arena.push(node);
        Child::Dirty(idx)
    }

    // ======================================================================== delete =================================================================

    /// Delete: zero the leaf (and furrows) on both mirrors, then COW-unlink the pointer from the index.
    ///
    /// The unlink is load-bearing, not hygiene. The original fast-delete design left the committed pointer stale ("lookups hit the zeroed block and return None; the plow reaps the slots") — but that safety argument only holds while the slot stays zero. The reap correctly retires the zeroed slot as dead, and one plow lap later an append REUSES it; the stale pointer then aims at foreign sealed content, `read_doc` reports Seal instead of None, and the next `walk_live` at open bricks the vault. (Forensic case 2026-07-24: root slot 18 → a leaf deleted ~1500 generations earlier, its slot reused by another key's value.)
    pub fn delete<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        key: &[u8; 32],
        policy: crate::DeletePolicy,
    ) -> Result<bool> {
        // Find the leaf lba by walking (without mutating).
        let Some((lba, hash)) = self.find_leaf(mirror, tract, key)? else {
            return Ok(false);
        };
        // A tract extent is removed by the vault's own call, which frees its blocks; a delete of its key is refused.
        let doc = read_doc(mirror, tract, lba, &hash)?;
        if let Some(TractDoc::Raw(_)) = doc {
            return Err(raw_not_a_value());
        }
        // A key held in a pack: its slot's pointer is unlinked, and the pack stays live while another slot of its node names it.
        // ZeroIsErase zeroes the pack only when this was its last key: until then the entry's bytes stand in the block, as its neighbours' must (the one place a delete under that policy leaves a value's bytes; the reap's next move of the pack writes it without them).
        if let Some(TractDoc::Pack { .. }) = doc {
            self.pack_left = Some((hash, lba));
            self.pack_dropped = false;
            let r = self.prune(mirror, tract, key, (hash, lba));
            self.pack_left = None;
            r?;
            if self.pack_dropped && policy == crate::DeletePolicy::ZeroIsErase {
                tract.zero_delete(mirror, lba)?;
            }
            return Ok(true);
        }
        self.remove_leaf_blocks(mirror, tract, lba, &hash)?;
        // ZeroIsErase only (see crate::DeletePolicy — a true erase solely on engine-owned NAND where erased == zero): everywhere else the zero-write erases nothing (CoW snapshots + vendor FTLs keep the bytes), frees nothing (the unlink + reap below is the reclamation), and costs a full-value write of wear. UnlinkOnly's crash window is BENIGNLY different: a crash before the retiring commit leaves the old head pointing at INTACT blocks — the value simply survives, re-deletable — instead of the legal zeroed-leaf state.
        if policy == crate::DeletePolicy::ZeroIsErase {
            if let Some(doc) = read_doc(mirror, tract, lba, &hash)? {
                match doc {
                    TractDoc::Direct { furrows, .. } => {
                        for f in furrows {
                            tract.zero_delete(mirror, f)?;
                        }
                    }
                    TractDoc::Extent { size, runs, .. } => {
                        for pos in expand_runs(&runs, size, tract.len)? {
                            tract.zero_delete(mirror, pos)?;
                        }
                    }
                    _ => {}
                }
                tract.zero_delete(mirror, lba)?;
            }
        }
        // Unlink the pointer thru the COW path so no committed generation past this one carries it.
        self.prune(mirror, tract, key, (hash, lba))?;
        Ok(true)
    }

    /// COW-unlink the child that points at exactly `old` (hash, lba), descending along `route`. No-op if the pointer is not on that path.
    pub(crate) fn prune<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        route: &[u8; 32],
        old: ([u8; 32], u64),
    ) -> Result<()> {
        let root = self.root.clone();
        let new_root = self.prune_child(mirror, tract, root, 0, route, old)?;
        self.root = new_root;
        Ok(())
    }

    fn prune_child<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        slot: Option<Child>,
        depth: u8,
        route: &[u8; 32],
        old: ([u8; 32], u64),
    ) -> Result<Option<Child>> {
        match slot {
            None => Ok(None),
            Some(Child::Committed { hash, lba }) if hash == old.0 && lba == old.1 => Ok(None),
            Some(Child::Dirty(idx)) => {
                let c = chunk(route, depth) as usize;
                let sub = self.arena[idx].children[c].clone();
                let new_sub = self.prune_child(mirror, tract, sub, depth + 1, route, old)?;
                self.arena[idx].children[c] = new_sub;
                self.pack_unnamed(idx);
                Ok(Some(Child::Dirty(idx)))
            }
            Some(Child::Committed { hash, lba }) => {
                let Some(doc) = read_doc(mirror, tract, lba, &hash)? else {
                    // A different stale target on the path (someone else's tombstone) — not ours to touch here.
                    return Ok(Some(Child::Committed { hash, lba }));
                };
                match doc {
                    TractDoc::Node(node) => {
                        node_at_depth(&node, lba, depth)?;
                        let idx = self.arena.len();
                        self.arena.push(node);
                        self.delta.removed.push((lba, hash));
                        let c = chunk(route, depth) as usize;
                        let sub = self.arena[idx].children[c].clone();
                        let new_sub = self.prune_child(mirror, tract, sub, depth + 1, route, old)?;
                        self.arena[idx].children[c] = new_sub;
                        self.pack_unnamed(idx);
                        Ok(Some(Child::Dirty(idx)))
                    }
                    _ => Ok(Some(Child::Committed { hash, lba })), // a leaf that isn't the target
                }
            }
        }
    }

    pub(crate) fn find_leaf<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        key: &[u8; 32],
    ) -> Result<Option<(u64, [u8; 32])>> {
        let mut current = match &self.root {
            None => return Ok(None),
            Some(c) => c.clone(),
        };
        let mut depth = 0u8;
        loop {
            match current {
                Child::Dirty(idx) => match &self.arena[idx].children[chunk(key, depth) as usize] {
                    None => return Ok(None),
                    Some(c) => {
                        current = c.clone();
                        depth += 1;
                    }
                },
                Child::Committed { hash, lba } => {
                    let Some(doc) = read_doc(mirror, tract, lba, &hash)? else { return Ok(None) };
                    match doc {
                        TractDoc::Node(node) => {
                            node_at_depth(&node, lba, depth)?;
                            match &node.children[chunk(key, depth) as usize] {
                                None => return Ok(None),
                                Some(c) => {
                                    current = c.clone();
                                    depth += 1;
                                }
                            }
                        }
                        TractDoc::Lone { key: k, .. }
                        | TractDoc::Direct { key: k, .. }
                        | TractDoc::Extent { key: k, .. }
                        | TractDoc::Raw(RawExtent { key: k, .. }) => {
                            return Ok(if &k == key { Some((lba, hash)) } else { None });
                        }
                        TractDoc::Pack { entries, .. } => {
                            return Ok(entries.iter().any(|e| &e.0 == key).then_some((lba, hash)));
                        }
                        TractDoc::Furrow { .. } => return Err(Error::Corrupt("furrow in index position".into())),
                    }
                }
            }
        }
    }

    /// Record a leaf (and its furrows) as no longer live.
    fn remove_leaf_blocks<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        lba: u64,
        hash: &[u8; 32],
    ) -> Result<()> {
        self.delta.removed.push((lba, *hash));
        match read_doc(mirror, tract, lba, hash)? {
            Some(TractDoc::Direct { furrows, .. }) => {
                let mut buf = ZERO_BLOCK;
                for f in furrows {
                    tract.read(mirror, f, &mut buf)?;
                    if let Some(h) = sealed_hp(&buf) {
                        self.delta.removed.push((f, h));
                    }
                }
            }
            Some(TractDoc::Extent { size, runs, .. }) => {
                let mut buf = ZERO_BLOCK;
                for pos in expand_runs(&runs, size, tract.len)? {
                    tract.read(mirror, pos, &mut buf)?;
                    if let Some(h) = sealed_hp(&buf) {
                        self.delta.removed.push((pos, h));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    // ======================================================================== tract extents ==========================================================

    /// The tract extent whose leaf lies under `key`, with the leaf's hash; None when the key holds nothing, Corrupt when it holds a value.
    pub fn raw_get<A: BlockDev, B: BlockDev>(&mut self, mirror: &mut Mirror<A, B>, tract: &Tract, key: &[u8; 32]) -> Result<Option<(RawExtent, [u8; 32])>> {
        let Some((lba, hash)) = self.find_leaf(mirror, tract, key)? else {
            return Ok(None);
        };
        match read_doc(mirror, tract, lba, &hash)? {
            None => Ok(None),
            Some(TractDoc::Raw(x)) => Ok(Some((x, hash))),
            Some(_) => Err(Error::Corrupt("the key names a value, not a tract extent".into())),
        }
    }

    /// Unlink the tract extent's leaf under `key` (the leaf alone: the run's blocks are the vault's to hold or let go) and return what it recorded, with the leaf's hash.
    pub fn raw_take<A: BlockDev, B: BlockDev>(&mut self, mirror: &mut Mirror<A, B>, tract: &Tract, key: &[u8; 32]) -> Result<Option<(RawExtent, [u8; 32])>> {
        let Some((lba, hash)) = self.find_leaf(mirror, tract, key)? else {
            return Ok(None);
        };
        match read_doc(mirror, tract, lba, &hash)? {
            None => Ok(None),
            Some(TractDoc::Raw(x)) => {
                self.delta.removed.push((lba, hash));
                self.prune(mirror, tract, key, (hash, lba))?;
                Ok(Some((x, hash)))
            }
            Some(_) => Err(Error::Corrupt("the key names a value, not a tract extent".into())),
        }
    }

    /// Write `x`'s leaf at the plow and thread it into the index under `x.key`, which must hold nothing (a caller replacing a leaf takes the old one first, [`Self::raw_take`]).
    /// A refused append leaves nothing behind.
    pub fn raw_put<A: BlockDev, B: BlockDev>(&mut self, mirror: &mut Mirror<A, B>, tract: &mut Tract, live: &dyn Liveness, x: &RawExtent) -> Result<()> {
        if self.find_leaf(mirror, tract, &x.key)?.is_some() {
            return Err(Error::Corrupt("a tract extent's leaf written under a key already held".into()));
        }
        let leaf = encode_raw(x);
        let lba = tract.append(mirror, live, core::slice::from_ref(&leaf))?[0];
        let hash = sealed_hp(&leaf).unwrap();
        let root = self.root.clone();
        let new_root = self.insert_child(mirror, tract, live, root, 0, &x.key, Child::Committed { hash, lba })?;
        self.root = Some(new_root);
        self.delta.added.push((lba, hash));
        Ok(())
    }

    // ======================================================================== flush ==================================================================

    /// Write every dirty internal node to the tract, bottom-up, and return the new committed root (hash, lba). The all-zero hash means an empty index. Appends never relocate anything, so one pass suffices; a Fenced/TractFull error leaves already-flushed children Committed in the arena and a retry resumes where it stopped.
    pub fn flush<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        live: &dyn Liveness,
    ) -> Result<([u8; 32], u64)> {
        let root = self.root.clone();
        let committed = match root {
            None => return Ok(([0u8; 32], 0)),
            Some(Child::Committed { hash, lba }) => (hash, lba),
            Some(Child::Dirty(idx)) => {
                let (hash, lba) = self.flush_node(mirror, tract, live, idx)?;
                self.root = Some(Child::Committed { hash, lba });
                (hash, lba)
            }
        };
        self.arena.clear();
        Ok(committed)
    }

    fn flush_node<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        live: &dyn Liveness,
        idx: usize,
    ) -> Result<([u8; 32], u64)> {
        // Children first.
        for c in 0..32 {
            if let Some(Child::Dirty(sub)) = self.arena[idx].children[c].clone() {
                let (hash, lba) = self.flush_node(mirror, tract, live, sub)?;
                self.arena[idx].children[c] = Some(Child::Committed { hash, lba });
            }
        }
        let block = encode_node(&self.arena[idx]);
        let lba = tract.append(mirror, live, core::slice::from_ref(&block))?[0];
        // The next walk starts here: kept in the index cache once verified on the media.
        mirror.keep_cached(tract.base + lba);
        let hash = sealed_hp(&block).unwrap();
        self.delta.added.push((lba, hash));
        Ok((hash, lba))
    }

    /// Collect (lba, hash) of every live block reachable from the COMMITTED root: internal nodes, leaves, and furrows. The vault rebuilds its live set with this at open. Dirty state is not walked — call after from_root / flush.
    pub fn walk_live<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        out: &mut Vec<(u64, [u8; 32])>,
    ) -> Result<()> {
        let mut stale = Vec::new();
        self.walk_live_collect(mirror, tract, out, &mut stale)
    }

    /// Collect the KEY of every live leaf reachable from the COMMITTED root — the entry enumeration a full-fidelity vault migration needs (copy every (key, value) pair with zero domain knowledge). Committed state only, like walk_live.
    pub fn walk_keys<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        out: &mut Vec<[u8; 32]>,
    ) -> Result<()> {
        let root = self.root.clone();
        if let Some(Child::Committed { hash, lba }) = root {
            let mut visited = Visited::new(tract.len);
            self.walk_keys_child(mirror, tract, lba, &hash, [0u8; 32], 0, &mut visited, out)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_keys_child<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        lba: u64,
        hash: &[u8; 32],
        route: [u8; 32],
        depth: u8,
        visited: &mut Visited,
        out: &mut Vec<[u8; 32]>,
    ) -> Result<()> {
        let Some(doc) = read_doc(mirror, tract, lba, hash)? else {
            return Ok(()); // fast-deleted leaf behind a stale pointer — not live, walk_live's repair path owns reporting it
        };
        visited.arrive(lba, Some(&doc))?;
        match doc {
            TractDoc::Node(node) => {
                node_at_depth(&node, lba, depth)?;
                for (slot, c) in node.children.iter().enumerate() {
                    if let Some(Child::Committed { hash, lba }) = c {
                        let (h, l) = (*hash, *lba);
                        self.walk_keys_child(mirror, tract, l, &h, route_with_chunk(route, depth, slot as u8), depth + 1, visited, out)?;
                    }
                }
            }
            // The key of the slot that led here, once for each slot of the node that names the pack: the pack's other entries are values written over or deleted since.
            TractDoc::Pack { depth: pack_depth, entries } => out.push(pack_entry_at(&entries, pack_depth, lba, &route, depth)?.0),
            TractDoc::Lone { key, .. }
            | TractDoc::Extent { key, .. }
            | TractDoc::Direct { key, .. } => out.push(key),
            _ => {}
        }
        Ok(())
    }

    /// `walk_live` that also reports stale pointers — committed pointers whose target reads as all-zero (a fast-deleted leaf whose unlink never landed: pre-fix vaults, or a crash between the zero and the retiring commit). `route` descends back to the pointer for [`Self::prune`].
    pub fn walk_live_collect<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        out: &mut Vec<(u64, [u8; 32])>,
        stale: &mut Vec<StalePointer>,
    ) -> Result<()> {
        let root = self.root.clone();
        if let Some(Child::Committed { hash, lba }) = root {
            let mut visited = Visited::new(tract.len);
            self.walk_child(mirror, tract, lba, &hash, [0u8; 32], 0, &mut visited, out, stale)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_child<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        lba: u64,
        hash: &[u8; 32],
        route: [u8; 32],
        depth: u8,
        visited: &mut Visited,
        out: &mut Vec<(u64, [u8; 32])>,
        stale: &mut Vec<StalePointer>,
    ) -> Result<()> {
        let doc = read_doc(mirror, tract, lba, hash)?;
        let first = visited.arrive(lba, doc.as_ref())?;
        let Some(doc) = doc else {
            // Fast-deleted leaf behind a stale pointer: not live — and report it so resume can unlink it before the slot is ever reused.
            stale.push(StalePointer { route, hash: *hash, lba });
            return Ok(());
        };
        // A pack is one live block however many slots of its node name it.
        if first {
            out.push((lba, *hash));
        }
        match doc {
            TractDoc::Pack { depth: pack_depth, entries } => {
                pack_entry_at(&entries, pack_depth, lba, &route, depth)?;
            }
            TractDoc::Node(node) => {
                node_at_depth(&node, lba, depth)?;
                for (slot, c) in node.children.iter().enumerate() {
                    if let Some(Child::Committed { hash, lba }) = c {
                        let (h, l) = (*hash, *lba);
                        let child_route = route_with_chunk(route, depth, slot as u8);
                        self.walk_child(mirror, tract, l, &h, child_route, depth + 1, visited, out, stale)?;
                    }
                }
            }
            TractDoc::Direct { furrows, .. } => {
                let mut buf = ZERO_BLOCK;
                for f in furrows {
                    visited.reach(f)?;
                    tract.read(mirror, f, &mut buf)?;
                    if let Some(fh) = sealed_hp(&buf) {
                        out.push((f, fh));
                    }
                }
            }
            TractDoc::Extent { size, runs, .. } => {
                let mut buf = ZERO_BLOCK;
                for pos in expand_runs(&runs, size, tract.len)? {
                    visited.reach(pos)?;
                    tract.read(mirror, pos, &mut buf)?;
                    if let Some(fh) = sealed_hp(&buf) {
                        out.push((pos, fh));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// TREE-ONLY walk (2026-09-12): the index's nodes and leaves are read and verified as before (they are the tree); a leaf's furrows and extent runs are reported by POSITION only, unread. Open cost becomes the size of the index, not of the data.
    pub fn walk_tree_collect<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        out: &mut Vec<(u64, [u8; 32])>,
        referenced: &mut Vec<u64>,
        stale: &mut Vec<StalePointer>,
    ) -> Result<()> {
        let mut visited = Visited::new(tract.len);
        self.walk_tree_collect_with(mirror, tract, &mut visited, out, referenced, stale)
    }

    /// [`Self::walk_tree_collect`] into the caller's [`Visited`], which then holds the tract extents the walk met.
    pub fn walk_tree_collect_with<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        visited: &mut Visited,
        out: &mut Vec<(u64, [u8; 32])>,
        referenced: &mut Vec<u64>,
        stale: &mut Vec<StalePointer>,
    ) -> Result<()> {
        let mut todo = self.walk_start();
        while !todo.is_empty() {
            Self::walk_tree_step(mirror, tract, &mut todo, visited, out, referenced, stale)?;
        }
        Ok(())
    }

    /// The tree walk's work list at its start: the committed root, if any.
    pub fn walk_start(&self) -> Vec<WalkItem> {
        match &self.root {
            Some(Child::Committed { hash, lba }) => alloc::vec![(*lba, *hash, [0u8; 32], 0)],
            _ => Vec::new(),
        }
    }

    /// One step of the tree walk: up to [`WALK_STEP`] pointers off the work list read together (Tract::read_many, the reads in flight at once), each checked as read_doc checks, its children put on the list. The depth-first walk read one block, decoded it, then read the next — about 0.1 ms each, a second an open at eight thousand entries (2026-10-25); in steps, a lazy open walks between the caller's reads ([`crate::Vault::settle_step`]).
    /// `visited` is the walk's record of reached positions across its steps (one [`Visited`] for the whole walk, made at `Visited::new(tract.len)`): a position offered twice ends the walk as Corrupt.
    pub fn walk_tree_step<A: BlockDev, B: BlockDev>(
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        todo: &mut Vec<WalkItem>,
        visited: &mut Visited,
        out: &mut Vec<(u64, [u8; 32])>,
        referenced: &mut Vec<u64>,
        stale: &mut Vec<StalePointer>,
    ) -> Result<()> {
        Self::walk_tree_step_of(mirror, tract, todo, visited, out, referenced, stale, WALK_STEP)
    }

    /// [`Self::walk_tree_step`] of at most `most` pointers: a caller serving reads between the steps of a lazy open's walk takes short steps while reads keep arriving, so each waits a few blocks' reads and not a whole step's (photon, 2026-12-27: a launch's reads each waited a quarter of a thousand blocks).
    pub fn walk_tree_step_of<A: BlockDev, B: BlockDev>(
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        todo: &mut Vec<WalkItem>,
        visited: &mut Visited,
        out: &mut Vec<(u64, [u8; 32])>,
        referenced: &mut Vec<u64>,
        stale: &mut Vec<StalePointer>,
        most: usize,
    ) -> Result<()> {
        // WHY/PROOF: the list's last step holds fewer than `most` pointers — the subtraction would underflow usize.
        let part: Vec<WalkItem> = todo.split_off(todo.len().saturating_sub(most));
        let lbas: Vec<u64> = part.iter().map(|f| f.0).collect();
        let mut blocks: Vec<Block> = alloc::vec![ZERO_BLOCK; part.len()];
        // THE WALK READS WARM (2026-12-27): by the host's own cache of the file where the device keeps a way to it (`FileDev`'s buffered descriptor), so an open after the first one since the machine started reads the index from RAM.
        // Photon's desktop vault: 11.8 thousand index blocks cost 4.3 s an open under O_DIRECT, a third of a millisecond each with no gain from reads in flight together, and no write lands until the walk ends.
        // Every block is checked against the hash its parent names, as before; one that came warm and does not check is read again from the media before the walk decides anything on it (below).
        let warm = match tract.read_many_warm(mirror, &lbas, &mut blocks) {
            Ok(warm) => warm,
            Err(e) => {
                todo.extend(part);
                return Err(e);
            }
        };
        // The blocks read again from the media, by their place in the step.
        let mut fresh: Vec<(usize, Block)> = Vec::new();
        // A step that refuses leaves the walk exactly as it was before the step: the pointers back on the list, the step's finds and its marks taken back.
        // WHY: a refusal (a torn block, a block reached twice) is the open's refusal, and a caller may ask again (`Vault::settle` runs before every write). Until 2026-12-10 a refused step had already taken its pointers off the list, so the next call walked on without them and settled on a live set that lacked whatever lay under them: the vault then took writes, and the reap would have treated those values' blocks as dead.
        let marks = (todo.len(), out.len(), referenced.len(), stale.len(), visited.extents.len());
        // The position the item being processed has marked reached and not yet recorded in `out` or `stale`.
        let mut pending: Option<u64> = None;
        let mut step = || -> Result<()> {
            for (i, (&(lba, hash, route, depth), buf)) in part.iter().zip(&blocks).enumerate() {
                // Decoded before the position is marked: a pack is arrived at once for each slot of its node that names it, and only its first arrival marks it and counts it live.
                // A block that fails here has marked nothing, so the step's undoing below has nothing of it to take back.
                let doc = match doc_of(buf, lba, &hash, tract.len) {
                    Ok(Some(doc)) => Some(doc),
                    // A warm block that is zeros or fails its check says nothing about the media (the host's cache may hold a page from before the block was written): the media is read, and its answer is the walk's.
                    _ if warm => {
                        let mut again = ZERO_BLOCK;
                        tract.read(mirror, lba, &mut again)?;
                        let doc = doc_of(&again, lba, &hash, tract.len)?;
                        fresh.push((i, again));
                        doc
                    }
                    other => other?,
                };
                let first = visited.arrive(lba, doc.as_ref())?;
                if first {
                    pending = Some(lba);
                }
                let Some(doc) = doc else {
                    stale.push(StalePointer { route, hash, lba });
                    pending = None;
                    continue;
                };
                if first {
                    out.push((lba, hash));
                }
                pending = None;
                match doc {
                    TractDoc::Pack { depth: pack_depth, entries } => {
                        pack_entry_at(&entries, pack_depth, lba, &route, depth)?;
                    }
                    TractDoc::Node(node) => {
                        node_at_depth(&node, lba, depth)?;
                        for (slot, c) in node.children.iter().enumerate() {
                            if let Some(Child::Committed { hash, lba }) = c {
                                todo.push((*lba, *hash, route_with_chunk(route, depth, slot as u8), depth + 1));
                            }
                        }
                    }
                    TractDoc::Direct { furrows, .. } => {
                        for f in furrows {
                            visited.reach(f)?;
                            referenced.push(f);
                        }
                    }
                    TractDoc::Extent { size, runs, .. } => {
                        for pos in expand_runs(&runs, size, tract.len)? {
                            visited.reach(pos)?;
                            referenced.push(pos);
                        }
                    }
                    // A tract extent: its run reached (so nothing else in the tree may name a block of it) and reported for the vault to hold; its blocks are not live blocks and are never read here.
                    TractDoc::Raw(x) => visited.reach_extent(&x)?,
                    _ => {}
                }
            }
            Ok(())
        };
        if let Err(e) = step() {
            for x in visited.extents.split_off(marks.4) {
                for i in 0..x.extent.blocks {
                    visited.unreach(x.extent.first + i);
                }
            }
            for lba in out[marks.1..].iter().map(|o| o.0).chain(referenced[marks.2..].iter().copied()).chain(stale[marks.3..].iter().map(|s| s.lba)).chain(pending) {
                visited.unreach(lba);
            }
            todo.truncate(marks.0);
            out.truncate(marks.1);
            referenced.truncate(marks.2);
            stale.truncate(marks.3);
            todo.extend(part);
            return Err(e);
        }
        // What the step read is what the gets after the open walk thru: into the index cache while it has room (Mirror::keep_read), so the walk's reads are not made a second time.
        for (i, (item, buf)) in part.iter().zip(&blocks).enumerate() {
            let buf = fresh.iter().find(|(f, _)| *f == i).map_or(buf, |(_, b)| b);
            mirror.keep_read(tract.base + item.0, buf);
        }
        Ok(())
    }

    /// REPAIR walk — `walk_live_collect` that survives dangling pointers instead of erroring. A pointer whose target fails the seal, fails decode, or names furrows that no longer verify is recorded in `dangling` (and contributes nothing to `out`); everything sound is collected exactly as `walk_live` would. Used by `Vault::open_repairing`.
    /// The repair walk's live blocks go into `live` as the walk finds them, [`REPAIR_DRAIN`] at a time: collected whole, a vault of about two million live blocks asked for one block of tens of MiB (40 bytes each), as the lazy open's walk did on ferros's Pro (2026-11-23, Photon's review of 7c614b7).
    pub fn walk_live_repair<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        live: &mut crate::vault::LiveSet,
        stale: &mut Vec<StalePointer>,
        dangling: &mut Vec<DanglingPointer>,
    ) -> Result<Vec<RawExtent>> {
        let root = self.root.clone();
        let mut out = Vec::with_capacity(REPAIR_DRAIN);
        let mut visited = Visited::new(tract.len);
        if let Some(Child::Committed { hash, lba }) = root {
            self.walk_child_repair(mirror, tract, lba, &hash, [0u8; 32], 0, &mut visited, &mut out, live, stale, dangling)?;
        }
        for (lba, hp) in out.drain(..) {
            live.insert(lba, hp);
        }
        // The sound tract extents the walk met.
        Ok(visited.extents)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_child_repair<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        lba: u64,
        hash: &[u8; 32],
        route: [u8; 32],
        depth: u8,
        visited: &mut Visited,
        out: &mut Vec<(u64, [u8; 32])>,
        live: &mut crate::vault::LiveSet,
        stale: &mut Vec<StalePointer>,
        dangling: &mut Vec<DanglingPointer>,
    ) -> Result<()> {
        if out.len() >= REPAIR_DRAIN {
            for (lba, hp) in out.drain(..) {
                live.insert(lba, hp);
            }
        }
        let doc = match read_doc(mirror, tract, lba, hash) {
            Ok(None) => {
                stale.push(StalePointer { route, hash: *hash, lba });
                return Ok(());
            }
            Ok(Some(d)) => d,
            Err(Error::Seal) => {
                dangling.push(DanglingPointer {
                    route,
                    hash: *hash,
                    lba,
                    key: None,
                    reason: "target reused: sealed block does not match the pointer hash".into(),
                });
                return Ok(());
            }
            Err(Error::Corrupt(reason)) => {
                dangling.push(DanglingPointer { route, hash: *hash, lba, key: None, reason });
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        // A block reached twice, or a node at the wrong depth, is a pointer into a stranger's subtree (the reused-slot shape the repair exists for): the repair prunes that pointer and keeps the first arrival, as the inspector does.
        let first = match visited.arrive(lba, Some(&doc)) {
            Ok(first) => first,
            Err(Error::Corrupt(reason)) => {
                dangling.push(DanglingPointer { route, hash: *hash, lba, key: None, reason });
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        match doc {
            // A pack is live once, at the first slot that names it soundly; a slot it holds no key for, or a path it does not lie on, is that slot's pointer dangling.
            TractDoc::Pack { depth: pack_depth, entries } => match pack_entry_at(&entries, pack_depth, lba, &route, depth) {
                Ok(_) => {
                    if first {
                        out.push((lba, *hash));
                    }
                }
                Err(Error::Corrupt(reason)) => {
                    // The first arrival's mark taken back: a later slot that names the pack soundly is then its first.
                    if first {
                        visited.unreach(lba);
                    }
                    dangling.push(DanglingPointer { route, hash: *hash, lba, key: None, reason });
                }
                Err(e) => return Err(e),
            },
            TractDoc::Node(node) => {
                if let Err(Error::Corrupt(reason)) = node_at_depth(&node, lba, depth) {
                    dangling.push(DanglingPointer { route, hash: *hash, lba, key: None, reason });
                    return Ok(());
                }
                out.push((lba, *hash));
                for (slot, c) in node.children.iter().enumerate() {
                    if let Some(Child::Committed { hash, lba }) = c {
                        let (h, l) = (*hash, *lba);
                        let child_route = route_with_chunk(route, depth, slot as u8);
                        self.walk_child_repair(mirror, tract, l, &h, child_route, depth + 1, visited, out, live, stale, dangling)?;
                    }
                }
            }
            TractDoc::Lone { .. } => out.push((lba, *hash)),
            // A tract extent whose run meets a block the tree already holds is dangling, as a value whose furrow another leaf claims is.
            TractDoc::Raw(x) => match visited.reach_extent(&x) {
                Ok(()) => out.push((lba, *hash)),
                Err(Error::Corrupt(reason)) => dangling.push(DanglingPointer { route, hash: *hash, lba, key: Some(x.key), reason }),
                Err(e) => return Err(e),
            },
            TractDoc::Direct { key, furrows, .. } => {
                self.repair_check_furrows(mirror, tract, lba, hash, route, &key, &furrows, visited, out, dangling)?;
            }
            TractDoc::Extent { key, size, runs } => match expand_runs(&runs, size, tract.len) {
                Ok(positions) => {
                    self.repair_check_furrows(mirror, tract, lba, hash, route, &key, &positions, visited, out, dangling)?;
                }
                Err(Error::Corrupt(reason)) => {
                    dangling.push(DanglingPointer { route, hash: *hash, lba, key: Some(key), reason });
                }
                Err(e) => return Err(e),
            },
            TractDoc::Furrow { .. } => {
                dangling.push(DanglingPointer {
                    route,
                    hash: *hash,
                    lba,
                    key: None,
                    reason: "furrow block in index position".into(),
                });
            }
        }
        Ok(())
    }

    /// Verify a sharded value's furrows (seal + owner + index). All sound → leaf and furrows join `out`; any loss → the whole leaf is dangling (a partial value cannot be served).
    #[allow(clippy::too_many_arguments)]
    fn repair_check_furrows<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        leaf_lba: u64,
        leaf_hash: &[u8; 32],
        route: [u8; 32],
        key: &[u8; 32],
        positions: &[u64],
        visited: &mut Visited,
        out: &mut Vec<(u64, [u8; 32])>,
        dangling: &mut Vec<DanglingPointer>,
    ) -> Result<()> {
        let mut furrow_live = Vec::with_capacity(positions.len());
        for (i, pos) in positions.iter().enumerate() {
            // A furrow another leaf (or the index) already claims is not this value's: the leaf is dangling, like one whose furrow is lost.
            if let Err(Error::Corrupt(reason)) = visited.reach(*pos) {
                dangling.push(DanglingPointer { route, hash: *leaf_hash, lba: leaf_lba, key: Some(*key), reason });
                return Ok(());
            }
            let mut buf = ZERO_BLOCK;
            tract.read(mirror, *pos, &mut buf)?;
            let ok = sealed_hp(&buf)
                .filter(|_| {
                    matches!(decode_doc(&buf), Ok(TractDoc::Furrow { key: k, index, .. }) if &k == key && index as usize == i)
                })
                .map(|h| (*pos, h));
            match ok {
                Some(entry) => furrow_live.push(entry),
                None => {
                    dangling.push(DanglingPointer {
                        route,
                        hash: *leaf_hash,
                        lba: leaf_lba,
                        key: Some(*key),
                        reason: format!("furrow {i} @{pos} lost (unsealed/foreign/mismatched owner)"),
                    });
                    return Ok(());
                }
            }
        }
        out.push((leaf_lba, *leaf_hash));
        out.extend(furrow_live);
        Ok(())
    }

    // ======================================================================== the reap ==============================================================

    /// Clean one window at the reap: classify [reap, reap + window), re-append every survivor at the plow (clean space — source and target can never overlap), repair the index thru the COW path, and advance the reap. The caller commits the retiring generation; a crash or error before that commit leaves the committed head pointing at the intact originals and the window simply replays.
    pub fn reap_window<A: BlockDev, B: BlockDev, L: Liveness>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        oracle: &L,
        window: u64,
    ) -> Result<()> {
        let start = tract.reap;
        let w = window.min(tract.plow - start);
        if w == 0 {
            return Ok(());
        }

        // 1. Classify the window. Garbage (zeroed, torn, orphaned, superseded) is simply    not collected; survivors are grouped by what their self-address says they are.
        let mut lones: Vec<(u64, [u8; 32])> = Vec::new();
        let mut leaves: Vec<(u64, [u8; 32])> = Vec::new();
        let mut nodes: Vec<(u64, [u8; 32])> = Vec::new();
        let mut furrow_owners: HashMap<[u8; 32], Vec<(u64, u64)>> = HashMap::new();
        // Blocks this epoch already retired (an overwrite or delete earlier in the same uncommitted batch): the committed live set still answers live for them until the commit lands, but they are garbage now.
        // Step 3 re-checks the delta per block; furrows had no such check, so an old value's furrow found its key's NEW extent and was spliced into it at its index — the new value's own furrow left live but unrouted.
        let retired: hashbrown::HashSet<(u64, [u8; 32])> = self.delta.removed.iter().copied().collect();
        // The window read REAP_CHUNK blocks a read, cut where the ring wraps (2026-11-22, ferros's Pro: a block a read was about 2000 device calls a window, and a 25 MB value kept in the reap regime, a window a commit, took 17 s).
        // The standalone survivors (lone values, leaves, nodes) are kept as read, REAP_CHUNK of them at most, for step 3; the window's positions are not written until the retiring commit, so what was read is what step 3 would read again.
        let mut held: Vec<(u64, Block)> = Vec::new();
        let mut run: Vec<Block> = Vec::new();
        let mut m = start;
        while m < start + w {
            let pos0 = m % tract.len;
            // Held runs are passed over unread: a spine residence, or a tract extent, whose blocks are raw (never classified by what they hold: a writer's bytes could be made to look like anything) and can be many times the window.
            // WHY the min: the held run may end past the window, and the window's end is where this pass stops.
            if let Some(&(s, hn)) = tract.held.iter().find(|&&(s, hn)| pos0 >= s && pos0 - s < hn) {
                m += (s + hn - pos0).min(start + w - m);
                continue;
            }
            // WHY the mins: a read is the window's rest, at most REAP_CHUNK blocks (the buffer's size), never past the tract's end, where the window goes on from position 0 (Tract::read_run takes no wrap), and never into the next held run, which the pass above steps over.
            let to_held = tract.held.iter().filter(|&&(s, _)| s > pos0).map(|&(s, _)| s - pos0).min().unwrap_or(u64::MAX);
            let n = ((start + w - m).min(to_held) as usize).min(REAP_CHUNK).min((tract.len - pos0) as usize);
            run.clear();
            run.resize(n, ZERO_BLOCK);
            tract.read_run(mirror, pos0, &mut run)?;
            for (i, buf) in run.iter().enumerate() {
                let pos = pos0 + i as u64;
                let Some(hp) = sealed_hp(buf) else { continue };
                if !oracle.is_live(pos, &hp) || retired.contains(&(pos, hp)) {
                    continue;
                }
                let standalone = match decode_doc(buf)? {
                    // Lone values and packs of them: step 3 writes those that are neighbours under one node into shared blocks.
                    TractDoc::Lone { .. } | TractDoc::Pack { .. } => {
                        lones.push((pos, hp));
                        true
                    }
                    // A tract extent's leaf moves as any leaf does; the run it names is held and stays where it is.
                    TractDoc::Direct { .. } | TractDoc::Extent { .. } | TractDoc::Raw(_) => {
                        leaves.push((pos, hp));
                        true
                    }
                    TractDoc::Node(_) => {
                        nodes.push((pos, hp));
                        true
                    }
                    TractDoc::Furrow { key, index, .. } => {
                        furrow_owners.entry(key).or_default().push((pos, index));
                        false
                    }
                };
                if standalone && held.len() < REAP_CHUNK {
                    held.push((pos, *buf));
                }
            }
            m += n as u64;
        }
        drop(run);
        // By position for step 3's lookup: a window that wraps read its end first.
        held.sort_by_key(|e| e.0);

        // 2. Value-data moves, grouped per owner so each leaf is rebuilt once. Per move:
        //    physical copy first, index repair second, liveness delta last — an error    between steps leaves only verified copies that a later window reaps as orphans.
        for (key, mut group) in furrow_owners {
            let Some((leaf_lba, leaf_hash)) = self.find_leaf(mirror, tract, &key)? else {
                continue; // owner deleted — orphan furrows, garbage
            };
            match read_doc(mirror, tract, leaf_lba, &leaf_hash)? {
                Some(TractDoc::Extent { key: k, size, runs }) if k == key => {
                    group.sort_by_key(|&(_, idx)| idx);
                    // TODO(scale): expand_runs materializes one u64 per furrow (~24MB transiently for a 12GB value) — fine on hosts, wants a run-walking iterator for the no_std kernel profile.
                    let mut positions = expand_runs(&runs, size, tract.len)?;
                    // The group's furrows copied REAP_CHUNK at a time, each chunk appended (consecutive at the plow, as one append of them all would place them) and written out before the next is read: a window holds a lap's sixty-fourth, and one owner's furrows can fill it, so the whole group read into one vector and staged again by the append cost twice the window in memory (ferros's vault process, 2026-11-12: 32 MiB at a 1 GiB tract, past its 56 MiB heap at 2 GiB).
                    // Each chunk's position patch and liveness delta follow its copy; a refused later chunk leaves the earlier ones' verified copies unreferenced (the leaf below is not replaced), orphans a later window reaps.
                    let mut payload: Vec<Block> = Vec::with_capacity(group.len().min(REAP_CHUNK));
                    for chunk in group.chunks(REAP_CHUNK) {
                        payload.clear();
                        payload.resize(chunk.len(), ZERO_BLOCK);
                        // Consecutive positions one read: a value written in one stretch lies in index order, so a chunk is one run or a few.
                        let mut i = 0;
                        while i < chunk.len() {
                            let mut j = i + 1;
                            while j < chunk.len() && chunk[j].0 == chunk[j - 1].0 + 1 {
                                j += 1;
                            }
                            tract.read_run(mirror, chunk[i].0, &mut payload[i..j])?;
                            i = j;
                        }
                        let placed = tract.append(mirror, oracle, &payload)?;
                        for (&(_, idx), &newpos) in chunk.iter().zip(&placed) {
                            let i = idx as usize;
                            if i >= positions.len() {
                                return Err(Error::Corrupt("furrow index beyond its extent".into()));
                            }
                            positions[i] = newpos;
                        }
                        for (b, &lba) in payload.iter().zip(&placed) {
                            self.delta.added.push((lba, sealed_hp(b).unwrap()));
                        }
                        for (&(pos, _), b) in chunk.iter().zip(&payload) {
                            self.delta.removed.push((pos, sealed_hp(b).unwrap()));
                        }
                        mirror.drain()?;
                    }
                    // Patch the moved positions into the run list, coalescing.
                    let new_runs = compress_runs(&positions);
                    let new_leaf = encode_extent(&key, size, &new_runs)?;
                    let nl = tract.append(mirror, oracle, core::slice::from_ref(&new_leaf))?[0];
                    let nh = sealed_hp(&new_leaf).unwrap();
                    self.replace_leaf(mirror, tract, &key, (leaf_hash, leaf_lba), (nh, nl))?;
                    self.delta.added.push((nl, nh));
                    self.delta.removed.push((leaf_lba, leaf_hash));
                }
                Some(TractDoc::Direct { key: k, size, furrows }) if k == key => {
                    // Legacy per-lba value (bounded by the old ~1MB cap): rewrite whole, upgrading it to extent form. put() retires every old block.
                    let value = read_furrows(mirror, tract, &key, size, &furrows)?;
                    self.put(mirror, tract, oracle, &key, &value)?;
                }
                _ => continue,
            }
        }

        // 3. Standalone block moves: leaves first, then nodes (leaf repoints COW ancestor    nodes, superseding some — those are skipped, not moved). A block our own work    already retired (delta.removed) is garbage now.
        // Written out every REAP_CHUNK moves, as the furrows above: a window of lone values or leaves stages one block each.
        // The small values first, packed where they are neighbours ([`Self::reap_small`]).
        self.reap_small(mirror, tract, oracle, &lones, &held)?;
        let mut staged = 0usize;
        for (pos, hp) in leaves.into_iter().chain(nodes) {
            if self.delta.removed.iter().any(|&(l, h)| l == pos && h == hp) {
                continue;
            }
            let mut b = ZERO_BLOCK;
            match held.binary_search_by_key(&pos, |e| e.0) {
                Ok(k) => b = held[k].1,
                Err(_) => tract.read(mirror, pos, &mut b)?,
            }
            if sealed_hp(&b) != Some(hp) {
                continue; // changed underneath us — retired by an earlier step
            }
            let to = tract.append(mirror, oracle, core::slice::from_ref(&b))?[0];
            self.repair_relocs(mirror, tract, &[Reloc { hp, from: pos, to }])?;
            self.delta.added.push((to, hp));
            self.delta.removed.push((pos, hp));
            staged += 1;
            if staged == REAP_CHUNK {
                mirror.drain()?;
                staged = 0;
            }
        }

        // A held run lying right at the window's end is passed with it, unread and at no cost: it holds nothing live, and left to the windows it would be a commit for every window's worth of it (an extent can be most of the tract).
        // It ends: each pass moves the end past one held run, and the end stops at the plow.
        let mut end = start + w;
        while end < tract.plow {
            let pos = end % tract.len;
            let Some(&(s, hn)) = tract.held.iter().find(|&&(s, hn)| pos >= s && pos - s < hn) else {
                break;
            };
            // WHY the min: the reap never passes the plow, and a held run the plow has yet to step over ends past it.
            end += (s + hn - pos).min(tract.plow - end);
        }
        tract.reap = end;
        Ok(())
    }

    /// The depth at which the pointer `ptr` (hash, position) sits on `key`'s path: one more than its node's, 0 when it is the root. None when the path does not hold it.
    fn leaf_depth<A: BlockDev, B: BlockDev>(&mut self, mirror: &mut Mirror<A, B>, tract: &Tract, key: &[u8; 32], ptr: ([u8; 32], u64)) -> Result<Option<u8>> {
        let mut current = match &self.root {
            None => return Ok(None),
            Some(c) => c.clone(),
        };
        let mut depth = 0u8;
        loop {
            let next = match current {
                Child::Dirty(idx) => self.arena[idx].children[chunk(key, depth) as usize].clone(),
                Child::Committed { hash, lba } => {
                    if (hash, lba) == ptr {
                        return Ok(Some(depth));
                    }
                    match read_doc(mirror, tract, lba, &hash)? {
                        Some(TractDoc::Node(node)) => {
                            node_at_depth(&node, lba, depth)?;
                            node.children[chunk(key, depth) as usize].clone()
                        }
                        _ => return Ok(None),
                    }
                }
            };
            match next {
                None => return Ok(None),
                Some(c) => {
                    current = c;
                    depth += 1;
                }
            }
        }
    }

    /// The reap's move of a window's small values (lone values and packs of them, `small`, by position and seal): each still named by the index is written again at the plow, and those that are leaves of one node go into shared blocks in key order, as many whole entries as fit a block ([`SCHEMA_PACK`]; owner, 2026-12-13, of a ledger whose every line is a commit: "incorporate a compaction upon rotation so when the plow comes thru those get combined").
    /// A value with no neighbour that fits beside it moves as the lone block it was; a pack's entries no slot names any more are left behind with it.
    /// Each shared block is one step: written, then every key's slot swapped to it, then the liveness recorded, so an error leaves the blocks before it wholly moved and the rest where they were; a source pack is recorded as gone only when its last named entry has moved.
    /// [`REAP_CHUNK`] source blocks are taken at a time, the bound on what this holds in memory, so neighbours that lie further apart in the window than that are not packed together.
    fn reap_small<A: BlockDev, B: BlockDev, L: Liveness>(&mut self, mirror: &mut Mirror<A, B>, tract: &mut Tract, oracle: &L, small: &[(u64, [u8; 32])], held: &[(u64, Block)]) -> Result<()> {
        struct Unit {
            depth: u8,
            key: [u8; 32],
            value: Vec<u8>,
            /// The block the index names for this key now, and its place in the part's list of sources.
            from: (u64, [u8; 32]),
            source: usize,
        }
        for part in small.chunks(REAP_CHUNK) {
            let mut units: Vec<Unit> = Vec::new();
            // Each source: the block as read when it is a lone value (moved as it is when it gets no neighbour), and the entries of it still to move.
            let mut sources: Vec<(Option<Block>, usize)> = Vec::new();
            for &(pos, hp) in part {
                if self.delta.removed.iter().any(|&(l, h)| l == pos && h == hp) {
                    continue;
                }
                let mut b = ZERO_BLOCK;
                match held.binary_search_by_key(&pos, |e| e.0) {
                    Ok(k) => b = held[k].1,
                    Err(_) => tract.read(mirror, pos, &mut b)?,
                }
                if sealed_hp(&b) != Some(hp) {
                    continue; // changed underneath us — retired by an earlier step
                }
                let source = sources.len();
                match decode_doc(&b)? {
                    TractDoc::Lone { key, value } => {
                        // A lone value the index does not name on its key's path moves as before, and the move's own repair refuses it loudly.
                        let depth = self.leaf_depth(mirror, tract, &key, (hp, pos))?.unwrap_or(0);
                        units.push(Unit { depth, key, value, from: (pos, hp), source });
                        sources.push((Some(b), 1));
                    }
                    TractDoc::Pack { depth, entries } => {
                        let mut named = 0;
                        for (key, value) in entries {
                            if self.leaf_depth(mirror, tract, &key, (hp, pos))? == Some(depth) {
                                units.push(Unit { depth, key, value, from: (pos, hp), source });
                                named += 1;
                            }
                        }
                        // LOUD ON MISS, as `repair_relocs`: a live pack no slot names is an index that lost its pointers, and retiring the window would lose the values.
                        if named == 0 {
                            return Err(Error::Corrupt(format!("no slot names the live pack at {pos} — refusing to orphan its values")));
                        }
                        sources.push((None, named));
                    }
                    _ => continue,
                }
            }
            // Neighbours together: the same depth, then key order, which puts the keys of one node side by side (they share every chunk above it).
            // Only where something may pack: with packing off and no pack met, each value moves alone in the order the window holds it, as it did before the packs (the blocks a reap writes are then the same blocks in the same places).
            if self.packing || sources.iter().any(|s| s.0.is_none()) {
                units.sort_by(|a, b| (a.depth, a.key).cmp(&(b.depth, b.key)));
            }
            let mut i = 0;
            while i < units.len() {
                // One shared block's worth from `i`: the keys under the same node as the first, while they fit.
                let depth = units[i].depth;
                let mut j = i + 1;
                // With packing off only entries that already lay in packs are put together again.
                let may = |u: &Unit| self.packing || sources[u.source].0.is_none();
                if depth > 0 && may(&units[i]) {
                    let room = pack_room(depth);
                    let mut used = pack_entry_len(&units[i].key, &units[i].value);
                    while j < units.len() && may(&units[j]) && units[j].depth == depth && (0..depth - 1).all(|d| chunk(&units[j].key, d) == chunk(&units[i].key, d)) {
                        let n = pack_entry_len(&units[j].key, &units[j].value);
                        if used + n > room {
                            break;
                        }
                        used += n;
                        j += 1;
                    }
                }
                if j - i == 1 {
                    let u = &units[i];
                    match &sources[u.source].0 {
                        // A lone value with no neighbour: the block as it was, at a new place.
                        Some(b) => {
                            let to = tract.append(mirror, oracle, core::slice::from_ref(b))?[0];
                            self.repair_relocs(mirror, tract, &[Reloc { hp: u.from.1, from: u.from.0, to }])?;
                            self.delta.added.push((to, u.from.1));
                            self.delta.removed.push(u.from);
                        }
                        // A pack's entry with no neighbour left: a lone value again.
                        None => {
                            let lone = encode_lone(&u.key, &u.value);
                            let to = tract.append(mirror, oracle, core::slice::from_ref(&lone))?[0];
                            let h = sealed_hp(&lone).unwrap();
                            self.replace_leaf(mirror, tract, &u.key, (u.from.1, u.from.0), (h, to))?;
                            self.delta.added.push((to, h));
                        }
                    }
                } else {
                    let entries: Vec<([u8; 32], Vec<u8>)> = units[i..j].iter().map(|u| (u.key, u.value.clone())).collect();
                    let pack = encode_pack(depth, &entries);
                    let to = tract.append(mirror, oracle, core::slice::from_ref(&pack))?[0];
                    let h = sealed_hp(&pack).unwrap();
                    for u in &units[i..j] {
                        self.replace_leaf(mirror, tract, &u.key, (u.from.1, u.from.0), (h, to))?;
                    }
                    self.delta.added.push((to, h));
                    for u in &units[i..j] {
                        if sources[u.source].0.is_some() {
                            self.delta.removed.push(u.from);
                        }
                    }
                }
                // A source pack whose last named entry has now moved is no longer live.
                for u in &units[i..j] {
                    let s = &mut sources[u.source];
                    s.1 -= 1;
                    if s.0.is_none() && s.1 == 0 {
                        self.delta.removed.push(u.from);
                    }
                }
                i = j;
            }
            mirror.drain()?;
        }
        Ok(())
    }

    // ======================================================================== index repair ===========================================================

    /// Apply block moves to the index: each moved block self-addresses (leaf → key, node → depth + route), so the repair is a directed descent, no reverse maps. Furrow moves never arrive here — the reap rebuilds their owner's extent list instead.
    pub fn repair_relocs<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        relocs: &[Reloc],
    ) -> Result<()> {
        for r in relocs {
            let mut buf = ZERO_BLOCK;
            tract.read(mirror, r.to, &mut buf)?;
            let Some(hash) = sealed_hp(&buf) else {
                return Err(Error::Corrupt("relocated block unreadable at destination".into()));
            };
            debug_assert_eq!(hash, r.hp);
            // LOUD ON MISS (field 2026-08-24): a repoint that swaps nothing means the index no longer references the original — moving it anyway and letting the reap retire the source is how 214 live blocks became danglings, silently. Refuse instead; the caller's window fails whole and the originals stay live.
            let before = self.repoint_hits;
            match decode_doc(&buf)? {
                TractDoc::Lone { key, .. }
                | TractDoc::Direct { key, .. }
                | TractDoc::Extent { key, .. }
                | TractDoc::Raw(RawExtent { key, .. }) => {
                    let root = self.root.clone();
                    let new_root =
                        self.repoint(mirror, tract, root, 0, &key, u8::MAX, (r.hp, r.from), (r.hp, r.to))?;
                    self.root = new_root;
                }
                TractDoc::Furrow { .. } => {
                    return Err(Error::Corrupt("furrow move must be handled by the reap".into()));
                }
                // A pack moved as it is: every slot of its node that names it is swapped, each found on its own key's path.
                TractDoc::Pack { entries, .. } => {
                    for (key, _) in &entries {
                        let root = self.root.clone();
                        let new_root = self.repoint(mirror, tract, root, 0, key, u8::MAX, (r.hp, r.from), (r.hp, r.to))?;
                        self.root = new_root;
                    }
                }
                TractDoc::Node(node) => {
                    let root = self.root.clone();
                    let new_root = self.repoint(
                        mirror,
                        tract,
                        root,
                        0,
                        &node.route,
                        node.depth,
                        (r.hp, r.from),
                        (r.hp, r.to),
                    )?;
                    self.root = new_root;
                }
            }
            if self.repoint_hits == before {
                return Err(Error::Corrupt(format!(
                    "relocation repointed nothing for block at {} — refusing to orphan a live block",
                    r.from
                )));
            }
        }
        Ok(())
    }

    /// Swap a leaf pointer for a REBUILT leaf (new hash AND new lba) — the reap's extent-list update.
    fn replace_leaf<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        key: &[u8; 32],
        old: ([u8; 32], u64),
        new: ([u8; 32], u64),
    ) -> Result<()> {
        let before = self.repoint_hits;
        let root = self.root.clone();
        let new_root = self.repoint(mirror, tract, root, 0, key, u8::MAX, old, new)?;
        self.root = new_root;
        // Same loud-on-miss law as repair_relocs — a rebuilt leaf nobody points at is the old extent silently surviving with its furrows doomed.
        if self.repoint_hits == before {
            return Err(Error::Corrupt(
                "leaf replacement repointed nothing — refusing to orphan the rebuilt extent".into(),
            ));
        }
        Ok(())
    }

    /// Descend along `key` to the child whose (hash, lba) matches `old`, COWing the path, and swap in `new`; stop at `target_depth` for internal nodes (u8::MAX = leaf hunt).
    #[allow(clippy::too_many_arguments)]
    fn repoint<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &Tract,
        slot: Option<Child>,
        depth: u8,
        key: &[u8; 32],
        target_depth: u8,
        old: ([u8; 32], u64),
        new: ([u8; 32], u64),
    ) -> Result<Option<Child>> {
        match slot {
            None => Ok(None),
            Some(Child::Committed { hash, lba }) if hash == old.0 && lba == old.1 => {
                self.repoint_hits += 1;
                Ok(Some(Child::Committed { hash: new.0, lba: new.1 }))
            }
            Some(Child::Committed { hash, lba }) => {
                if target_depth != u8::MAX && depth > target_depth + 1 {
                    return Ok(Some(Child::Committed { hash, lba })); // overshoot: not on this path — real depths are ≤ 51 so the +1 cannot overflow, and the MAX sentinel never overshoots
                }
                let Some(doc) = read_doc(mirror, tract, lba, &hash)? else {
                    return Ok(Some(Child::Committed { hash, lba }));
                };
                match doc {
                    TractDoc::Node(node) => {
                        node_at_depth(&node, lba, depth)?;
                        let idx = self.arena.len();
                        self.arena.push(node);
                        self.delta.removed.push((lba, hash));
                        let c = chunk(key, depth) as usize;
                        let sub = self.arena[idx].children[c].clone();
                        let new_sub =
                            self.repoint(mirror, tract, sub, depth + 1, key, target_depth, old, new)?;
                        self.arena[idx].children[c] = new_sub;
                        Ok(Some(Child::Dirty(idx)))
                    }
                    _ => Ok(Some(Child::Committed { hash, lba })), // leaf that isn't the target
                }
            }
            Some(Child::Dirty(idx)) => {
                let c = chunk(key, depth) as usize;
                let sub = self.arena[idx].children[c].clone();
                let new_sub = self.repoint(mirror, tract, sub, depth + 1, key, target_depth, old, new)?;
                self.arena[idx].children[c] = new_sub;
                Ok(Some(Child::Dirty(idx)))
            }
        }
    }

    /// TEST/MIGRATION AID — write a value in the LEGACY per-lba direct format, exactly as pre-extent engines did. Exists so migration tests can build old-format state.
    #[doc(hidden)]
    pub fn put_legacy_direct_for_tests<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        tract: &mut Tract,
        live: &dyn Liveness,
        key: &[u8; 32],
        value: &[u8],
    ) -> Result<()> {
        let per = furrow_capacity();
        let payload: Vec<Block> = value
            .chunks(per)
            .enumerate()
            .map(|(i, c)| encode_furrow(key, i as u64, c))
            .collect();
        let placed = tract.append(mirror, live, &payload)?;
        for (lba, b) in placed.iter().zip(&payload) {
            self.delta.added.push((*lba, sealed_hp(b).unwrap()));
        }
        let leaf = encode_direct(key, value.len() as u64, &placed);
        let lba = tract.append(mirror, live, core::slice::from_ref(&leaf))?[0];
        let hash = sealed_hp(&leaf).unwrap();
        self.delta.added.push((lba, hash));
        let root = self.root.clone();
        let new_root = self.insert_child(mirror, tract, live, root, 0, key, Child::Committed { hash, lba })?;
        self.root = Some(new_root);
        Ok(())
    }
}

// ============================================================================ codecs =================================================================

fn put_field(buf: &mut Block, cursor: &mut usize, name: &str, value: VsfType) {
    let n = VsfType::d(vsf::Ascii::name(name)).flatten();
    buf[*cursor..*cursor + n.len()].copy_from_slice(&n);
    *cursor += n.len();
    let v = value.flatten();
    buf[*cursor..*cursor + v.len()].copy_from_slice(&v);
    *cursor += v.len();
}

/// The block sealed: its body's BLAKE3 written as its `hp`, and returned.
fn seal_block(buf: &mut Block, body_start: usize) -> [u8; 32] {
    let hash = blake3::hash(&buf[body_start..]);
    let hp = VsfType::hp(hash.as_bytes().to_vec()).flatten();
    buf[4..4 + hp.len()].copy_from_slice(&hp);
    *hash.as_bytes()
}

fn begin_block(schema: &str) -> (Block, usize) {
    let mut buf = ZERO_BLOCK;
    buf[..4].copy_from_slice(&MAGIC);
    let hp0 = VsfType::hp(vec![0u8; 32]).flatten();
    let hp_len = hp0.len();
    debug_assert_eq!(4 + hp_len + 1, body_start());
    buf[4..4 + hp_len].copy_from_slice(&hp0);
    buf[4 + hp_len] = b'>';
    let mut cursor = body_start();
    let s = VsfType::d(vsf::Ascii::name(schema)).flatten();
    buf[cursor..cursor + s.len()].copy_from_slice(&s);
    cursor += s.len();
    (buf, cursor)
}

/// Computed from the actual hp flatten length — never assumed.
fn body_start() -> usize {
    4 + VsfType::hp(vec![0u8; 32]).flatten().len() + 1
}

/// Max lone value: block minus envelope (schema, key field, value field header) with margin for EWE length growth.
pub fn lone_capacity() -> usize {
    BLOCK - body_start() - (1 << 7)
}

/// Run slots one extent leaf can hold: each run is two EWE fields (start, count), conservatively ≤ 32 bytes, against a 96-byte envelope margin. Fresh values use 1-2 runs regardless of size; only reap-window boundary crossings add fragments, and consecutive windows re-coalesce them — the bound is never approached in practice.
pub fn max_runs() -> usize {
    (BLOCK - body_start() - 96) / 32
}

/// Max furrow payload per block.
pub fn furrow_capacity() -> usize {
    BLOCK - body_start() - (1 << 7)
}

fn encode_lone(key: &[u8; 32], value: &[u8]) -> Block {
    let (mut buf, mut cursor) = begin_block(SCHEMA_LONE);
    put_field(&mut buf, &mut cursor, "key", VsfType::hp(key.to_vec()));
    put_field(&mut buf, &mut cursor, "v", VsfType::v(b'r', value.to_vec()));
    seal_block(&mut buf, body_start());
    buf
}

/// The bytes one entry takes in a pack: its two fields as [`encode_pack`] writes them.
fn pack_entry_len(key: &[u8; 32], value: &[u8]) -> usize {
    let name = |n: &str| VsfType::d(vsf::Ascii::name(n)).flatten().len();
    name("key") + VsfType::hp(key.to_vec()).flatten().len() + name("v") + VsfType::v(b'r', value.to_vec()).flatten().len()
}

/// The bytes a pack at `depth` holds for its entries: the block less its envelope and its depth field.
fn pack_room(depth: u8) -> usize {
    let (_, cursor) = begin_block(SCHEMA_PACK);
    BLOCK - cursor - VsfType::d(vsf::Ascii::name("depth")).flatten().len() - VsfType::u(depth as usize, false).flatten().len()
}

/// A pack of `entries`, which the caller has measured against [`pack_room`]; the block is blank after the last.
fn encode_pack(depth: u8, entries: &[([u8; 32], Vec<u8>)]) -> Block {
    let (mut buf, mut cursor) = begin_block(SCHEMA_PACK);
    put_field(&mut buf, &mut cursor, "depth", VsfType::u(depth as usize, false));
    for (key, value) in entries {
        put_field(&mut buf, &mut cursor, "key", VsfType::hp(key.to_vec()));
        put_field(&mut buf, &mut cursor, "v", VsfType::v(b'r', value.clone()));
    }
    seal_block(&mut buf, body_start());
    buf
}

/// The entry of a pack under `key`, if it holds one.
fn pack_value(entries: &[([u8; 32], Vec<u8>)], key: &[u8; 32]) -> Option<Vec<u8>> {
    entries.iter().find(|e| &e.0 == key).map(|e| e.1.clone())
}

fn encode_extent(key: &[u8; 32], size: u64, runs: &[(u64, u64)]) -> Result<Block> {
    if runs.len() > max_runs() {
        return Err(Error::Corrupt(format!(
            "extent leaf overflow: {} runs > {} — value pathologically fragmented",
            runs.len(),
            max_runs()
        )));
    }
    let (mut buf, mut cursor) = begin_block(SCHEMA_EXTENT);
    put_field(&mut buf, &mut cursor, "key", VsfType::hp(key.to_vec()));
    put_field(&mut buf, &mut cursor, "size", VsfType::u(size as usize, false));
    for (s, c) in runs {
        put_field(&mut buf, &mut cursor, "s", VsfType::u(*s as usize, false));
        put_field(&mut buf, &mut cursor, "c", VsfType::u(*c as usize, false));
    }
    seal_block(&mut buf, body_start());
    Ok(buf)
}

/// A tract extent's leaf: one block whatever the extent's size (one run).
fn encode_raw(x: &RawExtent) -> Block {
    let (mut buf, mut cursor) = begin_block(SCHEMA_RAW);
    let e = &x.extent;
    put_field(&mut buf, &mut cursor, "key", VsfType::hp(x.key.to_vec()));
    put_field(&mut buf, &mut cursor, "name", VsfType::hb(e.name.to_vec()));
    put_field(&mut buf, &mut cursor, "owner", VsfType::hb(e.owner.to_vec()));
    put_field(&mut buf, &mut cursor, "s", VsfType::u(e.first as usize, false));
    put_field(&mut buf, &mut cursor, "c", VsfType::u(e.blocks as usize, false));
    put_field(&mut buf, &mut cursor, "size", VsfType::u(e.bytes as usize, false));
    if e.sealed {
        put_field(&mut buf, &mut cursor, "sum", VsfType::hb(e.hash.to_vec()));
    }
    put_field(&mut buf, &mut cursor, "time", VsfType::e(EtType::e6(e.at)));
    if let Some(g) = x.gone {
        put_field(&mut buf, &mut cursor, "gone", VsfType::u(g as usize, false));
    }
    seal_block(&mut buf, body_start());
    buf
}

/// What refuses the values' calls on a key that holds a tract extent: an extent is read, written and removed by the vault's extent calls, which know its run.
fn raw_not_a_value() -> Error {
    Error::Corrupt("the key names a tract extent, not a value".into())
}

/// The furrows one extent's runs name, counted without expanding them: every run checked against the tract's geometry, the total against the tract's length.
/// A run that passes lies inside the tract and the total is at most the tract's length, so expanding it is bounded by the device.
fn check_runs(runs: &[(u64, u64)], tract_len: u64) -> Result<u64> {
    let mut total = 0u64;
    for &(s, c) in runs {
        // WHY/PROOF: `s` and `c` are fields of a leaf block whose seal is an unkeyed hash, so a crafted run can start past the tract or claim 2^40 blocks; the old expansion pushed `c` positions before comparing anything, which exhausted memory, and `s + j` wrapped for `s` near u64::MAX.
        // The subtraction form cannot overflow: `s < tract_len` is checked first, so `tract_len - s` is defined, and no sum is formed.
        if s >= tract_len || c > tract_len - s {
            return Err(Error::Corrupt(format!(
                "extent run ({s}, {c}) reaches past the tract of {tract_len} blocks"
            )));
        }
        // WHY/PROOF: a value's furrows are distinct tract blocks, so a sound total never exceeds the tract; a crafted list of many full-tract runs would otherwise size the expansion at runs × tract.
        // No overflow is possible here: `total` is at most `tract_len` on entry (the check below held last time) and `c` is at most `tract_len`, and a device of 2^63 blocks does not exist.
        total += c;
        if total > tract_len {
            return Err(Error::Corrupt(format!(
                "extent runs total {total} blocks in a tract of {tract_len}"
            )));
        }
    }
    Ok(total)
}

/// The value's furrow position for every index, in order. Runs never wrap internally (appends split at the ring boundary), so expansion is plain arithmetic.
/// The runs are checked against the tract and the leaf's own `size` BEFORE anything is allocated: the leaf's counts are untrusted, and the expected count is known from `size` up front.
fn expand_runs(runs: &[(u64, u64)], size: u64, tract_len: u64) -> Result<Vec<u64>> {
    let total = check_runs(runs, tract_len)?;
    let expect = size.div_ceil(furrow_capacity() as u64);
    if total != expect {
        return Err(Error::Corrupt(format!(
            "extent run total {total} != furrow count {expect}"
        )));
    }
    let mut out = Vec::with_capacity(total as usize);
    for &(s, c) in runs {
        for j in 0..c {
            out.push(s + j);
        }
    }
    Ok(out)
}

/// Compress an in-order position list back to (start, count) runs.
pub(crate) fn compress_runs(positions: &[u64]) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &p in positions {
        match runs.last_mut() {
            Some((s, c)) if *s + *c == p => *c += 1,
            _ => runs.push((p, 1)),
        }
    }
    runs
}

fn encode_direct(key: &[u8; 32], size: u64, furrows: &[u64]) -> Block {
    let (mut buf, mut cursor) = begin_block(SCHEMA_DIRECT);
    put_field(&mut buf, &mut cursor, "key", VsfType::hp(key.to_vec()));
    put_field(&mut buf, &mut cursor, "size", VsfType::u(size as usize, false));
    for lba in furrows {
        put_field(&mut buf, &mut cursor, "f", VsfType::u(*lba as usize, false));
    }
    seal_block(&mut buf, body_start());
    buf
}

fn encode_furrow(key: &[u8; 32], index: u64, payload: &[u8]) -> Block {
    encode_furrow_sealed(key, index, payload).0
}

/// A furrow and the hash it was sealed with: a put keeps the hash for its delta, where `sealed_hp` on the block just made hashed every furrow a second time (2026-11-22, ferros's Pro: BLAKE3 the larger part of a write's own time on one core, portable there).
fn encode_furrow_sealed(key: &[u8; 32], index: u64, payload: &[u8]) -> (Block, [u8; 32]) {
    let (mut buf, mut cursor) = begin_block(SCHEMA_FURROW);
    put_field(&mut buf, &mut cursor, "key", VsfType::hp(key.to_vec()));
    put_field(&mut buf, &mut cursor, "i", VsfType::u(index as usize, false));
    put_field(&mut buf, &mut cursor, "v", VsfType::v(b'r', payload.to_vec()));
    let hash = seal_block(&mut buf, body_start());
    (buf, hash)
}

fn encode_node(node: &Node) -> Block {
    let (mut buf, mut cursor) = begin_block(SCHEMA_NODE);
    put_field(&mut buf, &mut cursor, "depth", VsfType::u(node.depth as usize, false));
    put_field(&mut buf, &mut cursor, "route", VsfType::hp(node.route.to_vec()));
    let mut presence: u32 = 0;
    for (i, c) in node.children.iter().enumerate() {
        if c.is_some() {
            presence |= 1 << i;
        }
    }
    put_field(&mut buf, &mut cursor, "map", VsfType::u(presence as usize, false));
    for c in node.children.iter().flatten() {
        let Child::Committed { hash, lba } = c else {
            panic!("encode_node on un-flushed child");
        };
        put_field(&mut buf, &mut cursor, "ch", VsfType::hp(hash.to_vec()));
        put_field(&mut buf, &mut cursor, "at", VsfType::u(*lba as usize, false));
    }
    seal_block(&mut buf, body_start());
    buf
}

fn as_u64(v: &VsfType) -> Option<u64> {
    match v {
        VsfType::u(x, _) => Some(*x as u64),
        VsfType::u0(b) => Some(*b as u64),
        VsfType::u3(x) => Some(*x as u64),
        VsfType::u4(x) => Some(*x as u64),
        VsfType::u5(x) => Some(*x as u64),
        VsfType::u6(x) => Some(*x),
        VsfType::u7(x) => u64::try_from(*x).ok(),
        _ => None,
    }
}

/// Read + verify a tract block against its expected hash. Ok(None) = zeroed (fast-deleted). Any other mismatch is Corrupt.
fn read_doc<A: BlockDev, B: BlockDev>(
    mirror: &mut Mirror<A, B>,
    tract: &Tract,
    lba: u64,
    expected: &[u8; 32],
) -> Result<Option<TractDoc>> {
    let mut buf = ZERO_BLOCK;
    tract.read_cached(mirror, lba, &mut buf)?;
    doc_of(&buf, lba, expected, tract.len)
}

/// A read block as the document a pointer `(lba, expected)` names: None when zeroed (fast-deleted), Corrupt when unsealed, Seal when sealed as something else.
/// Every position the document points at is checked against the tract of `tract_len` blocks before a caller sees it: a child or furrow past the tract is corruption, met here once rather than at every walk.
fn doc_of(buf: &Block, lba: u64, expected: &[u8; 32], tract_len: u64) -> Result<Option<TractDoc>> {
    if *buf == ZERO_BLOCK {
        return Ok(None);
    }
    let Some(hash) = sealed_hp(buf) else {
        return Err(Error::Corrupt(format!("unsealed block at tract lba {lba}")));
    };
    if &hash != expected {
        return Err(Error::Seal);
    }
    let doc = decode_doc(buf)?;
    // WHY/PROOF: the positions are fields of the block whose seal is an unkeyed hash; one at or past the tract would index past the walk's bitset of reached positions, and `base + lba` wrapped for an lba near u64::MAX before the tract's own read check saw it (the audit's LIB-05 and LIB-06).
    let past = match &doc {
        TractDoc::Node(node) => node.children.iter().flatten().find_map(|c| match c {
            Child::Committed { lba, .. } if *lba >= tract_len => Some(*lba),
            _ => None,
        }),
        TractDoc::Direct { furrows, .. } => furrows.iter().copied().find(|f| *f >= tract_len),
        // WHY/PROOF: a tract extent's run is two fields of a block sealed by an unkeyed hash, and the walk marks every block of it (`Visited::reach_extent`), the vault holds it and reads and writes inside it; a run of no blocks, or one reaching past the tract, would index past the walk's bitset or address another region. The subtraction forms no sum that can wrap.
        TractDoc::Raw(x) => {
            let e = &x.extent;
            (e.blocks == 0 || e.first >= tract_len || e.blocks > tract_len - e.first).then_some(e.first)
        }
        _ => None,
    };
    if let Some(p) = past {
        return Err(Error::Corrupt(format!(
            "block at tract lba {lba} points at {p}, past the tract of {tract_len} blocks"
        )));
    }
    Ok(Some(doc))
}

fn decode_doc(block: &Block) -> Result<TractDoc> {
    let mut ptr = 4usize;
    let _hp = parse(block, &mut ptr).map_err(|e| Error::Corrupt(format!("{e:?}")))?;
    ptr += 1; // '>'
    let VsfType::d(schema) = parse(block, &mut ptr).map_err(|e| Error::Corrupt(format!("{e:?}")))? else {
        return Err(Error::Corrupt("missing schema".into()));
    };

    let mut key: Option<[u8; 32]> = None;
    let mut value: Option<Vec<u8>> = None;
    // Every key and value field in the order met: a pack's entries.
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut values: Vec<Vec<u8>> = Vec::new();
    let mut size: Option<u64> = None;
    let mut index: Option<u64> = None;
    let mut depth: Option<u64> = None;
    let mut route: Option<[u8; 32]> = None;
    let mut map: Option<u64> = None;
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    let mut lbas: Vec<u64> = Vec::new();
    let mut furrows: Vec<u64> = Vec::new();
    let mut run_starts: Vec<u64> = Vec::new();
    let mut run_counts: Vec<u64> = Vec::new();
    let mut ext_name: Option<[u8; 32]> = None;
    let mut owner: Option<[u8; 32]> = None;
    let mut sum: Option<[u8; 32]> = None;
    let mut time: Option<i64> = None;
    let mut gone: Option<u64> = None;

    while block.get(ptr) == Some(&b'd') {
        let VsfType::d(name) = parse(block, &mut ptr).map_err(|e| Error::Corrupt(format!("{e:?}")))? else {
            return Err(Error::Corrupt("bad field name".into()));
        };
        let v = parse(block, &mut ptr).map_err(|e| Error::Corrupt(format!("{e:?}")))?;
        match (name.as_str(), v) {
            ("key", VsfType::hp(h)) => {
                let k: [u8; 32] = h.try_into().map_err(|_| Error::Corrupt("key len".into()))?;
                if schema.as_str() == SCHEMA_PACK {
                    keys.push(k);
                }
                key = Some(k);
            }
            ("v", VsfType::v(_, bytes)) => {
                if schema.as_str() == SCHEMA_PACK {
                    values.push(bytes);
                } else {
                    value = Some(bytes);
                }
            }
            ("size", ref u) if as_u64(u).is_some() => size = as_u64(u),
            ("i", ref u) if as_u64(u).is_some() => index = as_u64(u),
            ("depth", ref u) if as_u64(u).is_some() => depth = as_u64(u),
            ("route", VsfType::hp(h)) => route = Some(h.try_into().map_err(|_| Error::Corrupt("route len".into()))?),
            ("map", ref u) if as_u64(u).is_some() => map = as_u64(u),
            ("ch", VsfType::hp(h)) => hashes.push(h.try_into().map_err(|_| Error::Corrupt("ch len".into()))?),
            ("at", ref u) if as_u64(u).is_some() => lbas.push(as_u64(u).unwrap()),
            ("f", ref u) if as_u64(u).is_some() => furrows.push(as_u64(u).unwrap()),
            ("s", ref u) if as_u64(u).is_some() => run_starts.push(as_u64(u).unwrap()),
            ("c", ref u) if as_u64(u).is_some() => run_counts.push(as_u64(u).unwrap()),
            ("name", VsfType::hb(h)) => ext_name = Some(h.try_into().map_err(|_| Error::Corrupt("name len".into()))?),
            ("owner", VsfType::hb(h)) => owner = Some(h.try_into().map_err(|_| Error::Corrupt("owner len".into()))?),
            ("sum", VsfType::hb(h)) => sum = Some(h.try_into().map_err(|_| Error::Corrupt("sum len".into()))?),
            ("time", VsfType::e(EtType::e6(t))) => time = Some(t),
            ("gone", ref u) if as_u64(u).is_some() => gone = as_u64(u),
            _ => {}
        }
    }

    match schema.as_str() {
        SCHEMA_LONE => Ok(TractDoc::Lone {
            key: key.ok_or_else(|| Error::Corrupt("lone: missing key".into()))?,
            value: value.ok_or_else(|| Error::Corrupt("lone: missing value".into()))?,
        }),
        SCHEMA_PACK => {
            let depth = depth.ok_or_else(|| Error::Corrupt("pack: missing depth".into()))?;
            // WHY/PROOF: `depth` is a field of the block; the walks take `chunk` at `depth - 1` of each entry's key, which underflows at 0 (a pack is always under a node) and indexes past the 32-byte key from MAX_DEPTH + 1.
            if depth == 0 || depth > MAX_DEPTH as u64 {
                return Err(Error::Corrupt(format!("pack: depth {depth} is not under a node of the key's {MAX_DEPTH} levels")));
            }
            if keys.len() != values.len() || keys.is_empty() {
                return Err(Error::Corrupt("pack: its keys and values do not pair".into()));
            }
            let depth = depth as u8;
            // Every entry is a leaf of the one node above: the same path down to it, and a slot of its own there.
            let mut slots = 0u32;
            for k in &keys {
                if (0..depth - 1).any(|d| chunk(k, d) != chunk(&keys[0], d)) {
                    return Err(Error::Corrupt("pack: an entry from under another node".into()));
                }
                let bit = 1u32 << chunk(k, depth - 1);
                if slots & bit != 0 {
                    return Err(Error::Corrupt("pack: two entries in one slot".into()));
                }
                slots |= bit;
            }
            Ok(TractDoc::Pack { depth, entries: keys.into_iter().zip(values).collect() })
        }
        SCHEMA_EXTENT => {
            if run_starts.len() != run_counts.len() {
                return Err(Error::Corrupt("extent: run start/count mismatch".into()));
            }
            Ok(TractDoc::Extent {
                key: key.ok_or_else(|| Error::Corrupt("extent: missing key".into()))?,
                size: size.ok_or_else(|| Error::Corrupt("extent: missing size".into()))?,
                runs: run_starts.into_iter().zip(run_counts).collect(),
            })
        }
        SCHEMA_RAW => {
            if run_starts.len() != 1 || run_counts.len() != 1 {
                return Err(Error::Corrupt("raw: a tract extent is one run".into()));
            }
            let bytes = size.ok_or_else(|| Error::Corrupt("raw: missing size".into()))?;
            // WHY/PROOF: the length is a field of the block; one past what the run holds would have a reader ask for blocks beyond the extent, which lie in someone else's part of the tract. The division forms no product that can wrap.
            if bytes.div_ceil(BLOCK as u64) > run_counts[0] {
                return Err(Error::Corrupt("raw: a length past the extent's run".into()));
            }
            Ok(TractDoc::Raw(RawExtent {
                key: key.ok_or_else(|| Error::Corrupt("raw: missing key".into()))?,
                extent: Extent {
                    name: ext_name.ok_or_else(|| Error::Corrupt("raw: missing name".into()))?,
                    owner: owner.ok_or_else(|| Error::Corrupt("raw: missing owner".into()))?,
                    first: run_starts[0],
                    blocks: run_counts[0],
                    bytes,
                    hash: sum.unwrap_or([0; 32]),
                    sealed: sum.is_some(),
                    at: time.ok_or_else(|| Error::Corrupt("raw: missing time".into()))?,
                },
                gone,
            }))
        }
        SCHEMA_DIRECT => Ok(TractDoc::Direct {
            key: key.ok_or_else(|| Error::Corrupt("direct: missing key".into()))?,
            size: size.ok_or_else(|| Error::Corrupt("direct: missing size".into()))?,
            furrows,
        }),
        SCHEMA_FURROW => Ok(TractDoc::Furrow {
            key: key.ok_or_else(|| Error::Corrupt("furrow: missing key".into()))?,
            index: index.ok_or_else(|| Error::Corrupt("furrow: missing index".into()))?,
            payload: value.ok_or_else(|| Error::Corrupt("furrow: missing payload".into()))?,
        }),
        SCHEMA_NODE => {
            let presence = map.ok_or_else(|| Error::Corrupt("node: missing map".into()))? as u32;
            if presence.count_ones() as usize != hashes.len() || hashes.len() != lbas.len() {
                return Err(Error::Corrupt("node: presence/children mismatch".into()));
            }
            let depth = depth.ok_or_else(|| Error::Corrupt("node: missing depth".into()))?;
            // WHY/PROOF: `depth` is a field of the block; `chunk` at a depth of 52 or more indexes past the 32-byte key and panics, and the cast below would read 256 as 0 and hide the claim.
            if depth >= MAX_DEPTH as u64 {
                return Err(Error::Corrupt(format!("node: depth {depth} beyond the key's {MAX_DEPTH} levels")));
            }
            let mut node = Node::new(
                depth as u8,
                route.ok_or_else(|| Error::Corrupt("node: missing route".into()))?,
            );
            let mut next = 0usize;
            for bit in 0..32 {
                if presence & (1 << bit) != 0 {
                    node.children[bit] = Some(Child::Committed {
                        hash: hashes[next],
                        lba: lbas[next],
                    });
                    next += 1;
                }
            }
            Ok(TractDoc::Node(node))
        }
        other => Err(Error::Corrupt(format!("unknown tract schema: {other}"))),
    }
}

fn read_furrows<A: BlockDev, B: BlockDev>(
    mirror: &mut Mirror<A, B>,
    tract: &Tract,
    key: &[u8; 32],
    size: u64,
    furrows: &[u64],
) -> Result<Vec<u8>> {
    furrows_fit(size, furrows.len())?;
    let mut out = Vec::with_capacity(size as usize);
    // The furrows' blocks, each run of consecutive positions as one read (a value lands as one contiguous run, two at a ring wrap), at most RUN_STEP blocks a read so the bounce buffer stays one step whatever the value's size.
    let mut blocks: Vec<Block> = Vec::new();
    let mut start = 0;
    for i in 1..=furrows.len() {
        if i == furrows.len() || furrows[i] != furrows[i - 1] + 1 || i - start == RUN_STEP {
            blocks.clear();
            blocks.resize(i - start, ZERO_BLOCK);
            tract.read_run(mirror, furrows[start], &mut blocks)?;
            check_furrows(&blocks, key, start, &mut out)?;
            start = i;
        }
    }
    furrows_whole(size, &out)?;
    Ok(out)
}

/// Where a value lies ([`Hamt::locate`]): nowhere, in its leaf (a lone value, already checked with the leaf), or in its furrows: the value's size and the furrows' tract positions in order, still to be read and checked ([`check_furrows`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Located {
    Absent,
    Lone(Vec<u8>),
    Furrows { size: u64, furrows: Vec<u64> },
}

/// Whether `count` furrows can carry a value of `size` bytes: checked before anything is reserved for it.
pub fn furrows_fit(size: u64, count: usize) -> Result<()> {
    // WHY/PROOF: `size` is a field of the leaf block and its seal is an unkeyed hash, so a crafted 2^60 made a Vec::with_capacity of it abort the process before a byte was read; a value cannot hold more than its furrows carry, and their count is bounded by the tract (extent runs) or by one block's fields (a direct leaf).
    if size > count as u64 * furrow_capacity() as u64 {
        return Err(Error::Corrupt(format!("value size {size} exceeds what {count} furrows can carry")));
    }
    Ok(())
}

/// Furrows `first..first + blocks.len()` of the value under `key`, as read from the tract, each held to its seal, its schema, its owner and its place, its payload appended to `out`. Pure (touches nothing but `out`), so any thread may check a value's furrows; the runs are joined in order and the whole is held to the leaf's size ([`furrows_whole`]).
pub fn check_furrows(blocks: &[Block], key: &[u8; 32], first: usize, out: &mut Vec<u8>) -> Result<()> {
    for (j, buf) in blocks.iter().enumerate() {
        let index_here = first + j;
        if sealed_hp(buf).is_none() {
            return Err(Error::Corrupt(format!("furrow {index_here} unsealed")));
        }
        match decode_doc(buf)? {
            TractDoc::Furrow { key: k, index, payload } => {
                if &k != key || index as usize != index_here {
                    return Err(Error::Corrupt(format!("furrow {index_here} mismatched owner/index")));
                }
                out.extend_from_slice(&payload);
            }
            _ => return Err(Error::Corrupt(format!("furrow {index_here} wrong schema"))),
        }
    }
    Ok(())
}

/// The joined furrows are exactly the leaf's size.
pub fn furrows_whole(size: u64, out: &[u8]) -> Result<()> {
    if out.len() as u64 != size {
        return Err(Error::Corrupt("assembled size mismatch".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An in-memory block device: the crafted-block tests below write a block, point the index at it, and watch the walk refuse it, with no file underneath.
    struct MemDev(Vec<Block>);

    impl BlockDev for MemDev {
        fn block_count(&self) -> u64 {
            self.0.len() as u64
        }
        fn read(&mut self, lba: u64, buf: &mut Block) -> Result<()> {
            if lba >= self.block_count() {
                return Err(Error::Bounds(lba));
            }
            *buf = self.0[lba as usize];
            Ok(())
        }
        fn write(&mut self, lba: u64, buf: &Block) -> Result<()> {
            if lba >= self.block_count() {
                return Err(Error::Bounds(lba));
            }
            self.0[lba as usize] = *buf;
            Ok(())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    const TRACT: u64 = 1 << 6;

    fn mem() -> (Mirror<MemDev, MemDev>, Tract) {
        let m = Mirror::from_parts(Some(MemDev(alloc::vec![ZERO_BLOCK; TRACT as usize])), None).unwrap();
        (m, Tract { base: 0, len: TRACT, plow: TRACT, reap: 0, fence_limit: None, reserve_waived: false, held: Vec::new(), back: false })
    }

    /// Writes a crafted block at tract position `lba` and returns its seal, the pointer an index would carry.
    fn plant(m: &mut Mirror<MemDev, MemDev>, lba: u64, block: &Block) -> [u8; 32] {
        m.write_verified(lba, block).unwrap();
        sealed_hp(block).unwrap()
    }

    fn corrupt<T>(r: Result<T>) -> bool {
        matches!(r, Err(Error::Corrupt(_)))
    }

    /// LIB-04: an extent leaf's counts and size are checked against the tract before a position or a byte is allocated.
    #[test]
    fn crafted_extent_counts_are_refused_before_allocation() {
        let cap = furrow_capacity() as u64;
        let huge = 1u64 << 40;
        assert!(corrupt(expand_runs(&[(0, huge)], huge * cap, TRACT)), "2^40 furrows in a 64-block tract");
        assert!(corrupt(expand_runs(&[(TRACT - 4, 8)], 8 * cap, TRACT)), "a run reaching past the tract");
        assert!(corrupt(expand_runs(&[(u64::MAX - 1, 4)], 4 * cap, TRACT)), "a start whose s + j wraps");
        assert!(corrupt(expand_runs(&[(0, TRACT), (0, 1)], (TRACT + 1) * cap, TRACT)), "runs totalling more than the tract");
        assert_eq!(expand_runs(&[(3, 2), (9, 1)], 3 * cap, TRACT).unwrap(), alloc::vec![3, 4, 9]);

        // Thru the engine: a sealed leaf claiming 2^40 furrows, the index root pointing at it.
        let (mut m, tract) = mem();
        let key = [7u8; 32];
        let leaf = encode_extent(&key, huge * cap, &[(0, huge)]).unwrap();
        let hash = plant(&mut m, 1, &leaf);
        let mut h = Hamt::from_root(hash, 1);
        assert!(corrupt(h.lookup(&mut m, &tract, &key)), "lookup must refuse the crafted extent");
        let mut live = Vec::new();
        let mut referenced = Vec::new();
        let mut stale = Vec::new();
        assert!(corrupt(h.walk_tree_collect(&mut m, &tract, &mut live, &mut referenced, &mut stale)), "the open's walk must refuse it too");

        // A direct leaf whose size no furrow count can carry: refused before the value is sized.
        let leaf = encode_direct(&key, 1 << 60, &[2]);
        let hash = plant(&mut m, 1, &leaf);
        let mut h = Hamt::from_root(hash, 1);
        assert!(corrupt(h.lookup(&mut m, &tract, &key)), "a 2^60 size behind one furrow");
    }

    fn raw(key: u8, first: u64, blocks: u64, bytes: u64) -> RawExtent {
        RawExtent { key: [key; 32], extent: Extent { name: [key; 32], owner: [1; 32], first, blocks, bytes, hash: if bytes > 0 { [2; 32] } else { [0; 32] }, sealed: bytes > 0, at: 5 }, gone: None }
    }

    /// A tract extent's leaf is a block sealed by an unkeyed hash: its run is held to the tract, to its own length and to the rest of the tree before anything marks, holds or reads by it.
    #[test]
    fn crafted_tract_extents_are_refused() {
        let walk = |leaves: &[RawExtent]| -> Result<Vec<RawExtent>> {
            let (mut m, tract) = mem();
            let children: Vec<(usize, [u8; 32], u64)> = leaves.iter().enumerate().map(|(i, x)| (i, plant(&mut m, 1 + i as u64, &encode_raw(x)), 1 + i as u64)).collect();
            let root = node_block(0, &children);
            let hash = plant(&mut m, 0, &root);
            let mut h = Hamt::from_root(hash, 0);
            let mut visited = Visited::new(tract.len);
            let (mut live, mut referenced, mut stale) = (Vec::new(), Vec::new(), Vec::new());
            h.walk_tree_collect_with(&mut m, &tract, &mut visited, &mut live, &mut referenced, &mut stale)?;
            assert_eq!(live.len(), 1 + leaves.len(), "the root and every leaf are live blocks; no block of a run is");
            assert!(referenced.is_empty());
            Ok(visited.extents)
        };
        // Sound: two extents apart, one open, one sealed.
        let sound = [raw(1, 10, 5, 0), raw(2, 15, 3, 3 * BLOCK as u64 - 1)];
        assert_eq!(walk(&sound).unwrap(), sound.to_vec());
        assert_eq!(decode_doc(&encode_raw(&RawExtent { gone: Some(9), ..sound[1] })).ok().and_then(|d| match d {
            TractDoc::Raw(x) => x.gone,
            _ => None,
        }), Some(9));
        assert!(corrupt(walk(&[raw(1, 10, 0, 0)])), "a run of no blocks");
        assert!(corrupt(walk(&[raw(1, TRACT - 2, 4, 0)])), "a run reaching past the tract");
        assert!(corrupt(walk(&[raw(1, u64::MAX - 1, 4, 0)])), "a start whose sum wraps");
        assert!(corrupt(walk(&[raw(1, TRACT, 1, 0)])), "a start at the tract's end");
        assert!(corrupt(walk(&[raw(1, 10, 2, 2 * BLOCK as u64 + 1)])), "a length past the run");
        assert!(corrupt(walk(&[raw(1, 0, 4, 0)])), "a run over the index's own blocks");
        assert!(corrupt(walk(&[raw(1, 10, 5, 0), raw(2, 14, 3, 0)])), "two extents sharing a block");

        // The values' calls on an extent's key are refused; the extent's own call reads it.
        let (mut m, tract) = mem();
        let x = raw(7, 20, 4, 0);
        let hash = plant(&mut m, 1, &encode_raw(&x));
        let mut h = Hamt::from_root(hash, 1);
        assert!(corrupt(h.lookup(&mut m, &tract, &[7u8; 32])));
        assert!(corrupt(h.locate_many(&mut m, &tract, &[[7u8; 32]])));
        let mut t = Tract { plow: 0, ..tract };
        assert!(corrupt(h.delete(&mut m, &mut t, &[7u8; 32], crate::DeletePolicy::UnlinkOnly)));
        assert!(corrupt(h.put(&mut m, &mut Tract { plow: 30, reap: 30, held: Vec::new(), ..t }, &crate::tract::NoLive, &[7u8; 32], b"v")));
        assert_eq!(h.raw_get(&mut m, &t, &[7u8; 32]).unwrap().map(|(x, _)| x), Some(x));
        assert_eq!(h.raw_get(&mut m, &t, &[8u8; 32]).unwrap(), None);
        let mut keys = Vec::new();
        h.walk_keys(&mut m, &t, &mut keys).unwrap();
        assert!(keys.is_empty(), "an extent is no key of the vault's");
    }

    /// A device with a warm path that may lie: `media` is what the device holds, `warm` what the host's cache of it answers ([`BlockDev::read_many_warm`]).
    struct WarmDev {
        media: Vec<Block>,
        warm: Vec<Block>,
    }

    impl BlockDev for WarmDev {
        fn block_count(&self) -> u64 {
            self.media.len() as u64
        }
        fn read(&mut self, lba: u64, buf: &mut Block) -> Result<()> {
            *buf = self.media[lba as usize];
            Ok(())
        }
        fn write(&mut self, lba: u64, buf: &Block) -> Result<()> {
            self.media[lba as usize] = *buf;
            Ok(())
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
        fn read_many_warm(&mut self, lbas: &[u64], out: &mut [Block]) -> Result<bool> {
            for (&lba, b) in lbas.iter().zip(out.iter_mut()) {
                *b = self.warm[lba as usize];
            }
            Ok(true)
        }
    }

    /// The walk reads warm, and a warm block that is zeros or another block's bytes is read again from the media: the walk's answer is the media's, whatever the host's cache held.
    #[test]
    fn a_warm_block_that_does_not_check_is_read_from_the_media() {
        let (a, b) = (encode_lone(&[0u8; 32], b"first"), encode_lone(&[0x40u8; 32], b"second"));
        let root = node_block(0, &[(0, sealed_hp(&a).unwrap(), 1), (1, sealed_hp(&b).unwrap(), 2)]);
        let mut media = alloc::vec![ZERO_BLOCK; TRACT as usize];
        (media[0], media[1], media[2]) = (root, a, b);
        let tract = Tract { base: 0, len: TRACT, plow: TRACT, reap: 0, fence_limit: None, reserve_waived: false, held: Vec::new(), back: false };
        let walk_as = |media: &Vec<Block>, warm: Vec<Block>, asked: bool| {
            let mut m = Mirror::from_parts(Some(WarmDev { media: media.clone(), warm }), None::<MemDev>).unwrap().with_warm_walk(asked);
            let mut h = Hamt::from_root(sealed_hp(&root).unwrap(), 0);
            let (mut live, mut referenced, mut stale) = (Vec::new(), Vec::new(), Vec::new());
            h.walk_tree_collect(&mut m, &tract, &mut live, &mut referenced, &mut stale).map(|_| (live.len(), stale.len()))
        };
        let walk = |media: &Vec<Block>, warm: Vec<Block>| walk_as(media, warm, true);
        assert_eq!(walk(&media, media.clone()).unwrap(), (3, 0), "a warm copy that is the media");
        // A page from before the block was written (zeros), and one holding the block that was there before (another sealed block).
        let mut old = media.clone();
        (old[1], old[2]) = (ZERO_BLOCK, a);
        assert_eq!(walk(&media, old).unwrap(), (3, 0), "the media answers for a warm block that does not check");
        // A warm root that is zeros: read again too, and the tree under it walked.
        let mut blank = media.clone();
        blank[0] = ZERO_BLOCK;
        assert_eq!(walk(&media, blank).unwrap(), (3, 0));
        // Where the media holds zeros and the warm copy does too, the pointer is stale, as on a device with no warm path; where the media holds another block's bytes the walk refuses, as it always did.
        let mut gone = media.clone();
        gone[2] = ZERO_BLOCK;
        assert_eq!(walk(&gone, gone.clone()).unwrap(), (2, 1));
        let mut wrong = media.clone();
        wrong[2] = a;
        assert!(walk(&wrong, wrong.clone()).is_err());
        // THE LIMIT, stated: a warm block that checks is taken, and the media under it is not read, so a walk on a warm open vouches for the tree it read and not for the media's copy of it.
        assert_eq!(walk(&gone, media.clone()).unwrap(), (3, 0));
        // An opener that did not ask reads the media and nothing else.
        assert_eq!(walk_as(&gone, media.clone(), false).unwrap(), (2, 1));
    }

    fn node_block(depth: u8, children: &[(usize, [u8; 32], u64)]) -> Block {
        let mut node = Node::new(depth, [0u8; 32]);
        for &(slot, hash, lba) in children {
            node.children[slot] = Some(Child::Committed { hash, lba });
        }
        encode_node(&node)
    }

    fn walk_all(h: &mut Hamt, m: &mut Mirror<MemDev, MemDev>, tract: &Tract) -> Result<()> {
        let (mut live, mut referenced, mut stale) = (Vec::new(), Vec::new(), Vec::new());
        h.walk_tree_collect(m, tract, &mut live, &mut referenced, &mut stale)
    }

    /// LIB-05: a subtree with two parents, a node claiming a depth other than its path's, and a depth past the key are each refused instead of walked.
    #[test]
    fn shared_subtrees_and_lying_depths_are_refused() {
        let (mut m, tract) = mem();
        let key = [0u8; 32];
        let leaf = encode_lone(&key, b"leaf");
        let leaf_hash = plant(&mut m, 3, &leaf);
        // B at depth 1 holds the leaf; A at the root points at B from two slots: the walk must stop at B's second arrival.
        let b = node_block(1, &[(0, leaf_hash, 3)]);
        let b_hash = plant(&mut m, 2, &b);
        let a = node_block(0, &[(0, b_hash, 2), (1, b_hash, 2)]);
        let a_hash = plant(&mut m, 1, &a);
        let mut h = Hamt::from_root(a_hash, 1);
        assert!(corrupt(walk_all(&mut h, &mut m, &tract)), "a node reached from two parents");
        let mut keys = Vec::new();
        assert!(corrupt(h.walk_keys(&mut m, &tract, &mut keys)), "the key walk refuses it too");
        let mut live = Vec::new();
        assert!(corrupt(h.walk_live(&mut m, &tract, &mut live)), "the live walk refuses it too");
        // The same leaf claimed as a furrow of a direct leaf elsewhere in the tree: one block, two roles.
        let d = encode_direct(&key, 4, &[3]);
        let d_hash = plant(&mut m, 4, &d);
        let a = node_block(0, &[(0, b_hash, 2), (1, d_hash, 4)]);
        let a_hash = plant(&mut m, 1, &a);
        let mut h = Hamt::from_root(a_hash, 1);
        assert!(corrupt(walk_all(&mut h, &mut m, &tract)), "a furrow that is also an index block");

        // A node whose stored depth is not the path's: refused at the node, by the walk and by a point lookup.
        let liar = node_block(7, &[(0, leaf_hash, 3)]);
        let liar_hash = plant(&mut m, 5, &liar);
        let a = node_block(0, &[(0, liar_hash, 5)]);
        let a_hash = plant(&mut m, 1, &a);
        let mut h = Hamt::from_root(a_hash, 1);
        assert!(corrupt(walk_all(&mut h, &mut m, &tract)), "a node lying about its depth");
        assert!(corrupt(h.lookup(&mut m, &tract, &key)), "lookup meets the same lie");

        // A depth the key cannot route is refused at decode, before any chunk is taken.
        let deep = node_block(MAX_DEPTH, &[(0, leaf_hash, 3)]);
        assert!(corrupt(decode_doc(&deep)), "depth {MAX_DEPTH} is past the key's levels");
        assert!(decode_doc(&node_block(MAX_DEPTH - 1, &[])).is_ok(), "the last level decodes");

        // A child past the tract is refused where the pointer is decoded.
        let far = node_block(0, &[(0, leaf_hash, TRACT)]);
        let far_hash = plant(&mut m, 1, &far);
        let mut h = Hamt::from_root(far_hash, 1);
        assert!(corrupt(walk_all(&mut h, &mut m, &tract)), "a child at the tract's end");
    }

    /// LIB-06: a furrow position near u64::MAX does not wrap the tract's run check onto the spine.
    #[test]
    fn tract_run_bounds_do_not_wrap() {
        let (mut m, tract) = mem();
        let mut out = [ZERO_BLOCK; 2];
        assert!(matches!(tract.read_run(&mut m, u64::MAX - 1, &mut out), Err(Error::Bounds(_))));
        assert!(matches!(tract.read_run(&mut m, TRACT - 1, &mut out), Err(Error::Bounds(_))), "a run reaching past the tract");
        tract.read_run(&mut m, TRACT - 2, &mut out).unwrap();
    }
}

#[cfg(test)]
mod pack_tests {
    use super::*;

    /// Entry `n` of a test sequence, and a value for it.
    fn entry(n: u64) -> ([u8; 32], Vec<u8>) {
        (ordered_key(&[7u8; 32], n), alloc::vec![n as u8; 100 + n as usize])
    }

    #[test]
    fn a_pack_round_trips_and_is_blank_after_its_last_entry() {
        let entries: Vec<_> = (0..8).map(entry).collect();
        // Entries 0 to 31 are leaves of the node at depth 2 (a family chunk, the digit count, then the one digit), so their pack lies at depth 3.
        let block = encode_pack(3, &entries);
        let used = body_start() + (BLOCK - body_start() - pack_room(3)) + entries.iter().map(|e| pack_entry_len(&e.0, &e.1)).sum::<usize>();
        assert!(block[used..].iter().all(|&b| b == 0), "nothing after the last entry");
        assert_ne!(block[used - 1], 0, "the measure ends where the entries do");
        let Ok(TractDoc::Pack { depth, entries: back }) = decode_doc(&block) else { panic!("not a pack") };
        assert_eq!((depth, back), (3, entries.clone()));
        for (k, v) in &entries {
            assert_eq!(pack_value(&entries, k).as_ref(), Some(v));
            assert_eq!(&pack_entry_at(&entries, 3, 0, k, 3).unwrap().0, k);
        }
    }

    #[test]
    fn a_pack_is_held_to_one_node() {
        let entries: Vec<_> = (0..4).map(entry).collect();
        // A depth it does not lie at.
        assert!(matches!(pack_entry_at(&entries, 3, 0, &entries[0].0, 4), Err(Error::Corrupt(_))));
        // A slot it holds no key of.
        assert!(matches!(pack_entry_at(&entries, 3, 0, &entry(9).0, 3), Err(Error::Corrupt(_))));
        // A pointer from another node: the same slot number under another path (entry 32 + 1 is slot 1 of the next node down the two-digit branch, at depth 4; entry 1 of another family is slot 1 under another root slot).
        assert!(matches!(pack_entry_at(&entries, 3, 0, &ordered_key(&[0xF7u8; 32], 1), 3), Err(Error::Corrupt(_))));
        // Entries from under two nodes in one block, two entries in one slot, a pack at the root, and keys without their values: none decodes.
        let other = (ordered_key(&[0xF7u8; 32], 2), alloc::vec![1u8; 10]);
        assert!(matches!(decode_doc(&encode_pack(3, &[entry(0), other])), Err(Error::Corrupt(_))));
        assert!(matches!(decode_doc(&encode_pack(3, &[entry(0), (entry(0).0, alloc::vec![2u8; 9])])), Err(Error::Corrupt(_))));
        assert!(matches!(decode_doc(&encode_pack(0, &[entry(0)])), Err(Error::Corrupt(_))));
        assert!(matches!(decode_doc(&encode_pack(MAX_DEPTH + 1, &[entry(0)])), Err(Error::Corrupt(_))));
        assert!(matches!(decode_doc(&encode_pack(3, &[])), Err(Error::Corrupt(_))));
    }

    #[test]
    fn a_walk_arrives_at_a_pack_again_and_at_nothing_else_twice() {
        let mut visited = Visited::new(64);
        let pack = TractDoc::Pack { depth: 3, entries: alloc::vec![entry(0)] };
        let lone = TractDoc::Lone { key: [1; 32], value: Vec::new() };
        assert!(visited.arrive(5, Some(&pack)).unwrap(), "the first arrival");
        assert!(!visited.arrive(5, Some(&pack)).unwrap(), "a later one");
        assert!(visited.arrive(6, Some(&lone)).unwrap());
        assert!(matches!(visited.arrive(6, Some(&lone)), Err(Error::Corrupt(_))), "a lone value has one pointer");
        assert!(matches!(visited.arrive(6, Some(&pack)), Err(Error::Corrupt(_))), "a pack where something else was reached");
        assert!(matches!(visited.arrive(5, Some(&lone)), Err(Error::Corrupt(_))), "something else where a pack was reached");
        visited.unreach(5);
        assert!(visited.arrive(5, Some(&pack)).unwrap(), "taken back, the next arrival is the first again");
    }
}
