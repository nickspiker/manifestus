//! Tract extents: a large writer's run of raw blocks inside the tract (ferros docs/ONE-VAULT.md: one vault, the extents in it; the owner, 2026-12-10).
//!
//! A value goes thru the plow: furrows sealed one by one, a leaf, a commit.
//! A writer of gigabytes at the medium's rate (a RAW clip) cannot: it reserves a run, writes blocks into it as they come, and seals it with the content's length and BLAKE3 when it is done.
//!
//! **Reserve.** A run of consecutive blocks is taken from the tract's clean space under the rollback fence (the same rule as a spine residence, `reserve_run`), held, and recorded by a leaf of its own schema ([`crate::hamt::SCHEMA_RAW`]) under the extent's name, in one commit. The leaf is the placeholder: it says the run is taken before a byte of it is written.
//! **Write.** Blocks go straight to the run on both copies, each written and read back (the mirror's write, as every tract block), with no commit: the leaf already names every block of the run.
//! **Seal.** The leaf is written again with the length and the hash, and the blocks past the length are given back, in one commit.
//! **Remove.** The leaf goes, in one commit; removing an owner removes every extent of the owner in one commit.
//!
//! **The plow and the reap.** An extent's run is a held run of the tract (`Tract::held`) for as long as its leaf stands: the plow steps over it and the reap passes over it unread, so an extent is never moved and its blocks are never classified by what they hold. The leaf itself is an ordinary sealed block of the index and moves with the reap like any leaf.
//!
//! **Giving a run back, and the fence.** The fence's promise is that the last FENCE_K generations stay restorable, and an extent's blocks are part of the generations that had it. A removed extent's leaf is therefore not deleted at once: it becomes a tombstone (the same leaf under a key of its own, marked with the generation it was removed for), its run still held, until every generation the fence covers has the extent as removed ([`Vault::extent_tend`], which every commit of a write runs). Only then does the leaf go and the run become ordinary tract space: dead blocks if the reap has yet to pass it, clean space if it lies ahead of the plow. A crash at any point leaves a head whose leaves say exactly which runs are held.
//!
//! **Power cuts.** During a reserve: the leaf's commit landed or it did not; without it the run was never held and holds nothing. During a write: the extent is open with some blocks written; the writer finds it by name, reads what it wrote, and seals or removes it (the two copies of a block being written at the cut can differ, so the seal of an extent found open at an open copies the kept blocks from the first copy to the second). During a seal: the extent is open or sealed, never a record naming blocks another holds.
//!
//! What an extent's data does not have: a seal per block. Its integrity is the BLAKE3 the seal records, checked by whoever reads the whole of it.

use super::{held_of, reserve_run, residence_floor, Vault};
use crate::block::{Block, BlockDev, ZERO_BLOCK};
use crate::error::{Error, Result};
use crate::extent::Extent;
use crate::hamt::{Hamt, RawExtent};
use crate::ring::FENCE_K;
use alloc::vec::Vec;

/// Blocks a seal's copy between the mirror's two copies, and a replication's compare, move at a time.
const STEP: usize = 1 << 8;

/// The generations a tombstone waits before its run is given back.
/// A tombstone records the generation after the head it was written against. The commit that lands it can first write heartbeats to slide the fence, FENCE_K + 3 of them at most (`Vault::commit`), so it lands no later than that many generations after the one recorded. The run may go when the newest FENCE_K generations all carry the removal, which is FENCE_K - 1 generations after it landed; the commit that deletes the leaf is itself one more.
const TOMB_AGE: u64 = 2 * FENCE_K + 1;

/// Whether a tombstone written for generation `gone` may be deleted by the commit after `head_gen`.
fn ripe(gone: u64, head_gen: u64) -> bool {
    // WHY/PROOF: `gone` is a field of a leaf block, sealed by an unkeyed hash; `gone + TOMB_AGE` would wrap for a crafted value near u64::MAX and release the run at once. The subtraction is formed only when it cannot wrap.
    head_gen >= gone && head_gen - gone >= TOMB_AGE
}

/// A tombstone's key in the index: derived from the hash of the leaf it replaces, which no other leaf shares, in a context of this crate's own so no value's address can meet it.
fn tomb_key(leaf_hash: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("manifestus 2026-12-10 tract extent tombstone", leaf_hash)
}

fn runs_of(table: &[RawExtent]) -> Vec<(u64, u64)> {
    table.iter().map(|x| (x.extent.first, x.extent.blocks)).collect()
}

impl<A: BlockDev, B: BlockDev> Vault<A, B> {
    /// The tract's held runs from what the vault knows: the spine's residences (migrating profile) and the extents' runs.
    pub(super) fn rehold(&mut self) -> Result<()> {
        let mut held = match &self.root {
            Some(root) => held_of(root, self.ring.head().map_or(0, |h| h.gen), self.tract.base, self.tract.len)?,
            None => Vec::new(),
        };
        held.extend_from_slice(&self.ext_held);
        self.tract.held = held;
        Ok(())
    }

    /// The held runs as the committed head has them: the residences and the committed extents' runs, a run a reserve was holding for a leaf that never landed let go (`Vault::restore_head`).
    pub(super) fn rehold_committed(&mut self) -> Result<()> {
        // While puts go before the walk the table is not known yet, and the head's entry is what says the runs (`Early::held`).
        self.ext_held = match &self.early {
            Some(e) => e.held.clone(),
            None => runs_of(&self.extents),
        };
        self.rehold()
    }

    /// The open's walk is done and `self.extents` holds what it met: their runs join the held runs.
    pub(super) fn adopt_extents(&mut self) -> Result<()> {
        let residences = match &self.root {
            Some(root) => held_of(root, self.ring.head().map_or(0, |h| h.gen), self.tract.base, self.tract.len)?,
            None => Vec::new(),
        };
        for x in &self.extents {
            let (s, n) = (x.extent.first, x.extent.blocks);
            // WHY/PROOF: a leaf's run is read off the device. One that takes a block of a spine residence would have a writer's bytes land on spine entries, or a move's erase wipe an extent; a sound vault never has such a pair (`reserve_run` takes no held block). Two extents sharing a block, or an extent over a live block, the walk has already refused (`Visited::reach_extent`).
            if residences.iter().any(|&(h, hn)| s < h + hn && h < s + n) {
                return Err(Error::Corrupt(alloc::format!("a tract extent at {s} for {n} blocks lies over a spine residence")));
            }
        }
        self.ext_held = runs_of(&self.extents);
        self.rehold()
    }

    /// The index back at the committed head: what a refused change leaves (its appended blocks are orphans the reap passes over).
    fn unwind(&mut self) -> Result<()> {
        let head = self.ring.head().ok_or_else(|| Error::Corrupt("a tract extent on a vault with no head".into()))?;
        self.hamt = Hamt::from_root(head.hamt_hash, head.hamt_lba);
        self.unlinked_applied = false;
        self.pending_reap = None;
        Ok(())
    }

    fn leaf_take(&mut self, key: &[u8; 32]) -> Result<Option<(RawExtent, [u8; 32])>> {
        let Self { ring, tract, hamt, .. } = self;
        hamt.raw_take(ring.mirror(), tract, key)
    }

    fn leaf_get(&mut self, key: &[u8; 32]) -> Result<Option<(RawExtent, [u8; 32])>> {
        let Self { ring, tract, hamt, .. } = self;
        hamt.raw_get(ring.mirror(), tract, key)
    }

    fn leaf_put(&mut self, x: &RawExtent) -> Result<()> {
        let Self { ring, tract, hamt, live, .. } = self;
        hamt.raw_put(ring.mirror(), tract, live, x)
    }

    /// One change to the extents' leaves, committed: `change` rewrites leaves against the committed index and returns the table as the commit will leave it; it is given the generation a tombstone it writes is to record.
    /// The table and the held runs follow only once the commit's entry has landed, and then at once (`Vault::commit_told`). A refusal for want of room is answered as a put's is (a commit to slide the fence, a reap window, one grow) and the change made again from the committed head; any other error leaves the index at the committed head and the table as it was.
    fn extent_commit(&mut self, now: i64, change: &dyn Fn(&mut Self, u64) -> Result<Vec<RawExtent>>) -> Result<()> {
        if self.hamt.has_uncommitted() {
            self.commit(now)?;
        }
        let mut grew = false;
        // It ends: every pass but the last is a refusal, and the passes are counted against a lap of reap windows and the fence's ladder, as a put's are.
        let bound = FENCE_K + 3 + self.tract.len / self.reap_window() + 8;
        let mut passes = 0u64;
        loop {
            let gen = self.ring.head().map_or(0, |h| h.gen) + 1;
            let e = match change(self, gen) {
                Ok(table) => {
                    let (landed, r) = self.commit_told(now);
                    if landed {
                        // The table follows the entry, whatever the upkeep after it answered: the index the head names has these leaves.
                        // Until 2026-12-11 an error after the entry landed left the old table beside the new index, and a removal that had landed was refused, when asked again, for a leaf that was gone.
                        self.ext_held = runs_of(&table);
                        self.extents = table;
                        self.rehold()?;
                        return r;
                    }
                    let Err(e) = r else { unreachable!("a commit that answers Ok landed its entry") };
                    e
                }
                Err(e) => e,
            };
            self.unwind()?;
            passes += 1;
            match e {
                Error::Fenced(_) if passes < bound => self.commit(now)?,
                Error::TractFull if passes < bound => {
                    if !self.reap_one_window(now)? {
                        if grew {
                            return Err(Error::TractFull);
                        }
                        self.grow(self.tract.len * 2, now)?;
                        grew = true;
                    }
                }
                e => return Err(e),
            }
        }
    }

    /// What an extent's run starts on and is a whole count of: a block, or on a woven tract a span.
    /// A woven tract's span is either woven, with its parity in it, or held whole: an extent's blocks are written in place by their owner, which no row or column of parity could follow, so its run is whole spans and outside the parity.
    /// Its blocks are then the extent's one copy (the owner, 2026-12-28: "Confirm, one copy"), and over two devices they alternate like everything else in the tract: the even blocks on the first, the odd on the second (ferros docs/ONE-VAULT.md "One copy, block by block").
    fn extent_edge(&self) -> u64 {
        if self.tract.weave.is_some() { crate::parity::SPAN } else { 1 }
    }

    /// A run of `n` consecutive blocks an extent may take, as a tract position: clean space under the fence, no held block, the reap's and the removals' room left beside it (`reserve_run`, `residence_floor`).
    /// Where there is none now: commits while only the fence is in the way, reap windows while there is dead space to turn into room, then one grow sized to the run; a tract that still has none says TractFull.
    fn extent_place(&mut self, n: u64, now: i64) -> Result<u64> {
        let mut fence_tries = 0u64;
        let mut reaps = 0u64;
        let mut grew = false;
        // It ends: the fence's commits are counted (and counted again only after the one grow), the reap's windows are counted against a lap, and the grow happens once.
        loop {
            let floor = residence_floor(&self.tract, self.bounded());
            if let Some(s) = reserve_run(&self.tract, n, self.extent_edge(), floor) {
                return Ok(s);
            }
            let clean = self.tract.clean_blocks();
            if self.tract.fence_room().is_some_and(|room| room < clean) && fence_tries <= FENCE_K {
                self.commit(now)?;
                fence_tries += 1;
                continue;
            }
            // The reap only where every dead block turned clean would be room enough: a run the tract cannot hold whatever is reaped goes straight to the grow.
            let dead = self.dead_blocks();
            if dead > 0 && clean + dead >= n + floor && reaps < self.tract.len / self.reap_window() + 8 && self.reap_one_window(now)? {
                reaps += 1;
                continue;
            }
            if grew {
                return Err(Error::TractFull);
            }
            // The grow's new blocks are its clean space, all of it and in one stretch (`Vault::grow`): the run, the floor a reservation leaves beside it at the new length, and two residences' worth for the one the grow's own commits may reserve there first.
            // More than is clean now in any case: a grow that adds no more than that is refused as full (`grow_room`), and a tract whose clean space is enough but in pieces needs the one stretch.
            let residence = self.root.as_ref().map_or(0, |r| 2u64 << r.ring_log2);
            let mut add = n;
            // It ends: the floor grows by under a tenth of what is added (a sixty-fourth and, on a fixed device, a sixteenth), so the sum settles in a few passes.
            loop {
                let len = self.tract.len + add;
                // At least `residence_floor` at that length, on a fixed device or not: a reap window (a sixty-fourth, sixteen blocks at least), its commit's four blocks, and the put reserve (a sixteenth, 2^9 blocks at least).
                let floor = (len >> 6) + (len >> 4) + (1 << 10);
                if add >= n + floor + residence {
                    break;
                }
                add = n + floor + residence;
            }
            // WHY the max: see above, the grow must add more than is clean now or it is refused.
            self.grow(self.tract.len + add.max(clean + 1), now)?;
            grew = true;
            fence_tries = 0;
        }
    }

    /// Reserve `blocks` consecutive blocks of the tract under `name` for `owner` (the embedder's tag for whoever the extent belongs to: [`Self::extent_remove_owner`]), durable on return: the run is held and its leaf committed before a byte of it is written.
    /// An extent already under the name is removed by the same commit. A name that holds a value is refused.
    /// TractFull when the tract has no such run and cannot make one (the device is full, or what is free is in pieces smaller than the run).
    pub fn extent_reserve(&mut self, name: &[u8; 32], owner: &[u8; 32], blocks: u64, now: i64) -> Result<Extent> {
        let r = self.extent_reserve_unmended(name, owner, blocks, now);
        self.whole(r)
    }

    fn extent_reserve_unmended(&mut self, name: &[u8; 32], owner: &[u8; 32], blocks: u64, now: i64) -> Result<Extent> {
        self.settle()?;
        if blocks == 0 {
            return Err(Error::Corrupt("a tract extent of no blocks".into()));
        }
        // Refused before anything is reserved where the name holds a value.
        self.leaf_get(name)?;
        // On a woven tract the run is whole spans (`extent_edge`), so the extent is given the rest of its last span too.
        let blocks = blocks.next_multiple_of(self.extent_edge());
        let first = self.extent_place(blocks, now)?;
        let extent = Extent { name: *name, owner: *owner, first, blocks, bytes: 0, hash: [0; 32], sealed: false, at: now };
        // Held before the leaf is appended, so the plow steps over the run from this moment.
        self.ext_held.push((first, blocks));
        self.rehold()?;
        let r = self.extent_commit(now, &|v, gen| {
            let mut table = v.extents.clone();
            if let Some((old, hash)) = v.leaf_take(name)? {
                table.retain(|x| x.key != *name);
                let tomb = RawExtent { key: tomb_key(&hash), extent: old.extent, gone: Some(gen) };
                v.leaf_put(&tomb)?;
                table.push(tomb);
            }
            let x = RawExtent { key: *name, extent, gone: None };
            v.leaf_put(&x)?;
            table.push(x);
            Ok(table)
        });
        if let Err(e) = r {
            // Not committed: the run was never an extent's.
            self.ext_held = runs_of(&self.extents);
            self.rehold()?;
            return Err(e);
        }
        self.ext_fresh.retain(|n| n != name);
        if !self.ring.mirror().degraded() {
            self.ext_fresh.push(*name);
        }
        self.maybe_reap(now)?;
        Ok(extent)
    }

    /// The standing extent under `name` as the committed head records it. Works before the open's walk is done.
    pub fn extent(&mut self, name: &[u8; 32]) -> Result<Option<Extent>> {
        if self.settled() {
            return Ok(self.extents.iter().find(|x| x.key == *name && x.gone.is_none()).map(|x| x.extent));
        }
        Ok(self.leaf_get(name)?.filter(|(x, _)| x.gone.is_none()).map(|(x, _)| x.extent))
    }

    /// Every standing extent.
    pub fn extents(&mut self) -> Result<Vec<Extent>> {
        self.settle()?;
        Ok(self.extents.iter().filter(|x| x.gone.is_none()).map(|x| x.extent).collect())
    }

    /// The blocks the standing extents hold, and the blocks of removed ones the fence has yet to let go.
    pub fn extent_blocks(&mut self) -> Result<(u64, u64)> {
        self.settle()?;
        let sum = |gone: bool| self.extents.iter().filter(|x| x.gone.is_some() == gone).map(|x| x.extent.blocks).sum();
        Ok((sum(false), sum(true)))
    }

    /// The longest extent that could be reserved now with no reap, no commit and no grow. [`Self::extent_reserve`] may give more: it reaps and grows.
    pub fn extent_room(&mut self) -> Result<u64> {
        self.settle()?;
        let floor = residence_floor(&self.tract, self.bounded());
        // The longest `n` `reserve_run` grants: a run of `n` blocks holds a run of every shorter length at the same place, so the grants are every length up to the answer and the halving finds it.
        // Counted in the extent's own step: blocks, or whole spans on a woven tract.
        let step = self.extent_edge();
        let (mut lo, mut hi) = (0u64, self.tract.clean_blocks() / step);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if reserve_run(&self.tract, mid * step, step, floor).is_some() {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        Ok(lo * step)
    }

    /// Write `blocks` into the open extent under `name` from its block `at_block`, on both copies, each written and read back. No commit: the extent's leaf already names the run.
    /// Bounds when the blocks do not lie inside the extent; Corrupt when there is no open extent under the name.
    pub fn extent_write(&mut self, name: &[u8; 32], at_block: u64, blocks: &[Block]) -> Result<()> {
        let r = self.extent_write_unmended(name, at_block, blocks);
        self.whole(r)
    }

    fn extent_write_unmended(&mut self, name: &[u8; 32], at_block: u64, blocks: &[Block]) -> Result<()> {
        self.settle()?;
        let Some(e) = self.extents.iter().find(|x| x.key == *name && x.gone.is_none()).map(|x| x.extent) else {
            return Err(Error::Corrupt("a write to a tract extent that is not there".into()));
        };
        if e.sealed {
            return Err(Error::Corrupt("a write to a sealed tract extent".into()));
        }
        // WHY/PROOF: the place and the count are the caller's; blocks past the extent's run are another extent's, or the tract's own, and a write there would destroy them unseen (raw blocks carry no seal to catch it).
        if !e.holds(at_block, blocks.len() as u64) {
            return Err(Error::Bounds(at_block));
        }
        self.extent_solo_mark()?;
        let base = self.tract.base + e.first + at_block;
        let refs: Vec<(u64, &Block)> = blocks.iter().enumerate().map(|(i, b)| (base + i as u64, b)).collect();
        let r = self.ring.mirror().write_verified_batch(&refs);
        // A copy dropped during the write (or before it) has not the blocks: the seal will not take the two copies for the same.
        if r.is_err() || self.ring.mirror().degraded() {
            self.ext_fresh.retain(|n| n != name);
        }
        r?;
        self.extent_solo_mark()
    }

    /// A session on one copy commits a generation, once, around its first extent write.
    /// An extent's blocks are written with no commit, and two copies at the same generation are taken for the same at the next open (`verified_replicate`'s converged path): without a generation of its own, the copy that was away would be read as good, and where it is the first copy its stale blocks would be what a later seal keeps. With one, this copy is the newer and the replication copies every standing extent's blocks from it.
    fn extent_solo_mark(&mut self) -> Result<()> {
        if self.ext_solo || !self.ring.mirror().degraded() {
            return Ok(());
        }
        // The head's time and one more: the write has no clock of its own, and a generation's time need only not run back (as the open's repair commit stamps its own).
        let now = self.ring.head().map_or(1, |h| h.eagle_time + 1);
        self.commit(now)?;
        self.ext_solo = true;
        Ok(())
    }

    /// Read blocks of the extent under `name` from its block `at_block` into `out`, unchecked (the extent's check is its whole BLAKE3, the reader's to make). Works before the open's walk is done.
    pub fn extent_read(&mut self, name: &[u8; 32], at_block: u64, out: &mut [Block]) -> Result<()> {
        let Some(e) = self.extent(name)? else {
            return Err(Error::Corrupt("a read of a tract extent that is not there".into()));
        };
        // WHY/PROOF: the place and the count are the caller's; a read past the run would hand out another owner's blocks.
        if !e.holds(at_block, out.len() as u64) {
            return Err(Error::Bounds(at_block));
        }
        let Self { ring, tract, .. } = self;
        tract.read_run(ring.mirror(), e.first + at_block, out)
    }

    /// Seal the open extent under `name`: its length in bytes and the BLAKE3 of them recorded, the blocks past the length given back (once the fence lets them go), durable on return.
    /// Bounds when the length is more than the extent holds.
    pub fn extent_seal(&mut self, name: &[u8; 32], bytes: u64, hash: [u8; 32], now: i64) -> Result<Extent> {
        let r = self.extent_seal_unmended(name, bytes, hash, now);
        self.whole(r)
    }

    fn extent_seal_unmended(&mut self, name: &[u8; 32], bytes: u64, hash: [u8; 32], now: i64) -> Result<Extent> {
        self.settle()?;
        let Some(e) = self.extents.iter().find(|x| x.key == *name && x.gone.is_none()).map(|x| x.extent) else {
            return Err(Error::Corrupt("a seal of a tract extent that is not there".into()));
        };
        if e.sealed {
            return Err(Error::Corrupt("a seal of a sealed tract extent".into()));
        }
        let need = bytes.div_ceil(crate::BLOCK as u64);
        // WHY/PROOF: the length is the caller's; one past the run would have every reader of the sealed extent ask for blocks that are not its.
        if need > e.blocks {
            return Err(Error::Bounds(need));
        }
        // WHY the max: a seal of no bytes needs no blocks, but an extent is a run of at least one (the leaf's decoder refuses a run of none, as the walk must be able to mark it).
        // PROOF: without it an empty sealed extent's leaf would be refused at the next open, and the vault with it.
        let keep = need.max(1).next_multiple_of(self.extent_edge());
        // An extent this session did not reserve, or one written while a copy was away: a block being written at a power cut can differ between the copies, so the kept blocks are read from the first copy and written to both.
        if !self.ext_fresh.contains(name) {
            let mut buf: Vec<Block> = Vec::new();
            let mut done = 0u64;
            while done < need {
                // WHY the min: a pass is the rest of the kept blocks, at most a step of them (the buffer's size).
                let n = ((need - done) as usize).min(STEP);
                buf.clear();
                buf.resize(n, ZERO_BLOCK);
                let at = e.first + done;
                {
                    let Self { ring, tract, .. } = self;
                    tract.read_run(ring.mirror(), at, &mut buf)?;
                }
                let base = self.tract.base + at;
                let refs: Vec<(u64, &Block)> = buf.iter().enumerate().map(|(i, b)| (base + i as u64, b)).collect();
                self.ring.mirror().write_verified_batch(&refs)?;
                done += n as u64;
            }
        }
        let sealed = Extent { blocks: keep, bytes, hash, sealed: true, at: now, ..e };
        self.extent_commit(now, &|v, gen| {
            let mut table = v.extents.clone();
            let Some((old, old_hash)) = v.leaf_take(name)? else {
                return Err(Error::Corrupt("a seal of a tract extent whose leaf is gone".into()));
            };
            table.retain(|x| x.key != *name);
            if keep < old.extent.blocks {
                // The tail, cut off: a tombstone of its own, held until the fence no longer covers a generation in which the open extent reached that far.
                let tail = Extent { first: old.extent.first + keep, blocks: old.extent.blocks - keep, ..old.extent };
                let tomb = RawExtent { key: tomb_key(&old_hash), extent: tail, gone: Some(gen) };
                v.leaf_put(&tomb)?;
                table.push(tomb);
            }
            let x = RawExtent { key: *name, extent: sealed, gone: None };
            v.leaf_put(&x)?;
            table.push(x);
            Ok(table)
        })?;
        self.ext_fresh.retain(|n| n != name);
        self.maybe_reap(now)?;
        Ok(sealed)
    }

    /// Remove the extent under `name`, open or sealed, durable on return: false when there is none. Its blocks are room again once the fence lets them go ([`Self::extent_tend`]).
    pub fn extent_remove(&mut self, name: &[u8; 32], now: i64) -> Result<bool> {
        let r = self.extent_remove_unmended(name, now);
        self.whole(r)
    }

    fn extent_remove_unmended(&mut self, name: &[u8; 32], now: i64) -> Result<bool> {
        self.settle()?;
        if !self.extents.iter().any(|x| x.key == *name && x.gone.is_none()) {
            return Ok(false);
        }
        self.extents_remove(&[*name], now)?;
        Ok(true)
    }

    /// Remove every extent of `owner`, open and sealed, in one commit, durable on return: how many went.
    pub fn extent_remove_owner(&mut self, owner: &[u8; 32], now: i64) -> Result<usize> {
        let r = self.extent_remove_owner_unmended(owner, now);
        self.whole(r)
    }

    fn extent_remove_owner_unmended(&mut self, owner: &[u8; 32], now: i64) -> Result<usize> {
        self.settle()?;
        let names: Vec<[u8; 32]> = self.extents.iter().filter(|x| x.gone.is_none() && x.extent.owner == *owner).map(|x| x.key).collect();
        if !names.is_empty() {
            self.extents_remove(&names, now)?;
        }
        Ok(names.len())
    }

    fn extents_remove(&mut self, names: &[[u8; 32]], now: i64) -> Result<()> {
        self.extent_commit(now, &|v, gen| {
            let mut table = v.extents.clone();
            for name in names {
                let Some((old, hash)) = v.leaf_take(name)? else {
                    return Err(Error::Corrupt("a removal of a tract extent whose leaf is gone".into()));
                };
                table.retain(|x| x.key != *name);
                let tomb = RawExtent { key: tomb_key(&hash), extent: old.extent, gone: Some(gen) };
                v.leaf_put(&tomb)?;
                table.push(tomb);
            }
            Ok(table)
        })?;
        self.ext_fresh.retain(|n| !names.contains(n));
        self.maybe_reap(now)
    }

    /// Give back the runs of the removed extents the fence has let go of: their tombstones deleted in one commit, their blocks ordinary tract space from then. How many runs went.
    /// Every write's commit runs it (`maybe_reap`); an embedder calls it only to get room back without writing anything else.
    pub fn extent_tend(&mut self, now: i64) -> Result<usize> {
        let r = self.extent_tend_unmended(now);
        self.whole(r)
    }

    fn extent_tend_unmended(&mut self, now: i64) -> Result<usize> {
        self.settle()?;
        let head_gen = self.ring.head().map_or(0, |h| h.gen);
        let keys: Vec<[u8; 32]> = self.extents.iter().filter(|x| x.gone.is_some_and(|g| ripe(g, head_gen))).map(|x| x.key).collect();
        if keys.is_empty() {
            return Ok(0);
        }
        self.extent_commit(now, &|v, _| {
            let mut table = v.extents.clone();
            for key in &keys {
                v.leaf_take(key)?;
                table.retain(|x| x.key != *key);
            }
            Ok(table)
        })?;
        // Room came back: a paying reap may find a window worth it again.
        self.paying_stalled = false;
        Ok(keys.len())
    }
}
