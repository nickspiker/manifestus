//! The tract — two-cursor log ring. VAULT.md mechanics (plow + reap), host profile.
//!
//! Two cursors in one monotone domain: the PLOW (append head) and the REAP (cleaning head), with reap ≤ plow ≤ reap + len. Occupied space [reap, plow) is a mix of live and dead blocks; clean space [plow, reap + len) contains NO live blocks, by invariant. Appends therefore write blindly — no read, no classification, no relocation on the write path — and every multi-block value lands as one contiguous run (split at most once by ring wrap). Reclamation is the vault's windowed reap:
//! survivors of a window are re-appended at the plow (source and target can never overlap — the target is clean), their references repaired, and the reap advanced by one commit. See VAULT.md "The Reap".
//!
//! Cursors are MONOTONE totals since genesis — wrapped position is `cursor % len`, and the rollback fence is a pure integer compare (`plow < fence_limit`). Wrapped positions are lap-ambiguous; totals are not.
//!
//! Killswitch posture: appends land in space no committed generation references (the clean invariant, enforced by the fence: appends stay below min(reap_i + len_i) over the K-window). Reap copies are written BEFORE the commit that references them; originals remain sealed at their old positions, which stay unwritable until the retiring commit is K generations deep. Crash at any byte: the committed HAMT points at originals, which are intact. Orphans (copies whose commit never landed) sit in previously-clean space and are reaped on a later window.
//!
//! The tract interprets NOTHING about block contents beyond sealedness (RÅ + hp).
//! Liveness is the caller's knowledge (the HAMT), injected via [`Liveness`].

use alloc::vec::Vec;
use crate::block::{Block, BlockDev};
use crate::error::{Error, Result};
use crate::mirror::Mirror;
use crate::ring::MAGIC;
use vsf::decoding::parse::parse;
use vsf::types::VsfType;

/// Extract the sealing hp from a block if (and only if) the seal verifies. Schema-agnostic: spine entries, HAMT nodes, furrows, lone leaves all answer. One code path for the reap's liveness scan.
pub fn sealed_hp(block: &Block) -> Option<[u8; 32]> {
    if block[..4] != MAGIC {
        return None;
    }
    let mut ptr = 4usize;
    let Ok(VsfType::hp(stored)) = parse(block, &mut ptr) else {
        return None;
    };
    if block.get(ptr) != Some(&b'>') {
        return None;
    }
    if blake3::hash(&block[ptr + 1..]).as_bytes() != stored.as_slice() {
        return None;
    }
    stored.try_into().ok()
}

/// The caller's knowledge of what is referenced. The vault implements this over its (in-memory, batch-current) HAMT: live iff the index maps this hp to exactly this lba.
pub trait Liveness {
    fn is_live(&self, lba: u64, hp: &[u8; 32]) -> bool;
    /// Whether ANY committed pointer references this lba, hp-independent — the append lap guard's question. `is_live` answers "is this exact block current"; this answers "would writing here destroy something the index still points at".
    fn is_referenced(&self, lba: u64) -> bool;
}

/// The nothing-is-referenced oracle: genesis paths and tests, where no committed index exists to lap.
pub struct NoLive;

impl Liveness for NoLive {
    fn is_live(&self, _lba: u64, _hp: &[u8; 32]) -> bool {
        false
    }
    fn is_referenced(&self, _lba: u64) -> bool {
        false
    }
}

/// A live block that moved during a reap window: the caller must update its index (batched into the retiring spine commit).
#[derive(Debug, Clone, PartialEq)]
pub struct Reloc {
    pub hp: [u8; 32],
    pub from: u64,
    pub to: u64,
}

/// Two-cursor state for one tract. Pure state — the mirror is borrowed per operation so the spine ring (which owns the mirror's lower blocks) and the tract can interleave.
pub struct Tract {
    /// Device lba where the tract begins (= N on host; G#C0000 on ferros).
    pub base: u64,
    /// Tract length in blocks. Arbitrary — never assumed power of two.
    pub len: u64,
    /// Append head: monotone total blocks appended since genesis. Wrapped position = plow % len.
    pub plow: u64,
    /// Cleaning head: monotone total blocks retired since genesis. reap ≤ plow ≤ reap + len.
    pub reap: u64,
    /// Absolute append budget (monotone domain). Recomputed by the vault from the last k spine entries: min(reap_i + len_i). None = unfenced (genesis era, fewer than k commits).
    pub fence_limit: Option<u64>,
    /// Whether the put reserve is waived (`Vault::with_reserve_waived`): while a removal writes its index and lists, which the reserve is there for (ferros's Pro, 2026-11-23: the hold's remove deleted a still's body and then could not rewrite the page its card was on).
    pub reserve_waived: bool,
    /// Runs of the tract the plow never writes and the reap never moves, as (first position, blocks): the spine's residences on the migrating profile (the one it lives in, the one before while the rollback fence still covers entries there, the one reserved ahead; RING.md "Migrating Rings", the owner 2026-12-10: residences come from the tract's own clean space, no band).
    /// And the tract extents' runs, on either profile (`Vault::extent_reserve`: a large writer's raw blocks, held for as long as the extent's leaf stands and until the fence lets a removed one go).
    /// None wraps the tract's end and no two overlap (the vault reserves them so). Empty on a host-profile vault with no extents, where everything below reduces to what it was.
    /// A held block is in no live set, so the reap's classification passes over it as it passes over garbage; the plow steps over it where an append meets it ([`Self::append_with`]).
    pub held: Vec<(u64, u64)>,
    /// Whether appends are placed at the back of the clean stretch, not at the plow (ferros docs/ONE-VAULT.md "Clips in the tract: the two-ended write"; the owner, 2026-12-27).
    /// Set while a clip is open: the clip grows forward from the plow as a held run, and every other append lands just below the stretch's top ([`Self::append_back`]), so the two meet only when the tract is full.
    pub back: bool,
}

impl Tract {
    /// Whether a tract position lies in a held run.
    pub fn is_held(&self, pos: u64) -> bool {
        self.held.iter().any(|&(s, n)| pos >= s && pos - s < n)
    }

    /// How many of the `count` positions from the monotone cursor `from` onward are held.
    pub fn held_in(&self, from: u64, count: u64) -> u64 {
        self.runs_in(&self.held, from, count)
    }

    /// How many of the `count` positions from the monotone cursor `from` onward lie in `runs` (tract positions and lengths, none wrapping the tract's end, no two overlapping): [`Self::held_in`] for any such list.
    pub fn runs_in(&self, runs: &[(u64, u64)], from: u64, count: u64) -> u64 {
        if runs.is_empty() {
            return 0;
        }
        // A lap or more passes every position, so every held block: the answer for a whole lap, not a limit on the caller (the cursors keep clean space and fence room within one lap).
        if count >= self.len {
            return runs.iter().map(|&(_, n)| n).sum();
        }
        let p = from % self.len;
        // The positions as one stretch, or two where they pass the tract's end.
        // WHY the min and the saturating_sub: they are the split of a stretch that wraps, not guards. `p < len` and `count < len`, so `p + count < 2 * len`: the first part ends at the tract's end or sooner, and the second is what is left past it, nothing when the stretch does not reach the end.
        // PROOF: without them a stretch that wraps would be counted against positions past the tract's end, which no held run names, and the held blocks at the tract's start would be missed: the plow would then be let onto a reserved residence.
        // WHY the max and min below: the overlap of two intervals is [max of the starts, min of the ends), empty when that is not an interval.
        let first = (p, (p + count).min(self.len));
        let second = (0, (p + count).saturating_sub(self.len));
        let mut total = 0;
        for &(s, n) in runs {
            for (lo, hi) in [first, second] {
                let (a, b) = (lo.max(s), hi.min(s + n));
                if a < b {
                    total += b - a;
                }
            }
        }
        total
    }

    /// The fence's room for appends: the blocks from the plow to the fence limit that an append can take (held ones stepped over). None while unfenced.
    pub fn fence_room(&self) -> Option<u64> {
        // WHY saturating_sub: a plow at or past the limit has no room, and the answer is then zero.
        // PROOF: the limit is the least `reap + len` of the last K generations and a grow or a rebuild can leave it behind the plow (`append_with` refuses appends there with TractFull by the same comparison); a plain subtraction would wrap to a huge room and let an append overwrite blocks the rollback targets still name.
        self.fence_limit.map(|l| {
            let gross = l.saturating_sub(self.plow);
            gross - self.held_in(self.plow, gross)
        })
    }

    pub fn position(&self) -> u64 {
        self.plow % self.len
    }

    pub fn lap(&self) -> u64 {
        self.plow / self.len
    }

    /// Blocks of clean space (no live content, appendable modulo the fence): the stretch from the plow round to the reap, less the held blocks in it, which no append takes.
    pub fn clean_blocks(&self) -> u64 {
        let gross = self.len - (self.plow - self.reap);
        gross - self.held_in(self.plow, gross)
    }

    /// Clean blocks a value's own blocks (its furrows and leaf, a lone value) may never take on a device of a fixed size: a sixteenth of the tract (ferros's Pro, 2026-11-23: a vault filled to its last block refused every write, its deletes too). The index's flush, the spine, a delete and the reap's survivors may use it, so a full vault can always remove what it holds and reap the space back. A sixteenth, measured (tests/full.rs `deletes_in_a_dense_full_vault`, devices of 2^14 to 2^16 blocks): the reap that turns removals back into room walks the ring from its head, moving every live block between it and the freed ones, and each move rewrites index blocks of its owner; at a sixty-fourth the removals' own index paths and those moves ran the room out before the freed blocks were reached, at a sixteenth they never came near it.
    pub fn put_reserve(&self) -> u64 {
        // WHY the floor (2^9 blocks, 2 MiB): the reap moves survivors in windows no larger than the clean space allows, and each window's commit rewrites a leaf and its index path for every owner it moves; under a few hundred blocks those rewrites cost as much as the window frees (the same test at 4096 blocks). Only fixed devices keep a reserve, and theirs are far larger (the vault process's tract about 2^21 blocks, the kernel's 2^16).
        (self.len >> 4).max(1 << 9)
    }

    /// Append `blocks` contiguously at the plow (already sealed by the layer above).
    /// Returns the tract-relative lbas, in order — consecutive positions, wrapping at most once. Checks space, fence AND liveness BEFORE staging a byte: a refused append has no side effects. The blocks are staged in the mirror and reach the devices, verified, before the next spine write.
    pub fn append<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        live: &dyn Liveness,
        blocks: &[Block],
    ) -> Result<Vec<u64>> {
        self.append_with(mirror, live, blocks.len() as u64, |i| blocks[i as usize])
    }

    /// [`Self::append`] without the caller's copy of the blocks: block `i` is made by `make(i)` and staged as it is made, after every check has passed (so a refused append makes and stages nothing). A large value is then held once, in the staging, instead of once in the caller's vector and again there (2026-10-26: a 2.78 MB put peaked at 3.3x the value in the heap, and ran the ferros kernel's out).
    pub fn append_with<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        live: &dyn Liveness,
        n: u64,
        mut make: impl FnMut(u64) -> Block,
    ) -> Result<Vec<u64>> {
        if self.back {
            return self.append_back(mirror, live, n, make);
        }
        if n > self.clean_blocks() {
            return Err(Error::TractFull);
        }
        // The stretch of the tract the append covers: its `n` blocks and the held blocks it steps over (a spine residence in its path). With nothing held it is `n`.
        // It ends: `n` is at most the clean blocks that are not held (the check above), so each pass's stretch stays within the clean space, and a stretch only grows from pass to pass.
        let mut span = n;
        loop {
            let over = self.held_in(self.plow, span);
            if span - over == n {
                break;
            }
            span = n + over;
        }
        if let Some(limit) = self.fence_limit {
            if self.plow + span > limit {
                return Err(Error::Fenced(self.plow));
            }
        }
        // THE LAP GUARD (field 2026-09-03: Leviathan's 43 danglings, no bad byte anywhere — the pointers were wrong, and blind appends turned wrong pointers into destroyed values). The clean invariant says no live block sits in [plow, reap+len); every historical loss class (missed repoint, cursor desync, pre-fix tombstone reuse) ends with exactly that broken, and the append is the moment breakage becomes loss. One map lookup per block makes lapping physically impossible: refuse before writing, emit so the embedder's log names the averted lap, and surface TractFull — the caller's ladder grows, the grow barrier realigns cursors onto provably live-free space, and the referenced bytes survive untouched.
        let mut placed: Vec<u64> = Vec::with_capacity(n as usize);
        let mut i = 0;
        while i < span {
            let pos = (self.plow + i) % self.len;
            // A held run is stepped over whole, not block by block: an extent can be millions of blocks (`Vault::extent_reserve`).
            // The step stays inside the stretch: `span` is the least stretch holding `n` blocks that are not held, so its last block is not held, and no held run wraps the tract's end.
            if let Some(&(s, hn)) = self.held.iter().find(|&&(s, hn)| pos >= s && pos - s < hn) {
                i += s + hn - pos;
                continue;
            }
            if live.is_referenced(pos) {
                mirror.emit(crate::events::StorageEvent::LiveLapAverted { lba: pos });
                return Err(Error::TractFull);
            }
            placed.push(pos);
            i += 1;
        }
        // Staged, not written: the commit that will reference these writes them out first (Mirror::stage / drain).
        mirror.reserve_staged(n as usize);
        for (i, &pos) in placed.iter().enumerate() {
            let b = make(i as u64);
            mirror.stage_one(self.base + pos, &b);
        }
        self.plow += span;
        Ok(placed)
    }

    /// The top of the stretch an append may take, as a monotone cursor: the reap's edge, or the fence limit where that is lower (the blocks between them are clean, and the last K generations still name them).
    pub fn top(&self) -> u64 {
        let edge = self.reap + self.len;
        // WHY the min: an append must stay under two limits at once, the clean space's end and the fence, and the lower one binds.
        // PROOF: taking the reap's edge alone would place a back append on blocks a rollback target still names, and a rollback to it would read the newer value's bytes as its own.
        self.fence_limit.map_or(edge, |l| l.min(edge))
    }

    /// [`Self::append_with`] while [`Self::back`] is set: the `n` blocks go just below [`Self::top`], in rising order, and the reap's cursor steps back to them.
    /// The reap stepping back is what keeps the engine's one rule whole: the clean stretch is still exactly `[plow, reap + len)`, only shorter from the top, so the lap guard, the cursors' order and a later open's derived reap (`derive_reap`: the nearest live block ahead of the plow) need nothing new.
    /// The blocks between the old top and the old reap's edge (clean, fenced) are then behind the reap as dead blocks, which it passes over when it runs again.
    /// Held runs in the way (a spine residence reserved in the clean space) are stepped over, downward. The plow does not move.
    /// Refused with nothing staged: `TractFull` where the blocks do not fit between the plow and the top, `Fenced` where the fence has left no stretch there.
    fn append_back<A: BlockDev, B: BlockDev>(&mut self, mirror: &mut Mirror<A, B>, live: &dyn Liveness, n: u64, mut make: impl FnMut(u64) -> Block) -> Result<Vec<u64>> {
        let top = self.top();
        // WHY: the stretch below the top is `top - plow` blocks, and a fence limit can lie behind the plow (see `fence_room`). PROOF: a plain subtraction would wrap there and the walk below would place blocks over live content behind the plow.
        if top <= self.plow {
            return Err(if self.fence_limit.is_some_and(|l| l <= self.plow) { Error::Fenced(self.plow) } else { Error::TractFull });
        }
        // WHY: the new reap is the lowest block taken, less a tract's length, and that block is at or above the plow. PROOF: with the plow on its first lap (below one length) the difference would go below zero and wrap; the vault lifts both cursors a lap before it sets `back` (`Vault::extent_open`), and an engine that did not is refused here.
        if self.plow < self.len {
            return Err(Error::Corrupt("a back append before the cursors were lifted a lap".into()));
        }
        // Walk down from the top, taking the blocks that are not held, until `n` are taken or the plow is met.
        let mut placed: Vec<u64> = Vec::with_capacity(n as usize);
        let mut cur = top;
        while (placed.len() as u64) < n {
            if cur == self.plow {
                return Err(Error::TractFull);
            }
            let pos = (cur - 1) % self.len;
            // A held run is stepped over whole (an extent can be millions of blocks), never past the plow: the open clip's own run starts at the plow, and meeting it is the tract being full.
            if let Some(&(s, _)) = self.held.iter().find(|&&(s, hn)| pos >= s && pos - s < hn) {
                let step = pos - s + 1;
                // WHY: the run's first block can lie below the plow's position only for a run the plow is inside, which the vault never makes; the comparison keeps the cursor from passing the plow either way. PROOF: without it `cur` could go below the plow and the next pass would take live blocks behind it.
                if step > cur - self.plow {
                    return Err(Error::TractFull);
                }
                cur -= step;
                continue;
            }
            if live.is_referenced(pos) {
                mirror.emit(crate::events::StorageEvent::LiveLapAverted { lba: pos });
                return Err(Error::TractFull);
            }
            placed.push(pos);
            cur -= 1;
        }
        placed.reverse();
        mirror.reserve_staged(n as usize);
        for (i, &pos) in placed.iter().enumerate() {
            let b = make(i as u64);
            mirror.stage_one(self.base + pos, &b);
        }
        self.reap = cur - self.len;
        // The fence follows the back down at once: the generations to come record the lowered reap, and until one lands the limit kept here must not stay above the blocks just taken.
        if let Some(l) = self.fence_limit.as_mut() {
            *l = cur.min(*l);
        }
        Ok(placed)
    }

    /// O(1) delete: zero the block on both mirrors. The index entry goes stale and the slot is reaped later (per VAULT.md, "no tombstones needed" — flash erases to zero, zero IS the deleted state).
    pub fn zero_delete<A: BlockDev, B: BlockDev>(
        &mut self,
        mirror: &mut Mirror<A, B>,
        lba: u64,
    ) -> Result<()> {
        if lba >= self.len {
            return Err(Error::Bounds(lba));
        }
        mirror.write_verified(self.base + lba, &crate::block::ZERO_BLOCK)
    }

    /// [`Self::read`] thru the mirror's index cache — the index walk's reads (see [`Mirror::read_cached`]).
    pub fn read_cached<A: BlockDev, B: BlockDev>(&self, mirror: &mut Mirror<A, B>, lba: u64, buf: &mut Block) -> Result<()> {
        if lba >= self.len {
            return Err(Error::Bounds(lba));
        }
        mirror.read_cached(self.base + lba, buf)
    }

    /// [`Self::read_cached`] for several tract positions at once ([`Mirror::read_cached_many`]: the misses read together).
    pub fn read_cached_many<A: BlockDev, B: BlockDev>(&self, mirror: &mut Mirror<A, B>, lbas: &[u64], out: &mut [Block]) -> Result<()> {
        let mut dev: Vec<u64> = Vec::with_capacity(lbas.len());
        for &lba in lbas {
            // WHY: each position is a pointer read off a checked node; one past the tract would read another region's blocks (the same refusal as `read_cached`).
            if lba >= self.len {
                return Err(Error::Bounds(lba));
            }
            dev.push(self.base + lba);
        }
        mirror.read_cached_many(&dev, out)
    }

    /// Consecutive tract blocks from `lba` as one read (no ring wrap inside: callers cut their runs at consecutive positions, which a wrap breaks).
    pub fn read_run<A: BlockDev, B: BlockDev>(&self, mirror: &mut Mirror<A, B>, lba: u64, out: &mut [Block]) -> Result<()> {
        // WHY/PROOF: `lba` is a furrow position read off a leaf block; `lba + out.len()` wrapped for an lba near u64::MAX, passed the old compare, and `base + lba` then wrapped into the spine; the subtraction form checks lba first so `len - lba` is defined, and forms no sum.
        if lba >= self.len || out.len() as u64 > self.len - lba {
            return Err(Error::Bounds(lba));
        }
        mirror.read_run(self.base + lba, out)
    }

    /// Scattered tract blocks with reads in flight together ([`Mirror::read_many`]).
    pub fn read_many<A: BlockDev, B: BlockDev>(&self, mirror: &mut Mirror<A, B>, lbas: &[u64], out: &mut [Block]) -> Result<()> {
        let mut dev: Vec<u64> = Vec::with_capacity(lbas.len());
        for &lba in lbas {
            if lba >= self.len {
                return Err(Error::Bounds(lba));
            }
            dev.push(self.base + lba);
        }
        mirror.read_many(&dev, out)
    }

    /// [`Self::read_many`] by the mirror's warm path ([`Mirror::read_many_warm`]), and whether the blocks came that way.
    pub fn read_many_warm<A: BlockDev, B: BlockDev>(&self, mirror: &mut Mirror<A, B>, lbas: &[u64], out: &mut [Block]) -> Result<bool> {
        let mut dev: Vec<u64> = Vec::with_capacity(lbas.len());
        for &lba in lbas {
            if lba >= self.len {
                return Err(Error::Bounds(lba));
            }
            dev.push(self.base + lba);
        }
        mirror.read_many_warm(&dev, out)
    }

    /// Plain read of a tract block (callers verify content at their own layer).
    pub fn read<A: BlockDev, B: BlockDev>(
        &self,
        mirror: &mut Mirror<A, B>,
        lba: u64,
        buf: &mut Block,
    ) -> Result<()> {
        if lba >= self.len {
            return Err(Error::Bounds(lba));
        }
        mirror.read(self.base + lba, buf)
    }
}
