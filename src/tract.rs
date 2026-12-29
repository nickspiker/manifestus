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
use crate::block::{Block, BlockDev, ZERO_BLOCK};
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
    /// The parities at the plow, on a WOVEN vault ([`crate::parity`]: one copy of the tract with row and column parity in it); None on a mirrored one, where everything below is what it was.
    pub weave: Option<Weave>,
}

/// A woven tract's writer state: the weaver, and the plow it stands at.
/// The plow is set from outside the tract (an open, a commit taken back, a grow), and a weaver that is not at the plow is made again from the media before the next append ([`Tract::append_with`]).
pub struct Weave {
    weaver: crate::parity::Weaver,
    /// The monotone plow the weaver's state is of; `u64::MAX` before the first append.
    at: u64,
}

impl Default for Weave {
    fn default() -> Self {
        Self { weaver: crate::parity::Weaver::new(), at: u64::MAX }
    }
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
        self.fence().map(|l| {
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
        // WHY saturating_sub: on a mirrored tract the edge is `reap + len`, at or past the plow by the cursors' order, and nothing saturates. On a woven one the edge is cut down to a span's start, and a plow inside the span the reap's edge lies in is past it.
        // PROOF: a woven plow enters only a span that is clean whole, so it is never past the cut edge on a vault this engine wrote; the cursors are read off a spine entry, and a plain subtraction on a crafted pair would wrap to a tract of clean space and let appends onto live blocks.
        let gross = self.edge().saturating_sub(self.plow);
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
        if self.weave.is_some() {
            return self.append_woven(mirror, live, n, make);
        }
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

    /// [`Self::append_with`] on a woven tract: the `n` blocks go at the plow in order, stepping over the positions kept for parity ([`crate::parity::is_reserved`]), and the parities that come due go with them.
    /// A row's parity is staged when content reaches the row's 15th position, and a span's last row when the plow steps over it; the commit's own parity is [`Self::close_woven`]'s.
    /// One position past the append is kept for that parity where the row is left open, so a commit's close never lacks its place.
    /// Refused with nothing staged, as the mirrored append is: `TractFull`, `Fenced`, and `Corrupt` for a held run or a back append, which a woven tract does not have yet.
    fn append_woven<A: BlockDev, B: BlockDev>(&mut self, mirror: &mut Mirror<A, B>, live: &dyn Liveness, n: u64, mut make: impl FnMut(u64) -> Block) -> Result<Vec<u64>> {
        use crate::parity::{column, is_reserved, row, span_start, ROW, SPAN, SPAN_ROWS};
        if self.back {
            return Err(Error::Corrupt("a woven tract takes no append at its back yet".into()));
        }
        // A held run of a woven tract is whole spans: a span is either woven, with its parity in it, or held whole and outside the parity (a thing kept twice, block beside block, or a clip's one copy), so no row or column ever has a block in it that is written in place.
        // WHY the check: the runs are the vault's, read off a root entry or a leaf. PROOF: a held run that cut a span would leave that span's rows short of positions the weaver counts on, and its parity would be written into the run.
        if self.held.iter().any(|&(s, hn)| s % SPAN != 0 || hn % SPAN != 0) {
            return Err(Error::Corrupt("a held run of a woven tract that is not whole spans".into()));
        }
        if n == 0 {
            return Ok(Vec::new());
        }
        // Where each block goes, and where the plow steps over a span's last row (`None`): nothing staged until every check has passed.
        let mut steps: Vec<Option<u64>> = Vec::with_capacity(n as usize + 1);
        let mut placed: Vec<u64> = Vec::with_capacity(n as usize);
        let mut cur = self.plow;
        // The clean stretch from the plow, held spans and all: the walk's positions are counted along it, and the held ones it steps over are part of the distance.
        // WHY saturating_sub: as in `clean_blocks`.
        let room = self.edge().saturating_sub(self.plow);
        while (placed.len() as u64) < n {
            // WHY: the walk ends when the clean space does. PROOF: without it a walk for more blocks than are clean would go on round the tract and place them on live content, which the room check after the loop would then refuse only after the lap guard had let it thru on a live set still filling.
            if cur - self.plow >= room {
                return Err(Error::TractFull);
            }
            let pos = cur % self.len;
            // A held run is stepped over whole; it is whole spans, so the plow meets it only at a span's start.
            if let Some(&(hs, hn)) = self.held.iter().find(|&&(hs, hn)| pos >= hs && pos - hs < hn) {
                cur += hs + hn - pos;
                continue;
            }
            if row(pos) == SPAN_ROWS - 1 {
                steps.push(None);
                cur += SPAN - (pos - span_start(pos));
                continue;
            }
            if column(pos) == ROW - 1 {
                cur += 1;
                continue;
            }
            if live.is_referenced(pos) {
                mirror.emit(crate::events::StorageEvent::LiveLapAverted { lba: pos });
                return Err(Error::TractFull);
            }
            steps.push(Some(pos));
            placed.push(pos);
            cur += 1;
        }
        // The position after the last block: the row's parity where the block filled the row to its 15th position, else the place kept for the commit's.
        debug_assert!(!is_reserved(placed[placed.len() - 1]));
        let reach = cur + 1 - self.plow;
        if reach > room {
            return Err(Error::TractFull);
        }
        if let Some(limit) = self.fence() {
            if self.plow + reach > limit {
                return Err(Error::Fenced(self.plow));
            }
        }
        let (base, len, plow) = (self.base, self.len, self.plow);
        // A weaver not at the plow (the first append since an open, a commit taken back, a grow) is made again from what the span holds below the plow.
        if self.weave.as_ref().expect("append_woven on a mirrored tract").at != plow {
            let at = plow % len;
            // The first write since an open is also where the blocks written last before the stop are checked (the owner, 2026-12-28: scrub upon an unclean stop; the engine has no clean stop to tell one from, so every open's first write does it).
            // A cut of power can spoil blocks written just before it, which were verified when written and are read by nobody until their values are asked for: the span the plow left last is checked whole against its parity, and the plow's own rows as the weaver reads them.
            let behind = (crate::parity::span_start(at) + len - crate::parity::SPAN) % len;
            let _ = self.scrub_span(mirror, behind);
            let weave = self.weave.as_mut().expect("append_woven on a mirrored tract");
            weave.weaver = crate::parity::Weaver::new();
            if !weave.weaver.ready_at(at) && !weave.weaver.prime(at, |p, b| mirror.read(base + p, b))? {
                mirror.emit(crate::events::StorageEvent::Scrubbed { span: crate::parity::span_start(at), written: 0, placed: false });
            }
            weave.at = plow;
        }
        let weave = self.weave.as_mut().expect("append_woven on a mirrored tract");
        mirror.reserve_staged(n as usize + (n as usize >> 3) + 1);
        let mut i = 0u64;
        for step in steps {
            match step {
                Some(pos) => {
                    let b = make(i);
                    i += 1;
                    mirror.stage_one(base + pos, &b);
                    if let Some((at, parity)) = weave.weaver.wrote(pos, &b) {
                        mirror.stage_one(base + at, &parity);
                    }
                }
                None => {
                    for (at, parity) in weave.weaver.seal() {
                        mirror.stage_one(base + at, &parity);
                    }
                }
            }
        }
        // Past the row's parity where the last block filled the row; at the place kept for the commit's parity otherwise.
        let filled = column(placed[placed.len() - 1]) == ROW - 2;
        self.plow = if filled { cur + 1 } else { cur };
        self.weave.as_mut().expect("checked above").at = self.plow;
        Ok(placed)
    }

    /// A commit's end on a woven tract: the parity of what the commit put into the row at the plow, staged at the plow, which moves one on. Nothing on a mirrored tract, and nothing where the row holds nothing since its last parity.
    /// Its place was kept by the append ([`Self::append_woven`]), so it is neither refused nor checked here.
    pub fn close_woven<A: BlockDev, B: BlockDev>(&mut self, mirror: &mut Mirror<A, B>) {
        let (base, len, plow) = (self.base, self.len, self.plow);
        let Some(weave) = self.weave.as_mut() else { return };
        if weave.at != plow {
            return;
        }
        if let Some((at, parity)) = weave.weaver.close(plow % len) {
            mirror.stage_one(base + at, &parity);
            self.plow = plow + 1;
            weave.at = self.plow;
        }
    }

    /// The block at tract position `lba` made again from its span's parity, for a reader whose copy failed its check; `holds` is that check (the block's hash against the one its parent names, or a furrow's seal, owner and index).
    /// The made block is written back to its position, verified, so the next read finds it; where that write fails the block is still the answer and the event says so ([`crate::events::StorageEvent::Mended`]).
    /// `Err(Corrupt)` on a mirrored tract, which has no parity, and where the parity does not make the block again.
    pub fn mend<A: BlockDev, B: BlockDev>(&self, mirror: &mut Mirror<A, B>, lba: u64, holds: impl Fn(&Block) -> bool) -> Result<Block> {
        if self.weave.is_none() {
            return Err(Error::Corrupt("a mirrored tract has no parity to mend from".into()));
        }
        if lba >= self.len {
            return Err(Error::Bounds(lba));
        }
        if self.is_held(lba) {
            return Err(Error::Corrupt("a held span has no parity to mend from".into()));
        }
        let (base, len) = (self.base, self.len);
        let made = crate::parity::mend(
            lba,
            |p, b| {
                // WHY/PROOF: a row and a column of a position inside the tract lie inside it, the tract being whole spans (held at every open); the check is for a tract a crafted entry gave another length, where a line would read into another region of the device.
                if p >= len {
                    return Err(Error::Bounds(p));
                }
                mirror.read(base + p, b)
            },
            holds,
        );
        match made {
            Ok((block, _)) => {
                let written = mirror.write_verified(base + lba, &block).is_ok();
                mirror.emit(crate::events::StorageEvent::Mended { lba, written });
                // A span that lost one block is the likeliest to have lost another: its parity is checked whole now, while one more loss can still be placed (the owner, 2026-12-28: scrub the span a read just mended a block in).
                // What that finds is the event's to say; the read has its block either way.
                if written {
                    let _ = self.scrub_span(mirror, crate::parity::span_start(lba));
                }
                Ok(block)
            }
            Err(e) => {
                mirror.emit(crate::events::StorageEvent::MendRefused { lba });
                Err(e)
            }
        }
    }

    /// Whether the span starting at tract position `span` is one the plow has written and left: its last row is written, so it checks against its own parity ([`crate::parity::scrub_span`]).
    /// The span the plow stands in has no last row yet, and on the tract's first pass the spans ahead of the plow hold whatever the device held before the vault.
    pub fn span_sealed(&self, span: u64) -> bool {
        let at = crate::parity::span_start(self.plow % self.len);
        // A held span has no parity: what it holds is kept twice or is a clip's one copy.
        span != at && (self.plow >= self.len || span < at) && !self.is_held(span)
    }

    /// One span checked against its own parity, with no hash, and what the parity can place written back, verified: the span starting at tract position `span`.
    /// `Ok(None)` for a span that is not to be checked ([`Self::span_sealed`]) and on a mirrored tract; else what was found, which is also emitted where the span did not hold ([`crate::events::StorageEvent::Scrubbed`]).
    /// A block that cannot be read is taken as zeros: its row and its column then fail by its true content, and it is placed and written like any other loss.
    pub fn scrub_span<A: BlockDev, B: BlockDev>(&self, mirror: &mut Mirror<A, B>, span: u64) -> Result<Option<crate::parity::Scrubbed>> {
        use crate::parity::{Scrubbed, SPAN};
        if self.weave.is_none() || !self.span_sealed(span) {
            return Ok(None);
        }
        // WHY/PROOF: `span` is the caller's; one that is not a span's start inside the tract would read 256 blocks across two spans or past the tract's end into another region of the device.
        if span % SPAN != 0 || span >= self.len {
            return Err(Error::Bounds(span));
        }
        let mut held = alloc::vec![ZERO_BLOCK; SPAN as usize];
        for (i, b) in held.iter_mut().enumerate() {
            if mirror.read(self.base + span + i as u64, b).is_err() {
                *b = ZERO_BLOCK;
            }
        }
        let found = crate::parity::scrub_span(&held);
        match &found {
            Scrubbed::Clean => {}
            Scrubbed::Mended(writes) => {
                for (p, b) in writes {
                    mirror.write_verified(self.base + span + p, b)?;
                }
                mirror.emit(crate::events::StorageEvent::Scrubbed { span, written: writes.len() as u64, placed: true });
            }
            Scrubbed::Unplaced => mirror.emit(crate::events::StorageEvent::Scrubbed { span, written: 0, placed: false }),
        }
        Ok(Some(found))
    }

    /// The top of the stretch an append may take, as a monotone cursor: the reap's edge, or the fence limit where that is lower (the blocks between them are clean, and the last K generations still name them).
    pub fn top(&self) -> u64 {
        let edge = self.edge();
        // WHY the min: an append must stay under two limits at once, the clean space's end and the fence, and the lower one binds.
        // PROOF: taking the reap's edge alone would place a back append on blocks a rollback target still names, and a rollback to it would read the newer value's bytes as its own.
        self.fence().map_or(edge, |l| l.min(edge))
    }

    /// The end of the clean stretch, as a monotone cursor: the reap's edge, `reap + len`.
    /// On a woven tract, that edge cut down to the start of the span it lies in: the plow enters a span only when the whole of it is clean, since a row's parity is the XOR of the row from its first position and a span's last row the XOR of every row above it, and a block of an earlier pass still live in either would lose the parity that covers it (the dead block rule: nothing in a span is written over while anything in it lives).
    pub fn edge(&self) -> u64 {
        let edge = self.reap + self.len;
        if self.weave.is_some() { edge & !(crate::parity::SPAN - 1) } else { edge }
    }

    /// The fence limit an append stays under; on a woven tract cut down to a span's start, as the edge is and for the same reason.
    pub fn fence(&self) -> Option<u64> {
        let woven = self.weave.is_some();
        self.fence_limit.map(|l| if woven { l & !(crate::parity::SPAN - 1) } else { l })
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
