//! Write-verify-then-mirror, per RING.md verbatim.
//!
//! Never write to the second device until the first is verified. A block is "written" only after it has been read back and compared — an unverified byte is not a written byte. A generation is committed when at least one device holds a verified copy.
//!
//! Failure semantics:
//! - Primary write/verify fails → retry once → hard error, secondary untouched (RING.md: "do not proceed").
//! - Secondary fails → dropped for the session, `degraded` flips, the op succeeds — the primary has it.
//!
//! The comparison is byte equality against the just-written buffer — strictly stronger than the kernel's BLAKE3-against-expected-hash check (we hold both byte strings; the kernel holds only the hash).
//!
//! Hybrid write path: the bulk *data* blocks of a commit go through [`Mirror::write_verified_batch`], which writes both rings concurrently (each ring is its own disk — the ferros two-device case, in software for now) and verifies both, reconciled with the same primary-authoritative rule. The single-block [`Mirror::write_verified`] stays sequential and is what the authoritative spine commit uses, so "one device defines the committed generation" is unchanged.

use alloc::boxed::Box;
use alloc::vec::Vec;
use crate::block::{Block, BlockDev, ZERO_BLOCK};
use crate::error::{Error, Result};
use crate::events::{EventSink, NullSink, StorageEvent};

/// Below this many blocks a batch writes sequentially — spawning threads to mirror a handful of 4KB blocks costs more than it saves. Bulk writes (furrow shards, large flushes) clear it easily; a prototype knob to tune against benchmarks.
#[cfg(feature = "std")]
const PAR_BATCH_THRESHOLD: usize = 4;

/// Write + verify every block of a batch on one device, with a device-local scratch (so concurrent device threads never share the read-back buffer).
/// ONE flush for the whole batch, not one per block (field 2026-08-25: per-block F_FULLFSYNC made a one-note put cost 12-20 drive-cache flushes — a flat, size-independent 0.3-1.4s; ferros boots faster). The crash contract needs ORDERING (everything a spine entry references on media before the spine lands), which the caller's final spine write_one still provides; the media read-back property (F_NOCACHE) is preserved because verification happens AFTER the single flush. A verify miss retries write+flush+verify once for just the failed block — write_one's exact discipline, paid only on damage.
/// Consecutive positions go as one run each way (BlockDev::write_run / read_run): a commit's appends are runs, and one I/O per 4KB block was a device round trip each.
/// The read-back goes VERIFY_RUN blocks at a time, so the verification never holds more than that beside the batch, whatever the run's length (a reap window's survivors can be thousands of blocks, and the ferros kernel's own vault runs this in a 12 MiB heap).
fn write_each<D: BlockDev>(dev: &mut D, blocks: &[(u64, &Block)]) -> Result<()> {
    let mut scratch = ZERO_BLOCK;
    let runs = runs_of(blocks);
    for r in &runs {
        let bufs: alloc::vec::Vec<&Block> = blocks[r.clone()].iter().map(|&(_, b)| b).collect();
        dev.write_run(blocks[r.start].0, &bufs)?;
    }
    dev.flush()?;
    let mut back: alloc::vec::Vec<Block> = alloc::vec::Vec::new();
    for r in &runs {
        let mut at = r.start;
        while at < r.end {
            let n = (r.end - at).min(VERIFY_RUN);
            back.clear();
            back.resize(n, ZERO_BLOCK);
            dev.read_run(blocks[at].0, &mut back)?;
            for (i, got) in back.iter().enumerate() {
                let (lba, buf) = blocks[at + i];
                if got != buf {
                    write_one(dev, lba, buf, &mut scratch)?;
                }
            }
            at += n;
        }
    }
    Ok(())
}

/// The most blocks one read-back reads (1 MiB: one command of ferros's vault process, the largest the kernel moves in a call).
const VERIFY_RUN: usize = 1 << 8;

/// The batch cut where positions stop being consecutive: index ranges of runs.
fn runs_of(blocks: &[(u64, &Block)]) -> alloc::vec::Vec<core::ops::Range<usize>> {
    let mut out = alloc::vec::Vec::new();
    let mut start = 0;
    for i in 1..=blocks.len() {
        if i == blocks.len() || blocks[i].0 != blocks[i - 1].0 + 1 {
            out.push(start..i);
            start = i;
        }
    }
    out
}

pub struct Mirror<A: BlockDev, B: BlockDev> {
    a: Option<A>,
    b: Option<B>,
    degraded: bool,
    scratch: Block,
    /// Outbound event sink. Defaults to [`NullSink`]; the embedder attaches its own via [`Mirror::with_events`] (Photon → log.vsf, kernel → Ledger::Vault). Off the hot path — emitted only when a mirror drops to degraded, never per block.
    events: Box<dyn EventSink>,
    /// Appends staged and not yet written ([`Mirror::stage`]), in order. Reads see them first; every other write, a flush and a grow write them out before themselves, as one verified batch — so a spine entry still lands only after everything it can reference is verified on media.
    /// Kept as batches, each allocated once at its size and never grown: one vector of every staged block reallocated as appends arrived, and a large value's furrows plus the one leaf after them briefly held the furrows twice (2026-10-26: a 2.78 MB put peaked at 5.7x the value). No batch is empty.
    pending: Vec<Vec<(u64, Block)>>,
    /// Blocks the index walk read ([`Mirror::read_cached`]): position, last use, contents; sorted by position. Any write to a position drops it, so a hit is exactly what the device holds. The walk re-read the same nodes from the media on every get and put (2026-10-25: thirty-odd single-block reads a put).
    cache: Vec<(u64, u64, Box<Block>)>,
    uses: u64,
    /// Staged positions whose blocks join the cache once written and verified ([`Mirror::keep_cached`]): the index nodes a commit writes, which the next walk reads first (2026-11-22, ferros's Pro: each commit's new nodes were read back from the media a block a call by the next batch's walks).
    keep: Vec<u64>,
    /// The most blocks the cache holds ([`Mirror::with_cache_blocks`]).
    cache_most: usize,
    /// Where the two devices stop being copies of each other and carry alternate blocks of one copy ([`Mirror::alternate_from`]); None for a mirror, where every position is on both.
    lanes: Option<u64>,
}

/// Which device a position is on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Both,
    A,
    B,
}

/// Blocks the index cache holds unless the opener says otherwise ([`Mirror::with_cache_blocks`]): 4 MB.
const CACHE_BLOCKS: usize = 1 << 10;

impl<A: BlockDev, B: BlockDev> Mirror<A, B> {
    pub fn new(a: A, b: B) -> Self {
        Self {
            a: Some(a),
            b: Some(b),
            degraded: false,
            scratch: ZERO_BLOCK,
            events: Box::new(NullSink),
            pending: Vec::new(),
            cache: Vec::new(),
            uses: 0,
            keep: Vec::new(),
            cache_most: CACHE_BLOCKS,
            lanes: None,
        }
    }

    /// Attach an event sink. Builder-style so no construction call site changes — the default is silent.
    pub fn with_events(mut self, sink: Box<dyn EventSink>) -> Self {
        self.events = sink;
        self
    }

    /// The most blocks the index cache may hold, for an opener with the memory to keep a whole index: a host vault of gigabytes holds its tree in some thousands of blocks, and at the default every get read most of its walk from the media again (photon, 2026-12-27: 2 to 3 ms a get on a SATA SSD).
    pub fn with_cache_blocks(mut self, most: usize) -> Self {
        self.cache_most = most;
        self
    }

    /// From position `base` on, the two devices carry alternate blocks of ONE copy (a woven vault over two halves; the owner, 2026-12-27 and 2026-12-28: "the first vault carries even numbered blocks and second carries odd", "alternate 4kB blocks"): position `base + q` is block `base + q / 2` of the first device where `q` is even and of the second where it is odd. Below `base` every position is on both, as in a mirror (the ring).
    /// Every call here takes positions of that one space, so nothing above the mirror changes: a run of it is two runs, one a device.
    /// A thing kept twice in that space (a spine residence, a kernel) is written at an even position and the odd one after it, which is the same block of both devices: what a reader of either device alone finds as its copy (ferros's seed).
    /// Both devices are needed from then on: neither holds the copy, so one that fails is the failure of the write, not a mirror degraded.
    pub fn alternate_from(&mut self, base: u64) -> Result<()> {
        if self.a.is_none() || self.b.is_none() {
            return Err(Error::Corrupt("one copy alternating over two devices needs both".into()));
        }
        debug_assert!(self.pending.is_empty(), "the layout set with appends staged");
        self.cache.clear();
        self.lanes = Some(base);
        Ok(())
    }

    /// Whether the devices carry alternate blocks of one copy ([`Self::alternate_from`]).
    pub fn alternating(&self) -> bool {
        self.lanes.is_some()
    }

    /// The device, or both, that holds position `lba`, and its block there.
    fn place(&self, lba: u64) -> (Side, u64) {
        match self.lanes {
            Some(base) if lba >= base => {
                let q = lba - base;
                (if q & 1 == 0 { Side::A } else { Side::B }, base + (q >> 1))
            }
            _ => (Side::Both, lba),
        }
    }

    /// A batch of positions as each device's own batch, in the order given: what is on both goes to both.
    fn split<'b>(&self, blocks: &[(u64, &'b Block)]) -> (Vec<(u64, &'b Block)>, Vec<(u64, &'b Block)>) {
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for &(lba, buf) in blocks {
            match self.place(lba) {
                (Side::Both, at) => {
                    a.push((at, buf));
                    b.push((at, buf));
                }
                (Side::A, at) => a.push((at, buf)),
                (Side::B, at) => b.push((at, buf)),
            }
        }
        (a, b)
    }

    /// The blocks of one device a count of positions of the one space takes: the ring's, and half of what is past it, rounded up.
    fn device_blocks(&self, blocks: u64) -> u64 {
        match self.lanes {
            Some(base) if blocks > base => base + (blocks - base).div_ceil(2),
            _ => blocks,
        }
    }

    /// The positions of the one space a device of `blocks` blocks gives: the ring's, and twice what is past it.
    fn space_blocks(&self, blocks: u64) -> u64 {
        match self.lanes {
            // A device with no end of its own says so with the largest count, which stays that.
            Some(base) if blocks > base && blocks != u64::MAX => base + ((blocks - base) << 1),
            _ => blocks,
        }
    }

    /// A block just read from the media at `lba` joins the cache while there is room, and puts nothing out: the open's walk reads the whole tree ([`crate::hamt::Hamt::walk_tree_step`]), and the gets after it find their nodes here.
    pub fn keep_read(&mut self, lba: u64, b: &Block) {
        if self.cache.len() < self.cache_most && !self.pending.iter().flatten().any(|(l, _)| *l == lba) {
            self.cache_put(lba, b);
        }
    }

    /// Assemble from whatever survived open — a missing mirror starts the session degraded. Errors if neither device is present.
    pub fn from_parts(a: Option<A>, b: Option<B>) -> Result<Self> {
        if a.is_none() && b.is_none() {
            return Err(Error::Corrupt("mirror requires at least one device".into()));
        }
        let degraded = a.is_none() || b.is_none();
        Ok(Self {
            a,
            b,
            degraded,
            scratch: ZERO_BLOCK,
            events: Box::new(NullSink),
            pending: Vec::new(),
            cache: Vec::new(),
            uses: 0,
            keep: Vec::new(),
            cache_most: CACHE_BLOCKS,
            lanes: None,
        })
    }

    /// Stage appended blocks (the tract's appends, which no committed generation references): written, flushed and verified together by the next [`Self::drain`], which every other write, flush and grow runs first. A commit's furrows, leaves and index nodes thus go out as one batch per device — one flush each, contiguous runs as one I/O — instead of a write-flush-verify round per append (2026-10-25: about six sequential drive flushes per put, 35-90 ms on a desktop SSD).
    pub fn stage(&mut self, blocks: &[(u64, &Block)]) {
        if blocks.is_empty() {
            return;
        }
        let mut batch = Vec::with_capacity(blocks.len());
        for &(lba, b) in blocks {
            self.forget(lba);
            batch.push((lba, *b));
        }
        self.pending.push(batch);
    }

    /// Room for `n` blocks in a batch of their own, for the [`Self::stage_one`] calls that follow (a caller that makes its blocks one at a time, and need not hold them all first).
    pub fn reserve_staged(&mut self, n: usize) {
        if n > 0 {
            self.pending.push(Vec::with_capacity(n));
        }
    }

    /// Stage one block, into the last batch while it has room, else into a batch of its own.
    pub fn stage_one(&mut self, lba: u64, b: &Block) {
        self.forget(lba);
        match self.pending.last_mut() {
            Some(batch) if batch.len() < batch.capacity() => batch.push((lba, *b)),
            _ => {
                let mut batch = Vec::with_capacity(1);
                batch.push((lba, *b));
                self.pending.push(batch);
            }
        }
    }

    /// The staged block at `lba` joins the cache once the next [`Self::drain`] has written and verified it (an index node): the cache then holds exactly what the device holds, as a read would have put there.
    pub fn keep_cached(&mut self, lba: u64) {
        self.keep.push(lba);
    }

    /// A block written and verified at `lba` put in the cache (the least recently used goes when it is full).
    fn cache_put(&mut self, lba: u64, b: &Block) {
        self.uses += 1;
        match self.cache.binary_search_by_key(&lba, |e| e.0) {
            Ok(i) => {
                self.cache[i].1 = self.uses;
                *self.cache[i].2 = *b;
            }
            Err(_) => {
                if self.cache.len() >= self.cache_most {
                    let oldest = (0..self.cache.len()).min_by_key(|&i| self.cache[i].1).unwrap();
                    self.cache.remove(oldest);
                }
                let at = self.cache.binary_search_by_key(&lba, |e| e.0).unwrap_err();
                self.cache.insert(at, (lba, self.uses, Box::new(*b)));
            }
        }
    }

    /// A position about to be written leaves the cache.
    fn forget(&mut self, lba: u64) {
        if let Ok(i) = self.cache.binary_search_by_key(&lba, |e| e.0) {
            self.cache.remove(i);
        }
    }

    /// [`Self::read`] for the index walk, kept in a small cache of recently read blocks (the least recently used goes when it is full). For the walk's blocks only: furrows, reap windows and verification read the media.
    pub fn read_cached(&mut self, lba: u64, buf: &mut Block) -> Result<()> {
        if let Some((_, b)) = self.pending.iter().rev().flat_map(|batch| batch.iter().rev()).find(|(l, _)| *l == lba) {
            buf.copy_from_slice(b);
            return Ok(());
        }
        self.uses += 1;
        match self.cache.binary_search_by_key(&lba, |e| e.0) {
            Ok(i) => {
                self.cache[i].1 = self.uses;
                buf.copy_from_slice(&self.cache[i].2[..]);
                Ok(())
            }
            Err(_) => {
                self.read(lba, buf)?;
                if self.cache.len() >= self.cache_most {
                    let oldest = (0..self.cache.len()).min_by_key(|&i| self.cache[i].1).unwrap();
                    self.cache.remove(oldest);
                }
                let at = self.cache.binary_search_by_key(&lba, |e| e.0).unwrap_err();
                self.cache.insert(at, (lba, self.uses, Box::new(*buf)));
                Ok(())
            }
        }
    }

    /// [`Self::read_cached`] for several positions at once, `out[i]` from `lbas[i]`: staged blocks and cache hits copied, and every miss read together ([`Self::read_many`], the reads in flight at once where the device can), then kept in the cache as `read_cached` keeps a miss.
    /// For an index walk that steps several keys a level at a time ([`crate::hamt::Hamt::locate_many`]): one key's walk read its nodes one after another, a device round trip each (ferros's Pro, 2026-11-28: a kist's 49 MB capsule spent most of its 526 ms read in some two thousand single-block reads of its pieces' index paths).
    pub fn read_cached_many(&mut self, lbas: &[u64], out: &mut [Block]) -> Result<()> {
        let mut missed: Vec<usize> = Vec::new();
        for (i, &lba) in lbas.iter().enumerate() {
            if let Some((_, b)) = self.pending.iter().rev().flat_map(|batch| batch.iter().rev()).find(|(l, _)| *l == lba) {
                out[i].copy_from_slice(b);
                continue;
            }
            self.uses += 1;
            match self.cache.binary_search_by_key(&lba, |e| e.0) {
                Ok(k) => {
                    self.cache[k].1 = self.uses;
                    out[i].copy_from_slice(&self.cache[k].2[..]);
                }
                Err(_) => missed.push(i),
            }
        }
        if missed.is_empty() {
            return Ok(());
        }
        let want: Vec<u64> = missed.iter().map(|&i| lbas[i]).collect();
        let mut got: Vec<Block> = alloc::vec![ZERO_BLOCK; want.len()];
        self.read_many(&want, &mut got)?;
        for (&i, b) in missed.iter().zip(&got) {
            out[i].copy_from_slice(b);
            self.cache_put(lbas[i], b);
        }
        Ok(())
    }

    /// Write out everything staged: one verified batch on each device (see [`Self::write_verified_batch`]). A position staged twice keeps its last block.
    pub fn drain(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let pending = core::mem::take(&mut self.pending);
        // Last write wins, then position order so runs coalesce: references to the staged blocks in staging order, a stable sort keeps a position's stagings in order, and the dedup keeps the last of each. The blocks themselves are not copied (a deduplicated copy was a second copy of a large value, 2026-10-26). `dedup_by` hands (later, earlier): the later reference takes the earlier one's place.
        let mut refs: Vec<(u64, &Block)> = pending.iter().flatten().map(|(l, b)| (*l, b)).collect();
        refs.sort_by_key(|&(lba, _)| lba);
        refs.dedup_by(|later, earlier| {
            if later.0 == earlier.0 {
                *earlier = *later;
                true
            } else {
                false
            }
        });
        // A batch that fails stays staged, whole: nothing above this was told its blocks landed, reads go on seeing them as staged, and what was staged is the caller's to write again or to drop ([`Self::unstage`]).
        // Until 2026-12-11 the staging was emptied before the write, so a refused write left the vault's index naming blocks that were on no device and in no staging, and every read failed from then on (ferros crates/onevault, the store's writes meeting an older region).
        if let Err(e) = self.write_verified_batch_now(&refs) {
            drop(refs);
            self.pending = pending;
            return Err(e);
        }
        let keep = core::mem::take(&mut self.keep);
        // The lookup below is a binary search: `refs` was sorted by position and deduplicated above, so each position is there once and in order (Photon's review of 090ffae: a refs out of order would quietly keep nothing).
        debug_assert!(refs.windows(2).all(|w| w[0].0 < w[1].0), "drain: refs sorted and deduplicated by position");
        for lba in keep {
            if let Ok(i) = refs.binary_search_by_key(&lba, |e| e.0) {
                let b = *refs[i].1;
                self.cache_put(lba, &b);
            }
        }
        Ok(())
    }

    /// Drop everything staged, unwritten: the vault's answer to a write that failed, whose appends no committed generation names ([`crate::Vault`] puts itself back at its committed head and stages afresh).
    pub fn unstage(&mut self) {
        self.pending.clear();
        self.keep.clear();
    }

    /// Write `buf` at `lba` on every present device, verifying each by read-back before touching the next. See module docs for the failure matrix. Staged appends are written out first.
    pub fn write_verified(&mut self, lba: u64, buf: &Block) -> Result<()> {
        self.drain()?;
        self.forget(lba);
        let (side, lba) = self.place(lba);
        if side != Side::Both {
            return self.write_alternate(&[(lba, buf)], side);
        }
        match (self.a.as_mut(), self.b.as_mut()) {
            (Some(a), b) => {
                // Primary must land or the op fails — secondary deliberately untouched on primary failure.
                write_one(a, lba, buf, &mut self.scratch)?;
                if let Some(b) = b {
                    if write_one(b, lba, buf, &mut self.scratch).is_err() {
                        self.b = None;
                        self.degraded = true;
                        self.events.emit(StorageEvent::MirrorDegraded);
                    }
                }
                Ok(())
            }
            (None, Some(b)) => write_one(b, lba, buf, &mut self.scratch),
            (None, None) => Err(Error::Corrupt("mirror has no devices".into())),
        }
    }

    /// Erase `count` blocks from `lba` on every present device ([`BlockDev::erase`]), each device's erase read back as zeros before the next device is touched: the same order and the same failure matrix as a write (the first device must hold it or the call fails with the second untouched; a second device that fails is dropped for the session). Staged appends are written out first.
    pub fn erase(&mut self, lba: u64, count: u64) -> Result<()> {
        self.drain()?;
        for i in 0..count {
            self.forget(lba + i);
        }
        if let Some(base) = self.lanes {
            // A run past the ring is two runs, one a device; a run that crosses the ring's end is taken apart there.
            if lba + count > base {
                if lba < base {
                    self.erase(lba, base - lba)?;
                    return self.erase(base, lba + count - base);
                }
                let (q, end) = (lba - base, lba + count - base);
                // The first device holds the even positions from `q` up, the second the odd ones.
                let (a_first, a_end) = (q.div_ceil(2), end.div_ceil(2));
                let (b_first, b_end) = (q >> 1, end >> 1);
                let (a, b) = (self.a.as_mut().ok_or_else(lost)?, self.b.as_mut().ok_or_else(lost)?);
                if a_end > a_first {
                    erase_one(a, base + a_first, a_end - a_first, &mut self.scratch)?;
                }
                if b_end > b_first {
                    erase_one(b, base + b_first, b_end - b_first, &mut self.scratch)?;
                }
                return Ok(());
            }
        }
        match (self.a.as_mut(), self.b.as_mut()) {
            (Some(a), b) => {
                erase_one(a, lba, count, &mut self.scratch)?;
                if let Some(b) = b {
                    if erase_one(b, lba, count, &mut self.scratch).is_err() {
                        self.b = None;
                        self.degraded = true;
                        self.events.emit(StorageEvent::MirrorDegraded);
                    }
                }
                Ok(())
            }
            (None, Some(b)) => erase_one(b, lba, count, &mut self.scratch),
            (None, None) => Err(Error::Corrupt("mirror has no devices".into())),
        }
    }

    /// Concurrent bulk write: fan the whole batch out to both rings on separate threads (each writes + read-back-verifies its own device with a private scratch), then reconcile. The primary stays authoritative — its failure fails the op; a secondary failure drops the ring and flips `degraded`. This is the hybrid for the data-block phase of a commit; the authoritative spine commit still uses the sequential [`write_verified`]. A single device, or a batch below [`PAR_BATCH_THRESHOLD`], falls back to sequential. Per-block discipline is unchanged: write → flush → read back → compare → retry once.
    pub fn write_verified_batch(&mut self, blocks: &[(u64, &Block)]) -> Result<()> {
        self.drain()?;
        self.write_verified_batch_now(blocks)
    }

    fn write_verified_batch_now(&mut self, blocks: &[(u64, &Block)]) -> Result<()> {
        for &(lba, _) in blocks {
            self.forget(lba);
        }
        if self.lanes.is_some() {
            let (to_a, to_b) = self.split(blocks);
            return self.write_split(&to_a, &to_b);
        }
        // The parallel fan-out needs std threads; a no_std embedder always takes the sequential path below (the same write, flush, read back and compare, the primary first).
        #[cfg(feature = "std")]
        {
            let both = self.a.is_some() && self.b.is_some();
            if both && blocks.len() >= PAR_BATCH_THRESHOLD {
                let a = self.a.as_mut().unwrap();
                let b = self.b.as_mut().unwrap();
                let (a_res, b_ok) = std::thread::scope(|s| {
                    let bh = s.spawn(move || write_each(b, blocks));
                    let a_res = write_each(a, blocks);
                    (a_res, matches!(bh.join(), Ok(Ok(()))))
                });
                // Primary authoritative: the secondary's writes landed in uncommitted COW slack, so dropping the ring on failure loses nothing committed.
                a_res?;
                if !b_ok {
                    self.b = None;
                    self.degraded = true;
                    self.events.emit(StorageEvent::MirrorDegraded);
                }
                return Ok(());
            }
        }
        // Sequential (single device, a small batch, and every no_std embedder): the same one-flush-per-device discipline, the primary's whole batch written and verified before the secondary's first block is touched (RING.md: never write to the second device until the first is verified).
        // The no_std profile wrote and verified block by block until 2026-11-22: four device commands of 4 KiB per block across the two mirrors, about 29,500 for a 25 MB value (counted on the host), which at about 140 us a command is the 4.1 s a 25 MB still took to keep on ferros's Pro (the vault process's write_run and read_run move up to 1 MiB a command and were never called); now about 750.
        match (self.a.as_mut(), self.b.as_mut()) {
            (Some(a), b) => {
                write_each(a, blocks)?;
                if let Some(b) = b {
                    if write_each(b, blocks).is_err() {
                        self.b = None;
                        self.degraded = true;
                        self.events.emit(StorageEvent::MirrorDegraded);
                    }
                }
                Ok(())
            }
            (None, Some(b)) => write_each(b, blocks),
            (None, None) => Err(Error::Corrupt("mirror has no devices".into())),
        }
    }

    /// Each device's own batch written and verified, where the devices carry alternate blocks ([`Self::alternate_from`]): the first device's whole batch before the second's first block, or the two at once where there are threads and the batches are worth them.
    /// Either one failing fails the write: there is no second copy of what a device carries alone.
    fn write_split(&mut self, to_a: &[(u64, &Block)], to_b: &[(u64, &Block)]) -> Result<()> {
        let (a, b) = (self.a.as_mut().ok_or_else(lost)?, self.b.as_mut().ok_or_else(lost)?);
        #[cfg(feature = "std")]
        {
            if to_a.len() >= PAR_BATCH_THRESHOLD && to_b.len() >= PAR_BATCH_THRESHOLD {
                let (a_res, b_res) = std::thread::scope(|s| {
                    let bh = s.spawn(move || write_each(b, to_b));
                    let a_res = write_each(a, to_a);
                    (a_res, bh.join())
                });
                a_res?;
                return b_res.map_err(|_| Error::Corrupt("the second device's writer did not finish".into()))?;
            }
        }
        if !to_a.is_empty() {
            write_each(a, to_a)?;
        }
        if !to_b.is_empty() {
            write_each(b, to_b)?;
        }
        Ok(())
    }

    /// Blocks of one device alone, written and verified.
    fn write_alternate(&mut self, blocks: &[(u64, &Block)], side: Side) -> Result<()> {
        match side {
            Side::A => self.write_split(blocks, &[]),
            _ => self.write_split(&[], blocks),
        }
    }

    /// The most blocks every present device can hold ([`BlockDev::max_blocks`]): the smallest of them, as positions of the one space.
    pub fn max_blocks(&self) -> u64 {
        let a = self.a.as_ref().map_or(u64::MAX, |d| d.max_blocks());
        let b = self.b.as_ref().map_or(u64::MAX, |d| d.max_blocks());
        self.space_blocks(a.min(b))
    }

    /// Extend every present device to `new_blocks`, same failure matrix as writes: primary must grow or the op fails; a secondary that refuses is dropped for the session (`degraded` flips) — the primary carries the new geometry alone.
    pub fn grow(&mut self, new_blocks: u64) -> Result<()> {
        self.grow_with(None, new_blocks)
    }

    /// `grow`, telling each device where the committed extent ended before (`BlockDev::grow_from`): what the vault calls when it grows a tract.
    pub fn grow_from(&mut self, old_blocks: u64, new_blocks: u64) -> Result<()> {
        self.grow_with(Some(old_blocks), new_blocks)
    }

    fn grow_with(&mut self, old_blocks: Option<u64>, new_blocks: u64) -> Result<()> {
        self.drain()?;
        let (old_blocks, new_blocks) = (old_blocks.map(|o| self.device_blocks(o)), self.device_blocks(new_blocks));
        if self.lanes.is_some() {
            grow_dev(self.a.as_mut().ok_or_else(lost)?, old_blocks, new_blocks)?;
            return grow_dev(self.b.as_mut().ok_or_else(lost)?, old_blocks, new_blocks);
        }
        match (self.a.as_mut(), self.b.as_mut()) {
            (Some(a), b) => {
                grow_dev(a, old_blocks, new_blocks)?;
                if let Some(b) = b {
                    if grow_dev(b, old_blocks, new_blocks).is_err() {
                        self.b = None;
                        self.degraded = true;
                        self.events.emit(StorageEvent::MirrorDegraded);
                    }
                }
                Ok(())
            }
            (None, Some(b)) => grow_dev(b, old_blocks, new_blocks),
            (None, None) => Err(Error::Corrupt("mirror has no devices".into())),
        }
    }

    /// Read from the first healthy device. Content validation (hp / Empty / Corrupt classification) is the layer above — the mirror only routes.
    ///
    /// TODO(read-repair): "healthy" here means *present*, not *this block verified* — a Corrupt block on the primary is returned even when the sibling holds a clean copy. The intended design is relocation-not-repair (see README "Bad-block relocation"), and it SPLITS BY STORAGE PROFILE:
    ///   - Host profile (managed flash): the FTL below already remaps bad blocks, so stay stateless —
    ///     relocate forward + rewrite the ref (tract) / burn a generation (ring), re-try the sector next
    ///     pass, no tombstone map of our own.
    ///   - Kernel profile (raw NAND we manage): a bad block stays bad, so read/check a bad-block tombstone
    ///     (distinct from the deleted-zero) on both paths before write/verify; a map only if that check
    ///     proves too costly.
    /// Both rings lock-step relocate to stay byte-identical; the ref re-point (tract) / new spine entry
    /// (ring) is the commit, tombstones advisory. Needed before the calls/attachments layer (one bad block in a large recording must self-heal, not surface as Corrupt).
    pub fn read(&mut self, lba: u64, buf: &mut Block) -> Result<()> {
        // A staged append reads as staged (the last staging of the position).
        if let Some((_, b)) = self.pending.iter().rev().flat_map(|batch| batch.iter().rev()).find(|(l, _)| *l == lba) {
            buf.copy_from_slice(b);
            return Ok(());
        }
        match self.place(lba) {
            (Side::A, at) => return self.a.as_mut().ok_or_else(lost)?.read(at, buf),
            (Side::B, at) => return self.b.as_mut().ok_or_else(lost)?.read(at, buf),
            (Side::Both, _) => {}
        }
        if let Some(a) = self.a.as_mut() {
            return a.read(lba, buf);
        }
        if let Some(b) = self.b.as_mut() {
            return b.read(lba, buf);
        }
        Err(Error::Corrupt("mirror has no devices".into()))
    }

    /// Positions that are each on one device, read as two lists with each device's reads in flight together, `out[i]` from `lbas[i]`; nothing staged is looked at (the callers have).
    fn read_split(&mut self, lbas: &[u64], out: &mut [Block]) -> Result<()> {
        let (mut ia, mut ib, mut la, mut lb): (Vec<usize>, Vec<usize>, Vec<u64>, Vec<u64>) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (i, &lba) in lbas.iter().enumerate() {
            match self.place(lba) {
                (Side::B, at) => {
                    ib.push(i);
                    lb.push(at);
                }
                // What is on both is read from the first, as a mirror reads.
                (_, at) => {
                    ia.push(i);
                    la.push(at);
                }
            }
        }
        // WHY the max: one buffer serves both devices' reads in turn, so it is as long as the longer list. PROOF: sized to either list alone, the other's read would be handed a slice past its end.
        let mut got: Vec<Block> = alloc::vec![ZERO_BLOCK; la.len().max(lb.len())];
        if !la.is_empty() {
            self.a.as_mut().ok_or_else(lost)?.read_many(&la, &mut got[..la.len()])?;
            for (&i, b) in ia.iter().zip(&got) {
                out[i] = *b;
            }
        }
        if !lb.is_empty() {
            self.b.as_mut().ok_or_else(lost)?.read_many(&lb, &mut got[..lb.len()])?;
            for (&i, b) in ib.iter().zip(&got) {
                out[i] = *b;
            }
        }
        Ok(())
    }

    /// Consecutive blocks from `lba` from the first healthy device as one I/O (a value's furrows are a run); a run touching a staged append reads block by block, so the staging is seen.
    pub fn read_run(&mut self, lba: u64, out: &mut [Block]) -> Result<()> {
        let end = lba + out.len() as u64;
        if self.pending.iter().flatten().any(|(l, _)| (lba..end).contains(l)) {
            for (i, b) in out.iter_mut().enumerate() {
                self.read(lba + i as u64, b)?;
            }
            return Ok(());
        }
        if self.lanes.is_some_and(|base| end > base) {
            let lbas: Vec<u64> = (lba..end).collect();
            return self.read_split(&lbas, out);
        }
        if let Some(a) = self.a.as_mut() {
            return a.read_run(lba, out);
        }
        if let Some(b) = self.b.as_mut() {
            return b.read_run(lba, out);
        }
        Err(Error::Corrupt("mirror has no devices".into()))
    }

    /// Scattered blocks from the first healthy device, with reads in flight together ([`BlockDev::read_many`]); with appends staged, block by block so they are seen.
    pub fn read_many(&mut self, lbas: &[u64], out: &mut [Block]) -> Result<()> {
        if !self.pending.is_empty() {
            for (&lba, b) in lbas.iter().zip(out.iter_mut()) {
                self.read(lba, b)?;
            }
            return Ok(());
        }
        if self.lanes.is_some() {
            return self.read_split(lbas, out);
        }
        if let Some(a) = self.a.as_mut() {
            return a.read_many(lbas, out);
        }
        if let Some(b) = self.b.as_mut() {
            return b.read_many(lbas, out);
        }
        Err(Error::Corrupt("mirror has no devices".into()))
    }

    pub fn flush(&mut self) -> Result<()> {
        self.drain()?;
        if let Some(a) = self.a.as_mut() {
            a.flush()?;
        }
        if let Some(b) = self.b.as_mut() {
            b.flush()?;
        }
        Ok(())
    }

    /// Smallest capacity across present devices — the addressable envelope, as positions of the one space where the devices alternate.
    pub fn block_count(&self) -> u64 {
        let a = self.a.as_ref().map(|d| d.block_count());
        let b = self.b.as_ref().map(|d| d.block_count());
        match (a, b) {
            (Some(x), Some(y)) => self.space_blocks(x.min(y)),
            (Some(x), None) => x,
            (None, Some(y)) => y,
            (None, None) => 0,
        }
    }

    /// Sticky for the session: a device was missing at open, died mid-session, or failed verification.
    pub fn degraded(&self) -> bool {
        self.degraded
    }

    /// Emit an engine event thru the mirror's sink — for layers (tract, ring) that route their I/O thru the mirror and have no sink of their own.
    pub fn emit(&mut self, event: StorageEvent) {
        self.events.emit(event);
    }

    pub fn has_a(&self) -> bool {
        self.a.is_some()
    }

    pub fn has_b(&self) -> bool {
        self.b.is_some()
    }

    /// Direct access for replication / per-device search (verified_replicate reads both sides independently).
    pub fn devices(&mut self) -> (Option<&mut A>, Option<&mut B>) {
        debug_assert!(self.pending.is_empty(), "raw device access with appends staged");
        // Raw access may write: nothing cached survives it.
        self.cache.clear();
        (self.a.as_mut(), self.b.as_mut())
    }
}

/// A device gone where the devices carry alternate blocks of one copy: nothing stands in for it.
fn lost() -> Error {
    Error::Corrupt("a device of the two that alternate is gone".into())
}

/// write → flush → read back → compare; one retry; then hard error. The flush before read-back makes the verification meaningful on O_DIRECT paths and bounds data loss on buffered fallbacks.
fn write_one<D: BlockDev>(dev: &mut D, lba: u64, buf: &Block, scratch: &mut Block) -> Result<()> {
    for attempt in 0..2 {
        dev.write(lba, buf)?;
        dev.flush()?;
        dev.read(lba, scratch)?;
        if scratch == buf {
            return Ok(());
        }
        if attempt == 0 {
            continue;
        }
    }
    Err(Error::Verify(lba))
}

/// erase, flush, read every block back as zeros; one retry; then a hard error naming the first block that did not read erased.
fn erase_one<D: BlockDev>(dev: &mut D, lba: u64, count: u64, scratch: &mut Block) -> Result<()> {
    let mut bad = lba;
    for _attempt in 0..2 {
        dev.erase(lba, count)?;
        dev.flush()?;
        let mut clean = true;
        for i in 0..count {
            dev.read(lba + i, scratch)?;
            if scratch != &ZERO_BLOCK {
                clean = false;
                bad = lba + i;
                break;
            }
        }
        if clean {
            return Ok(());
        }
    }
    Err(Error::Verify(bad))
}

/// One device grown: told the old extent when the caller knows it (`BlockDev::grow_from`), else `grow`.
fn grow_dev<D: BlockDev>(d: &mut D, old_blocks: Option<u64>, new_blocks: u64) -> Result<()> {
    match old_blocks {
        Some(old) => d.grow_from(old, new_blocks),
        None => d.grow(new_blocks),
    }
}
