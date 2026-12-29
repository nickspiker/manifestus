//! The woven profile (`Vault::open_woven`; the owner, 2026-12-28): one copy of the tract with row and column parity in it.
//!
//! These hold that a woven vault takes and gives back what a mirrored one does, across reopens, laps of the tract and cuts of the power, and that the media carries the parity the profile promises: every row XORs to zero up to its last parity, and every column of a span the plow has left XORs to zero.

mod common;

use common::{MemDev, Power};
use manifestus::parity::{column_of, row_of, xor_into, ROW, ROW_LOG2, SPAN, SPAN_ROWS};
use manifestus::{DeletePolicy, Mirror, Vault, HOST_RING_LOG2, ZERO_BLOCK};
use std::collections::BTreeMap;

const RING: u64 = 1 << HOST_RING_LOG2;

type V = Vault<MemDev, MemDev>;

fn key(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

/// A value of `len` bytes that no two (index, turn) pairs share.
fn val(i: u64, turn: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    blake3::Hasher::new().update(&i.to_le_bytes()).update(&turn.to_le_bytes()).finalize_xof().fill(&mut out);
    out
}

fn open(dev: &MemDev, now: i64) -> V {
    Vault::open_woven(Mirror::from_parts(Some(dev.clone()), None::<MemDev>).unwrap(), HOST_RING_LOG2, now, DeletePolicy::UnlinkOnly).unwrap()
}

fn agrees(v: &mut V) {
    let (missing, extra) = v.live_map_divergence().unwrap();
    assert!(missing.is_empty() && extra.is_empty(), "the live set agrees with the index: {} in the set and unreachable, {} reachable and not in it", missing.len(), extra.len());
}

fn reads_back(v: &mut V, want: &BTreeMap<u64, Vec<u8>>) {
    for (i, value) in want {
        assert_eq!(v.get(&key(*i)).unwrap().as_deref(), Some(value.as_slice()), "key {i}");
    }
}

/// The parity the media carries, for a tract of `spans` spans with the plow at tract position `plow`.
/// Every row but the plow's XORs to zero up to its 15th or its 16th position (its last parity is at one or the other), and the plow's row XORs to zero below the plow; with `whole` false only the rows below the plow are held to it (rows ahead may hold what a commit cut short left).
/// Every column of a span the plow is not in XORs to zero over its 16 rows, its first 15 columns (the 16th holds parities and what earlier passes left); with `whole` false only the spans below the plow's.
fn parity_holds(dev: &MemDev, spans: u64, plow: u64, whole: bool) {
    parity_holds_at(&|pos: u64| dev.peek(RING + pos), spans, plow, whole)
}

/// [`parity_holds`] over any way of reading a tract position.
fn parity_holds_at(at: &dyn Fn(u64) -> manifestus::Block, spans: u64, plow: u64, whole: bool) {
    parity_holds_but(at, spans, plow, whole, &[])
}

/// [`parity_holds_at`] with the spans of `held` runs (tract position, blocks) left out: they are outside the parity.
fn parity_holds_but(at: &dyn Fn(u64) -> manifestus::Block, spans: u64, plow: u64, whole: bool, held: &[(u64, u64)]) {
    let is_held = |pos: u64| held.iter().any(|&(s, n)| pos >= s && pos - s < n);
    for r in 0..spans * SPAN_ROWS {
        let start = r << ROW_LOG2;
        if r % SPAN_ROWS == SPAN_ROWS - 1 || is_held(start) {
            continue;
        }
        if !whole && start + ROW > plow {
            if start < plow {
                let mut x = ZERO_BLOCK;
                for p in start..plow {
                    xor_into(&mut x, &at(p));
                }
                assert!(x == ZERO_BLOCK, "the plow's row {r} XORs to zero below the plow");
            }
            continue;
        }
        let mut x = ZERO_BLOCK;
        let cells: Vec<u64> = row_of(start).collect();
        if start <= plow && plow < start + ROW {
            for &p in cells.iter().filter(|&&p| p < plow) {
                xor_into(&mut x, &at(p));
            }
            assert!(x == ZERO_BLOCK, "the plow's row {r} XORs to zero below the plow");
            continue;
        }
        for &p in &cells[..ROW as usize - 1] {
            xor_into(&mut x, &at(p));
        }
        let to_15th = x == ZERO_BLOCK;
        xor_into(&mut x, &at(cells[ROW as usize - 1]));
        assert!(to_15th || x == ZERO_BLOCK, "row {r} XORs to zero up to its last parity");
    }
    for s in 0..spans {
        let start = s * SPAN;
        if (start <= plow && plow < start + SPAN) || (!whole && start > plow) || is_held(start) {
            continue;
        }
        for c in 0..ROW - 1 {
            let mut x = ZERO_BLOCK;
            for p in column_of(start + c) {
                xor_into(&mut x, &at(p));
            }
            assert!(x == ZERO_BLOCK, "column {c} of span {s} XORs to zero");
        }
    }
}

fn plow_of(v: &V) -> u64 {
    v.tract_blocks_plowed() % v.tract_blocks()
}

/// A woven vault takes small values, values of several furrows and deletes, and gives them back after an eager and a lazy reopen; the media carries its parity.
#[test]
fn a_woven_vault_keeps_what_it_is_given() {
    let spans = 16;
    let dev = MemDev::fixed(RING + spans * SPAN, &Power::on());
    let mut want: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    {
        let mut v = open(&dev, 1_000);
        assert_eq!(v.tract_blocks(), spans * SPAN);
        for turn in 0..30u64 {
            let items: Vec<(u64, Vec<u8>)> = (0..10).map(|j| (turn * 10 + j, val(turn * 10 + j, 0, 40 + (j as usize) * 7))).collect();
            let keys: Vec<[u8; 32]> = items.iter().map(|(i, _)| key(*i)).collect();
            let refs: Vec<(&[u8; 32], &[u8])> = keys.iter().zip(&items).map(|(k, (_, v))| (k, v.as_slice())).collect();
            v.put_batch(&refs, 2_000 + turn as i64).unwrap();
            want.extend(items);
        }
        for (i, len) in [(1_000u64, 20_000usize), (1_001, 200_000), (1_002, 61_000)] {
            let value = val(i, 0, len);
            v.put(&key(i), &value, 3_000).unwrap();
            want.insert(i, value);
        }
        for i in [3u64, 77, 150] {
            assert!(v.delete(&key(i), 3_100).unwrap());
            want.remove(&i);
        }
        reads_back(&mut v, &want);
        agrees(&mut v);
        parity_holds(&dev, spans, plow_of(&v), false);
    }
    let mut v = open(&dev, 4_000);
    reads_back(&mut v, &want);
    assert_eq!(v.get(&key(77)).unwrap(), None);
    agrees(&mut v);
    drop(v);
    let mut v = Vault::open_woven_lazy(Mirror::from_parts(Some(dev.clone()), None::<MemDev>).unwrap(), HOST_RING_LOG2, 5_000, DeletePolicy::UnlinkOnly).unwrap();
    reads_back(&mut v, &want);
    let value = val(9_000, 0, 300);
    v.put(&key(9_000), &value, 5_100).unwrap();
    want.insert(9_000, value);
    v.settle().unwrap();
    reads_back(&mut v, &want);
    agrees(&mut v);
    parity_holds(&dev, spans, plow_of(&v), false);
}

/// A mirrored vault is not opened woven, and a woven one opened by the plain open is woven still.
#[test]
fn the_profile_is_the_vaults() {
    let dev = MemDev::fixed(RING + 8 * SPAN, &Power::on());
    {
        let mut v = open(&dev, 1_000);
        v.put(&key(1), b"woven", 1_100).unwrap();
    }
    let mut v: V = Vault::open(Mirror::from_parts(Some(dev.clone()), None::<MemDev>).unwrap(), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    v.put(&key(2), b"still", 2_100).unwrap();
    assert_eq!(v.get(&key(1)).unwrap().as_deref(), Some(&b"woven"[..]));
    parity_holds(&dev, 8, plow_of(&v), false);
    drop(v);
    assert!(Vault::open_woven(Mirror::from_parts(Some(dev.clone()), None::<MemDev>).unwrap(), HOST_RING_LOG2, 3_000, DeletePolicy::ZeroIsErase).is_err(), "a woven vault unlinks what it deletes");

    let plain = MemDev::fixed(RING + 8 * SPAN, &Power::on());
    {
        let mut v: V = Vault::open(Mirror::from_parts(Some(plain.clone()), None::<MemDev>).unwrap(), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        v.put(&key(1), b"mirrored", 1_100).unwrap();
    }
    assert!(Vault::open_woven(Mirror::from_parts(Some(plain.clone()), None::<MemDev>).unwrap(), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).is_err(), "a mirrored vault is not converted by an open");
}

/// Values written over and over in a tract of a fixed size: the plow laps the tract, the reap goes ahead of it, and every value is the last one written; the whole media carries its parity, every span the plow has left sealed.
#[test]
fn the_plow_laps_a_woven_tract() {
    let spans = 16;
    let dev = MemDev::fixed(RING + spans * SPAN, &Power::on());
    let mut want: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut v = open(&dev, 1_000);
    let mut turn = 0u64;
    while v.tract_blocks_plowed() < 3 * spans * SPAN {
        turn += 1;
        let items: Vec<(u64, Vec<u8>)> = (0..5).map(|j| ((turn * 7 + j * 13) % 120, val(j, turn, if (turn + j) % 9 == 0 { 30_000 } else { 60 + (turn % 50) as usize }))).collect();
        let keys: Vec<[u8; 32]> = items.iter().map(|(i, _)| key(*i)).collect();
        let refs: Vec<(&[u8; 32], &[u8])> = keys.iter().zip(&items).map(|(k, (_, v))| (k, v.as_slice())).collect();
        v.put_batch(&refs, 2_000 + turn as i64).unwrap();
        want.extend(items);
        assert!(turn < 100_000, "the plow never lapped");
    }
    reads_back(&mut v, &want);
    agrees(&mut v);
    parity_holds(&dev, spans, plow_of(&v), true);
    drop(v);
    let mut v = open(&dev, 9_000);
    reads_back(&mut v, &want);
    agrees(&mut v);
}

/// The power cut at every write of a run of commits: the vault opens, holds every value of the commits that landed and none torn, takes more, and the rows below the plow carry their parity.
#[test]
fn a_cut_at_any_write_leaves_a_woven_vault_whole() {
    let spans = 8;
    let start = MemDev::fixed(RING + spans * SPAN, &Power::on());
    let mut base: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    {
        let mut v = open(&start, 1_000);
        for i in 0..40u64 {
            let value = val(i, 0, 50 + i as usize);
            v.put(&key(i), &value, 1_100).unwrap();
            base.insert(i, value);
        }
    }
    // The commits the cut falls in: small ones, and one of several furrows that crosses a row's end.
    let commits: Vec<Vec<(u64, Vec<u8>)>> = (0..6u64).map(|c| (0..3).map(|j| (100 + c * 3 + j, val(100 + c * 3 + j, 1, if c == 3 && j == 1 { 90_000 } else { 70 }))).collect()).collect();
    let run = |dev: &MemDev| -> usize {
        let mut v = open(dev, 2_000);
        let mut landed = 0;
        for items in &commits {
            let keys: Vec<[u8; 32]> = items.iter().map(|(i, _)| key(*i)).collect();
            let refs: Vec<(&[u8; 32], &[u8])> = keys.iter().zip(items).map(|(k, (_, v))| (k, v.as_slice())).collect();
            if v.put_batch(&refs, 2_100).is_err() {
                break;
            }
            landed += 1;
        }
        landed
    };
    // How many writes the whole run takes, with the power on.
    let budget = 1 << 20;
    let power = Power::on();
    power.cut_after(budget, false);
    assert_eq!(run(&start.forked(&power)), commits.len());
    let writes = power.used(budget);
    assert!(writes > 30, "the run writes: {writes}");
    for cut in 0..writes {
        for tear in [false, true] {
            let power = Power::on();
            power.cut_after(cut, tear);
            let dev = start.forked(&power);
            let landed = run(&dev);
            let dev = dev.rebooted();
            let mut v = open(&dev, 3_000);
            reads_back(&mut v, &base);
            // A commit that reported landing is there whole; the one the cut fell in is there whole or not at all.
            for (c, items) in commits.iter().enumerate() {
                let got: Vec<Option<Vec<u8>>> = items.iter().map(|(i, _)| v.get(&key(*i)).unwrap()).collect();
                let all = got.iter().zip(items).all(|(g, (_, want))| g.as_deref() == Some(want.as_slice()));
                let none = got.iter().all(|g| g.is_none());
                assert!(all || none, "cut {cut} tear {tear}: commit {c} is there whole or not at all");
                assert!(all || c >= landed, "cut {cut} tear {tear}: commit {c} reported landing and is gone");
            }
            let value = val(500, cut as u64, 9_000);
            v.put(&key(500), &value, 3_100).unwrap();
            assert_eq!(v.get(&key(500)).unwrap().as_deref(), Some(value.as_slice()));
            agrees(&mut v);
            parity_holds(&dev, spans, plow_of(&v), false);
        }
    }
}

/// A block the media has lost is made again when it is next read, written back, and said as an event: an index block and furrows of a large value, one at a time and a whole row of 16 at once behind the plow's span.
#[test]
fn a_lost_block_is_mended_at_its_read() {
    use manifestus::{EventSink, StorageEvent};
    use std::sync::{Arc, Mutex};
    struct Sink(Arc<Mutex<Vec<StorageEvent>>>);
    impl EventSink for Sink {
        fn emit(&mut self, e: StorageEvent) {
            self.0.lock().unwrap().push(e);
        }
    }
    let spans = 16;
    let dev = MemDev::fixed(RING + spans * SPAN, &Power::on());
    let mut want: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    {
        let mut v = open(&dev, 1_000);
        for turn in 0..40u64 {
            let items: Vec<(u64, Vec<u8>)> = (0..6).map(|j| (turn * 6 + j, val(turn * 6 + j, 0, if j == 5 { 50_000 } else { 90 }))).collect();
            let keys: Vec<[u8; 32]> = items.iter().map(|(i, _)| key(*i)).collect();
            let refs: Vec<(&[u8; 32], &[u8])> = keys.iter().zip(&items).map(|(k, (_, v))| (k, v.as_slice())).collect();
            v.put_batch(&refs, 2_000 + turn as i64).unwrap();
            want.extend(items);
        }
        assert!(plow_of(&v) > 3 * SPAN, "the plow has left three spans: {}", plow_of(&v));
    }
    let good = dev.rebooted();
    let events = Arc::new(Mutex::new(Vec::new()));
    let opened = |dev: &MemDev| -> V {
        let m = Mirror::from_parts(Some(dev.clone()), None::<MemDev>).unwrap().with_events(Box::new(Sink(events.clone())));
        Vault::open_woven(m, HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap()
    };
    let mended = |events: &Arc<Mutex<Vec<StorageEvent>>>| -> Vec<u64> {
        let mut at: Vec<u64> = events.lock().unwrap().drain(..).filter_map(|e| match e {
            StorageEvent::Mended { lba, written: true } => Some(lba),
            StorageEvent::MendRefused { lba } => panic!("the block at {lba} was not made again"),
            _ => None,
        }).collect();
        at.sort_unstable();
        at.dedup();
        at
    };
    // Every position of the first three spans, lost one at a time: the vault opens, reads everything back, and the media is what it was.
    let noise = [0xC3u8; manifestus::BLOCK];
    let mut mends = 0;
    for pos in (0..3 * SPAN).step_by(7) {
        let dev = good.rebooted();
        dev.poke(RING + pos, &noise);
        let mut v = opened(&dev);
        reads_back(&mut v, &want);
        agrees(&mut v);
        drop(v);
        let at = mended(&events);
        // A position holding parity, or a block nothing names any more, is read by no one and stays as it is; a live block is made again exactly where it was.
        if !at.is_empty() {
            assert_eq!(at, vec![pos]);
            assert!(dev.peek(RING + pos) == good.peek(RING + pos), "position {pos} written back as it was");
            mends += 1;
        }
    }
    assert!(mends > 20, "live blocks were among the lost: {mends}");
    // A whole row at once, zeroed: every live block of it comes back from its column.
    let dev = good.rebooted();
    for p in row_of(SPAN + (6 << ROW_LOG2)) {
        dev.poke(RING + p, &ZERO_BLOCK);
    }
    let mut v = opened(&dev);
    reads_back(&mut v, &want);
    agrees(&mut v);
    drop(v);
    let at = mended(&events);
    assert!(!at.is_empty(), "the row held live blocks");
    for p in at {
        assert!(dev.peek(RING + p) == good.peek(RING + p), "position {p} written back as it was");
    }
}

/// A whole pass when asked: a vault that lost nothing checks clean over every span the plow has left and no other; one block lost anywhere in them, parity and blocks nothing names included, is found with no hash and written back; two under one parity are reported and nothing is written.
#[test]
fn a_scrub_finds_what_no_read_finds() {
    let spans = 16;
    let dev = MemDev::fixed(RING + spans * SPAN, &Power::on());
    let plow = {
        let mut v = open(&dev, 1_000);
        for turn in 0..40u64 {
            let items: Vec<(u64, Vec<u8>)> = (0..6).map(|j| (turn * 6 + j, val(turn * 6 + j, 0, if j == 5 { 50_000 } else { 90 }))).collect();
            let keys: Vec<[u8; 32]> = items.iter().map(|(i, _)| key(*i)).collect();
            let refs: Vec<(&[u8; 32], &[u8])> = keys.iter().zip(&items).map(|(k, (_, v))| (k, v.as_slice())).collect();
            v.put_batch(&refs, 2_000 + turn as i64).unwrap();
        }
        plow_of(&v)
    };
    let left = plow / SPAN;
    assert!(left >= 3 && plow < spans * SPAN, "the plow has left three spans on its first pass: {plow}");
    let good = dev.rebooted();
    let opened = |dev: &MemDev| -> V {
        let m = Mirror::from_parts(Some(dev.clone()), None::<MemDev>).unwrap();
        Vault::open_woven(m, HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap()
    };
    let same = |a: &MemDev, b: &MemDev| (0..spans * SPAN).all(|p| a.peek(RING + p) == b.peek(RING + p));
    let found = opened(&good.rebooted()).scrub().unwrap();
    assert_eq!((found.clean, found.mended, found.written, found.unplaced.len() as u64), (left, 0, 0, 0), "the spans ahead of the plow are not checked");
    let noise = [0x5Au8; manifestus::BLOCK];
    let (mut placed, mut by_read) = (0u64, 0u64);
    for pos in (0..left * SPAN).step_by(5) {
        let dev = good.rebooted();
        dev.poke(RING + pos, &noise);
        let found = opened(&dev).scrub().unwrap();
        assert!(found.unplaced.is_empty(), "position {pos}");
        if found.mended == 0 {
            // The open's own walk read the block, an index node, and mended it by its hash before the pass came to it; or it is a row's 16th position the row did not use, covered by nothing and holding nothing, where the noise stays.
            assert!(same(&dev, &good) || pos % ROW == ROW - 1, "position {pos} is covered");
            by_read += same(&dev, &good) as u64;
            continue;
        }
        assert_eq!((found.clean, found.mended, found.written), (left - 1, 1, 1), "position {pos}");
        assert!(same(&dev, &good), "position {pos} written back as it was");
        placed += 1;
    }
    println!("placed by the pass {placed}, mended by the open's reads {by_read}");
    assert!(placed > 100, "{placed}");
    // Two under one parity: said, and nothing written.
    let dev = good.rebooted();
    dev.poke(RING + SPAN + (2 << ROW_LOG2), &noise);
    dev.poke(RING + SPAN + (2 << ROW_LOG2) + 1, &noise);
    let before = dev.rebooted();
    let found = opened(&dev).scrub().unwrap();
    assert_eq!((found.clean, found.mended, found.unplaced.clone()), (left - 1, 0, vec![SPAN]));
    assert!(same(&dev, &before), "nothing written where the parity cannot place the loss");
    // The span the plow stands in is not checked, whatever it holds.
    let dev = good.rebooted();
    dev.poke(RING + left * SPAN + ROW + 3, &noise);
    let found = opened(&dev).scrub().unwrap();
    assert_eq!((found.clean, found.mended, found.unplaced.len()), (left, 0, 0));
}

/// The first write since an open checks what was written last before the stop: a block lost in the span the plow left last is written back before anything is appended, and one lost below the plow in its own span, where no column parity is yet, is said.
#[test]
fn the_first_write_checks_what_was_written_last() {
    use manifestus::{EventSink, StorageEvent};
    use std::sync::{Arc, Mutex};
    struct Sink(Arc<Mutex<Vec<StorageEvent>>>);
    impl EventSink for Sink {
        fn emit(&mut self, e: StorageEvent) {
            self.0.lock().unwrap().push(e);
        }
    }
    let spans = 16;
    let dev = MemDev::fixed(RING + spans * SPAN, &Power::on());
    let plow = {
        let mut v = open(&dev, 1_000);
        for turn in 0..40u64 {
            v.put_batch(&[(&key(turn), val(turn, 0, 50_000).as_slice())], 2_000 + turn as i64).unwrap();
        }
        plow_of(&v)
    };
    let at = plow / SPAN * SPAN;
    assert!(at >= SPAN && plow - at > 2 * ROW, "the plow is past a span's start and two rows into the next: {plow}");
    let good = dev.rebooted();
    let events = Arc::new(Mutex::new(Vec::new()));
    let opened = |dev: &MemDev| -> V {
        let m = Mirror::from_parts(Some(dev.clone()), None::<MemDev>).unwrap().with_events(Box::new(Sink(events.clone())));
        Vault::open_woven_lazy(m, HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap()
    };
    let scrubbed = |events: &Arc<Mutex<Vec<StorageEvent>>>| -> Vec<(u64, u64, bool)> {
        events.lock().unwrap().drain(..).filter_map(|e| match e {
            StorageEvent::Scrubbed { span, written, placed } => Some((span, written, placed)),
            _ => None,
        }).collect()
    };
    let noise = [0x77u8; manifestus::BLOCK];
    // The span behind the plow's, at its last parity row: read by nobody.
    let lost = at - 3;
    let dev = good.rebooted();
    dev.poke(RING + lost, &noise);
    let mut v = opened(&dev);
    assert!(scrubbed(&events).is_empty(), "an open alone writes nothing");
    v.put_batch(&[(&key(9_000), val(9_000, 0, 90).as_slice())], 4_000).unwrap();
    assert_eq!(scrubbed(&events), vec![(at - SPAN, 1, true)]);
    assert!(dev.peek(RING + lost) == good.peek(RING + lost), "written back as it was");
    drop(v);
    // The plow's own span, a row below the plow: said, and left for its read to mend from its row.
    let dev = good.rebooted();
    dev.poke(RING + at + ROW + 2, &noise);
    let mut v = opened(&dev);
    v.put_batch(&[(&key(9_000), val(9_000, 0, 90).as_slice())], 4_000).unwrap();
    assert_eq!(scrubbed(&events), vec![(at, 0, false)]);
    drop(v);
    // Nothing lost: nothing said.
    let dev = good.rebooted();
    let mut v = opened(&dev);
    v.put_batch(&[(&key(9_000), val(9_000, 0, 90).as_slice())], 4_000).unwrap();
    assert!(scrubbed(&events).is_empty());
}

/// A woven vault given two devices lays its one copy over both, block by block (the owner: "the first vault carries even numbered blocks and second carries odd"): tract position 2k is block k of the first device's tract and 2k + 1 block k of the second's, so the tract is twice a device's and the ring is on both.
/// It keeps what it is given across reopens and laps; the parity holds over the positions so laid; a block lost on either device is mended at its read and found by a pass; and it is not opened with one device, nor a one-device vault with two.
#[test]
fn a_woven_vault_alternates_over_two_devices() {
    let half = 4 * SPAN;
    let power = Power::on();
    let (a, b) = (MemDev::fixed(RING + half, &power), MemDev::fixed(RING + half, &power));
    let spans = 2 * half / SPAN;
    let open2 = |a: &MemDev, b: &MemDev, now: i64| -> V { Vault::open_woven(Mirror::new(a.clone(), b.clone()), HOST_RING_LOG2, now, DeletePolicy::UnlinkOnly).unwrap() };
    let at = |a: &MemDev, b: &MemDev, pos: u64| if pos & 1 == 0 { a.peek(RING + (pos >> 1)) } else { b.peek(RING + (pos >> 1)) };
    let mut want: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut v = open2(&a, &b, 1_000);
    assert_eq!(v.tract_blocks(), 2 * half, "the tract counts both devices");
    let mut laps = 0;
    for turn in 0..1400u64 {
        let i = turn % 24;
        let value = val(i, turn, if i % 6 == 5 { 30_000 } else { 200 });
        let before = plow_of(&v);
        v.put_batch(&[(&key(i), value.as_slice())], 2_000 + turn as i64).unwrap();
        laps += (plow_of(&v) < before) as u64;
        want.insert(i, value);
        if turn % 97 == 96 {
            drop(v);
            v = open2(&a, &b, 3_000 + turn as i64);
        }
    }
    assert!(laps >= 2, "the plow went around: {laps}, plowed {} of {}", v.tract_blocks_plowed(), v.tract_blocks());
    reads_back(&mut v, &want);
    agrees(&mut v);
    let plow = plow_of(&v);
    drop(v);
    let (ga, gb) = (a.rebooted(), b.rebooted());
    parity_holds_at(&|pos| at(&ga, &gb, pos), spans, plow, true);
    // The ring is on both devices, block for block.
    assert!((0..RING).all(|l| ga.peek(l) == gb.peek(l)), "the ring is mirrored");
    // The two are halves and not copies: making one the same as the other is refused, and neither is touched.
    let (ra, rb) = (ga.rebooted(), gb.rebooted());
    assert!(manifestus::verified_replicate(&mut ra.clone(), &mut rb.clone(), HOST_RING_LOG2).is_err());
    assert!((0..RING + half).all(|l| ra.peek(l) == ga.peek(l) && rb.peek(l) == gb.peek(l)), "a refused replication writes nothing");
    assert!(Vault::<MemDev, MemDev>::open_woven(Mirror::from_parts(Some(ga.rebooted()), None::<MemDev>).unwrap(), HOST_RING_LOG2, 5_000, DeletePolicy::UnlinkOnly).is_err());
    let lone = MemDev::fixed(RING + half, &power);
    drop(open(&lone, 1_000));
    assert!(Vault::<MemDev, MemDev>::open_woven(Mirror::new(lone.rebooted(), MemDev::fixed(RING + half, &power)), HOST_RING_LOG2, 5_000, DeletePolicy::UnlinkOnly).is_err());
    // A block lost on either device: the reads mend what is live, the pass finds the rest, and both devices are what they were.
    let noise = [0xE1u8; manifestus::BLOCK];
    let sealed: Vec<u64> = (0..spans).map(|s| s * SPAN).filter(|&s| !(s <= plow && plow < s + SPAN)).collect();
    let mut found = 0;
    for &span in &sealed {
        for pos in [span + 3, span + ROW + 6, span + 5 * ROW + 14, span + SPAN - ROW + 2] {
            let (da, db) = (ga.rebooted(), gb.rebooted());
            if pos & 1 == 0 { da.poke(RING + (pos >> 1), &noise) } else { db.poke(RING + (pos >> 1), &noise) };
            let mut v = open2(&da, &db, 6_000);
            reads_back(&mut v, &want);
            let pass = v.scrub().unwrap();
            assert!(pass.unplaced.is_empty(), "position {pos}");
            drop(v);
            let differ: Vec<u64> = (0..spans * SPAN).filter(|&p| at(&da, &db, p) != at(&ga, &gb, p)).collect();
            assert!(differ.is_empty(), "position {pos} lost (plow {plow}): the pass {pass:?}; these differ from what was: {differ:?}");
            found += 1;
        }
    }
    assert!(found >= 12, "{found}");
}

/// A woven tract holds an extent as whole spans outside the parity, one copy (the owner: "RAW SPEED (for Lumis clips)", "Confirm, one copy"): the plow steps over it lap after lap, its blocks read back as written and are never written by anything else, the spans around it keep their parity, and removed its spans are woven again.
/// On one device and alternating over two.
#[test]
fn a_woven_tract_holds_an_extent_as_whole_spans() {
    for two in [false, true] {
        let blocks = 24 * SPAN;
        let power = Power::on();
        let (a, b) = if two { (MemDev::fixed(RING + blocks / 2, &power), MemDev::fixed(RING + blocks / 2, &power)) } else { (MemDev::fixed(RING + blocks, &power), MemDev::fixed(RING, &power)) };
        let mirror = |a: &MemDev, b: &MemDev| if two { Mirror::new(a.clone(), b.clone()) } else { Mirror::from_parts(Some(a.clone()), None::<MemDev>).unwrap() };
        let at = |pos: u64| if !two { a.peek(RING + pos) } else if pos & 1 == 0 { a.peek(RING + (pos >> 1)) } else { b.peek(RING + (pos >> 1)) };
        let spans = blocks / SPAN;
        let mut v: V = Vault::open_woven(mirror(&a, &b), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        let mut want: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut turn = 0u64;
        let mut puts = |v: &mut V, want: &mut BTreeMap<u64, Vec<u8>>, until: u64| {
            while v.tract_blocks_plowed() < until {
                turn += 1;
                let i = turn % 40;
                let value = val(i, turn, if i % 5 == 0 { 30_000 } else { 300 });
                v.put_batch(&[(&key(i), value.as_slice())], 2_000 + turn as i64).unwrap();
                want.insert(i, value);
            }
        };
        puts(&mut v, &mut want, SPAN + 40);
        // 300 blocks asked: two spans given, at a span's start.
        let name = key(777_000);
        let e = v.extent_reserve(&name, &key(1), 300, 5_000).unwrap();
        assert_eq!((e.first % SPAN, e.blocks), (0, 2 * SPAN), "two={two}");
        let raw: Vec<manifestus::Block> = (0..e.blocks).map(|i| { let mut blk = [0u8; manifestus::BLOCK]; blk.copy_from_slice(&val(900_000 + i, 0, manifestus::BLOCK)); blk }).collect();
        v.extent_write(&name, 0, &raw).unwrap();
        // Three laps of puts around it, with a reopen.
        puts(&mut v, &mut want, 2 * blocks);
        drop(v);
        let mut v: V = Vault::open_woven(mirror(&a, &b), HOST_RING_LOG2, 6_000, DeletePolicy::UnlinkOnly).unwrap();
        puts(&mut v, &mut want, 3 * blocks + SPAN);
        reads_back(&mut v, &want);
        agrees(&mut v);
        let mut got = vec![ZERO_BLOCK; e.blocks as usize];
        v.extent_read(&name, 0, &mut got).unwrap();
        assert!(got == raw, "two={two}: the extent reads back as written");
        assert!((0..e.blocks).all(|i| at(e.first + i) == raw[i as usize]), "two={two}: its blocks lie at its positions, one copy");
        parity_holds_but(&at, spans, plow_of(&v), true, &[(e.first, e.blocks)]);
        let pass = v.scrub().unwrap();
        assert_eq!((pass.mended, pass.unplaced.len()), (0, 0), "two={two}: {pass:?}");
        assert_eq!(pass.clean, spans - 3, "two={two}: every span but the plow's and the extent's two");
        // Sealed at 100 blocks: one span kept. Removed: woven again once the fence lets it go and the plow comes round.
        let sealed = v.extent_seal(&name, 100 * manifestus::BLOCK as u64, [7; 32], 7_000).unwrap();
        assert_eq!(sealed.blocks, SPAN, "two={two}");
        assert!(v.extent_remove(&name, 7_001).unwrap());
        puts(&mut v, &mut want, 6 * blocks);
        reads_back(&mut v, &want);
        agrees(&mut v);
        parity_holds_but(&at, spans, plow_of(&v), true, &[]);
        let pass = v.scrub().unwrap();
        assert_eq!((pass.clean, pass.mended, pass.unplaced.len()), (spans - 1, 0, 0), "two={two}: {pass:?}");
    }
}

/// An embedder whose new vaults are woven: a fresh pair of devices becomes a woven vault alternating over the two, and a mirrored vault already there opens as the mirror it is.
#[test]
fn a_new_vault_is_woven_and_an_old_one_stays_what_it_is() {
    let power = Power::on();
    let (a, b) = (MemDev::fixed(RING + 4 * SPAN, &power), MemDev::fixed(RING + 4 * SPAN, &power));
    {
        let mut v: V = Vault::open_lazy_new_woven(Mirror::new(a.clone(), b.clone()), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        assert_eq!(v.tract_blocks(), 8 * SPAN);
        v.put_batch(&[(&key(1), val(1, 0, 9_000).as_slice())], 1_001).unwrap();
    }
    let mut v: V = Vault::open_lazy_new_woven(Mirror::new(a.clone(), b.clone()), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(v.tract_blocks(), 8 * SPAN);
    assert_eq!(v.get(&key(1)).unwrap(), Some(val(1, 0, 9_000)));
    let (c, d) = (MemDev::fixed(RING + 4 * SPAN, &power), MemDev::fixed(RING + 4 * SPAN, &power));
    {
        let mut v: V = Vault::open(Mirror::new(c.clone(), d.clone()), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        v.put_batch(&[(&key(2), val(2, 0, 9_000).as_slice())], 1_001).unwrap();
    }
    let mut v: V = Vault::open_lazy_new_woven(Mirror::new(c.clone(), d.clone()), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(v.tract_blocks(), 4 * SPAN, "a mirror still");
    assert_eq!(v.get(&key(2)).unwrap(), Some(val(2, 0, 9_000)));
    v.put_batch(&[(&key(3), val(3, 0, 90).as_slice())], 2_001).unwrap();
    assert!((0..RING + 4 * SPAN).all(|l| c.peek(l) == d.peek(l)), "both copies alike");
}

/// A woven vault over two devices that can grow takes more than it began with: the tract grows by whole spans, each device by half of them, and everything reads back after a reopen with its parity held.
#[test]
fn a_woven_vault_over_two_devices_grows() {
    let power = Power::on();
    let (a, b) = (MemDev::new(RING + 2 * SPAN, &power), MemDev::new(RING + 2 * SPAN, &power));
    let mut v: V = Vault::open_lazy_new_woven(Mirror::new(a.clone(), b.clone()), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    let began = v.tract_blocks();
    assert_eq!(began, 4 * SPAN);
    let mut want: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for i in 0..60u64 {
        let value = val(i, 0, 200_000);
        v.put_batch(&[(&key(i), value.as_slice())], 2_000 + i as i64).unwrap();
        want.insert(i, value);
    }
    let grown = v.tract_blocks();
    assert!(grown > began && grown % SPAN == 0, "grown to {grown}");
    reads_back(&mut v, &want);
    agrees(&mut v);
    let plow = plow_of(&v);
    drop(v);
    let at = |pos: u64| if pos & 1 == 0 { a.peek(RING + (pos >> 1)) } else { b.peek(RING + (pos >> 1)) };
    parity_holds_at(&at, grown / SPAN, plow, false);
    let mut v: V = Vault::open_lazy_new_woven(Mirror::new(a.clone(), b.clone()), HOST_RING_LOG2, 9_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(v.tract_blocks(), grown);
    reads_back(&mut v, &want);
    agrees(&mut v);
}
