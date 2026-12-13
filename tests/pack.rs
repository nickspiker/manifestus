//! Packs: the reap writes lone values that are neighbours under one index node into shared blocks, as many whole entries as fit, and every key still reads, is written over, is deleted and survives a power cut as it did alone.
//! The values here are a ledger's: one line a commit under `ordered_key`, the oldest deleted as the newest arrive.

mod common;

use common::{MemDev, Power};
use manifestus::{inspect, ordered_key, DeletePolicy, Error, FileDev, InspectOptions, Mirror, RootGeometry, Vault, HOST_RING_LOG2};
use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::TempDir;

const R_LOG2: u8 = 4;
type V = Vault<MemDev, MemDev>;

fn geo() -> RootGeometry {
    RootGeometry::SMALLEST
}

fn family() -> [u8; 32] {
    *blake3::hash(b"manifestus.tests.pack: a ledger").as_bytes()
}

fn k(n: u64) -> [u8; 32] {
    ordered_key(&family(), n)
}

/// Line `n` of the ledger, in its edition `e` (a line written over is another edition): 300 to 500 bytes, every byte a function of the three.
fn line(n: u64, e: u8) -> Vec<u8> {
    let len = 300 + (n.wrapping_mul(37) % 200) as usize;
    (0..len).map(|i| (n as u8).wrapping_mul(31) ^ (i as u8).wrapping_mul(7) ^ e).collect()
}

fn open(a: &MemDev, b: &MemDev, policy: DeletePolicy) -> V {
    let mut v = Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 2, 1_000, policy).unwrap();
    v.set_packing(true);
    v
}

fn mem(blocks: u64, power: &Arc<Power>) -> (V, MemDev, MemDev) {
    let (a, b) = (MemDev::new(blocks, power), MemDev::new(blocks, power));
    let v = open(&a, &b, DeletePolicy::UnlinkOnly);
    (v, a, b)
}

/// Reap windows until the reap has passed every block that was written when this was called: each value then lies where the reap put it.
fn reap_past(v: &mut V, now: &mut i64) -> manifestus::Result<()> {
    let target = v.tract_blocks_plowed();
    let mut turns = 0;
    while v.tract_blocks_reaped() < target {
        *now += 1;
        if !v.reap_one_window(*now)? {
            break;
        }
        turns += 1;
        assert!(turns < 1 << 12, "the reap never passed the blocks it was asked to");
    }
    Ok(())
}

/// The vault holds exactly `model` under the ledger's keys, and its live set is the index's, block for block.
fn holds(v: &mut V, model: &BTreeMap<u64, Vec<u8>>, upto: u64, when: &str) {
    for n in 0..upto {
        assert_eq!(v.get(&k(n)).unwrap().as_ref(), model.get(&n), "{when}: line {n}");
    }
    let mut keys = v.live_keys().unwrap();
    keys.sort_unstable();
    let mut want: Vec<[u8; 32]> = model.keys().map(|&n| k(n)).collect();
    want.sort_unstable();
    keys.retain(|key| want.binary_search(key).is_ok());
    assert_eq!(keys, want, "{when}: each line's key is listed once");
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "{when}: the live set against the index");
}

#[test]
fn an_ordered_key_puts_neighbours_under_one_node() {
    let (f, g) = (family(), *blake3::hash(b"another sequence").as_bytes());
    // The five-bit chunk of a key at a depth, as the index routes it.
    let chunk = |key: &[u8; 32], depth: usize| {
        let bit = depth * 5;
        let w = ((key[bit / 8] as u16) << 8) | *key.get(bit / 8 + 1).unwrap_or(&0) as u16;
        ((w >> (11 - bit % 8)) & 0x1F) as u8
    };
    let mut seen = std::collections::BTreeSet::new();
    for n in (0..5000u64).chain([1 << 20, (1 << 20) + 1, u64::MAX - 1, u64::MAX]) {
        assert!(seen.insert(ordered_key(&f, n)), "entry {n}'s key is its own");
        assert!(seen.insert(ordered_key(&g, n)), "entry {n} of another sequence has another key");
    }
    for n in 0..5000u64 {
        // The digits of n in base 32, less one.
        let mut last = 0;
        while n >> (5 * (last + 1)) != 0 {
            last += 1;
        }
        let (a, b) = (ordered_key(&f, n), ordered_key(&f, n ^ 1));
        // n and its neighbour in the same 32 differ first at the last digit's chunk: leaves of one node.
        let first = (0..51).find(|&d| chunk(&a, d) != chunk(&b, d)).unwrap();
        assert_eq!(first, 2 + last, "entry {n} and its neighbour part at the last digit");
        assert_eq!(chunk(&a, first), (n & 0x1F) as u8);
    }
}

#[test]
fn the_reap_packs_a_ledger_and_every_line_still_reads() {
    let on = Power::on();
    let (mut v, a, b) = mem(1 << 13, &on);
    let mut now = 2_000;
    let mut model = BTreeMap::new();
    for n in 0..300u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    let before = v.live_blocks();
    reap_past(&mut v, &mut now).unwrap();
    let after = v.live_blocks();
    assert!(after * 3 < before, "300 lines of 300 to 500 bytes lie in shared blocks after the reap: {before} live blocks before, {after} after");
    holds(&mut v, &model, 320, "packed");
    drop(v);
    let (a, b) = (a.rebooted(), b.rebooted());
    let mut v = open(&a, &b, DeletePolicy::UnlinkOnly);
    assert_eq!(v.live_blocks(), after, "a cold open counts each shared block once");
    holds(&mut v, &model, 320, "packed, opened cold");

    // Written over, deleted one at a time, and a whole node's worth deleted: each key's slot leaves its shared block, which stays while any other names it.
    now += 1;
    v.put(&k(5), &line(5, 1), now).unwrap();
    model.insert(5, line(5, 1));
    now += 1;
    assert!(v.delete(&k(6), now).unwrap());
    model.remove(&6);
    for n in 64..96u64 {
        now += 1;
        assert!(v.delete(&k(n), now).unwrap());
        model.remove(&n);
    }
    now += 1;
    assert!(!v.delete(&k(6), now).unwrap(), "a line deleted from a shared block is gone, though its bytes still lie there");
    holds(&mut v, &model, 320, "after the overwrite and the deletes");
    assert!(v.live_blocks() < after, "the shared blocks whose every key was deleted are no longer live");

    // A key that is not the ledger's but routes into a packed slot: the slot's entry becomes a lone value again under a node that parts the two.
    let mut stranger = k(7);
    stranger[31] ^= 1;
    now += 1;
    v.put(&stranger, b"not a line", now).unwrap();
    assert_eq!(v.get(&stranger).unwrap().as_deref(), Some(&b"not a line"[..]));
    holds(&mut v, &model, 320, "after a stranger's key in a packed slot");

    // More lines, and the reap again: the shared blocks move without the entries no slot names, and the new lines join them.
    for n in 300..340u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    reap_past(&mut v, &mut now).unwrap();
    holds(&mut v, &model, 360, "after the second reap");
    assert_eq!(v.get(&stranger).unwrap().as_deref(), Some(&b"not a line"[..]));
    drop(v);
    let (a, b) = (a.rebooted(), b.rebooted());
    let mut v = open(&a, &b, DeletePolicy::UnlinkOnly);
    holds(&mut v, &model, 360, "after the second reap, opened cold");
}

#[test]
fn a_lazy_open_reads_a_packed_line_before_its_walk_and_settles() {
    let on = Power::on();
    let (mut v, a, b) = mem(1 << 13, &on);
    let mut now = 2_000;
    let mut model = BTreeMap::new();
    for n in 0..200u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    reap_past(&mut v, &mut now).unwrap();
    let live = v.live_blocks();
    drop(v);
    let mut v = Vault::open_migrating_lazy(Mirror::new(a.rebooted(), b.rebooted()), geo(), R_LOG2, 2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    v.set_packing(true);
    assert!(!v.settled());
    assert_eq!(v.get(&k(77)).unwrap(), Some(line(77, 0)), "a packed line reads before the walk has run");
    while !v.settle_step().unwrap() {}
    assert_eq!(v.live_blocks(), live, "the stepped walk counts each shared block once");
    holds(&mut v, &model, 220, "settled");
    v.put(&k(200), &line(200, 0), 3_001).unwrap();
    model.insert(200, line(200, 0));
    holds(&mut v, &model, 220, "written after settling");
}

#[test]
fn a_repairing_open_finds_a_packed_ledger_sound() {
    let on = Power::on();
    let (mut v, a, b) = mem(1 << 13, &on);
    let mut now = 2_000;
    let mut model = BTreeMap::new();
    for n in 0..200u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    reap_past(&mut v, &mut now).unwrap();
    let live = v.live_blocks();
    drop(v);
    let (mut v, report) = Vault::open_migrating_repairing(Mirror::new(a.rebooted(), b.rebooted()), geo(), 3_000, DeletePolicy::UnlinkOnly).unwrap();
    assert!(report.dangling.is_empty() && report.stale.is_empty(), "a sound packed ledger has nothing to repair: {report:?}");
    assert_eq!(v.live_blocks(), live);
    holds(&mut v, &model, 220, "opened repairing");
}

/// A power cut at every write of a reap that packs: the committed lines all read after it, whichever generation the cut left, and the vault goes on.
#[test]
fn a_power_cut_at_any_write_of_a_packing_reap_loses_no_line() {
    let on = Power::on();
    let (mut v, a, b) = mem(1 << 12, &on);
    let mut now = 2_000;
    let mut model = BTreeMap::new();
    for n in 0..96u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    drop(v);
    let mut cut = 0;
    loop {
        let power = Power::on();
        let (fa, fb) = (a.forked(&power), b.forked(&power));
        let mut v = open(&fa, &fb, DeletePolicy::UnlinkOnly);
        let mut t = now;
        power.cut_after(cut, cut % 2 == 1);
        let _ = reap_past(&mut v, &mut t);
        let finished = !power.is_cut();
        drop(v);
        let (fa, fb) = (fa.rebooted(), fb.rebooted());
        let mut v = open(&fa, &fb, DeletePolicy::UnlinkOnly);
        holds(&mut v, &model, 100, &format!("cut {cut}"));
        // And it goes on: the reap runs whole, a line is added, everything reads.
        let mut t = now + 10_000;
        reap_past(&mut v, &mut t).unwrap();
        v.put(&k(96), &line(96, 0), t + 1).unwrap();
        let mut more = model.clone();
        more.insert(96, line(96, 0));
        holds(&mut v, &more, 100, &format!("cut {cut}, gone on"));
        if finished {
            break;
        }
        cut += 1;
        assert!(cut < 1 << 14, "the reap never finished");
    }
    assert!(cut > 16, "the reap made writes to cut at: {cut}");
}

/// A power cut at every write of an overwrite and of deletes of packed lines: each such line is as it was or as the call left it, never between, and no other line is touched.
#[test]
fn a_power_cut_while_packed_lines_are_written_over_or_deleted_leaves_each_whole() {
    let on = Power::on();
    let (mut v, a, b) = mem(1 << 12, &on);
    let mut now = 2_000;
    let mut model = BTreeMap::new();
    for n in 0..96u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    reap_past(&mut v, &mut now).unwrap();
    drop(v);
    let mut cut = 0;
    loop {
        let power = Power::on();
        let (fa, fb) = (a.forked(&power), b.forked(&power));
        let mut v = open(&fa, &fb, DeletePolicy::UnlinkOnly);
        power.cut_after(cut, cut % 2 == 1);
        // Line 3 written over, line 4 deleted, lines 32 to 63 (a whole node's) deleted in one generation, line 40 of them written again.
        let over = v.put(&k(3), &line(3, 1), now + 1).is_ok();
        let gone = over && v.delete(&k(4), now + 2).is_ok();
        let batch: Vec<[u8; 32]> = (32..64).map(k).collect();
        let items: Vec<(&[u8; 32], Option<&[u8]>)> = batch.iter().map(|key| (key, None)).collect();
        let swept = gone && v.apply_batch(&items, now + 3).is_ok();
        let back = swept && v.put(&k(40), &line(40, 2), now + 4).is_ok();
        let finished = !power.is_cut();
        drop(v);
        let (fa, fb) = (fa.rebooted(), fb.rebooted());
        let mut v = open(&fa, &fb, DeletePolicy::UnlinkOnly);
        let when = format!("cut {cut}");
        let got3 = v.get(&k(3)).unwrap();
        assert!(got3 == Some(line(3, 0)) || got3 == Some(line(3, 1)), "{when}: line 3 is one edition or the other");
        assert!(!over || got3 == Some(line(3, 1)), "{when}: a put that returned is there");
        let got4 = v.get(&k(4)).unwrap();
        assert!(got4.is_none() || got4 == Some(line(4, 0)), "{when}: line 4 is there or not");
        assert!(!gone || got4.is_none(), "{when}: a delete that returned is gone");
        let there: Vec<bool> = (32..64u64).filter(|&n| n != 40).map(|n| v.get(&k(n)).unwrap() == Some(line(n, 0))).collect();
        assert!(there.iter().all(|&t| t) || (32..64u64).filter(|&n| n != 40).all(|n| v.get(&k(n)).unwrap().is_none()), "{when}: the batch's deletes are one generation, all or none");
        assert!(!swept || !there[0], "{when}: a batch that returned is gone");
        let got40 = v.get(&k(40)).unwrap();
        assert!(got40.is_none() || got40 == Some(line(40, 0)) || got40 == Some(line(40, 2)), "{when}: line 40");
        assert!(!back || got40 == Some(line(40, 2)), "{when}: a put that returned is there");
        for n in (0..32u64).chain(64..96).filter(|&n| n != 3 && n != 4) {
            assert_eq!(v.get(&k(n)).unwrap(), Some(line(n, 0)), "{when}: line {n}, which no call touched");
        }
        assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "{when}: the live set against the index");
        // And it goes on.
        let mut t = now + 10_000;
        reap_past(&mut v, &mut t).unwrap();
        assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "{when}: after a reap");
        assert_eq!(v.get(&k(70)).unwrap(), Some(line(70, 0)), "{when}: after a reap");
        if finished {
            break;
        }
        cut += 1;
        assert!(cut < 1 << 14, "the calls never finished");
    }
    assert!(cut > 16, "the calls made writes to cut at: {cut}");
}

/// The ledger's own life on a device of a fixed size: a line a commit, the oldest deleted as the newest arrive, far more lines than the tract has blocks. It never says full, and what it holds at the end is the newest lines.
#[test]
fn a_ledger_that_rotates_on_a_fixed_device_never_fills() {
    let on = Power::on();
    // 2^11 blocks: at 2^10 the engine says full with 256 lone values of any keys (its reserve and its fence leave too little), packed or not.
    let blocks = 1 << 11;
    let (a, b) = (MemDev::fixed(blocks, &on), MemDev::fixed(blocks, &on));
    let mut v = open(&a, &b, DeletePolicy::UnlinkOnly);
    let keep = 256u64;
    let mut now = 2_000;
    let mut model = BTreeMap::new();
    let total = 3_000u64;
    for n in 0..total {
        now += 1;
        match v.put(&k(n), &line(n, 0), now) {
            Ok(()) => {}
            Err(Error::TractFull) => panic!("line {n}: a ledger of {keep} lines filled a tract of {} blocks", v.tract_blocks()),
            Err(e) => panic!("line {n}: {e:?}"),
        }
        model.insert(n, line(n, 0));
        if n >= keep {
            now += 1;
            assert!(v.delete(&k(n - keep), now).unwrap(), "line {} to delete", n - keep);
            model.remove(&(n - keep));
        }
        if n % 500 == 499 {
            holds(&mut v, &model, n + 2, &format!("at line {n}"));
        }
    }
    drop(v);
    let (a, b) = (a.rebooted(), b.rebooted());
    let mut v = open(&a, &b, DeletePolicy::UnlinkOnly);
    holds(&mut v, &model, total + 2, "opened cold at the end");
    // The same run under hashed keys holds about 740 live blocks (nothing packs); under ordered keys about 240.
    assert!(v.live_blocks() < 400, "{keep} lines of 300 to 500 bytes lie mostly in shared blocks: {} live blocks", v.live_blocks());
}

/// ZeroIsErase: a packed line's delete unlinks it, and the shared block is zeroed when its last key goes.
#[test]
fn zero_is_erase_zeroes_a_shared_block_with_its_last_key() {
    let on = Power::on();
    let (a, b) = (MemDev::new(1 << 12, &on), MemDev::new(1 << 12, &on));
    let mut v = open(&a, &b, DeletePolicy::ZeroIsErase);
    let mut now = 2_000;
    let mut model = BTreeMap::new();
    for n in 0..64u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    reap_past(&mut v, &mut now).unwrap();
    for n in 0..48u64 {
        now += 1;
        assert!(v.delete(&k(n), now).unwrap());
        model.remove(&n);
        if n % 8 == 7 {
            holds(&mut v, &model, 70, &format!("after deleting line {n}"));
        }
    }
    drop(v);
    let (a, b) = (a.rebooted(), b.rebooted());
    let mut v = open(&a, &b, DeletePolicy::ZeroIsErase);
    holds(&mut v, &model, 70, "opened cold");
}

/// The host profile, and the inspector's own decoder and walk against the engine's: every check passes on a packed vault, and it reaches exactly the engine's live blocks.
#[test]
fn the_inspector_agrees_on_a_packed_vault() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = (dir.path().join("a.vsf"), dir.path().join("b.vsf"));
    let blocks = (1u64 << HOST_RING_LOG2) + (1 << 12);
    let mut v = Vault::open(Mirror::new(FileDev::create(&pa, blocks).unwrap(), FileDev::create(&pb, blocks).unwrap()), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    v.set_packing(true);
    let mut now = 2_000;
    for n in 0..200u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
    }
    let before = v.live_blocks();
    let target = v.tract_blocks_plowed();
    while v.tract_blocks_reaped() < target {
        now += 1;
        if !v.reap_one_window(now).unwrap() {
            break;
        }
    }
    v.delete(&k(9), now + 1).unwrap();
    let live = v.live_blocks();
    assert!(live * 3 < before, "packed: {before} live blocks before, {live} after");
    for n in (0..200u64).filter(|&n| n != 9) {
        assert_eq!(v.get(&k(n)).unwrap(), Some(line(n, 0)));
    }
    drop(v);
    let mut dev = FileDev::open(&pa).unwrap();
    let report = inspect(&mut dev, InspectOptions::default()).unwrap();
    assert!(report.all_checks_pass(), "{}", report.render(InspectOptions::default()));
    assert_eq!(report.reachable_blocks, live, "the inspector reaches each shared block once");
    assert!(report.render(InspectOptions::default()).contains("pack  depth"), "the tree shows the shared blocks");
}


/// Packing is the embedder's to turn on: left off, the reap writes no shared block, and a vault that holds some keeps them, reads them, and adds no lone value to them.
#[test]
fn packing_is_off_until_asked_and_the_packs_that_exist_stay() {
    let on = Power::on();
    let (a, b) = (MemDev::new(1 << 13, &on), MemDev::new(1 << 13, &on));
    let mut v = Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    let mut now = 2_000;
    let mut model = BTreeMap::new();
    for n in 0..128u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    let before = v.live_blocks();
    reap_past(&mut v, &mut now).unwrap();
    assert!(v.live_blocks() + 8 > before, "nothing packed with packing off: {before} live blocks before the reap, {} after", v.live_blocks());
    holds(&mut v, &model, 140, "reaped with packing off");
    v.set_packing(true);
    reap_past(&mut v, &mut now).unwrap();
    let packed = v.live_blocks();
    assert!(packed * 3 < before, "packed once asked: {before} then {packed}");
    drop(v);
    // Opened again without the ask: the packs are read and moved as packs, and new lines stay lone.
    let (a, b) = (a.rebooted(), b.rebooted());
    let mut v = Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    for n in 128..192u64 {
        now += 1;
        v.put(&k(n), &line(n, 0), now).unwrap();
        model.insert(n, line(n, 0));
    }
    reap_past(&mut v, &mut now).unwrap();
    holds(&mut v, &model, 200, "reaped again with packing off");
    assert!(v.live_blocks() >= packed + 64, "the 64 new lines are 64 blocks: {packed} live blocks before them, {} after", v.live_blocks());
    assert!(v.live_blocks() < packed + 64 + 16, "and the old lines are still packed: {}", v.live_blocks());
}
