//! Puts before the open's walk is done (`Vault::puts_early`; the owner, 2026-12-28).
//!
//! A lazy open of a vault whose head records its reap and its held runs lets a put append into the head's clean space and commit while the walk of the index is still to finish.
//! These hold that such a put lands and reads back, that the walk ends with exactly the live set an eager open finds, that a crash before the walk's end loses nothing, that every other write still finishes the walk first, that a put with no room goes the ordinary way, and what a head whose recorded reap is wrong costs.

use manifestus::{DeletePolicy, FileDev, Mirror, Ring, SpineEntry, Vault, HOST_RING_LOG2};
use tempfile::TempDir;

const RING: u64 = 1 << HOST_RING_LOG2;

fn key(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

fn val(i: u64) -> Vec<u8> {
    format!("value-{i}-{}", "x".repeat((i % 97) as usize)).into_bytes()
}

/// A value of `len` bytes that no two indices share.
fn big(i: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    blake3::Hasher::new().update(&i.to_le_bytes()).finalize_xof().fill(&mut out);
    out
}

fn paths(dir: &TempDir, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    (dir.path().join(format!("{name}-a.vsf")), dir.path().join(format!("{name}-b.vsf")))
}

type V = Vault<FileDev, FileDev>;

fn mirror(pa: &std::path::Path, pb: &std::path::Path) -> Mirror<FileDev, FileDev> {
    Mirror::new(FileDev::open(pa).unwrap(), FileDev::open(pb).unwrap())
}

fn eager(pa: &std::path::Path, pb: &std::path::Path, now: i64) -> V {
    Vault::open(mirror(pa, pb), HOST_RING_LOG2, now, DeletePolicy::UnlinkOnly).unwrap()
}

fn lazy(pa: &std::path::Path, pb: &std::path::Path, now: i64) -> V {
    Vault::open_lazy(mirror(pa, pb), HOST_RING_LOG2, now, DeletePolicy::UnlinkOnly).unwrap()
}

/// A vault of `entries` values in a tract of `tract` blocks, some of several furrows, one deleted: enough index for the walk to take several steps.
fn make(pa: &std::path::Path, pb: &std::path::Path, tract: u64, entries: u64) {
    let a = FileDev::create(pa, RING + tract).unwrap();
    let b = FileDev::create(pb, RING + tract).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    let items: Vec<([u8; 32], Vec<u8>)> = (0..entries).map(|i| (key(i), if i % 50 == 0 { big(i, 20_000) } else { val(i) })).collect();
    for chunk in items.chunks(250) {
        let refs: Vec<(&[u8; 32], &[u8])> = chunk.iter().map(|(k, v)| (k, v.as_slice())).collect();
        v.put_batch(&refs, 2_000).unwrap();
    }
    assert!(v.delete(&key(7), 2_100).unwrap());
}

fn agrees(v: &mut V) {
    let (missing, extra) = v.live_map_divergence().unwrap();
    assert!(missing.is_empty() && extra.is_empty(), "the live set agrees with the index: {} in the set and unreachable, {} reachable and not in it", missing.len(), extra.len());
}

#[test]
fn a_put_lands_before_the_walk_and_the_walk_ends_with_the_eager_state() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "early");
    make(&pa, &pb, 1 << 13, 3000);

    let mut v = lazy(&pa, &pb, 3_000);
    assert!(!v.settled());
    assert!(v.puts_early(), "a head of this engine says its reap and its held runs");
    let generation = v.generation().unwrap();

    // A new key, an overwrite of a lone value, an overwrite of a value of several furrows, a new value of several furrows; one put and one batch.
    v.put(&key(9000), &val(9000), 3_001).unwrap();
    let (k1, k2, k3) = (key(11), key(50), key(9001));
    let (v1, v2, v3) = (val(1011), big(1050, 30_000), big(9001, 50_000));
    v.put_batch(&[(&k1, &v1), (&k2, &v2), (&k3, &v3)], 3_002).unwrap();
    assert!(!v.settled(), "neither put waited for the walk");
    assert_eq!(v.generation().unwrap(), generation + 2, "each landed as one generation");
    assert_eq!(v.get(&key(9000)).unwrap(), Some(val(9000)));
    assert_eq!(v.get(&k2).unwrap(), Some(v2.clone()));

    // The identical overwrite is still skipped where the walk has not reached the leaf's committed copy: it appends, which is allowed, or skips; either way the value stands.
    v.put(&key(9000), &val(9000), 3_003).unwrap();

    // The walk in steps with puts between them.
    let mut steps = 0u64;
    while !v.settle_step_of(64).unwrap() {
        steps += 1;
        if steps % 8 == 0 {
            v.put(&key(20_000 + steps), &val(steps), 3_100 + steps as i64).unwrap();
        }
        assert_eq!(v.get(&key(2999)).unwrap(), Some(val(2999)));
    }
    assert!(steps > 8, "the walk took several steps, with puts between: {steps}");
    assert!(v.settled() && !v.puts_early());
    agrees(&mut v);
    let early_stats = v.engine_stats();
    let live = v.live_blocks();
    drop(v);

    // An eager open of what that session left knows the same.
    let mut e = eager(&pa, &pb, 4_000);
    let s = e.engine_stats();
    assert_eq!((s.live_entries, s.plow, s.generation), (early_stats.live_entries, early_stats.plow, early_stats.generation));
    assert_eq!(e.live_blocks(), live, "the same live set");
    agrees(&mut e);
    assert_eq!(e.get(&key(9000)).unwrap(), Some(val(9000)));
    assert_eq!(e.get(&k1).unwrap(), Some(v1));
    assert_eq!(e.get(&k2).unwrap(), Some(v2));
    assert_eq!(e.get(&k3).unwrap(), Some(v3));
    assert_eq!(e.get(&key(7)).unwrap(), None);
    for i in (0..3000u64).filter(|i| ![7, 11, 50].contains(i)) {
        let want = if i % 50 == 0 { big(i, 20_000) } else { val(i) };
        assert_eq!(e.get(&key(i)).unwrap(), Some(want), "value {i}");
    }
}

#[test]
fn a_session_that_ends_before_its_walk_loses_nothing() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "cut");
    make(&pa, &pb, 1 << 13, 3000);
    // Three sessions in a row that put early and end with the walk not done: each opens on the head the one before left.
    for round in 0..3u64 {
        let mut v = lazy(&pa, &pb, 3_000 + round as i64);
        assert!(v.puts_early());
        v.put(&key(9000 + round), &big(round, 9_000), 3_001).unwrap();
        v.put(&key(13), &val(5000 + round), 3_002).unwrap();
        // A few steps and no more.
        for _ in 0..3 {
            v.settle_step_of(16).unwrap();
        }
        assert!(!v.settled());
    }
    let mut e = eager(&pa, &pb, 4_000);
    agrees(&mut e);
    for round in 0..3u64 {
        assert_eq!(e.get(&key(9000 + round)).unwrap(), Some(big(round, 9_000)));
    }
    assert_eq!(e.get(&key(13)).unwrap(), Some(val(5002)));
    // The count each early entry recorded is the count the walk finds.
    let counted = e.live_blocks();
    drop(e);
    let ring = Ring::open(mirror(&pa, &pb), HOST_RING_LOG2).unwrap();
    assert_eq!(ring.head().unwrap().live, counted as u64, "the head's live count, kept by arithmetic thru three early sessions, is the live set's");
}

#[test]
fn every_other_write_finishes_the_walk_first() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "others");
    make(&pa, &pb, 1 << 13, 3000);

    let mut v = lazy(&pa, &pb, 3_000);
    assert!(v.puts_early());
    assert!(v.delete(&key(9), 3_001).unwrap());
    assert!(v.settled(), "a removal reads the live set");
    drop(v);

    let mut v = lazy(&pa, &pb, 3_100);
    let (k, val9) = (key(21), val(21_000));
    v.apply_batch(&[(&k, Some(val9.as_slice())), (&key(22), None)], 3_101).unwrap();
    assert!(v.settled(), "a batch with a removal in it too");
    drop(v);

    let mut v = lazy(&pa, &pb, 3_200);
    v.put(&key(9500), &val(9500), 3_201).unwrap();
    assert!(!v.settled());
    v.grow(v.tract_blocks() << 1, 3_202).unwrap();
    assert!(v.settled(), "a grow");
    agrees(&mut v);
    assert_eq!(v.get(&key(9500)).unwrap(), Some(val(9500)), "and the early put before it stands");
    assert_eq!(v.get(&key(9)).unwrap(), None);
    assert_eq!(v.get(&key(22)).unwrap(), None);
    assert_eq!(v.get(&k).unwrap(), Some(val9));
}

#[test]
fn a_put_with_no_room_goes_the_ordinary_way() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "tight");
    // 600 blocks of furrows and their index in a tract that began at 1 << 10.
    {
        let a = FileDev::create(&pa, RING + (1 << 10)).unwrap();
        let b = FileDev::create(&pb, RING + (1 << 10)).unwrap();
        let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        for i in 0..150u64 {
            v.put(&key(i), &big(i, 16_000), 1_001 + i as i64).unwrap();
        }
    }
    let mut v = lazy(&pa, &pb, 3_000);
    assert!(v.puts_early());
    // More than half the clean space the open found, which an early put must leave: the early way refuses, and the ordinary ladder (reap, rescue, grow) lands it.
    let clean = v.tract_blocks() - (v.engine_stats().plow - v.engine_stats().reap);
    let huge = big(777, 4096 * (clean as usize / 2 + 16));
    v.put(&key(777), &huge, 3_001).unwrap();
    assert!(v.settled(), "the ordinary way finished the walk");
    agrees(&mut v);
    assert_eq!(v.get(&key(777)).unwrap(), Some(huge));
    for i in 0..150u64 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(big(i, 16_000)), "value {i}");
    }
}

/// The head's entry written again FENCE_K times with its reap moved up by `by`: the last generations all claim clean space that the index still names blocks in.
fn lie_about_the_reap(pa: &std::path::Path, pb: &std::path::Path, by: u64) {
    let mut ring = Ring::open(mirror(pa, pb), HOST_RING_LOG2).unwrap();
    for _ in 0..manifestus::FENCE_K {
        let head = ring.head().unwrap().clone();
        let entry = SpineEntry { gen: head.gen + 1, prev_hash: head.body_hash(), reap: Some(head.reap.unwrap() + by), ..head };
        ring.append(&entry).unwrap();
    }
}

#[test]
fn a_recorded_reap_that_is_wrong_is_found_when_the_walk_ends() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "lie");
    // 150 values of four furrows: the tract's first blocks are live, and little is clean at its end.
    {
        let a = FileDev::create(&pa, RING + (1 << 10)).unwrap();
        let b = FileDev::create(&pb, RING + (1 << 10)).unwrap();
        let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        for i in 0..150u64 {
            v.put(&key(i), &big(i, 16_000), 1_001 + i as i64).unwrap();
        }
    }
    lie_about_the_reap(&pa, &pb, 1 << 8);

    // Nothing put early: the walk ends, the derived reap is the one in use, and every value stands.
    {
        let mut v = lazy(&pa, &pb, 3_000);
        assert!(v.puts_early());
        v.settle().unwrap();
        agrees(&mut v);
        for i in 0..150u64 {
            assert_eq!(v.get(&key(i)).unwrap(), Some(big(i, 16_000)), "value {i}");
        }
    }

    // The walk first, then the put: the lap guard knows every live block and the put goes the ordinary way.
    {
        let mut v = lazy(&pa, &pb, 3_100);
        while !v.settle_step_of(1 << 10).unwrap() {}
        v.put(&key(900), &big(900, 4096 * 300), 3_101).unwrap();
        agrees(&mut v);
        assert_eq!(v.get(&key(3)).unwrap(), Some(big(3, 16_000)));
    }
}

#[test]
fn an_early_put_into_a_lied_about_clean_space_is_refused_at_the_walks_end() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "harm");
    {
        let a = FileDev::create(&pa, RING + (1 << 10)).unwrap();
        let b = FileDev::create(&pb, RING + (1 << 10)).unwrap();
        let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        for i in 0..150u64 {
            v.put(&key(i), &big(i, 16_000), 1_001 + i as i64).unwrap();
        }
    }
    lie_about_the_reap(&pa, &pb, 1 << 8);
    let mut v = lazy(&pa, &pb, 3_000);
    assert!(v.puts_early());
    let clean = v.tract_blocks() - v.engine_stats().plow % v.tract_blocks();
    // Past the tract's end and round onto its first blocks, which the lie calls clean, before a step of the walk: the price of an early put, stated in `Early`'s doc.
    let over = big(901, 4096 * (clean as usize + 64));
    let put = v.put(&key(901), &over, 3_001);
    // The put lands, and the walk's end says what it cost.
    let end = put.and_then(|()| v.settle());
    match end {
        Err(manifestus::Error::Corrupt(why)) => assert!(why.contains("before the open's walk"), "{why}"),
        other => panic!("an early append onto live blocks is never passed over in silence: {other:?}"),
    }
}

#[test]
fn an_entrys_held_runs_round_trip_and_a_list_that_is_not_sound_says_nothing() {
    let entry = |held| SpineEntry { gen: 7, prev_hash: [3; 32], ring_log2: HOST_RING_LOG2, tract_blocks: 4096, hamt_hash: [4; 32], hamt_lba: 5, plow: 900, reap: Some(10), live: 20, eagle_time: 30, kernels: Default::default(), held, woven: false };
    for held in [None, Some(vec![]), Some(vec![(64, 16), (1000, 3096)])] {
        assert_eq!(SpineEntry::decode(&entry(held.clone()).encode()).unwrap().held, held);
    }
    // A run past the tract, and a run of no blocks: the entry is taken as it was before the field existed, and says nothing of held runs.
    for bad in [vec![(4000, 97)], vec![(64, 0)], vec![(u64::MAX, 2)]] {
        let read = SpineEntry::decode(&entry(Some(bad)).encode()).unwrap();
        assert_eq!((read.held, read.gen, read.plow), (None, 7, 900));
    }
    // A list too long for the block is left out whole.
    let long: Vec<(u64, u64)> = (0..2000u64).map(|i| (i * 2, 1)).collect();
    assert_eq!(SpineEntry::decode(&entry(Some(long)).encode()).unwrap().held, None);
}
