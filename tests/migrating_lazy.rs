//! The migrating profile opened lazily (`Vault::open_migrating_lazy`): what tests/migrating.rs and tests/kernel.rs hold the eager open to, run thru the lazy one, with the walk's steps taken between reads and writes, and the power cut at every block write.

mod common;

use common::{MemDev, Power};
use manifestus::{
    append_root, append_tried, kernel_key, read_kernel_at, read_root, verified_replicate_migrating, DeletePolicy, EventSink, FileDev, Migration, Mirror, Ring, RootEntry, RootGeometry, SpineEntry, StorageEvent, TryOnceMark, Vault, FENCE_K,
};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use vsf::types::VsfType;

// The geometry of tests/migrating.rs: 16 slots a residence, a root ring of four erase blocks of two pages.
const R_LOG2: u8 = 4;
const N: u64 = 1 << R_LOG2;
fn geo() -> RootGeometry {
    RootGeometry::new(1, 2).unwrap()
}
const ROOT_PAGES: u64 = 8;

fn key(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

fn val(i: u64) -> Vec<u8> {
    format!("value-{i}-{}", "y".repeat((i % 5) as usize * 80)).into_bytes()
}

fn mem_genesis(blocks: u64, power: &Arc<Power>, residency: u64) -> (Vault<MemDev, MemDev>, MemDev, MemDev) {
    let (a, b) = (MemDev::new(blocks, power), MemDev::new(blocks, power));
    // A genesis thru the lazy open: nothing to walk, so it comes back settled.
    let v = Vault::open_migrating_lazy(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, residency, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    assert!(v.settled(), "a genesis has nothing to walk");
    (v, a, b)
}

/// The two devices opened lazily, the session's writes landing on them.
fn lazy(a: &MemDev, b: &MemDev) -> manifestus::Result<Vault<MemDev, MemDev>> {
    Vault::open_migrating_lazy(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 1, 2_000, DeletePolicy::UnlinkOnly)
}

fn eager(a: &MemDev, b: &MemDev) -> manifestus::Result<Vault<MemDev, MemDev>> {
    Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 1, 2_000, DeletePolicy::UnlinkOnly)
}

/// At most `n` steps of the walk.
fn steps(v: &mut Vault<MemDev, MemDev>, n: u32) {
    for _ in 0..n {
        if v.settle_step().unwrap() {
            break;
        }
    }
}

fn runs(root: &RootEntry) -> (u64, u64, Option<u64>) {
    (root.at - ROOT_PAGES, root.was - ROOT_PAGES, root.next.map(|n| n - ROOT_PAGES))
}

/// A vault whose index takes the walk several steps: `n` small values and a large one every fiftieth, put one commit each for the first hundred (so the spine moves) and in batches after.
fn populate(v: &mut Vault<MemDev, MemDev>, n: u64) {
    let big = |i: u64| if i % 50 == 0 { vec![i as u8; 20_000] } else { val(i) };
    for i in 0..100.min(n) {
        v.put(&key(i), &big(i), 1_000 + i as i64).unwrap();
    }
    let items: Vec<([u8; 32], Vec<u8>)> = (100..n).map(|i| (key(i), big(i))).collect();
    for chunk in items.chunks(64) {
        let refs: Vec<(&[u8; 32], &[u8])> = chunk.iter().map(|(k, v)| (k, v.as_slice())).collect();
        v.put_batch(&refs, 1_500).unwrap();
    }
}

fn populated(i: u64) -> Vec<u8> {
    if i % 50 == 0 {
        vec![i as u8; 20_000]
    } else {
        val(i)
    }
}

/// The lazy open serves reads at once and between the walk's steps, holds the residences before the walk, and settles to exactly what the eager open knows; a write before it settles settles first.
#[test]
fn reads_at_once_and_settles_to_the_eager_state() {
    let power = Power::on();
    let (mut v, a, b) = mem_genesis(ROOT_PAGES + 8192, &power, 2);
    populate(&mut v, 1500);
    assert!(v.delete(&key(7), 1_600).unwrap());
    assert!(v.root().unwrap().gen >= 2, "the spine moved while the vault was filled");
    drop(v);
    let (eager_stats, eager_held, eager_root, eager_counts) = {
        let v = eager(&a.rebooted(), &b.rebooted()).unwrap();
        let s = v.engine_stats();
        ((s.generation, s.live_entries, s.reap, s.plow, s.tract_blocks), v.held_runs().to_vec(), v.root().unwrap().clone(), v.live_counts())
    };
    let (la, lb) = (a.rebooted(), b.rebooted());
    let mut v = lazy(&la, &lb).unwrap();
    assert!(!v.settled(), "a lazy open returns before its walk");
    // Known before the walk: the root, the head, the held residences, where the tract is.
    assert_eq!(v.root().unwrap(), &eager_root);
    assert_eq!(v.held_runs(), &eager_held[..], "the residences are held before the walk");
    assert_eq!((v.generation().unwrap(), v.tract_blocks(), v.tract_blocks_plowed()), (eager_stats.0, eager_stats.4, eager_stats.3));
    assert_eq!(v.migration(), Migration::Resident);
    assert_eq!(v.get(&key(5)).unwrap(), Some(val(5)), "reads are served before the walk");
    assert_eq!(v.get(&key(7)).unwrap(), None);
    assert_eq!(v.get(&key(50)).unwrap(), Some(populated(50)), "a value in furrows too");
    let mut taken = 0;
    while !v.settle_step().unwrap() {
        taken += 1;
        assert_eq!(v.get(&key(1499)).unwrap(), Some(val(1499)), "and between its steps");
        assert_eq!(v.locate_many(&[key(3), key(7)]).unwrap().len(), 2);
    }
    assert!(taken > 1, "the walk took several steps ({taken})");
    assert!(v.settled());
    let s = v.engine_stats();
    assert_eq!((s.generation, s.live_entries, s.reap, s.plow, s.tract_blocks), eager_stats, "settled, the lazy open knows what the eager one does");
    assert_eq!(v.live_counts(), eager_counts);
    assert_eq!(v.held_runs(), &eager_held[..]);
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "the live set agrees with the index");
    // The settle wrote nothing: both copies are as the last session left them.
    for lba in 0..ROOT_PAGES + 8192 {
        assert!(la.peek(lba) == a.peek(lba) && lb.peek(lba) == b.peek(lba), "block {lba} changed under a lazy open and its settle");
    }
    drop(v);

    // A write before the walk is done finishes it first, then lands; every kind of write.
    type Write = fn(&mut Vault<MemDev, MemDev>);
    let writes: [Write; 7] = [
        |v| v.put(&key(5000), &val(5000), 4_000).unwrap(),
        |v| assert!(v.delete(&key(9), 4_000).unwrap()),
        |v| v.commit(4_000).unwrap(),
        |v| v.put_batch(&[(&key(5001), b"one".as_slice()), (&key(5002), b"two".as_slice())], 4_000).unwrap(),
        |v| {
            v.reap_one_window(4_000).unwrap();
        },
        |v| {
            v.reclaim_ahead(4_000).unwrap();
        },
        |v| {
            v.store_kernel(&[7u8; 9000], 4_000).unwrap();
        },
    ];
    for (k, write) in writes.iter().enumerate() {
        let (wa, wb) = (a.rebooted(), b.rebooted());
        let mut v = lazy(&wa, &wb).unwrap();
        steps(&mut v, k as u32 % 3);
        assert!(!v.settled());
        write(&mut v);
        // A put goes before the walk (tests/early.rs); every other write has finished it. Either way the walk's end is the state checked below.
        v.settle().unwrap();
        assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "after write {k}");
        drop(v);
        let mut v = eager(&wa.rebooted(), &wb.rebooted()).unwrap();
        for i in (0..1500u64).filter(|&i| i != 7 && !(k == 1 && i == 9)) {
            assert_eq!(v.get(&key(i)).unwrap(), Some(populated(i)), "value {i} after write {k}");
        }
    }
}

/// Sessions opened lazily one after another on the same devices, each taking a different number of the walk's steps before its first write, the writes going thru reaps and moves of the spine: every session reads what the ones before committed, before its walk and after, and the live set agrees with the index after each.
#[test]
fn writes_interleaved_with_the_walks_steps_over_reaps_and_moves() {
    let power = Power::on();
    let (mut v, a, b) = mem_genesis(ROOT_PAGES + 2048, &power, 1);
    const KEYS: u64 = 600;
    let mut model: Vec<Option<Vec<u8>>> = vec![None; KEYS as usize];
    let mut t = 1_000i64;
    for i in 0..KEYS {
        model[i as usize] = Some(val(i));
    }
    let items: Vec<([u8; 32], Vec<u8>)> = (0..KEYS).map(|i| (key(i), val(i))).collect();
    for chunk in items.chunks(50) {
        let refs: Vec<(&[u8; 32], &[u8])> = chunk.iter().map(|(k, v)| (k, v.as_slice())).collect();
        v.put_batch(&refs, t).unwrap();
    }
    drop(v);
    let (mut moves, mut reaped_from, mut unsettled_writes) = (0u32, 0u64, 0u32);
    let mut seq = 0u64;
    for round in 0..40u32 {
        let mut v = lazy(&a, &b).unwrap();
        assert!(!v.settled());
        let start_reap = v.engine_stats().reap;
        // Before the walk: a sample of what was committed.
        for i in (round as u64 % 7..KEYS).step_by(53) {
            assert_eq!(v.get(&key(i)).unwrap(), model[i as usize], "round {round}: key {i} before the walk");
        }
        // Some steps, then writes with steps between them (the first write finishes the walk whatever was left of it).
        steps(&mut v, round % 4);
        unsettled_writes += !v.settled() as u32;
        for w in 0..12u64 {
            seq += 1;
            t += 1;
            let i = (seq * 37) % KEYS;
            if seq % 9 == 0 {
                assert_eq!(v.delete(&key(i), t).unwrap(), model[i as usize].is_some());
                model[i as usize] = None;
            } else {
                let value = val(seq + w);
                v.put(&key(i), &value, t).unwrap();
                model[i as usize] = Some(value);
            }
            // A put may have gone before the walk (tests/early.rs): finished here, so the move and the reap below are read off a settled vault as before.
            v.settle().unwrap();
            moves += matches!(v.migration(), Migration::Moved { .. }) as u32;
            assert!(v.settle_step().unwrap(), "a settled vault's step is a no-op");
        }
        assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "round {round}");
        reaped_from = reaped_from.max(v.engine_stats().reap - start_reap);
        for i in 0..KEYS {
            assert_eq!(v.get(&key(i)).unwrap(), model[i as usize], "round {round}: key {i}");
        }
    }
    assert!(moves >= 10, "{moves} moves of the spine across the sessions");
    assert!(reaped_from > 0, "the reap ran in a lazily opened session");
    assert!(unsettled_writes >= 20, "{unsettled_writes} sessions wrote before their walk was done");
    // And the eager open agrees with the last lazy session.
    let mut v = eager(&a.rebooted(), &b.rebooted()).unwrap();
    for i in 0..KEYS {
        assert_eq!(v.get(&key(i)).unwrap(), model[i as usize]);
    }
}

/// The residence the spine left is held until FENCE_K generations are committed at the new one, and a lazy open in that window holds it before its walk and after.
#[test]
fn a_retired_residence_is_held_and_handed_back_across_lazy_opens() {
    let power = Power::on();
    let (mut v, a, b) = mem_genesis(ROOT_PAGES + 1024, &power, 1);
    let mut t = 1_000;
    let mut commit = |v: &mut Vault<MemDev, MemDev>| {
        t += 1;
        v.put(&key(t as u64), &val(t as u64), t).unwrap();
    };
    while !matches!(v.migration(), Migration::Moved { .. }) {
        commit(&mut v);
    }
    let root = v.root().unwrap().clone();
    let (at, was, next) = runs(&root);
    assert_eq!((was, at), (0, N));
    let next = next.unwrap();
    let held = |v: &Vault<MemDev, MemDev>, run: u64| v.held_runs().iter().any(|&(s, _)| s == run);
    for k in 1..FENCE_K {
        // Each of these generations committed by a session of its own, opened lazily on the devices.
        drop(v);
        v = lazy(&a, &b).unwrap();
        assert!(held(&v, was) && held(&v, at) && held(&v, next), "held before the walk with {} generations at the new residence", k - 1);
        commit(&mut v);
        assert!(held(&v, was), "held with {k} generations at the new residence");
        let mut v2 = lazy(&a.rebooted(), &b.rebooted()).unwrap();
        v2.settle().unwrap();
        assert!(held(&v2, was), "and after a lazy open's walk");
    }
    drop(v);
    let mut v = lazy(&a, &b).unwrap();
    commit(&mut v);
    assert!(!held(&v, was), "handed back at {FENCE_K} generations");
    assert_eq!(v.root().unwrap().gen, root.gen, "the hand-back wrote no root entry");
    drop(v);
    let mut v = lazy(&a, &b).unwrap();
    assert!(!held(&v, was) && held(&v, at) && held(&v, next), "a lazy open agrees before its walk");
    // The plow laps the tract and writes into the run.
    for _ in 0..600 {
        commit(&mut v);
    }
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
    for i in (t - 20)..=t {
        assert_eq!(v.get(&key(i as u64)).unwrap(), Some(val(i as u64)));
    }
}

struct Kept(Arc<Mutex<Vec<StorageEvent>>>);

impl EventSink for Kept {
    fn emit(&mut self, event: StorageEvent) {
        self.0.lock().unwrap().push(event);
    }
}

/// A tract too full to give a residence, met by lazy opens: the move is put off in each session and made once there is room; a reservation that could not be made is made later.
#[test]
fn a_move_with_no_residence_is_put_off_across_lazy_opens() {
    let power = Power::on();
    let blocks = ROOT_PAGES + N + 30;
    let (mut v, a, b) = mem_genesis(blocks, &power, 1);
    assert_eq!(runs(v.root().unwrap()), (0, 0, None));
    v.put(&key(1), b"kept", 1_001).unwrap();
    let mut t = 1_001;
    while v.generation().unwrap() + 2 < N {
        t += 1;
        v.commit(t).unwrap();
    }
    drop(v);
    // Each session's commits put the move off, and say so once a session.
    for _ in 0..3 {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mirror = Mirror::new(a.clone(), b.clone()).with_events(Box::new(Kept(events.clone())));
        let mut v = Vault::open_migrating_lazy(mirror, geo(), R_LOG2, 1, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        assert_eq!(v.get(&key(1)).unwrap(), Some(b"kept".to_vec()));
        for _ in 0..2 {
            t += 1;
            v.commit(t).unwrap();
            assert_eq!(v.migration(), Migration::PutOff);
        }
        assert_eq!(v.root().unwrap().gen, 0);
        assert_eq!(events.lock().unwrap().iter().filter(|e| matches!(e, StorageEvent::MigrationPutOff { .. })).count(), 1);
    }
    let mut v = lazy(&a, &b).unwrap();
    v.grow(v.tract_blocks() << 3, t + 1).unwrap();
    assert!(v.settled());
    let Migration::Moved { from, to } = v.migration() else {
        panic!("the move was made once there was room: {:?}", v.migration());
    };
    assert_eq!(from, ROOT_PAGES);
    assert_eq!((v.root().unwrap().at, v.root().unwrap().was), (to, from));
    for k in 0..FENCE_K - 1 {
        v.commit(t + 2 + k as i64).unwrap();
    }
    let next = v.root().unwrap().next.expect("reserved once the fence allows") - ROOT_PAGES;
    v.put(&key(2), b"after", t + 9).unwrap();
    drop(v);
    let mut v = lazy(&a, &b).unwrap();
    assert!(v.held_runs().contains(&(next, N)), "the reservation holds across a lazy open, before its walk");
    assert_eq!(v.get(&key(1)).unwrap(), Some(b"kept".to_vec()));
    assert_eq!(v.get(&key(2)).unwrap(), Some(b"after".to_vec()));
    v.settle().unwrap();
    assert!(v.held_runs().contains(&(next, N)));
}

/// A move torn between its root entry and its first commit, met by a lazy open: the head is found at the residence before, the move is finished before the open returns (so before any step of the walk), and the next commit lands where the root says.
#[test]
fn a_torn_move_is_finished_by_the_lazy_open_before_its_walk() {
    for lose_head in [false, true] {
        let power = Power::on();
        let (mut v, a, b) = mem_genesis(ROOT_PAGES + 1024, &power, 2);
        for i in 0..10u64 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
        let (old, head_gen) = (v.root().unwrap().clone(), v.generation().unwrap());
        drop(v);
        let next = old.next.unwrap();
        {
            let mut mirror = Mirror::new(a.clone(), b.clone());
            mirror.erase(next, N).unwrap();
            let mut torn = RootEntry { gen: old.gen + 1, prev_hash: old.body_hash(), at: next, was: old.at, next: None, since: head_gen + 1, ..old.clone() };
            append_root(&mut mirror, geo(), &mut torn).unwrap();
            if lose_head {
                mirror.erase(old.at + (head_gen & (N - 1)), 1).unwrap();
            }
        }
        let found = if lose_head { head_gen - 1 } else { head_gen };
        let mut v = lazy(&a, &b).unwrap();
        assert!(!v.settled());
        assert_eq!(v.generation(), Some(found));
        let root = v.root().unwrap().clone();
        if lose_head {
            assert_eq!((root.gen, root.at, root.was, root.since), (old.gen + 2, next, old.at, head_gen), "the root is told where the new residence's entries begin, before the walk");
        } else {
            assert_eq!((root.gen, root.at, root.was), (old.gen + 1, next, old.at));
        }
        assert!(v.held_runs().contains(&(old.at - ROOT_PAGES, N)) && v.held_runs().contains(&(next - ROOT_PAGES, N)), "both residences held before the walk");
        for i in 0..9u64 {
            assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "key {i} before the walk");
        }
        steps(&mut v, 1);
        v.put(&key(99), b"post-fallback", 3_000).unwrap();
        assert_eq!(v.generation(), Some(found + 1));
        drop(v);
        // The commit landed at the residence the root names, at the slot its generation gives.
        let slot = (found + 1) & (N - 1);
        assert!(matches!(manifestus::classify(&a.peek(next + slot), slot, Some(R_LOG2)), manifestus::Classified::Valid(e) if e.gen == found + 1));
        // Every commit from here is found again by a lazy open.
        let mut v = lazy(&a, &b).unwrap();
        for i in 0..2 * N {
            v.put(&key(100 + i), &val(i), 4_000 + i as i64).unwrap();
            let gen = v.generation();
            drop(v);
            v = lazy(&a, &b).unwrap();
            assert_eq!(v.generation(), gen, "lose_head {lose_head}: after commit {i}");
            assert_eq!(v.get(&key(100 + i)).unwrap(), Some(val(i)));
            assert_eq!(v.get(&key(99)).unwrap(), Some(b"post-fallback".to_vec()));
        }
    }
}

/// The power cut at every block write of a lazily opened session that walks in steps between its writes and moves the spine: the next lazy open serves exactly the committed prefix before its walk, settles, and goes on to commit and to move again.
#[test]
fn a_power_cut_at_any_write_of_a_lazy_session_leaves_the_committed_prefix() {
    // An index of several steps, one commit short of a move.
    let on = Power::on();
    let (mut v0, a0, b0) = mem_genesis(ROOT_PAGES + 4096, &on, 1);
    const BASE: u64 = 700;
    let items: Vec<([u8; 32], Vec<u8>)> = (0..BASE).map(|i| (key(i), val(i))).collect();
    for chunk in items.chunks(100) {
        let refs: Vec<(&[u8; 32], &[u8])> = chunk.iter().map(|(k, v)| (k, v.as_slice())).collect();
        v0.put_batch(&refs, 1_000).unwrap();
    }
    let mut t = 1_000;
    while (v0.generation().unwrap() + 2) % N != 0 {
        t += 1;
        v0.commit(t).unwrap();
    }
    let moved_before = v0.root().unwrap().gen;
    drop(v0);
    // The run that is cut: a lazy open, a step, then four puts with a step asked for between them; the second put serves the residency and moves the spine.
    let run = |a: &MemDev, b: &MemDev| -> (u64, bool) {
        let Ok(mut v) = lazy(a, b) else {
            return (0, false);
        };
        let _ = v.settle_step();
        let mut landed = 0;
        let mut moved = false;
        for k in 0..4 {
            if v.put(&key(BASE + k), &val(BASE + k), 5_000 + k as i64).is_err() {
                break;
            }
            landed = k + 1;
            moved |= matches!(v.migration(), Migration::Moved { .. });
            let _ = v.settle_step();
        }
        (landed, moved)
    };
    let budget = 1 << 20;
    let power = Power::on();
    power.cut_after(budget, false);
    let (landed, moved) = run(&a0.forked(&power), &b0.forked(&power));
    assert!(landed == 4 && moved, "the run moves the spine with the power on");
    let writes = power.used(budget);
    let mut fell_back = 0;
    for tear in [false, true] {
        for cut in 0..writes {
            let power = Power::on();
            let (a, b) = (a0.forked(&power), b0.forked(&power));
            power.cut_after(cut, tear);
            let (landed, _) = run(&a, &b);
            assert!(power.is_cut());
            let (a, b) = (a.rebooted(), b.rebooted());
            let root_before = read_root(&mut a.clone(), geo()).unwrap().expect("a root entry is found whatever the cut");
            let mut v = lazy(&a, &b).unwrap_or_else(|e| panic!("tear {tear} cut {cut}: the vault did not open: {e}"));
            assert!(!v.settled());
            fell_back += (root_before.at != root_before.was && v.generation().unwrap() < root_before.since) as u32;
            // Before the walk: the committed prefix, the put in flight whole or absent, nothing past it.
            for k in (0..BASE).step_by(97).chain(BASE..BASE + landed) {
                assert_eq!(v.get(&key(k)).unwrap(), Some(val(k)), "tear {tear} cut {cut}: committed put {k} before the walk");
            }
            if let Some(got) = v.get(&key(BASE + landed)).unwrap() {
                assert_eq!(got, val(BASE + landed), "tear {tear} cut {cut}: the put in flight is exact if visible");
            }
            assert_eq!(v.get(&key(BASE + landed + 1)).unwrap(), None, "tear {tear} cut {cut}: nothing beyond the put in flight");
            // The walk in steps, a read between each, then on: a rotation and more of commits, a move among them.
            while !v.settle_step().unwrap_or_else(|e| panic!("tear {tear} cut {cut}: the walk refused: {e}")) {
                assert_eq!(v.get(&key(cut as u64 % BASE)).unwrap(), Some(val(cut as u64 % BASE)));
            }
            let gen = v.generation().unwrap();
            for k in 0..N + 4 {
                v.put(&key(9_000 + k), &val(k), 6_000 + k as i64).unwrap();
            }
            assert!(v.root().unwrap().since > gen, "tear {tear} cut {cut}: the spine moved again after the cut");
            assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "tear {tear} cut {cut}");
            drop(v);
            let mut v = lazy(&a.rebooted(), &b.rebooted()).unwrap();
            assert_eq!(v.get(&key(9_000 + N + 3)).unwrap(), Some(val(N + 3)));
            assert_eq!(v.get(&key(BASE - 1)).unwrap(), Some(val(BASE - 1)));
        }
    }
    assert!(fell_back > 0, "some cut fell between the root entry and the first commit at the new residence");
    assert!(moved_before < u64::MAX);
}

/// The power cut at every block write of a genesis made thru the lazy open and of its first puts: the device opens lazily as a vault (the genesis made again where it never finished) and holds the committed prefix.
#[test]
fn a_power_cut_during_a_lazy_genesis_leaves_a_device_that_opens() {
    let run = |a: &MemDev, b: &MemDev| -> u64 {
        let Ok(mut v) = lazy(a, b) else {
            return 0;
        };
        let mut landed = 0;
        for k in 0..3 {
            if v.put(&key(k), &val(k), 5_000 + k as i64).is_err() {
                break;
            }
            landed = k + 1;
        }
        landed
    };
    let blocks = ROOT_PAGES + 256;
    let budget = 1 << 20;
    let power = Power::on();
    power.cut_after(budget, false);
    assert_eq!(run(&MemDev::new(blocks, &power), &MemDev::new(blocks, &power)), 3);
    let writes = power.used(budget);
    for tear in [false, true] {
        for cut in 0..writes {
            let power = Power::on();
            let (a, b) = (MemDev::new(blocks, &power), MemDev::new(blocks, &power));
            power.cut_after(cut, tear);
            let landed = run(&a, &b);
            let (a, b) = (a.rebooted(), b.rebooted());
            let mut v = lazy(&a, &b).unwrap_or_else(|e| panic!("tear {tear} cut {cut}: the device did not open: {e}"));
            for k in 0..landed {
                assert_eq!(v.get(&key(k)).unwrap(), Some(val(k)), "tear {tear} cut {cut}: committed put {k}");
            }
            v.put(&key(50), b"on", 6_000).unwrap();
            assert_eq!(v.get(&key(50)).unwrap(), Some(b"on".to_vec()));
        }
    }
}

/// Erase blocks of several pages (raw NAND's shape, a page never programmed twice), every session opened lazily: residences on erase block edges, many rotations and moves, the values there at each open.
#[test]
fn erase_blocks_of_several_pages_across_lazy_opens() {
    let power = Power::on();
    let g = RootGeometry::new(2, 1).unwrap();
    let blocks = g.pages() + 2048;
    let (a, b) = (MemDev::new(blocks, &power), MemDev::new(blocks, &power));
    let open = |a: &MemDev, b: &MemDev| Vault::open_migrating_lazy(Mirror::new(a.clone(), b.clone()), g, R_LOG2, 3, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    let mut v = open(&a, &b);
    let mut moves = 0;
    for i in 0..300u64 {
        if i % 25 == 24 {
            drop(v);
            v = open(&a, &b);
            assert!(!v.settled());
            for j in i - 11..i {
                assert_eq!(v.get(&key(j % 11)).unwrap(), Some(val(j)), "before the walk, at put {i}");
            }
        }
        v.put(&key(i % 11), &val(i), 1_000 + i as i64).unwrap();
        moves += matches!(v.migration(), Migration::Moved { .. }) as u32;
        let root = v.root().unwrap();
        for r in [Some(root.at), Some(root.was), root.next].into_iter().flatten() {
            assert_eq!(r % g.block_pages(), 0, "a residence at device block {r} is off an erase block's edge");
        }
    }
    assert!(moves >= 5, "{moves} moves");
    drop(v);
    let mut v = open(&a.rebooted(), &b.rebooted());
    for i in 289..300u64 {
        assert_eq!(v.get(&key(i % 11)).unwrap(), Some(val(i)));
    }
}

/// A damaged index: the eager open refuses; the lazy open returns, serves what its reads can reach, and the refusal arrives from the walk and from every write.
#[test]
fn the_walks_refusal_arrives_from_the_steps_and_the_writes() {
    let power = Power::on();
    let (mut v, a, b) = mem_genesis(ROOT_PAGES + 4096, &power, 2);
    populate(&mut v, 600);
    drop(v);
    // The leaf of one value torn on both copies: found by the value's own bytes, which a lone leaf carries in the clear.
    let needle = val(333);
    let at = (ROOT_PAGES..ROOT_PAGES + 4096).find(|&lba| a.peek(lba).windows(needle.len()).any(|w| w == &needle[..])).expect("the leaf is on the device");
    let mut torn = a.peek(at);
    torn[1 << 11..(1 << 11) + 64].fill(0xFF);
    a.poke(at, &torn);
    b.poke(at, &torn);
    assert!(eager(&a.rebooted(), &b.rebooted()).is_err(), "the eager open refuses the torn leaf");
    let mut v = lazy(&a, &b).unwrap();
    assert_eq!(v.get(&key(5)).unwrap(), Some(val(5)), "a value whose path is sound is served");
    assert!(v.get(&key(333)).is_err());
    let refused = loop {
        match v.settle_step() {
            Ok(false) => {}
            Ok(true) => panic!("the walk settled over a torn leaf"),
            Err(e) => break e,
        }
    };
    assert!(matches!(refused, manifestus::Error::Corrupt(_) | manifestus::Error::Seal), "{refused}");
    assert!(!v.settled());
    assert!(v.put(&key(9_999), b"no", 3_000).is_err(), "a write meets the walk's refusal");
    assert!(v.commit(3_000).is_err());
    assert_eq!(v.get(&key(5)).unwrap(), Some(val(5)), "and reads go on");
    drop(v);
    // The repair open is the way out, as for the eager open.
    let (mut v, report) = Vault::open_migrating_repairing(Mirror::new(a.clone(), b.clone()), geo(), 4_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(report.dangling.len(), 1);
    assert_eq!(v.get(&key(333)).unwrap(), None);
    drop(v);
    let mut v = lazy(&a, &b).unwrap();
    v.settle().unwrap();
    assert_eq!(v.get(&key(5)).unwrap(), Some(val(5)));
}

/// What the lazy open refuses at once, as the eager one does: a vault of the host profile, and a device with sealed blocks and no root.
#[test]
fn the_lazy_open_refuses_what_the_eager_open_refuses() {
    let power = Power::on();
    let (a, b) = (MemDev::new(512, &power), MemDev::new(512, &power));
    let mut v = Vault::open(Mirror::new(a.clone(), b.clone()), 4, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    v.put(&key(1), b"host", 1_001).unwrap();
    drop(v);
    assert!(lazy(&a, &b).is_err(), "a host vault is not adopted in place");
    // A migrating vault whose root ring is gone from both copies: sealed blocks and nothing bootstraps.
    let (mut v, a, b) = mem_genesis(ROOT_PAGES + 512, &power, 2);
    v.put(&key(1), b"kept", 1_001).unwrap();
    drop(v);
    for lba in 0..ROOT_PAGES {
        a.poke(lba, &manifestus::ZERO_BLOCK);
        b.poke(lba, &manifestus::ZERO_BLOCK);
    }
    assert!(lazy(&a, &b).is_err(), "never formatted over");
    assert!(a.peek(ROOT_PAGES) != manifestus::ZERO_BLOCK, "and nothing was erased");
    // Geometries a genesis refuses.
    let open = |ring_log2: u8, residency: u64, blocks: u64| {
        let (a, b) = (MemDev::new(blocks, &power), MemDev::new(blocks, &power));
        Vault::open_migrating_lazy(Mirror::new(a, b), RootGeometry::SMALLEST, ring_log2, residency, 1_000, DeletePolicy::UnlinkOnly).map(|_| ())
    };
    assert!(open(4, 1, 512).is_ok());
    assert!(open(4, 0, 512).is_err());
    assert!(open(1, 1, 512).is_err());
    assert!(open(4, 1, 2 + 16).is_err());
}

/// Two copies made the same by replication, then the second alone opened lazily: it serves everything before its walk and settles.
#[test]
fn replication_then_a_lazy_open_of_the_second_copy() {
    let power = Power::on();
    let (mut v, a, b) = mem_genesis(ROOT_PAGES + 1024, &power, 2);
    for i in 0..10u64 {
        v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
    }
    drop(v);
    {
        let mirror: Mirror<MemDev, MemDev> = Mirror::from_parts(Some(a.clone()), None).unwrap();
        let mut v = Vault::open_migrating_lazy(mirror, geo(), R_LOG2, 2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        for i in 10..60u64 {
            v.put(&key(i), &val(i), 2_000 + i as i64).unwrap();
        }
        assert!(v.root().unwrap().gen >= 1, "the first copy moved its spine alone");
    }
    let (out, sides) = verified_replicate_migrating(&mut a.clone(), &mut b.clone(), geo()).unwrap();
    assert!(out.spine_copied > 0 && out.tract_copied > 0 && sides.unwrap().a_into_b);
    let mirror: Mirror<MemDev, MemDev> = Mirror::from_parts(None, Some(b.clone())).unwrap();
    let mut v = Vault::open_migrating_lazy(mirror, geo(), R_LOG2, 2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    assert!(!v.settled());
    for i in 0..60u64 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "key {i} after replication, before the walk");
    }
    v.settle().unwrap();
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
}

// ============================================================================ the kernels, thru the lazy open ========================================

fn kgeo() -> RootGeometry {
    RootGeometry::SMALLEST
}

fn kernel(seed: u8, blocks: usize) -> Vec<u8> {
    (0..blocks * 3900 + 777).map(|i| (i as u32).wrapping_mul(2654435761).to_le_bytes()[2] ^ seed).collect()
}

fn sig(n: u8) -> VsfType {
    VsfType::ge(vec![n; 64])
}

fn klazy(a: &MemDev, b: &MemDev) -> Vault<MemDev, MemDev> {
    Vault::open_migrating_lazy(Mirror::new(a.clone(), b.clone()), kgeo(), R_LOG2, 2, 2_000, DeletePolicy::UnlinkOnly).unwrap()
}

/// The kernel a boot would start, read the way a seed reads it (tests/kernel.rs `seed_reads`).
fn seed_reads(a: &MemDev, b: &MemDev, mark: TryOnceMark) -> Option<Vec<u8>> {
    let mut dev = a.rebooted();
    let root = read_root(&mut dev, kgeo()).unwrap().unwrap();
    let ring = Ring::open_residence(Mirror::new(a.rebooted(), b.rebooted()), root.ring_log2, root.at, 0, root.since, (root.was != root.at).then_some(root.was)).unwrap();
    let head: SpineEntry = match ring.head() {
        Some(h) => h.clone(),
        None => Ring::open_residence(ring.into_mirror(), root.ring_log2, root.was, 0, 0, None).unwrap().head().unwrap().clone(),
    };
    let place = head.kernels.to_start(mark)?;
    Some(read_kernel_at(&mut dev, kgeo().pages(), place).unwrap())
}

/// Store, activate, prove and the try-once mark, each call in a session of its own opened lazily: the kernels and the mark are read before the walk, and each call settles first.
#[test]
fn kernels_and_the_try_once_mark_across_lazy_opens() {
    let power = Power::on();
    let (a, b) = (MemDev::new(4096, &power), MemDev::new(4096, &power));
    let mut v = klazy(&a, &b);
    // Enough beside the kernels that the walk is more than a step.
    for i in 0..400u64 {
        v.put(&key(i), &val(i), 1).unwrap();
    }
    let (k0, k1, k2) = (kernel(0, 3), kernel(1, 4), kernel(2, 5));
    drop(v);
    let h0 = klazy(&a, &b).store_kernel(&k0, 2).unwrap();
    let mut v = klazy(&a, &b);
    assert!(!v.settled() && v.kernels().unwrap().active.is_none(), "stored is not placed");
    v.activate_kernel(&h0, sig(0), 3).unwrap();
    assert!(v.settled());
    drop(v);
    let mut v = klazy(&a, &b);
    assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, h0, "the placed kernel is read before the walk");
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(k0.clone()));
    v.prove_kernel(4).unwrap();
    drop(v);
    let h1 = klazy(&a, &b).store_kernel(&k1, 5).unwrap();
    klazy(&a, &b).activate_kernel(&h1, sig(1), 6).unwrap();
    let v = klazy(&a, &b);
    let k = v.kernels().unwrap().clone();
    assert_eq!((k.active.as_ref().unwrap().hash, k.proven, k.before.as_ref().unwrap().hash), (h1, false, h0));
    assert_eq!(v.try_once_mark(), TryOnceMark::Untried);
    let before = v.root().unwrap().clone();
    drop(v);
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(k1.clone()));
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried), Some(k0.clone()));

    // The boot's mark, then a lazy open: tried, so the one before starts; known before the walk.
    let marked = append_tried(&mut Mirror::new(a.clone(), b.clone()), kgeo(), &h1).unwrap();
    assert_eq!(marked.gen, before.gen + 1);
    let mut v = klazy(&a, &b);
    assert!(!v.settled());
    assert_eq!(v.root().unwrap(), &marked);
    assert_eq!(v.try_once_mark(), TryOnceMark::Tried);
    assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, h0);
    // The mark is carried across a move of the spine made in a lazily opened session.
    let mut i = 1_000u64;
    while v.root().unwrap().at == marked.at {
        v.put(&key(i), &[i as u8; 100], 7).unwrap();
        i += 1;
    }
    assert_eq!(v.root().unwrap().tried, Some(h1));
    drop(v);
    // Activating the tried kernel again in an unsettled session: the walk first, then the root entry that drops the mark, and nothing in the spine.
    let mut v = klazy(&a, &b);
    assert_eq!(v.try_once_mark(), TryOnceMark::Tried);
    let (root_gen, spine_gen) = (v.root().unwrap().gen, v.generation());
    v.activate_kernel(&h1, sig(1), 8).unwrap();
    assert!(v.settled());
    assert_eq!((v.root().unwrap().gen, v.root().unwrap().tried, v.generation()), (root_gen + 1, None, spine_gen));
    drop(v);
    assert_eq!(klazy(&a, &b).try_once_mark(), TryOnceMark::Untried);
    // A third while the second never proved itself: the unproven one goes.
    let h2 = klazy(&a, &b).store_kernel(&k2, 9).unwrap();
    klazy(&a, &b).activate_kernel(&h2, sig(2), 10).unwrap();
    let mut v = klazy(&a, &b);
    let k = v.kernels().unwrap().clone();
    assert_eq!((k.active.as_ref().unwrap().hash, k.proven, k.before.as_ref().unwrap().hash), (h2, false, h0));
    assert_eq!(v.get(&kernel_key(&h1)).unwrap(), None, "the unproven kernel was deleted");
    assert_eq!(v.get(&kernel_key(&h2)).unwrap(), Some(k2.clone()));
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(k2));
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried), Some(k0));
    v.settle().unwrap();
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
}

/// The reap moves the kernels' furrows and the spine moves, in sessions opened lazily every so often: after every commit the newest entry places the kernels where they are.
#[test]
fn the_kernels_place_follows_the_reap_across_lazy_opens() {
    let power = Power::on();
    let (a, b) = (MemDev::new(1024, &power), MemDev::new(1024, &power));
    let mut v = klazy(&a, &b);
    let (k0, k1) = (kernel(0, 40), kernel(1, 50));
    let h0 = v.store_kernel(&k0, 1).unwrap();
    v.activate_kernel(&h0, sig(0), 2).unwrap();
    v.prove_kernel(3).unwrap();
    let h1 = v.store_kernel(&k1, 4).unwrap();
    v.activate_kernel(&h1, sig(1), 5).unwrap();
    let first = v.kernels().unwrap().clone();
    let (mut moved, mut spine_moves) = (false, 0);
    for i in 0..1500u64 {
        if i % 40 == 39 {
            drop(v);
            v = klazy(&a, &b);
            assert!(!v.settled());
            assert_eq!(v.kernel_to_start(TryOnceMark::Untried).unwrap().hash, h1);
            steps(&mut v, (i % 3) as u32);
        }
        v.put(&key(i % 23), &vec![i as u8; 5000], 10 + i as i64).unwrap();
        spine_moves += matches!(v.migration(), Migration::Moved { .. }) as u32;
        let now = v.kernels().unwrap();
        moved |= now.active.as_ref().unwrap().runs != first.active.as_ref().unwrap().runs && now.before.as_ref().unwrap().runs != first.before.as_ref().unwrap().runs;
        if i % 16 == 0 || i > 1480 {
            assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried).as_ref(), Some(&k1), "after put {i}");
            assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried).as_ref(), Some(&k0), "after put {i}");
        }
    }
    assert!(moved, "the reap never moved both kernels: the test did not test");
    assert!(spine_moves >= 3, "{spine_moves} moves of the spine");
    assert_eq!(v.tract_blocks(), 1024 - kgeo().pages(), "the tract never grew: the churn went thru the reap");
    drop(v);
    assert_eq!(klazy(&a, &b).get(&kernel_key(&h1)).unwrap(), Some(k1));
}

/// A power cut at any write of an activation made in a lazily opened session: the next boot has a kernel to start, the proven one is always there, and the next lazy open goes on.
#[test]
fn a_power_cut_during_an_activation_in_a_lazy_session() {
    let on = Power::on();
    let (a, b) = (MemDev::new(2048, &on), MemDev::new(2048, &on));
    let mut v = klazy(&a, &b);
    let (k0, k1) = (kernel(0, 6), kernel(1, 7));
    let h0 = v.store_kernel(&k0, 1).unwrap();
    v.activate_kernel(&h0, sig(0), 2).unwrap();
    v.prove_kernel(3).unwrap();
    drop(v);
    let mut cut = 0;
    loop {
        let power = Power::on();
        let (fa, fb) = (a.forked(&power), b.forked(&power));
        let mut v = klazy(&fa, &fb);
        assert!(!v.settled());
        power.cut_after(cut, cut % 2 == 1);
        let done = v.store_kernel(&k1, 6).and_then(|h| v.activate_kernel(&h, sig(1), 7)).is_ok();
        let finished = !power.is_cut();
        drop(v);
        let got = seed_reads(&fa, &fb, TryOnceMark::Untried).unwrap();
        assert!(got == k0 || got == k1, "cut {cut}");
        assert!(!done || got == k1, "cut {cut}: an activation that returned is the kernel a boot starts");
        assert_eq!(seed_reads(&fa, &fb, TryOnceMark::Tried), Some(k0.clone()), "cut {cut}: the proven kernel is always there to fall back to");
        let (ra, rb) = (fa.rebooted(), fb.rebooted());
        let mut v = klazy(&ra, &rb);
        let h1 = v.store_kernel(&k1, 8).unwrap();
        v.activate_kernel(&h1, sig(1), 9).unwrap();
        assert_eq!(v.kernel_to_start(TryOnceMark::Untried).unwrap().hash, h1);
        if finished {
            break;
        }
        cut += 1;
        assert!(cut < 1 << 12, "the run never finished");
    }
}

// ============================================================================ kill -9, thru the lazy open ============================================

fn counter_key() -> [u8; 32] {
    *blake3::hash(b"kill-counter").as_bytes()
}

/// Child: open lazily, take a step or two of the walk, then put sequential keys forever (two commits a step), reaps and moves of the spine underneath.
#[test]
fn lazy_kill_child_worker() {
    let Ok(base) = std::env::var("CUSTODES_LAZY_KILL") else {
        return;
    };
    let a = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
    let b = FileDev::open(std::path::Path::new(&format!("{base}-b.vsf"))).unwrap();
    let mut v = Vault::open_migrating_lazy(Mirror::new(a, b), geo(), R_LOG2, 1, 5_000, DeletePolicy::UnlinkOnly).unwrap();
    let mut i = match v.get(&counter_key()).unwrap() {
        Some(bytes) => u64::from_le_bytes(bytes.try_into().unwrap()),
        None => 0,
    };
    let _ = v.settle_step();
    loop {
        if v.put(&key(i), &val(i), 5_000 + i as i64).is_err() {
            break;
        }
        if v.put(&counter_key(), &(i + 1).to_le_bytes(), 5_000 + i as i64).is_err() {
            break;
        }
        i += 1;
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[test]
fn a_lazily_opened_vault_survives_kill_nine_with_the_exact_committed_prefix() {
    use std::time::Duration;
    use vsf::types::eagle_time::eagle_time_oscillations;
    let exe = std::env::current_exe().unwrap();
    let dir = TempDir::new().unwrap();
    let base = dir.path().join("lkill").to_str().unwrap().to_string();
    let blocks = ROOT_PAGES + 16384;
    FileDev::create(std::path::Path::new(&format!("{base}-a.vsf")), blocks).unwrap();
    FileDev::create(std::path::Path::new(&format!("{base}-b.vsf")), blocks).unwrap();
    let open = || {
        let a = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
        let b = FileDev::open(std::path::Path::new(&format!("{base}-b.vsf"))).unwrap();
        Vault::open_migrating_lazy(Mirror::new(a, b), geo(), R_LOG2, 1, 6_000, DeletePolicy::UnlinkOnly).unwrap()
    };
    drop(open());
    let mut last_count = 0u64;
    let mut last_root_gen = 0u64;
    for round in 0..6 {
        let mut child = std::process::Command::new(&exe)
            .args(["lazy_kill_child_worker", "--exact", "--nocapture", "--test-threads=1"])
            .env("CUSTODES_LAZY_KILL", &base)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let jitter = eagle_time_oscillations() as u64 % (1 << 7);
        std::thread::sleep(Duration::from_millis((1 << 5) + jitter));
        child.kill().unwrap();
        child.wait().unwrap();

        // The committed counter C is the exact visible prefix, read before the walk: keys 0..C intact, key C whole or absent, key C+1 impossible.
        let mut v = open();
        let c = match v.get(&counter_key()).unwrap() {
            Some(bytes) => u64::from_le_bytes(bytes.try_into().unwrap()),
            None => 0,
        };
        assert!(c >= last_count, "round {round}: committed count must be monotone");
        last_count = c;
        for i in 0..c {
            assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "round {round}: committed put {i} of {c} must be intact");
        }
        if let Some(got) = v.get(&key(c)).unwrap() {
            assert_eq!(got, val(c), "round {round}: in-flight put must be exact if visible");
        }
        assert_eq!(v.get(&key(c + 1)).unwrap(), None, "round {round}: nothing beyond the in-flight put may exist");
        // The walk, in steps, finds nothing to refuse.
        while !v.settle_step().unwrap() {}
        assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "round {round}");
        let root_gen = v.root().unwrap().gen;
        assert!(root_gen >= last_root_gen, "round {round}: root generations monotone");
        last_root_gen = root_gen;
    }
    assert!(last_count > 0, "at least one put committed across the rounds");
    assert!(last_root_gen > 0, "at least one migration happened under fire");
}
