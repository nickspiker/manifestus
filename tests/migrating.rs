//! Migrating rings (RING.md "Migrating Rings", the owner 2026-12-10): the root ring's geometry given at every open; the spine living in a run of the tract's own clean space, the next one reserved ahead, the one before handed back once the fence lets go of it; a move put off, never refused, when the tract has no room; a crash at any write of a move; replication across a move.

mod common;

use common::{MemDev, Power};
use manifestus::{
    append_root, read_root, verified_replicate_migrating, DeletePolicy, EventSink, FileDev, Migration, Mirror, RootEntry, RootGeometry, StorageEvent, Vault, FENCE_K,
};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

// Tiny geometry so residencies are served fast: N = 16 slots, a move every rotation or two.
const R_LOG2: u8 = 4;
const N: u64 = 1 << R_LOG2;
const RESIDENCY: u64 = 2;
/// The root ring: four erase blocks of two pages.
fn geo() -> RootGeometry {
    RootGeometry::new(1, 2).unwrap()
}
const ROOT_PAGES: u64 = 8;
const BLOCKS: u64 = ROOT_PAGES + 1024;

fn key(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

fn val(i: u64) -> Vec<u8> {
    format!("value-{i}-{}", "y".repeat((i % 5) as usize * 80)).into_bytes()
}

fn paths(dir: &TempDir, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    (
        dir.path().join(format!("{name}-a.vsf")),
        dir.path().join(format!("{name}-b.vsf")),
    )
}

fn genesis(pa: &std::path::Path, pb: &std::path::Path) -> Vault<FileDev, FileDev> {
    let a = FileDev::create(pa, BLOCKS).unwrap();
    let b = FileDev::create(pb, BLOCKS).unwrap();
    Vault::open_migrating(Mirror::new(a, b), geo(), R_LOG2, RESIDENCY, 1_000, DeletePolicy::UnlinkOnly).unwrap()
}

fn reopen(pa: &std::path::Path, pb: &std::path::Path) -> Vault<FileDev, FileDev> {
    let a = FileDev::open(pa).unwrap();
    let b = FileDev::open(pb).unwrap();
    // The same call as genesis: the geometry is the board's, the rest is read off the newest root entry (the exponent and residency given here are ignored).
    Vault::open_migrating(Mirror::new(a, b), geo(), 9, 77, 2_000, DeletePolicy::UnlinkOnly).unwrap()
}

/// A vault on two devices in memory sharing `power`.
fn mem_genesis(blocks: u64, power: &Arc<Power>, residency: u64) -> (Vault<MemDev, MemDev>, MemDev, MemDev) {
    let (a, b) = (MemDev::new(blocks, power), MemDev::new(blocks, power));
    let v = Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, residency, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    (v, a, b)
}

fn mem_open(a: &MemDev, b: &MemDev) -> manifestus::Result<Vault<MemDev, MemDev>> {
    Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 1, 2_000, DeletePolicy::UnlinkOnly)
}

/// The residences a root entry names, as tract positions.
fn runs(root: &RootEntry) -> (u64, u64, Option<u64>) {
    (root.at - ROOT_PAGES, root.was - ROOT_PAGES, root.next.map(|n| n - ROOT_PAGES))
}

#[test]
fn genesis_reserves_ahead_and_reopens_by_geometry() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "gen");
    {
        let mut v = genesis(&pa, &pb);
        assert_eq!(v.tract_base(), ROOT_PAGES, "the tract begins right after the root ring");
        assert_eq!(v.tract_blocks(), BLOCKS - ROOT_PAGES, "no band: every block past the root ring is the tract");
        let root = v.root().unwrap().clone();
        assert_eq!(runs(&root), (0, 0, Some(N)), "the first residence is the tract's first run, the next reserved right after it");
        assert_eq!(v.held_runs(), &[(0, N), (N, N)]);
        assert_eq!(v.migration(), Migration::Resident);
        v.put(&key(1), b"alpha", 1_001).unwrap();
        v.put(&key(2), b"beta", 1_002).unwrap();
        assert_eq!(v.get(&key(1)).unwrap(), Some(b"alpha".to_vec()));
        assert!(v.tract_blocks_plowed() > 2 * N, "the first appends went past both held runs");
    }
    let mut a = FileDev::open(&pa).unwrap();
    let root = read_root(&mut a, geo()).unwrap().expect("root entry present");
    assert_eq!((root.gen, root.at, root.ring_log2, root.residency), (0, ROOT_PAGES, R_LOG2, RESIDENCY));
    drop(a);

    let mut v = reopen(&pa, &pb);
    assert_eq!(v.get(&key(1)).unwrap(), Some(b"alpha".to_vec()));
    assert_eq!(v.get(&key(2)).unwrap(), Some(b"beta".to_vec()));
    assert_eq!(v.held_runs(), &[(0, N), (N, N)]);
    // The host profile's open does not take it for an empty device.
    drop(v);
    let (a, b) = (FileDev::open(&pa).unwrap(), FileDev::open(&pb).unwrap());
    assert!(Vault::open(Mirror::new(a, b), R_LOG2, 3_000, DeletePolicy::UnlinkOnly).is_err(), "a migrating vault met by the host open is refused, never formatted");
}

#[test]
fn genesis_refuses_geometries_that_cannot_hold_the_spine() {
    let power = Power::on();
    let open = |geometry: RootGeometry, ring_log2: u8, residency: u64, blocks: u64| {
        let (a, b) = (MemDev::new(blocks, &power), MemDev::new(blocks, &power));
        Vault::open_migrating(Mirror::new(a, b), geometry, ring_log2, residency, 1_000, DeletePolicy::UnlinkOnly).map(|_| ())
    };
    assert!(open(RootGeometry::SMALLEST, 4, 1, 512).is_ok(), "the smallest root ring, managed flash");
    assert!(open(RootGeometry::SMALLEST, 4, 0, 512).is_err(), "a residency of no rotations");
    assert!(open(RootGeometry::SMALLEST, 1, 1, 512).is_err(), "a spine shorter than the fence's look back");
    assert!(open(RootGeometry::SMALLEST, 4, 1, 2 + 16).is_err(), "a device with no room past the first residence");
    // Raw NAND: erase blocks of 2^3 pages.
    let nand = RootGeometry::new(3, 1).unwrap();
    assert!(open(nand, 2, 1, 512).is_err(), "a residence smaller than an erase block");
    assert!(open(nand, 3, 1, 512).is_err(), "a residence of one erase block: erasing it would take the head");
    assert!(open(nand, 4, 1, 512).is_ok(), "two erase blocks, the fence's look back clear of the one being erased");
    let small = RootGeometry::new(1, 1).unwrap();
    assert!(open(small, 2, 1, 512).is_err(), "two blocks of two pages: the look back of four reaches into the block being erased");
    assert!(open(small, 3, 1, 512).is_ok());
}

#[test]
fn spine_moves_thru_the_tract_and_data_survives() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "hop");
    let mut seen: Vec<u64> = Vec::new();
    {
        let mut v = genesis(&pa, &pb);
        // ~200 commits, a move every 32 generations: several moves, each to a run the tract gave.
        let mut latest: [Vec<u8>; 7] = Default::default();
        for i in 0..100u64 {
            v.put(&key(i % 7), &val(i), 1_000 + i as i64).unwrap();
            latest[(i % 7) as usize] = val(i);
            v.put(&key(100 + i), &val(i), 1_000 + i as i64).unwrap();
            let root = v.root().unwrap();
            if seen.last() != Some(&root.at) {
                seen.push(root.at);
            }
            // Every residence lies whole inside the tract, on an erase block's edge, and no two the root names overlap.
            let (at, was, next) = runs(root);
            for r in [Some(at), Some(was), next].into_iter().flatten() {
                assert!(r % 2 == 0 && r + N <= v.tract_blocks(), "residence at tract position {r}");
            }
            assert!(next != Some(at) && (was == at || was.abs_diff(at) >= N));
        }
        for i in 0..7u64 {
            assert_eq!(v.get(&key(i)).unwrap().as_deref(), Some(&latest[i as usize][..]), "small-set key {i} readable");
        }
        assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "the live map and the index agree after the moves");
    }
    assert!(seen.len() >= 4, "several moves happened: residences {seen:?}");
    let mut a = FileDev::open(&pa).unwrap();
    let root = read_root(&mut a, geo()).unwrap().expect("root entry present");
    assert!(root.gen >= 3, "one root entry a move (root gen {})", root.gen);
    assert!(root.at != root.was, "current and previous residences differ");
    drop(a);

    let mut v = reopen(&pa, &pb);
    for i in 0..100u64 {
        assert_eq!(v.get(&key(100 + i)).unwrap(), Some(val(i)), "key {} after reopen", 100 + i);
    }
}

/// The residence the spine left stays held until FENCE_K generations have been committed at the new one, and is ordinary tract space from then: the plow comes to write in it.
#[test]
fn a_retired_residence_is_handed_back_once_the_fence_lets_go() {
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
    assert_eq!((was, at), (0, N), "the spine moved from the first residence to the one reserved at genesis");
    let next = next.expect("the one after was reserved on arrival");
    let moved_at = v.generation().unwrap();
    assert_eq!(root.since, moved_at + 1);
    let held = |v: &Vault<MemDev, MemDev>, run: u64| v.held_runs().iter().any(|&(s, _)| s == run);
    assert!(held(&v, was) && held(&v, at) && held(&v, next));
    // FENCE_K - 1 commits at the new residence: the look back still reads an entry in the old one.
    for k in 1..FENCE_K {
        commit(&mut v);
        assert_eq!(v.generation().unwrap(), moved_at + k);
        assert!(held(&v, was), "held with {k} generations at the new residence");
        // A reopen in that window holds it too: the held runs are worked out from the root entry and the head.
        let v2 = mem_open(&a.rebooted(), &b.rebooted()).unwrap();
        assert!(v2.held_runs().iter().any(|&(s, _)| s == was), "held after a reopen with {k} generations there");
    }
    // The FENCE_K-th: every entry the look back reads lies in the new residence.
    commit(&mut v);
    assert!(!held(&v, was), "handed back at {FENCE_K} generations");
    assert!(held(&v, at) && held(&v, next));
    assert_eq!(v.root().unwrap().gen, root.gen, "the hand-back wrote no root entry");
    let v2 = mem_open(&a.rebooted(), &b.rebooted()).unwrap();
    assert!(!v2.held_runs().iter().any(|&(s, _)| s == was), "and a reopen agrees");
    drop(v2);
    // The plow laps the tract and writes into the run: it is tract space again. Its old spine entries go; everything committed stays readable.
    let before: Vec<_> = (0..N).map(|i| a.peek(ROOT_PAGES + was + i)).collect();
    for _ in 0..600 {
        commit(&mut v);
    }
    let rewritten = (0..N).filter(|&i| a.peek(ROOT_PAGES + was + i) != before[i as usize]).count();
    let reused_as_residence = {
        let (at, w, next) = runs(v.root().unwrap());
        at == was || w == was || next == Some(was)
    };
    assert!(rewritten > 0 || reused_as_residence, "the handed-back run was written again");
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
    for i in (t - 20)..=t {
        assert_eq!(v.get(&key(i as u64)).unwrap(), Some(val(i as u64)));
    }
}

/// Events kept for a test to count.
struct Kept(Arc<Mutex<Vec<StorageEvent>>>);

impl EventSink for Kept {
    fn emit(&mut self, event: StorageEvent) {
        self.0.lock().unwrap().push(event);
    }
}

/// A tract too full to give a residence: genesis and arrival still succeed with none reserved, a move that comes due is put off and says so in a typed result, and the first commit after room is made reserves and moves.
#[test]
fn a_move_with_no_residence_is_put_off_never_refused() {
    let power = Power::on();
    // A tract of a residence and thirty blocks: under what a reservation must leave clean.
    let blocks = ROOT_PAGES + N + 30;
    let (a, b) = (MemDev::new(blocks, &power), MemDev::new(blocks, &power));
    let events = Arc::new(Mutex::new(Vec::new()));
    let mirror = Mirror::new(a.clone(), b.clone()).with_events(Box::new(Kept(events.clone())));
    let mut v = Vault::open_migrating(mirror, geo(), R_LOG2, 1, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(runs(v.root().unwrap()), (0, 0, None), "genesis stands with no residence reserved");
    v.put(&key(1), b"kept", 1_001).unwrap();
    // Generations with nothing to flush take no tract space: the residency is served with the tract as full as it was.
    let mut t = 1_001;
    while v.generation().unwrap() + 2 < N {
        t += 1;
        v.commit(t).unwrap();
        assert_eq!(v.migration(), Migration::Resident);
    }
    for _ in 0..5 {
        t += 1;
        v.commit(t).unwrap();
        assert_eq!(v.migration(), Migration::PutOff, "due, and no residence to be had: put off");
    }
    assert_eq!(v.root().unwrap().gen, 0, "nothing was written to the root ring");
    assert_eq!(v.get(&key(1)).unwrap(), Some(b"kept".to_vec()));
    let put_off = events.lock().unwrap().iter().filter(|e| matches!(e, StorageEvent::MigrationPutOff { .. })).count();
    assert_eq!(put_off, 1, "one event for the stretch, not one a commit");
    // A reopen finds the same state and puts the move off again.
    let mut v2 = mem_open(&a.rebooted(), &b.rebooted()).unwrap();
    assert_eq!(v2.get(&key(1)).unwrap(), Some(b"kept".to_vec()));
    v2.commit(t + 1).unwrap();
    assert_eq!(v2.migration(), Migration::PutOff);
    drop(v2);
    // Room made (the tract grown): the commit that lands the grow reserves a residence and moves into it.
    v.grow(v.tract_blocks() << 3, t + 1).unwrap();

    let Migration::Moved { from, to } = v.migration() else {
        panic!("the move was made once there was room: {:?}", v.migration());
    };
    assert_eq!(from, ROOT_PAGES);
    let root = v.root().unwrap().clone();
    assert_eq!((root.at, root.was, root.gen), (to, from, 1));
    assert!(events.lock().unwrap().iter().any(|e| matches!(e, StorageEvent::SpineMoved { .. })));
    // The one after: the fence still counts the generations from before the grow, whose clean space ended where the old tract did, so the new blocks past the residence just taken are not yet under it. Once the last FENCE_K generations are the grow's and later, they are, and the reservation is made.
    for k in 0..FENCE_K - 1 {
        assert_eq!(v.root().unwrap().next, None, "not under the fence yet, {k} commits after the grow");
        v.commit(t + 2 + k as i64).unwrap();
    }
    let root = v.root().unwrap().clone();
    assert!(root.next.is_some() && root.gen == 2, "reserved once the fence allows, by a root entry of its own");
    v.put(&key(2), b"after", t + 9).unwrap();
    drop(v);
    let mut v = mem_open(&a.rebooted(), &b.rebooted()).unwrap();
    assert_eq!(v.get(&key(1)).unwrap(), Some(b"kept".to_vec()));
    assert_eq!(v.get(&key(2)).unwrap(), Some(b"after".to_vec()));
}

/// A reservation that could not be made on arrival is made at a later commit, once there is room, and recorded by a root entry of its own.
#[test]
fn a_reservation_is_retried_at_later_commits() {
    let power = Power::on();
    let blocks = ROOT_PAGES + N + 30;
    let (mut v, a, b) = mem_genesis(blocks, &power, 1 << 20);
    assert_eq!(v.root().unwrap().next, None);
    v.commit(1_001).unwrap();
    assert_eq!(v.root().unwrap().next, None, "still no room");
    v.grow(v.tract_blocks() << 2, 1_002).unwrap();
    let root = v.root().unwrap().clone();
    assert_eq!(root.gen, 1, "the reservation has a root entry of its own");
    assert_eq!((root.at, root.was, root.since), (ROOT_PAGES, ROOT_PAGES, 0), "nothing else changed");
    let next = root.next.expect("reserved once there was room") - ROOT_PAGES;
    assert!(v.held_runs().contains(&(next, N)));
    assert_eq!(v.migration(), Migration::Resident);
    drop(v);
    let v = mem_open(&a.rebooted(), &b.rebooted()).unwrap();
    assert!(v.held_runs().contains(&(next, N)), "and it holds across a reopen");
}

#[test]
fn ab_fallback_when_migration_tore_before_first_commit() {
    // Crash-equivalent: the root entry advanced to an erased residence, but no spine commit ever landed there. The open falls back to `was` for the head, serves everything, and finishes the move: the next commit lands at `at`.
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "torn");
    let (old, head_gen) = {
        let mut v = genesis(&pa, &pb);
        for i in 0..10u64 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
        (v.root().unwrap().clone(), v.generation().unwrap())
    };
    let next = old.next.unwrap();
    // Hand-write the torn move: the reserved residence erased, then the root entry naming it.
    {
        let a = FileDev::open(&pa).unwrap();
        let b = FileDev::open(&pb).unwrap();
        let mut mirror = Mirror::new(a, b);
        mirror.erase(next, N).unwrap();
        let mut torn = RootEntry { gen: old.gen + 1, prev_hash: old.body_hash(), at: next, was: old.at, next: None, since: head_gen + 1, ..old.clone() };
        append_root(&mut mirror, geo(), &mut torn).unwrap();
        // Crash here: nothing ever committed at `next`.
    }
    let mut v = reopen(&pa, &pb);
    for i in 0..10u64 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "key {i} after fallback");
    }
    assert!(v.held_runs().contains(&(old.at - ROOT_PAGES, N)), "the residence the head is in is held");
    v.put(&key(99), b"post-fallback", 3_000).unwrap();
    assert_eq!(v.get(&key(99)).unwrap(), Some(b"post-fallback".to_vec()));
    assert_eq!(v.generation(), Some(head_gen + 1));
    drop(v);
    // The commit landed at the residence the root names, at the slot its generation gives.
    let mut a = FileDev::open(&pa).unwrap();
    let mut buf = manifestus::ZERO_BLOCK;
    manifestus::BlockDev::read(&mut a, next + ((head_gen + 1) & (N - 1)), &mut buf).unwrap();
    assert!(matches!(manifestus::classify(&buf, (head_gen + 1) & (N - 1), Some(R_LOG2)), manifestus::Classified::Valid(e) if e.gen == head_gen + 1));
    drop(a);
    let mut v = reopen(&pa, &pb);
    assert_eq!(v.get(&key(99)).unwrap(), Some(b"post-fallback".to_vec()));
}

/// The same crash with the old residence's head entry lost as well: the open falls back a generation further, and tells the root where the new residence's entries will begin before it writes one there, so every later open searches from the right slot.
#[test]
fn a_fallback_past_a_lost_head_corrects_the_root() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "lost");
    let (old, head_gen) = {
        let mut v = genesis(&pa, &pb);
        for i in 0..10u64 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
        (v.root().unwrap().clone(), v.generation().unwrap())
    };
    let next = old.next.unwrap();
    {
        let mut mirror = Mirror::new(FileDev::open(&pa).unwrap(), FileDev::open(&pb).unwrap());
        mirror.erase(next, N).unwrap();
        let mut torn = RootEntry { gen: old.gen + 1, prev_hash: old.body_hash(), at: next, was: old.at, next: None, since: head_gen + 1, ..old.clone() };
        append_root(&mut mirror, geo(), &mut torn).unwrap();
        // The head's entry gone from both copies.
        mirror.erase(old.at + (head_gen & (N - 1)), 1).unwrap();
    }
    let mut v = reopen(&pa, &pb);
    assert_eq!(v.generation(), Some(head_gen - 1));
    let root = v.root().unwrap().clone();
    assert_eq!((root.gen, root.at, root.was, root.since), (old.gen + 2, next, old.at, head_gen));
    // The last put went with the head; the ones before it are served.
    for i in 0..9u64 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "key {i}");
    }
    assert_eq!(v.get(&key(9)).unwrap(), None);
    // Every commit from here is found again at a reopen, the first pass thru the new residence beginning at the slot the root now names.
    for i in 0..2 * N {
        v.put(&key(100 + i), &val(i), 2_000 + i as i64).unwrap();
        let gen = v.generation();
        drop(v);
        v = reopen(&pa, &pb);
        assert_eq!(v.generation(), gen, "after commit {i}");
        assert_eq!(v.get(&key(100 + i)).unwrap(), Some(val(i)));
    }
}

/// The power cut at every block write of a move and of the commits round it, the write in flight dropped or torn: the vault opens, holds exactly the committed prefix, and goes on to commit and to move again.
#[test]
fn a_power_cut_at_any_write_of_a_move_leaves_the_committed_prefix() {
    // The vault one commit short of its first move, made once.
    let on = Power::on();
    let (mut v0, a0, b0) = mem_genesis(ROOT_PAGES + 2048, &on, 1);
    let mut i = 0u64;
    while v0.generation().unwrap() + 2 < N {
        v0.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        i += 1;
    }
    drop(v0);
    let base = i;
    // The run that is cut: three puts, the second of which serves the residency and moves the spine.
    let run = |a: &MemDev, b: &MemDev| -> (u64, bool) {
        let Ok(mut v) = mem_open(a, b) else {
            return (0, false);
        };
        let mut landed = 0;
        let mut moved = false;
        for k in 0..3 {
            if v.put(&key(base + k), &val(base + k), 5_000 + k as i64).is_err() {
                break;
            }
            landed = k + 1;
            moved |= matches!(v.migration(), Migration::Moved { .. });
        }
        (landed, moved)
    };
    let budget = 1 << 20;
    let power = Power::on();
    power.cut_after(budget, false);
    let (landed, moved) = run(&a0.forked(&power), &b0.forked(&power));
    assert!(landed == 3 && moved, "the run moves the spine with the power on");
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
            let mut v = mem_open(&a, &b).unwrap_or_else(|e| panic!("tear {tear} cut {cut}: the vault did not open: {e}"));
            fell_back += (root_before.at != root_before.was && v.generation().unwrap() < root_before.since) as u32;
            for k in 0..base + landed {
                assert_eq!(v.get(&key(k)).unwrap(), Some(val(k)), "tear {tear} cut {cut}: committed put {k} of {}", base + landed);
            }
            // The put in flight is whole or absent, and nothing past it exists.
            if let Some(got) = v.get(&key(base + landed)).unwrap() {
                assert_eq!(got, val(base + landed), "tear {tear} cut {cut}: the put in flight is exact if visible");
            }
            assert_eq!(v.get(&key(base + landed + 1)).unwrap(), None, "tear {tear} cut {cut}: nothing beyond the put in flight");
            // It goes on: a rotation and more of commits, a move among them, and a reopen.
            let gen = v.generation().unwrap();
            for k in 0..N + 4 {
                v.put(&key(9_000 + k), &val(k), 6_000 + k as i64).unwrap();
            }
            assert!(v.root().unwrap().since > gen, "tear {tear} cut {cut}: the spine moved again after the cut");
            assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
            drop(v);
            let mut v = mem_open(&a.rebooted(), &b.rebooted()).unwrap();
            assert_eq!(v.get(&key(9_000 + N + 3)).unwrap(), Some(val(N + 3)));
        }
    }
    assert!(fell_back > 0, "some cut fell between the root entry and the first commit at the new residence");
}

/// The power cut at every block write of genesis and the first puts: the device opens as a vault (the genesis made again where it never finished) and holds the committed prefix.
#[test]
fn a_power_cut_during_genesis_leaves_a_device_that_opens() {
    let run = |a: &MemDev, b: &MemDev| -> u64 {
        let Ok(mut v) = mem_open(a, b) else {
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
            let mut v = mem_open(&a, &b).unwrap_or_else(|e| panic!("tear {tear} cut {cut}: the device did not open: {e}"));
            for k in 0..landed {
                assert_eq!(v.get(&key(k)).unwrap(), Some(val(k)), "tear {tear} cut {cut}: committed put {k}");
            }
            v.put(&key(50), b"on", 6_000).unwrap();
            assert_eq!(v.get(&key(50)).unwrap(), Some(b"on".to_vec()));
        }
    }
}

/// Erase blocks of more than a page (raw NAND's shape): residences on erase block edges, the spine erasing a block before it comes round to it, over many rotations and moves.
#[test]
fn erase_blocks_of_several_pages() {
    let power = Power::on();
    let g = RootGeometry::new(2, 1).unwrap();
    let blocks = g.pages() + 2048;
    let (a, b) = (MemDev::new(blocks, &power), MemDev::new(blocks, &power));
    let mut v = Vault::open_migrating(Mirror::new(a.clone(), b.clone()), g, R_LOG2, 3, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    let mut moves = 0;
    for i in 0..300u64 {
        v.put(&key(i % 11), &val(i), 1_000 + i as i64).unwrap();
        moves += matches!(v.migration(), Migration::Moved { .. }) as u32;
        let root = v.root().unwrap();
        for r in [Some(root.at), Some(root.was), root.next].into_iter().flatten() {
            assert_eq!(r % g.block_pages(), 0, "a residence at device block {r} is off an erase block's edge");
        }
    }
    assert!(moves >= 5, "{moves} moves");
    drop(v);
    let mut v = Vault::open_migrating(Mirror::new(a.rebooted(), b.rebooted()), g, R_LOG2, 3, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    for i in 289..300u64 {
        assert_eq!(v.get(&key(i % 11)).unwrap(), Some(val(i)));
    }
}

#[test]
fn replication_converges_migrating_pair() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "repl");
    {
        let mut v = genesis(&pa, &pb);
        for i in 0..10u64 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
    }
    // B goes stale; A alone commits far enough to move at least once.
    {
        let a = FileDev::open(&pa).unwrap();
        let mirror: Mirror<FileDev, FileDev> = Mirror::from_parts(Some(a), None).unwrap();
        let mut v = Vault::open_migrating(mirror, geo(), R_LOG2, RESIDENCY, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        for i in 10..60u64 {
            v.put(&key(i), &val(i), 2_000 + i as i64).unwrap();
        }
        assert!(v.root().unwrap().gen >= 1, "the first copy moved its spine alone");
    }
    let mut a = FileDev::open(&pa).unwrap();
    let mut b = FileDev::open(&pb).unwrap();
    let (out, sides) = verified_replicate_migrating(&mut a, &mut b, geo()).unwrap();
    assert!(out.spine_copied > 0 && out.tract_copied > 0 && sides.unwrap().a_into_b);
    assert_eq!(read_root(&mut a, geo()).unwrap(), read_root(&mut b, geo()).unwrap(), "the second copy's root ring names what the first's does");
    // Idempotent second pass.
    let (out2, _) = verified_replicate_migrating(&mut a, &mut b, geo()).unwrap();
    assert_eq!((out2.spine_copied, out2.tract_copied), (0, 0));
    drop(a);

    // The second copy alone serves everything.
    let mirror: Mirror<FileDev, FileDev> = Mirror::from_parts(None, Some(b)).unwrap();
    let mut v = Vault::open_migrating(mirror, geo(), R_LOG2, RESIDENCY, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    for i in 0..60u64 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "key {i} after replication");
    }
}

// ============================================================================ kill -9, migrating form ================================================

fn counter_key() -> [u8; 32] {
    *blake3::hash(b"kill-counter").as_bytes()
}

/// Child: resume and put sequential keys forever: two commits per step (payload, then counter), with reap windows and residence moves firing constantly underneath (a residency of one rotation: a move every 16 spine generations).
#[test]
fn migrating_kill_child_worker() {
    let Ok(base) = std::env::var("CUSTODES_MIGRATING_KILL") else {
        return;
    };
    let a = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
    let b = FileDev::open(std::path::Path::new(&format!("{base}-b.vsf"))).unwrap();
    let mut v = Vault::open_migrating(Mirror::new(a, b), geo(), R_LOG2, 1, 5_000, DeletePolicy::UnlinkOnly).unwrap();
    let mut i = match v.get(&counter_key()).unwrap() {
        Some(bytes) => u64::from_le_bytes(bytes.try_into().unwrap()),
        None => 0,
    };
    loop {
        if v.put(&key(i), &val(i), 5_000 + i as i64).is_err() {
            break; // tract genuinely full — park, never punch holes in the sequence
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
fn migrating_survives_kill_nine_with_exact_committed_prefix() {
    use std::time::Duration;
    use vsf::types::eagle_time::eagle_time_oscillations;
    let exe = std::env::current_exe().unwrap();
    let dir = TempDir::new().unwrap();
    let base = dir.path().join("mkill").to_str().unwrap().to_string();
    let blocks = ROOT_PAGES + 16384;
    FileDev::create(std::path::Path::new(&format!("{base}-a.vsf")), blocks).unwrap();
    FileDev::create(std::path::Path::new(&format!("{base}-b.vsf")), blocks).unwrap();
    // Genesis once, cleanly, with a 1-rotation residency: migrations every 16 commits, so kills land before, during, and after hops across the rounds.
    {
        let a = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
        let b = FileDev::open(std::path::Path::new(&format!("{base}-b.vsf"))).unwrap();
        Vault::open_migrating(Mirror::new(a, b), geo(), R_LOG2, 1, 4_000, DeletePolicy::UnlinkOnly).unwrap();
    }

    let mut last_count = 0u64;
    let mut last_root_gen = 0u64;
    for round in 0..6 {
        let mut child = std::process::Command::new(&exe)
            .args(["migrating_kill_child_worker", "--exact", "--nocapture", "--test-threads=1"])
            .env("CUSTODES_MIGRATING_KILL", &base)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Pseudo-random kill delay 32..160ms from the eagle clock's low oscillation bits.
        let jitter = eagle_time_oscillations() as u64 % (1 << 7);
        std::thread::sleep(Duration::from_millis((1 << 5) + jitter));
        child.kill().unwrap();
        child.wait().unwrap();

        // Reopen cold thru the two-level bootstrap. The committed counter C defines the exact visible prefix: keys 0..C intact; key C either fully present (payload committed, counter in flight) or fully absent; key C+1 impossible.
        let a = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
        let b = FileDev::open(std::path::Path::new(&format!("{base}-b.vsf"))).unwrap();
        let mut v = Vault::open_migrating(Mirror::new(a, b), geo(), R_LOG2, 1, 6_000, DeletePolicy::UnlinkOnly).unwrap();
        let c = match v.get(&counter_key()).unwrap() {
            Some(bytes) => u64::from_le_bytes(bytes.try_into().unwrap()),
            None => 0,
        };
        assert!(c >= last_count, "round {round}: committed count must be monotone");
        last_count = c;

        for i in 0..c {
            assert_eq!(
                v.get(&key(i)).unwrap(),
                Some(val(i)),
                "round {round}: committed put {i} of {c} must be intact"
            );
        }
        match v.get(&key(c)).unwrap() {
            None => {}
            Some(got) => assert_eq!(got, val(c), "round {round}: in-flight put must be exact if visible"),
        }
        assert_eq!(
            v.get(&key(c + 1)).unwrap(),
            None,
            "round {round}: nothing beyond the in-flight put may exist"
        );

        // The root ring survived too, and migrations are actually happening under fire.
        // The vault's handles go first: a ring is one engine's while its FileDev lives (LIB-07), so the root read below would be Busy under them.
        drop(v);
        let mut da = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
        let root = read_root(&mut da, geo()).unwrap().expect("root entry must survive kill -9");
        assert!(root.gen >= last_root_gen, "round {round}: root generations monotone");
        last_root_gen = root.gen;
    }
    assert!(last_count > 0, "at least one put committed across the rounds");
    assert!(last_root_gen > 0, "at least one migration happened under fire");
}
