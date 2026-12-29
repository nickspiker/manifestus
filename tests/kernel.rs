//! The kernel's place in the spine entry: stored as an ordinary value, placed by the entry that makes it active, followed by every later entry as the reap moves it, read back from the newest entry alone.

mod common;

use common::{MemDev, Power};
use manifestus::{
    append_tried, kernel_key, read_kernel_at, read_root, read_root_mirrored, DeletePolicy, Error, FileDev, Kernels, Mirror, Ring, RootGeometry, SpineEntry, TryOnceMark, Vault, HOST_RING_LOG2,
};
use std::sync::Arc;
use vsf::types::VsfType;

const R_LOG2: u8 = 4;

fn geo() -> RootGeometry {
    RootGeometry::SMALLEST
}

/// A kernel of `blocks` furrows and a bit, every byte a function of `seed` and its place.
fn kernel(seed: u8, blocks: usize) -> Vec<u8> {
    (0..blocks * 3900 + 777).map(|i| (i as u32).wrapping_mul(2654435761).to_le_bytes()[2] ^ seed).collect()
}

fn sig(n: u8) -> VsfType {
    VsfType::ge(vec![n; 64])
}

fn key(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

fn mem(blocks: u64, power: &Arc<Power>) -> (Vault<MemDev, MemDev>, MemDev, MemDev) {
    let (a, b) = (MemDev::new(blocks, power), MemDev::new(blocks, power));
    let v = Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    (v, a, b)
}

fn reopen(a: &MemDev, b: &MemDev) -> Vault<MemDev, MemDev> {
    Vault::open_migrating(Mirror::new(a.rebooted(), b.rebooted()), geo(), R_LOG2, 2, 2_000, DeletePolicy::UnlinkOnly).unwrap()
}

/// The kernel a boot would start, read the way a seed reads it: the root ring for where the spine is, the spine's head for the kernel's place, the furrows from its runs. No index block is touched.
fn seed_reads(a: &MemDev, b: &MemDev, mark: TryOnceMark) -> Option<Vec<u8>> {
    let mut dev = a.rebooted();
    let root = manifestus::read_root(&mut dev, geo()).unwrap().unwrap();
    let ring = Ring::open_residence(Mirror::new(a.rebooted(), b.rebooted()), root.ring_log2, root.at, 0, root.since, (root.was != root.at).then_some(root.was)).unwrap();
    let head: SpineEntry = match ring.head() {
        Some(h) => h.clone(),
        None => Ring::open_residence(ring.into_mirror(), root.ring_log2, root.was, 0, 0, None).unwrap().head().unwrap().clone(),
    };
    let place = head.kernels.to_start(mark)?;
    Some(read_kernel_at(&mut dev, geo().pages(), place).unwrap())
}

#[test]
fn an_entry_with_kernels_round_trips_and_one_without_is_unchanged() {
    let power = Power::on();
    let (mut v, _a, _b) = mem(4096, &power);
    v.put(&key(0), b"x", 1).unwrap();
    assert_eq!(v.kernels(), Some(&Kernels::default()));
    let h = v.store_kernel(&kernel(1, 5), 2).unwrap();
    v.activate_kernel(&h, sig(1), 3).unwrap();
    let k = v.kernels().unwrap().clone();
    let place = k.active.clone().unwrap();
    assert_eq!((place.hash, place.size, &place.sig), (h, kernel(1, 5).len() as u64, &sig(1)));
    assert_eq!(place.runs.iter().map(|r| r.1).sum::<u64>(), 6);
    assert!(!k.proven && k.before.is_none());
    // The codec, both ways, with every field present.
    let full = Kernels { active: Some(place.clone()), proven: true, before: Some(manifestus::KernelPlace { sig: VsfType::gm(vec![9; 200]), ..place.clone() }) };
    let e = SpineEntry { gen: 7, prev_hash: [3; 32], ring_log2: R_LOG2, tract_blocks: 4096, hamt_hash: [4; 32], hamt_lba: 5, plow: 900, reap: Some(10), live: 20, eagle_time: 30, kernels: full, held: None, woven: false };
    assert_eq!(SpineEntry::decode(&e.encode()).unwrap(), e);
    // An entry that places no kernel carries no field of one: the same bytes as an entry written before the fields existed.
    let none = SpineEntry { kernels: Kernels::default(), ..e.clone() };
    let block = none.encode();
    for name in ["khash", "ksig", "ksize", "kproven", "bhash"] {
        assert!(!block.windows(name.len()).any(|w| w == name.as_bytes()), "{name} in an entry with no kernel");
    }
}

#[test]
fn a_decoded_place_is_held_to_the_tract_and_its_size() {
    let place = manifestus::KernelPlace { hash: [1; 32], sig: sig(0), size: 2 * manifestus::hamt::furrow_capacity() as u64, runs: vec![(10, 2)] };
    let entry = |k: Kernels| SpineEntry { gen: 7, prev_hash: [3; 32], ring_log2: R_LOG2, tract_blocks: 64, hamt_hash: [4; 32], hamt_lba: 5, plow: 60, reap: Some(10), live: 20, eagle_time: 30, kernels: k, held: None, woven: false };
    let with = |p: manifestus::KernelPlace| SpineEntry::decode(&entry(Kernels { active: Some(p), proven: false, before: None }).encode());
    assert!(with(place.clone()).is_ok());
    assert!(with(manifestus::KernelPlace { runs: vec![(63, 2)], ..place.clone() }).is_err(), "a run past the tract");
    assert!(with(manifestus::KernelPlace { runs: vec![(u64::MAX, 2)], ..place.clone() }).is_err(), "a run that wraps");
    assert!(with(manifestus::KernelPlace { runs: vec![(10, 3)], ..place.clone() }).is_err(), "more furrows than the size");
    assert!(with(manifestus::KernelPlace { size: 1, ..place.clone() }).is_err(), "fewer furrows than the runs");
    assert!(with(manifestus::KernelPlace { runs: vec![(10, 1), (20, 0), (30, 1)], ..place.clone() }).is_err(), "a run of nothing");
    // A kernel before with no active one is no state the engine writes.
    assert!(SpineEntry::decode(&entry(Kernels { active: None, proven: false, before: Some(place) }).encode()).is_err());
}

#[test]
fn store_activate_prove_and_the_boot_choice() {
    let power = Power::on();
    let (mut v, a, b) = mem(4096, &power);
    assert!(matches!(v.store_kernel(&[], 1), Err(Error::Corrupt(_))), "a kernel of no bytes");
    assert!(matches!(v.prove_kernel(1), Err(Error::Corrupt(_))), "nothing to prove");
    assert!(matches!(v.activate_kernel(&[9; 32], sig(0), 1), Err(Error::Corrupt(_))), "nothing stored under the hash");
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), None);

    let (k0, k1, k2, k3) = (kernel(0, 3), kernel(1, 4), kernel(2, 5), kernel(3, 3));
    let h0 = v.store_kernel(&k0, 2).unwrap();
    // Stored is not placed.
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), None);
    assert!(matches!(v.activate_kernel(&h0, VsfType::hb(vec![0; 32]), 3), Err(Error::Corrupt(_))), "a signature that is not one");
    v.activate_kernel(&h0, sig(0), 3).unwrap();
    // The only kernel is started whether or not it was tried.
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(k0.clone()));
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried), Some(k0.clone()));
    v.prove_kernel(4).unwrap();
    assert!(v.kernels().unwrap().proven);

    // A second kernel: the first becomes the one before, and a boot that already tried the new one falls back to it.
    let h1 = v.store_kernel(&k1, 5).unwrap();
    v.activate_kernel(&h1, sig(1), 6).unwrap();
    let k = v.kernels().unwrap().clone();
    assert_eq!((k.active.as_ref().unwrap().hash, k.proven, k.before.as_ref().unwrap().hash), (h1, false, h0));
    assert_eq!(k.before.as_ref().unwrap().sig, sig(0));
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(k1.clone()));
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried), Some(k0.clone()));

    // A third while the second never proved itself: the unproven one goes, the proven one stays before.
    let h2 = v.store_kernel(&k2, 7).unwrap();
    v.activate_kernel(&h2, sig(2), 8).unwrap();
    let k = v.kernels().unwrap().clone();
    assert_eq!((k.active.as_ref().unwrap().hash, k.proven, k.before.as_ref().unwrap().hash), (h2, false, h0));
    assert_eq!(v.get(&kernel_key(&h1)).unwrap(), None, "the unproven kernel was deleted");
    v.prove_kernel(9).unwrap();
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried), Some(k2.clone()), "a proven kernel is started whatever the mark");

    // A fourth after the proof: the third becomes the one before, the first is deleted.
    let h3 = v.store_kernel(&k3, 10).unwrap();
    v.activate_kernel(&h3, sig(3), 11).unwrap();
    let k = v.kernels().unwrap().clone();
    assert_eq!((k.active.as_ref().unwrap().hash, k.proven, k.before.as_ref().unwrap().hash), (h3, false, h2));
    assert_eq!(v.get(&kernel_key(&h0)).unwrap(), None);
    assert_eq!(v.get(&kernel_key(&h2)).unwrap(), Some(k2.clone()));

    // Back to the one before: it was proven and stays so; the one that never proved itself goes.
    v.activate_kernel(&h2, sig(9), 12).unwrap();
    let k = v.kernels().unwrap().clone();
    assert_eq!((k.active.as_ref().unwrap().hash, k.proven, k.before.is_none()), (h2, true, true));
    assert_eq!(k.active.as_ref().unwrap().sig, sig(2), "the signature it was activated with");
    assert_eq!(v.get(&kernel_key(&h3)).unwrap(), None);
    // Activating the active kernel changes nothing, and writes nothing.
    let gen = v.generation();
    v.activate_kernel(&h2, sig(2), 13).unwrap();
    assert_eq!(v.generation(), gen);

    // All of it across a reopen.
    drop(v);
    let v = reopen(&a, &b);
    assert_eq!(v.kernels().unwrap(), &k);
    assert_eq!(v.kernel_to_start(TryOnceMark::Untried).unwrap().hash, h2);
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(k2));
}

/// The reap moves a kernel's furrows like any value's, and the spine moves from residence to residence: after every commit the newest entry's runs are where the kernels are, read with no index walk.
#[test]
fn the_place_follows_the_reap_and_the_spine() {
    let power = Power::on();
    let (mut v, a, b) = mem(1024, &power);
    let (k0, k1) = (kernel(0, 40), kernel(1, 50));
    let h0 = v.store_kernel(&k0, 1).unwrap();
    v.activate_kernel(&h0, sig(0), 2).unwrap();
    v.prove_kernel(3).unwrap();
    let h1 = v.store_kernel(&k1, 4).unwrap();
    v.activate_kernel(&h1, sig(1), 5).unwrap();
    let first = v.kernels().unwrap().clone();
    let (mut moved, mut spine_moves) = (false, 0);
    for i in 0..1500u64 {
        v.put(&key(i % 23), &vec![i as u8; 5000], 10 + i as i64).unwrap();
        spine_moves += matches!(v.migration(), manifestus::Migration::Moved { .. }) as u32;
        let now = v.kernels().unwrap();
        moved |= now.active.as_ref().unwrap().runs != first.active.as_ref().unwrap().runs && now.before.as_ref().unwrap().runs != first.before.as_ref().unwrap().runs;
        if i % 16 == 0 || i > 1480 {
            assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried).as_ref(), Some(&k1), "after put {i}");
            assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried).as_ref(), Some(&k0), "after put {i}");
        }
    }
    assert!(moved, "the reap never moved both kernels: the test did not test");
    assert!(spine_moves >= 3, "{spine_moves} moves of the spine");
    assert_eq!(v.tract_blocks(), 1024 - geo().pages(), "the tract never grew: the churn went thru the reap");
    drop(v);
    let mut v = reopen(&a, &b);
    assert_eq!(v.get(&kernel_key(&h1)).unwrap(), Some(k1));
}

/// A power cut at any write of an activation: the reopened vault's newest entry places the kernels as they were before or as they are after, and whichever it is reads back whole.
#[test]
fn a_power_cut_during_an_activation_leaves_a_kernel_to_start() {
    let on = Power::on();
    let (mut v, a, b) = mem(2048, &on);
    let (k0, k1) = (kernel(0, 6), kernel(1, 7));
    let h0 = v.store_kernel(&k0, 1).unwrap();
    v.activate_kernel(&h0, sig(0), 2).unwrap();
    v.prove_kernel(3).unwrap();
    drop(v);
    let mut cut = 0;
    loop {
        let power = Power::on();
        let (fa, fb) = (a.forked(&power), b.forked(&power));
        let mut v = Vault::open_migrating(Mirror::new(fa.clone(), fb.clone()), geo(), R_LOG2, 2, 5, DeletePolicy::UnlinkOnly).unwrap();
        power.cut_after(cut, cut % 2 == 1);
        let done = v.store_kernel(&k1, 6).and_then(|h| v.activate_kernel(&h, sig(1), 7)).is_ok();
        let finished = !power.is_cut();
        drop(v);
        let got = seed_reads(&fa, &fb, TryOnceMark::Untried).unwrap();
        assert!(got == k0 || got == k1, "cut {cut}");
        assert!(!done || got == k1, "cut {cut}: an activation that returned is the kernel a boot starts");
        assert_eq!(seed_reads(&fa, &fb, TryOnceMark::Tried), Some(k0.clone()), "cut {cut}: the proven kernel is always there to fall back to");
        // And the vault opens and goes on.
        let mut v = reopen(&fa, &fb);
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

/// Runs that would not fit the entry: the kernel in the most runs is written again whole before the commit, and the entry places it where it then lies.
#[test]
fn a_kernel_in_too_many_runs_is_written_afresh() {
    let power = Power::on();
    let (mut v, a, b) = mem(4096, &power);
    let k0 = kernel(0, 30);
    let h0 = v.store_kernel(&k0, 1).unwrap();
    v.activate_kernel(&h0, sig(0), 2).unwrap();
    let before = v.kernels().unwrap().active.clone().unwrap();
    // Room for no kernel field at all: the rewrite cannot help, and the commit is refused with nothing changed.
    v.set_kernel_room_for_tests(0);
    assert!(matches!(v.put(&key(1), b"x", 3), Err(Error::Corrupt(_))));
    drop(v);
    let mut v = reopen(&a, &b);
    assert_eq!(v.kernels().unwrap().active.as_ref(), Some(&before));
    // Room for exactly what it takes now less a byte: the rewrite happens (the runs change) and, the kernel landing in one run as before, still does not fit.
    v.set_kernel_room_for_tests(v.kernels().unwrap().encoded_len() - 1);
    assert!(v.put(&key(1), b"x", 3).is_err());
    drop(v);
    let mut v = reopen(&a, &b);
    v.put(&key(1), b"x", 4).unwrap();
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(k0));
}

/// The host profile places kernels too: the entry is the same, the tract's base is the ring's length.
#[test]
fn the_host_profile_places_a_kernel() {
    let dir = tempfile::TempDir::new().unwrap();
    let (pa, pb) = (dir.path().join("a.bin"), dir.path().join("b.bin"));
    let open = |a: FileDev, b: FileDev| Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 1, DeletePolicy::UnlinkOnly).unwrap();
    let mut v = open(FileDev::create(&pa, 4096).unwrap(), FileDev::create(&pb, 4096).unwrap());
    let k0 = kernel(5, 9);
    let h0 = v.store_kernel(&k0, 2).unwrap();
    v.activate_kernel(&h0, sig(5), 3).unwrap();
    let place = v.kernels().unwrap().active.clone().unwrap();
    let base = v.tract_base();
    drop(v);
    let mut dev = FileDev::open(&pa).unwrap();
    assert_eq!(read_kernel_at(&mut dev, base, &place).unwrap(), k0);
    drop(dev);
    assert_eq!(open(FileDev::open(&pa).unwrap(), FileDev::open(&pb).unwrap()).kernels().unwrap().active.as_ref(), Some(&place));
}

/// A kernel of one furrow is stored as a furrow and placed like any other: a byte, one furrow's capacity exactly, and a byte past it (two furrows).
#[test]
fn a_kernel_of_one_furrow_is_stored_and_placed() {
    let cap = manifestus::hamt::furrow_capacity();
    for (n, (len, furrows)) in [(1usize, 1u64), (cap, 1), (cap + 1, 2)].into_iter().enumerate() {
        let power = Power::on();
        let (mut v, a, b) = mem(4096, &power);
        // A proven kernel of the ordinary kind first, so the small one is also read as "the one before" and as the active one.
        let big = kernel(9, 3);
        let hb = v.store_kernel(&big, 1).unwrap();
        v.activate_kernel(&hb, sig(9), 2).unwrap();
        v.prove_kernel(3).unwrap();
        let small: Vec<u8> = kernel(n as u8, 2)[..len].to_vec();
        let h = v.store_kernel(&small, 4).unwrap();
        assert_eq!(h, *blake3::hash(&small).as_bytes());
        assert_eq!(v.get(&kernel_key(&h)).unwrap(), Some(small.clone()), "{len} bytes read back as a value");
        v.activate_kernel(&h, sig(n as u8), 5).unwrap();
        let place = v.kernels().unwrap().active.clone().unwrap();
        assert_eq!((place.size, place.runs.iter().map(|r| r.1).sum::<u64>()), (len as u64, furrows), "{len} bytes");
        assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(small.clone()), "{len} bytes");
        assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried), Some(big.clone()));
        // Proven, the next activation makes it the one before: it is still placed and read.
        v.prove_kernel(6).unwrap();
        let h2 = v.store_kernel(&kernel(7, 4), 7).unwrap();
        v.activate_kernel(&h2, sig(7), 8).unwrap();
        assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried), Some(small.clone()), "{len} bytes as the one before");
        // The same bytes stored again are the same value, still furrows; and the entry and the value outlive a reopen and other writes.
        assert_eq!(v.store_kernel(&small, 9).unwrap(), h);
        for i in 0..40u64 {
            v.put(&key(i), &vec![i as u8; 3000], 10 + i as i64).unwrap();
        }
        drop(v);
        let mut v = reopen(&a, &b);
        assert_eq!(v.kernels().unwrap().before.as_ref().unwrap().hash, h);
        assert_eq!(v.get(&kernel_key(&h)).unwrap(), Some(small.clone()));
        assert_eq!(seed_reads(&a, &b, TryOnceMark::Tried), Some(small), "{len} bytes after a reopen");
    }
}

/// A one-furrow kernel as the only kernel of a fresh vault, on the host profile as well.
#[test]
fn a_one_byte_kernel_alone() {
    let power = Power::on();
    let (mut v, a, b) = mem(4096, &power);
    let h = v.store_kernel(&[0x5A], 1).unwrap();
    v.activate_kernel(&h, sig(1), 2).unwrap();
    assert_eq!(seed_reads(&a, &b, TryOnceMark::Untried), Some(vec![0x5A]));
    assert_eq!(v.kernels().unwrap().active.as_ref().unwrap().runs.len(), 1);
}

/// The same two devices opened again, the session's writes landing on them (where `reopen` opens copies).
fn again(a: &MemDev, b: &MemDev) -> Vault<MemDev, MemDev> {
    Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 2, 2_000, DeletePolicy::UnlinkOnly).unwrap()
}

/// The try-once mark (the owner, 2026-12-10): a boot appends a root entry naming the unproven kernel it is about to start; read again, that kernel is tried and the one before is the one to start; a proof ends the question; a kernel activated again is to be tried again.
#[test]
fn the_try_once_mark_is_a_root_entry_and_chooses_the_kernel_before() {
    let power = Power::on();
    let (mut v, a, b) = mem(4096, &power);
    let (k0, k1) = (kernel(0, 5), kernel(1, 7));
    let h0 = v.store_kernel(&k0, 1).unwrap();
    v.activate_kernel(&h0, sig(0), 2).unwrap();
    v.prove_kernel(3).unwrap();
    let h1 = v.store_kernel(&k1, 4).unwrap();
    v.activate_kernel(&h1, sig(1), 5).unwrap();
    assert_eq!(v.try_once_mark(), TryOnceMark::Untried);
    assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, h1);
    let before = v.root().unwrap().clone();
    assert_eq!(before.tried, None);
    drop(v);

    // The boot: the mark recorded by the ring's own append, on both copies, everything else of the entry as it stood.
    let marked = append_tried(&mut Mirror::new(a.clone(), b.clone()), geo(), &h1).unwrap();
    assert_eq!(marked, manifestus::RootEntry { gen: before.gen + 1, prev_hash: before.body_hash(), tried: Some(h1), ..before.clone() });
    assert_eq!(read_root(&mut a.rebooted(), geo()).unwrap().unwrap(), marked);
    assert_eq!(read_root(&mut b.rebooted(), geo()).unwrap().unwrap(), marked);
    assert_eq!(manifestus::RootEntry::decode(&marked.encode()).unwrap(), marked);

    // The next boot, and the engine opened after it: the active kernel was tried and never proved itself, so the one before starts.
    let mut v = again(&a, &b);
    assert_eq!(v.root().unwrap(), &marked);
    assert_eq!(v.try_once_mark(), TryOnceMark::Tried);
    assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, h0);
    assert_eq!(seed_reads(&a, &b, v.try_once_mark()), Some(k0.clone()));

    // The mark is carried by every later root entry: the spine moves (two rotations a residence here) and the trial is not forgotten.
    let gen0 = v.root().unwrap().gen;
    let mut i = 0u64;
    while v.root().unwrap().at == marked.at {
        v.put(&key(i), &[i as u8; 100], 6).unwrap();
        i += 1;
    }
    assert!(v.root().unwrap().gen > gen0 && v.root().unwrap().tried == Some(h1));
    assert_eq!(v.try_once_mark(), TryOnceMark::Tried);
    drop(v);
    let mut v = again(&a, &b);
    assert_eq!(v.try_once_mark(), TryOnceMark::Tried);

    // Activating the tried kernel again drops the mark by one root entry and changes nothing in the spine: it is to be tried again.
    let (root_gen, spine_gen) = (v.root().unwrap().gen, v.generation());
    v.activate_kernel(&h1, sig(1), 7).unwrap();
    assert_eq!((v.root().unwrap().gen, v.root().unwrap().tried, v.generation()), (root_gen + 1, None, spine_gen));
    assert_eq!(v.try_once_mark(), TryOnceMark::Untried);
    assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, h1);
    drop(v);
    assert_eq!(again(&a, &b).try_once_mark(), TryOnceMark::Untried);

    // Tried again, then proven: the mark still names it and no longer matters.
    append_tried(&mut Mirror::new(a.clone(), b.clone()), geo(), &h1).unwrap();
    let mut v = again(&a, &b);
    assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, h0);
    v.prove_kernel(8).unwrap();
    assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, h1);

    // A third kernel made active: the mark names another kernel, and this one is untried.
    let k2 = kernel(2, 3);
    let h2 = v.store_kernel(&k2, 9).unwrap();
    v.activate_kernel(&h2, sig(2), 10).unwrap();
    assert_eq!(v.root().unwrap().tried, Some(h1));
    assert_eq!(v.try_once_mark(), TryOnceMark::Untried);
    assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, h2);
}

/// The power cut at every block write of the mark's append, the write in flight dropped or torn: each copy alone and the two together still find a root entry, the mark's or the one before it, the vault opens either way, and no cut leaves a mark that names anything but the kernel tried.
#[test]
fn a_power_cut_in_the_marks_append_leaves_the_mark_or_the_entry_before() {
    let on = Power::on();
    let (mut v, a0, b0) = mem(4096, &on);
    let h0 = v.store_kernel(&kernel(0, 5), 1).unwrap();
    v.activate_kernel(&h0, sig(0), 2).unwrap();
    v.prove_kernel(3).unwrap();
    let h1 = v.store_kernel(&kernel(1, 7), 4).unwrap();
    v.activate_kernel(&h1, sig(1), 5).unwrap();
    let before = v.root().unwrap().clone();
    drop(v);
    let budget = 1 << 20;
    let power = Power::on();
    power.cut_after(budget, false);
    append_tried(&mut Mirror::new(a0.forked(&power), b0.forked(&power)), geo(), &h1).unwrap();
    let writes = power.used(budget);
    assert!(writes >= 4, "an erase and a write on each copy");
    for tear in [false, true] {
        for cut in 0..writes {
            let power = Power::on();
            let (a, b) = (a0.forked(&power), b0.forked(&power));
            power.cut_after(cut, tear);
            let done = append_tried(&mut Mirror::new(a.clone(), b.clone()), geo(), &h1);
            assert!(power.is_cut());
            for found in [read_root(&mut a.rebooted(), geo()).unwrap().unwrap(), read_root(&mut b.rebooted(), geo()).unwrap().unwrap(), read_root_mirrored(&mut Mirror::new(a.rebooted(), b.rebooted()), geo()).unwrap().unwrap()] {
                assert!(found == before || (found.gen == before.gen + 1 && found.tried == Some(h1)), "tear {tear} cut {cut}: found {found:?}");
            }
            // An append that returned is found on the first copy.
            if done.is_ok() {
                assert_eq!(read_root(&mut a.rebooted(), geo()).unwrap().unwrap().tried, Some(h1), "tear {tear} cut {cut}");
            }
            let v = reopen(&a, &b);
            let expect = if v.root().unwrap().tried == Some(h1) { h0 } else { h1 };
            assert_eq!(v.kernel_to_start(v.try_once_mark()).unwrap().hash, expect, "tear {tear} cut {cut}");
        }
    }
}
