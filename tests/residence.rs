//! A spine residence at ring level on devices that refuse to program a page twice (raw NAND's rule): the erase ahead of each block's first entry, a residence arrived at part way round the ring, the head found at every reopen, the rollback fence's look back across the move.

mod common;

use common::{MemDev, Power};
use manifestus::{Mirror, Ring, SpineEntry};

/// N = 8 slots in erase blocks of 4 pages.
const RING: u8 = 3;
const ERASE: u8 = 2;
const N: u64 = 1 << RING;
const TRACT: u64 = 16384;

fn entry(gen: u64, prev: [u8; 32]) -> SpineEntry {
    SpineEntry {
        gen,
        prev_hash: prev,
        ring_log2: RING,
        tract_blocks: TRACT,
        hamt_hash: [gen as u8; 32],
        hamt_lba: gen,
        plow: gen * 3,
        reap: Some(gen * 2),
        live: gen,
        eagle_time: 1_000_000 + gen as i64,
        kernels: Default::default(),
        held: None,
        woven: false,
    }
}

fn append_next(ring: &mut Ring<MemDev, MemDev>) -> manifestus::Result<u64> {
    let (gen, prev) = ring.head().map_or((0, [0u8; 32]), |h| (h.gen + 1, h.body_hash()));
    ring.append(&entry(gen, prev))?;
    Ok(gen)
}

/// The look back of four generations from `head`, as the fence reads it: each one's reap plus the tract's length.
fn look_back(head: u64) -> Vec<u64> {
    (0..4u64.min(head + 1)).map(|back| (head - back) * 2 + TRACT).collect()
}

/// A ring begun at block 0, moved after `first` generations to a residence at block 32, and run for three laps there, reopened after every append.
/// No write breaks the device's rule (it would fail the append), the head is found each time, and the look back is whole, across the move and across every erase.
#[test]
fn a_residence_arrived_at_any_slot_runs_on_nand() {
    for first in 1..=N + 3 {
        let power = Power::on();
        let mirror = Mirror::new(MemDev::nand(64, &power), MemDev::nand(64, &power));
        let mut ring = Ring::open_residence(mirror, RING, 0, ERASE, 0, None).unwrap();
        for _ in 0..first {
            append_next(&mut ring).unwrap();
        }
        // The move: the new residence erased whole, then the arrival (the vault writes its root entry between the two).
        let mut mirror = ring.into_mirror();
        mirror.erase(32, N).unwrap();
        // Before any entry is written there the residence holds nothing, and the head is still found at the old one.
        let fresh = Ring::open_residence(mirror, RING, 32, ERASE, first, Some(0)).unwrap();
        assert!(fresh.head().is_none(), "from {first}");
        let mut ring = Ring::open_residence(fresh.into_mirror(), RING, 0, ERASE, 0, None).unwrap();
        assert_eq!(ring.head().unwrap().gen, first - 1);
        ring.arrive(32);
        for _ in 0..3 * N {
            let gen = append_next(&mut ring).unwrap();
            assert_eq!(ring.recent_fences(4).unwrap(), look_back(gen), "from {first} at {gen}, before a reopen");
            ring = Ring::open_residence(ring.into_mirror(), RING, 32, ERASE, first, Some(0)).unwrap();
            assert_eq!(ring.head().unwrap().gen, gen, "from {first}");
            assert_eq!(ring.recent_fences(4).unwrap(), look_back(gen), "from {first} at {gen}");
        }
    }
}

/// A power cut at any write of a run of appends in a residence, the write in flight dropped: the reopened ring's head is the last append that returned, or the one in flight, and the ring goes on.
/// The erase ahead of a block's first entry is among the writes cut: a block cut short mid erase holds erased pages and the oldest lap's entries, both below the head.
#[test]
fn a_power_cut_at_any_write_leaves_the_head() {
    let on = Power::on();
    let (a, b) = (MemDev::nand(64, &on), MemDev::nand(64, &on));
    let mut ring = Ring::open_residence(Mirror::new(a.clone(), b.clone()), RING, 0, ERASE, 0, None).unwrap();
    for _ in 0..5 {
        append_next(&mut ring).unwrap();
    }
    let mut mirror = ring.into_mirror();
    mirror.erase(32, N).unwrap();
    drop(mirror);
    // Two laps at the new residence, so the cuts cover the first pass and the erases of the second.
    let budget = 1 << 8;
    let mut cut = 0;
    loop {
        let power = Power::on();
        let (fa, fb) = (a.forked(&power), b.forked(&power));
        let mut ring = Ring::open_residence(Mirror::new(fa.clone(), fb.clone()), RING, 0, ERASE, 0, None).unwrap();
        ring.arrive(32);
        power.cut_after(cut, false);
        let mut done = 4;
        for _ in 0..2 * N {
            match append_next(&mut ring) {
                Ok(gen) => done = gen,
                Err(_) => break,
            }
        }
        let finished = !power.is_cut();
        drop(ring);
        let (ra, rb) = (fa.rebooted(), fb.rebooted());
        let at_new = Ring::open_residence(Mirror::new(ra.clone(), rb.clone()), RING, 32, ERASE, 5, Some(0)).unwrap();
        let mut ring = if at_new.head().is_some() {
            at_new
        } else {
            // Nothing landed at the new residence: the head is at the old one, as the vault's fallback finds it.
            let mut old = Ring::open_residence(at_new.into_mirror(), RING, 0, ERASE, 0, None).unwrap();
            old.arrive(32);
            old
        };
        let head = ring.head().unwrap().gen;
        assert!(head == done || head == done + 1, "cut {cut}: head {head} after {done} returned");
        let gen = append_next(&mut ring).unwrap();
        let ring = Ring::open_residence(ring.into_mirror(), RING, 32, ERASE, 5, Some(0)).unwrap();
        assert_eq!(ring.head().unwrap().gen, gen, "cut {cut}");
        if finished {
            break;
        }
        cut += 1;
        assert!(cut < budget, "the run never finished");
    }
}
