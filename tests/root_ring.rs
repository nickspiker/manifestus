//! The root ring (RING.md "Migrating Rings", the owner 2026-12-10): an append ring of whole erase blocks, at least two, of a geometry the embedder gives; an erase block erased before its first entry; the newest valid entry found by the spine's binary search over a ring that may be part erased; and a power cut at any write leaving a newest valid entry to find.

mod common;

use common::{MemDev, Power};
use manifestus::{append_root, read_root, read_root_mirrored, BlockDev, Mirror, RootEntry, RootGeometry, ZERO_BLOCK};

fn entry(gen: u64, prev: [u8; 32], geometry: RootGeometry) -> RootEntry {
    RootEntry {
        gen,
        prev_hash: prev,
        geometry,
        ring_log2: 4,
        at: 1_000 + gen * 16,
        was: 1_000 + gen.saturating_sub(1) * 16,
        since: gen * 32,
        next: (gen % 3 != 0).then_some(2_000 + gen * 16),
        residency: 2,
        eagle_time: 5_000 + gen as i64,
        tried: None,
    }
}

/// A mirror of two devices of `blocks` blocks on one supply, both holding raw NAND's rule: a page programmed twice without an erase fails the write, and the test with it.
fn mirror(blocks: u64, power: &std::sync::Arc<Power>) -> (Mirror<MemDev, MemDev>, MemDev, MemDev) {
    let (a, b) = (MemDev::nand(blocks, power), MemDev::nand(blocks, power));
    (Mirror::new(a.clone(), b.clone()), a, b)
}

/// Generations `from..to` appended in order, each chained to the one before.
fn append_gens(m: &mut Mirror<MemDev, MemDev>, g: RootGeometry, from: u64, to: u64) -> manifestus::Result<()> {
    let mut prev = if from == 0 { [0u8; 32] } else { entry(from - 1, [0u8; 32], g).body_hash() };
    for gen in from..to {
        let e = entry(gen, prev, g);
        let mut e = e;
        append_root(m, g, &mut e)?;
        prev = e.body_hash();
    }
    Ok(())
}

/// The geometries the tests run: the smallest (two blocks of one page, managed flash), two blocks of several pages, and several blocks of several pages.
fn geometries() -> [RootGeometry; 4] {
    [RootGeometry::SMALLEST, RootGeometry::new(2, 1).unwrap(), RootGeometry::new(1, 2).unwrap(), RootGeometry::new(3, 3).unwrap()]
}

#[test]
fn geometry_needs_two_erase_blocks() {
    assert!(RootGeometry::new(0, 0).is_err(), "one erase block is refused");
    assert!(RootGeometry::new(6, 0).is_err(), "one erase block of many pages is refused");
    assert_eq!(RootGeometry::SMALLEST.pages(), 2);
    let g = RootGeometry::new(6, 2).unwrap();
    assert_eq!((g.block_pages(), g.pages()), (64, 256));
    assert!(RootGeometry::new(40, 40).is_err(), "exponents past the block count's width are refused");
}

#[test]
fn entry_roundtrip_and_slot() {
    let g = RootGeometry::new(2, 2).unwrap();
    let e = entry(37, [9u8; 32], g);
    assert_eq!(RootEntry::decode(&e.encode()).unwrap(), e);
    let power = Power::on();
    let (mut m, mut a, _) = mirror(64, &power);
    append_gens(&mut m, g, 0, 38).unwrap();
    // Generation 37 lies at page 37 modulo 16.
    assert_eq!(RootEntry::decode(&a.peek(37 & 15)).unwrap().gen, 37);
    assert_eq!(read_root(&mut a, g).unwrap().unwrap().gen, 37);
}

#[test]
fn newest_entry_is_found_at_every_fill_and_over_laps() {
    for g in geometries() {
        let power = Power::on();
        let (mut m, mut a, mut b) = mirror(g.pages() + 8, &power);
        assert!(read_root(&mut a, g).unwrap().is_none(), "an empty ring has no root");
        // Five laps, the search run after every append: every position of the head, every part-erased shape a clean append leaves.
        for gen in 0..g.pages() * 5 {
            append_gens(&mut m, g, gen, gen + 1).unwrap();
            assert_eq!(read_root(&mut a, g).unwrap().unwrap().gen, gen, "first copy, {g:?}");
            assert_eq!(read_root(&mut b, g).unwrap().unwrap().gen, gen, "second copy, {g:?}");
            let found = read_root_mirrored(&mut m, g).unwrap().unwrap();
            assert_eq!((found.gen, found.at, found.since), (gen, 1_000 + gen * 16, gen * 32), "the entry found is the one written");
        }
    }
}

#[test]
fn an_erase_block_is_erased_before_its_first_entry() {
    let g = RootGeometry::new(2, 1).unwrap();
    let power = Power::on();
    let (mut m, a, _) = mirror(16, &power);
    append_gens(&mut m, g, 0, 8).unwrap();
    // The ring is full: pages 0..4 hold generations 0..4, pages 4..8 generations 4..8. Generation 8 goes to page 0, and its block goes first.
    append_gens(&mut m, g, 8, 9).unwrap();
    assert_eq!(RootEntry::decode(&a.peek(0)).unwrap().gen, 8);
    for page in 1..4 {
        assert_eq!(a.peek(page), ZERO_BLOCK, "page {page} of the block entered was erased");
    }
    for page in 4..8 {
        assert_eq!(RootEntry::decode(&a.peek(page)).unwrap().gen, page, "the other block is untouched");
    }
}

#[test]
fn an_entry_of_another_geometry_is_not_a_root() {
    let g = RootGeometry::new(1, 1).unwrap();
    let other = RootGeometry::new(1, 2).unwrap();
    let power = Power::on();
    let (mut m, mut a, _) = mirror(16, &power);
    append_gens(&mut m, g, 0, 3).unwrap();
    assert!(read_root(&mut a, other).unwrap().is_none(), "a reader given another board's geometry finds no root");
    assert!(append_root(&mut m, other, &mut entry(3, [0u8; 32], g)).is_err());
}

/// Crash, mid erase: the erase of the next block stopped part way on the first copy (one page erased, one left as noise, the rest still the oldest entries), the second copy untouched.
#[test]
fn crash_mid_erase_leaves_the_newest_entry() {
    let g = RootGeometry::new(2, 2).unwrap();
    for head in [3u64, 15, 19, 31] {
        let power = Power::on();
        let (mut m, mut a, mut b) = mirror(32, &power);
        append_gens(&mut m, g, 0, head + 1).unwrap();
        // The block generation head + 1 would enter.
        let block = (head + 1) & (g.pages() - 1);
        a.poke(block, &ZERO_BLOCK);
        let mut noise = a.peek(block + 1);
        noise[100..200].fill(0xFF);
        noise[0] = 0x52;
        a.poke(block + 1, &noise);
        assert_eq!(read_root(&mut a, g).unwrap().unwrap().gen, head, "first copy, head {head}");
        assert_eq!(read_root(&mut b, g).unwrap().unwrap().gen, head, "second copy, head {head}");
        // The next boot goes on: the same append erases the block whole and lands.
        let mut m = Mirror::new(a.rebooted(), b.rebooted());
        assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap().gen, head);
        append_gens(&mut m, g, head + 1, head + 3).unwrap();
        assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap().gen, head + 2);
    }
}

/// Crash, after the erase and before the append: the next block is erased on both copies (and on the first alone) and holds nothing.
#[test]
fn crash_after_erase_before_append_leaves_the_newest_entry() {
    for g in geometries() {
        // Heads at the last page of a block, on the first lap and on later ones, the first block's erase among them.
        for lap in 0..3u64 {
            for block in 0..(1u64 << g.blocks_log2()) {
                let head = lap * g.pages() + (block + 1) * g.block_pages() - 1;
                for both in [false, true] {
                    let power = Power::on();
                    let (mut m, mut a, mut b) = mirror(g.pages() + 4, &power);
                    append_gens(&mut m, g, 0, head + 1).unwrap();
                    let next = (head + 1) & (g.pages() - 1);
                    if both {
                        m.erase(next, g.block_pages()).unwrap();
                    } else {
                        a.erase(next, g.block_pages()).unwrap();
                    }
                    assert_eq!(read_root(&mut a, g).unwrap().unwrap().gen, head, "first copy, {g:?} head {head}");
                    assert_eq!(read_root(&mut b, g).unwrap().unwrap().gen, head, "second copy, {g:?} head {head}");
                    append_gens(&mut m, g, head + 1, head + 2).unwrap();
                    assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap().gen, head + 1);
                }
            }
        }
    }
}

/// Crash, an append torn on one copy: the first copy's page half written with the second untouched, and the first copy's page whole with the second's half written.
#[test]
fn crash_with_an_append_torn_on_one_copy_leaves_a_newest_entry() {
    for g in geometries() {
        for head in [0u64, g.pages() - 1, g.pages(), g.pages() * 2 + 1] {
            for torn_first in [true, false] {
                let power = Power::on();
                let (mut m, mut a, mut b) = mirror(g.pages() + 4, &power);
                append_gens(&mut m, g, 0, head + 1).unwrap();
                let next = entry(head + 1, [3u8; 32], g);
                let slot = (head + 1) & (g.pages() - 1);
                if slot & (g.block_pages() - 1) == 0 {
                    m.erase(slot, g.block_pages()).unwrap();
                }
                let whole = next.encode();
                // Half the block, and ones where the write stopped (an entry is far shorter than half a block, so the half alone would be the whole entry).
                let mut half = ZERO_BLOCK;
                half[..1 << 11].copy_from_slice(&whole[..1 << 11]);
                half[1 << 11..(1 << 11) + (1 << 6)].fill(0xFF);
                if torn_first {
                    a.poke(slot, &half);
                    assert_eq!(read_root(&mut a, g).unwrap().unwrap().gen, head, "the torn copy still finds the entry before, {g:?}");
                    assert_eq!(read_root(&mut b, g).unwrap().unwrap().gen, head);
                    assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap().gen, head);
                } else {
                    a.poke(slot, &whole);
                    b.poke(slot, &half);
                    assert_eq!(read_root(&mut a, g).unwrap().unwrap().gen, head + 1);
                    assert_eq!(read_root(&mut b, g).unwrap().unwrap().gen, head, "the torn copy still finds the entry before, {g:?}");
                    assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap().gen, head + 1, "the mirror reads the copy that holds the entry");
                }
            }
        }
    }
}

/// The power cut at every single block write of a run of appends, the write in flight dropped or torn: whatever the cut, each copy alone and the two together find a newest valid entry, and it is the last append that returned or the one in flight.
/// Each geometry is cut thru its first appends from an empty ring (the first lap, into its second block) and thru the appends that end one lap and begin the next (the first block erased with the lap before behind it).
#[test]
fn a_power_cut_at_any_write_leaves_a_newest_entry() {
    for g in geometries() {
        for (base, more) in [(0, g.block_pages() + 3), (g.pages() * 2 - 2, g.block_pages() + 4)] {
            // The ring as it stands before the run, made once with the power on.
            let on = Power::on();
            let (mut m0, a0, b0) = mirror(g.pages() + 4, &on);
            append_gens(&mut m0, g, 0, base).unwrap();
            // The writes the run makes with the power on.
            let budget = 1 << 20;
            let power = Power::on();
            power.cut_after(budget, false);
            let mut m = Mirror::new(a0.forked(&power), b0.forked(&power));
            append_gens(&mut m, g, base, base + more).unwrap();
            let writes = power.used(budget);
            for tear in [false, true] {
                for cut in 0..writes {
                    let power = Power::on();
                    let (a, b) = (a0.forked(&power), b0.forked(&power));
                    let mut m = Mirror::new(a.clone(), b.clone());
                    power.cut_after(cut, tear);
                    let mut landed: Option<u64> = base.checked_sub(1);
                    for gen in base..base + more {
                        if append_gens(&mut m, g, gen, gen + 1).is_err() {
                            break;
                        }
                        landed = Some(gen);
                    }
                    assert!(power.is_cut(), "the cut at write {cut} of {writes} happened");
                    let (mut a, mut b) = (a.rebooted(), b.rebooted());
                    let found_a = read_root(&mut a, g).unwrap().map(|e| e.gen);
                    let found_b = read_root(&mut b, g).unwrap().map(|e| e.gen);
                    let in_flight = Some(landed.map_or(0, |l| l + 1));
                    assert!(found_a == landed || found_a == in_flight, "{g:?} from {base} tear {tear} cut {cut}: the first copy found {found_a:?}, the last append to return was {landed:?}");
                    // The second copy is written after the first is verified, and an append whose second copy failed still returns (the mirror drops that copy for the session): it is the first copy's entry or the one before.
                    let before = |x: Option<u64>| x.and_then(|x| x.checked_sub(1));
                    assert!(found_b == found_a || found_b == before(found_a), "{g:?} from {base} tear {tear} cut {cut}: the second copy found {found_b:?}, the first {found_a:?}");
                    let mut m = Mirror::new(a, b);
                    let found = read_root_mirrored(&mut m, g).unwrap().map(|e| e.gen);
                    assert_eq!(found, found_a.max(found_b));
                    // And the ring goes on from there, on devices that refuse a page programmed twice: the next entry takes the next generation, or the one after where the cut left a torn page in its way.
                    if let Some(f) = found {
                        append_gens(&mut m, g, f + 1, f + 2).unwrap();
                        let after = read_root_mirrored(&mut m, g).unwrap().unwrap().gen;
                        assert!(after == f + 1 || (tear && after == f + 2), "{g:?} from {base} tear {tear} cut {cut}: after {f} came {after}");
                        append_gens(&mut m, g, after + 1, after + 2).unwrap();
                        assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap().gen, after + 1);
                    }
                }
            }
        }
    }
}

/// A page an append was torn on is passed over by the next append: the entry takes the next generation and the next page, and the search reads round the page left behind.
#[test]
fn an_append_passes_over_a_torn_page() {
    let g = RootGeometry::new(2, 1).unwrap();
    let power = Power::on();
    let (mut m, a, b) = mirror(16, &power);
    append_gens(&mut m, g, 0, 2).unwrap();
    // Generation 2's page torn on the first copy alone, as a cut mid write leaves it.
    let mut torn = entry(2, [0u8; 32], g).encode();
    torn[1 << 11..(1 << 11) + (1 << 6)].fill(0xFF);
    a.poke(2, &torn);
    let mut m = Mirror::new(a.rebooted(), b.rebooted());
    assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap().gen, 1);
    let mut next = entry(2, entry(1, [0u8; 32], g).body_hash(), g);
    append_root(&mut m, g, &mut next).unwrap();
    assert_eq!(next.gen, 3, "the entry was written a generation on, at the page after the torn one");
    assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap(), next);
    // A torn last page of a block: the next page is a block's first, erased for the entry.
    let (mut m, a, b) = mirror(16, &power);
    append_gens(&mut m, g, 0, 3).unwrap();
    a.poke(3, &torn);
    let mut m = Mirror::new(a.rebooted(), b.rebooted());
    let mut next = entry(3, [0u8; 32], g);
    append_root(&mut m, g, &mut next).unwrap();
    assert_eq!(next.gen, 4);
    assert_eq!(read_root_mirrored(&mut m, g).unwrap().unwrap().gen, 4);
}
