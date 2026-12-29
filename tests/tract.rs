//! Tract behavior: append placement, contiguity, wrap, fence, full, clean accounting, zero-delete.

use manifestus::block::Block;
use manifestus::ring::MAGIC;
use manifestus::{sealed_hp, BlockDev, FileDev, Mirror, NoLive, Tract, ZERO_BLOCK};
use tempfile::TempDir;

/// Minimal sealed block: RÅ< hp > + tag payload + zero pad. Content-agnostic from the tract's view.
fn seal(tag: u64) -> Block {
    use vsf::types::VsfType;
    let mut buf = ZERO_BLOCK;
    buf[..4].copy_from_slice(&MAGIC);
    let hp0 = VsfType::hp(vec![0u8; 32]).flatten();
    let hp_len = hp0.len();
    buf[4..4 + hp_len].copy_from_slice(&hp0);
    buf[4 + hp_len] = b'>';
    let body = 4 + hp_len + 1;
    buf[body..body + 8].copy_from_slice(&tag.to_le_bytes());
    let h = blake3::hash(&buf[body..]);
    let hp = VsfType::hp(h.as_bytes().to_vec()).flatten();
    buf[4..4 + hp_len].copy_from_slice(&hp);
    buf
}

fn mk(dir: &TempDir, name: &str, blocks: u64) -> Mirror<FileDev, FileDev> {
    let a = FileDev::create(&dir.path().join(format!("{name}-a.bin")), blocks).unwrap();
    let b = FileDev::create(&dir.path().join(format!("{name}-b.bin")), blocks).unwrap();
    Mirror::new(a, b)
}

fn tract(len: u64) -> Tract {
    Tract { base: 0, len, plow: 0, reap: 0, fence_limit: None, reserve_waived: false, held: Vec::new(), back: false, weave: None }
}

#[test]
fn sealed_hp_accepts_and_rejects() {
    let b = seal(7);
    assert!(sealed_hp(&b).is_some());
    let mut bad = b;
    bad[600] ^= 1;
    assert!(sealed_hp(&bad).is_none());
    assert!(sealed_hp(&ZERO_BLOCK).is_none());
}

#[test]
fn appends_are_sequential_and_contiguous() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "fresh", 8);
    let mut t = tract(8);
    let placed = t.append(&mut m, &NoLive, &[seal(1), seal(2), seal(3)]).unwrap();
    assert_eq!(placed, vec![0, 1, 2]);
    assert_eq!(t.plow, 3);
    assert_eq!(t.position(), 3);
    assert_eq!(t.clean_blocks(), 5);
    // Verified on media.
    let mut buf = ZERO_BLOCK;
    t.read(&mut m, 1, &mut buf).unwrap();
    assert_eq!(buf, seal(2));
}

#[test]
fn append_wraps_once_reap_has_advanced() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "wrap", 8);
    let mut t = tract(8);
    t.append(&mut m, &NoLive, &[seal(1), seal(2), seal(3), seal(4), seal(5), seal(6)]).unwrap();
    // The reap retires the first 4 positions (their content is garbage now).
    t.reap = 4;
    assert_eq!(t.clean_blocks(), 6);
    let placed = t.append(&mut m, &NoLive, &[seal(7), seal(8), seal(9)]).unwrap();
    assert_eq!(placed, vec![6, 7, 0], "run split exactly once at the ring boundary");
    assert_eq!(t.position(), 1);
}

#[test]
fn fence_refuses_before_writing() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "fence", 8);
    let mut t = tract(8);
    t.fence_limit = Some(2);
    t.append(&mut m, &NoLive, &[seal(1), seal(2)]).unwrap();
    let err = t.append(&mut m, &NoLive, &[seal(3)]);
    assert!(matches!(err, Err(manifestus::Error::Fenced(2))));
    // Refusal had no side effects.
    assert_eq!(t.plow, 2);
    let mut buf = ZERO_BLOCK;
    t.read(&mut m, 2, &mut buf).unwrap();
    assert_eq!(buf, ZERO_BLOCK);
}

#[test]
fn full_tract_refuses_before_writing() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "full", 8);
    let mut t = tract(8);
    let blocks: Vec<Block> = (0..8).map(seal).collect();
    t.append(&mut m, &NoLive, &blocks).unwrap();
    assert_eq!(t.clean_blocks(), 0);
    assert!(matches!(t.append(&mut m, &NoLive, &[seal(9)]), Err(manifestus::Error::TractFull)));
    assert_eq!(t.plow, 8, "refusal is side-effect free");
}

#[test]
fn zero_delete_zeroes_both_mirrors() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "zero", 8);
    let mut t = tract(8);
    t.append(&mut m, &NoLive, &[seal(1)]).unwrap();
    t.zero_delete(&mut m, 0).unwrap();
    let (a, b) = m.devices();
    let mut buf = ZERO_BLOCK;
    a.unwrap().read(0, &mut buf).unwrap();
    assert_eq!(buf, ZERO_BLOCK);
    b.unwrap().read(0, &mut buf).unwrap();
    assert_eq!(buf, ZERO_BLOCK);
}

#[test]
fn originals_survive_until_reap_retires_them() {
    // Killswitch property at the tract level: appends never touch occupied space, so every committed block is byte-intact until the reap explicitly retires its window.
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "intact", 8);
    let mut t = tract(8);
    t.append(&mut m, &NoLive, &[seal(1), seal(2), seal(3)]).unwrap();
    t.append(&mut m, &NoLive, &[seal(4), seal(5)]).unwrap();
    for (lba, tag) in [(0u64, 1u64), (1, 2), (2, 3), (3, 4), (4, 5)] {
        let mut buf = ZERO_BLOCK;
        t.read(&mut m, lba, &mut buf).unwrap();
        assert_eq!(buf, seal(tag), "block {lba} intact");
    }
}

// ============================================================================ held runs (the spine's residences) =====================================

/// The plow steps over a held run: an append that meets one places its blocks on either side, never in it, and the plow ends past both.
#[test]
fn appends_step_over_a_held_run() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "held", 32);
    let mut t = tract(32);
    t.held = vec![(4, 4), (10, 2)];
    assert_eq!(t.clean_blocks(), 26, "the held blocks are no append's room");
    let blocks: Vec<Block> = (0..9).map(seal).collect();
    let placed = t.append(&mut m, &NoLive, &blocks).unwrap();
    assert_eq!(placed, vec![0, 1, 2, 3, 8, 9, 12, 13, 14]);
    assert_eq!(t.plow, 15, "the plow passed the nine blocks and the six held ones");
    assert_eq!(t.clean_blocks(), 17);
    // What was held is untouched on the device, and each block lies where it was placed.
    let mut buf = ZERO_BLOCK;
    for held in [4, 5, 6, 7, 10, 11] {
        t.read(&mut m, held, &mut buf).unwrap();
        assert_eq!(buf, ZERO_BLOCK, "held position {held} was written");
    }
    for (i, &pos) in placed.iter().enumerate() {
        t.read(&mut m, pos, &mut buf).unwrap();
        assert_eq!(buf, seal(i as u64));
    }
}

/// A held run at the plow itself, at the tract's end, and across a lap: the count of held blocks in a stretch, and appends that wrap around them.
#[test]
fn held_runs_at_the_plow_at_the_end_and_over_a_wrap() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "wrap", 16);
    let mut t = tract(16);
    t.held = vec![(0, 2), (14, 2)];
    assert_eq!(t.held_in(0, 16), 4);
    assert_eq!(t.held_in(13, 4), 3, "positions 13, 14, 15 and 0: three held");
    assert_eq!(t.held_in(2, 12), 0);
    let placed = t.append(&mut m, &NoLive, &[seal(0), seal(1)]).unwrap();
    assert_eq!(placed, vec![2, 3], "an append at a held plow starts past the run");
    assert_eq!(t.plow, 4);
    // The rest of the lap, then the reap frees the first blocks and an append wraps over both runs.
    let rest: Vec<Block> = (2..12).map(seal).collect();
    assert_eq!(t.append(&mut m, &NoLive, &rest).unwrap(), (4..14).collect::<Vec<u64>>());
    assert_eq!(t.clean_blocks(), 0, "what is left of the lap is held");
    assert!(matches!(t.append(&mut m, &NoLive, &[seal(99)]), Err(manifestus::Error::TractFull)));
    t.reap = 6;
    assert_eq!(t.clean_blocks(), 4, "positions 2 to 5 came clean; the two held at the lap's start are no room");
    let placed = t.append(&mut m, &NoLive, &[seal(20), seal(21), seal(22)]).unwrap();
    assert_eq!(placed, vec![2, 3, 4], "over the run at the end and the run at the start");
    assert_eq!(t.plow, 16 + 5);
}

/// The fence counts the stretch an append covers, held blocks and all: an append that would step over a held run to a block past the limit is refused whole.
#[test]
fn the_fence_counts_the_held_blocks_an_append_steps_over() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "fence", 32);
    let mut t = tract(32);
    t.held = vec![(2, 4)];
    t.fence_limit = Some(7);
    assert_eq!(t.fence_room(), Some(3), "seven blocks to the limit, four of them held");
    assert!(matches!(t.append(&mut m, &NoLive, &[seal(0), seal(1), seal(2), seal(3)]), Err(manifestus::Error::Fenced(0))));
    assert_eq!(t.plow, 0, "a refused append moved nothing");
    assert_eq!(t.append(&mut m, &NoLive, &[seal(0), seal(1), seal(2)]).unwrap(), vec![0, 1, 6]);
    assert_eq!(t.plow, 7);
}

/// A tract a lap in, a clip's turn: the plow at position 8, the clean stretch positions 8 to the end, appends at the back.
fn back_tract() -> Tract {
    Tract { plow: 40, reap: 32, back: true, ..tract(32) }
}

/// A back append lands just below the top in rising order, the reap steps back to it, and the plow stays.
#[test]
fn back_appends_fill_down_from_the_top() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "back", 32);
    let mut t = back_tract();
    assert_eq!(t.clean_blocks(), 24);
    assert_eq!(t.append(&mut m, &NoLive, &[seal(1), seal(2), seal(3)]).unwrap(), vec![29, 30, 31]);
    assert_eq!((t.plow, t.reap), (40, 29));
    assert_eq!(t.clean_blocks(), 21);
    assert_eq!(t.append(&mut m, &NoLive, &[seal(4), seal(5)]).unwrap(), vec![27, 28]);
    assert_eq!((t.plow, t.reap), (40, 27));
    m.drain().unwrap();
    let mut buf = ZERO_BLOCK;
    t.read(&mut m, 30, &mut buf).unwrap();
    assert_eq!(buf, seal(2));
    t.read(&mut m, 27, &mut buf).unwrap();
    assert_eq!(buf, seal(4));
    // With the clip sealed the front takes what is left, and no more.
    t.back = false;
    assert_eq!(t.clean_blocks(), 19);
    let rest: Vec<Block> = (0..19).map(seal).collect();
    assert_eq!(t.append(&mut m, &NoLive, &rest).unwrap(), (8..27).collect::<Vec<u64>>());
    assert!(matches!(t.append(&mut m, &NoLive, &[seal(9)]), Err(manifestus::Error::TractFull)));
}

/// A held run below the top is stepped over, downward.
#[test]
fn back_appends_step_over_a_held_run() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "backheld", 32);
    let mut t = back_tract();
    t.held = vec![(28, 2)];
    assert_eq!(t.append(&mut m, &NoLive, &[seal(1), seal(2), seal(3)]).unwrap(), vec![27, 30, 31]);
    assert_eq!(t.reap, 27);
    assert_eq!(t.clean_blocks(), 19);
}

/// The two ends meet only when the tract is full: the clip's claim is a held run from the plow, and a back append that would enter it is refused with nothing changed.
#[test]
fn back_appends_meet_the_clip() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "meet", 32);
    let mut t = back_tract();
    t.held = vec![(8, 10)];
    assert_eq!(t.clean_blocks(), 14);
    let all: Vec<Block> = (0..14).map(seal).collect();
    assert_eq!(t.append(&mut m, &NoLive, &all).unwrap(), (18..32).collect::<Vec<u64>>());
    let before = (t.plow, t.reap, t.fence_limit);
    assert!(matches!(t.append(&mut m, &NoLive, &[seal(99)]), Err(manifestus::Error::TractFull)));
    assert_eq!((t.plow, t.reap, t.fence_limit), before);
    // One too many in a single append is refused whole as well.
    let mut u = back_tract();
    u.held = vec![(8, 10)];
    let over: Vec<Block> = (0..15).map(seal).collect();
    assert!(matches!(u.append(&mut m, &NoLive, &over), Err(manifestus::Error::TractFull)));
    assert_eq!((u.plow, u.reap), (40, 32));
}

/// The back starts at the fence limit, not at the reap's edge, and the limit follows it down.
#[test]
fn back_appends_start_under_the_fence() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "backfence", 32);
    let mut t = back_tract();
    t.fence_limit = Some(56);
    assert_eq!(t.append(&mut m, &NoLive, &[seal(1), seal(2), seal(3)]).unwrap(), vec![21, 22, 23]);
    assert_eq!(t.reap, 21);
    assert_eq!(t.fence_limit, Some(53));
    // A limit at or behind the plow leaves no stretch.
    let mut u = back_tract();
    u.fence_limit = Some(40);
    assert!(matches!(u.append(&mut m, &NoLive, &[seal(1)]), Err(manifestus::Error::Fenced(40))));
    assert_eq!(u.reap, 32);
}

/// A back append on the first lap, where the reap cannot step back, is refused, and so is one onto a block still referenced.
#[test]
fn back_appends_refuse_what_they_cannot_place() {
    let dir = TempDir::new().unwrap();
    let mut m = mk(&dir, "backrefuse", 32);
    let mut t = Tract { plow: 8, reap: 0, back: true, ..tract(32) };
    assert!(matches!(t.append(&mut m, &NoLive, &[seal(1)]), Err(manifestus::Error::Corrupt(_))));
    assert_eq!((t.plow, t.reap), (8, 0));
    struct At(u64);
    impl manifestus::Liveness for At {
        fn is_live(&self, _: u64, _: &[u8; 32]) -> bool {
            false
        }
        fn is_referenced(&self, lba: u64) -> bool {
            lba == self.0
        }
    }
    let mut u = back_tract();
    assert!(matches!(u.append(&mut m, &At(30), &[seal(1), seal(2), seal(3)]), Err(manifestus::Error::TractFull)));
    assert_eq!((u.plow, u.reap), (40, 32));
}
