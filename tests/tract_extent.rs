//! Extents in the tract (src/vault/extents.rs): a run of raw blocks reserved under a placeholder leaf, written, sealed, removed; what the plow and the reap do about it; the power cut at every block write of a reserve, a write, a seal and an owner's removal; and a reopen, eager and lazy, after each.

mod common;

use common::{MemDev, Power};
use manifestus::{verified_replicate_migrating, Block, DeletePolicy, Error, Extent, Mirror, RootGeometry, Vault, BLOCK, FENCE_K, ZERO_BLOCK};
use std::sync::Arc;

const R_LOG2: u8 = 4;
fn geo() -> RootGeometry {
    RootGeometry::new(1, 2).unwrap()
}
const ROOT_PAGES: u64 = 8;

type V = Vault<MemDev, MemDev>;

fn key(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

fn name(i: u64) -> [u8; 32] {
    *blake3::hash(format!("extent {i}").as_bytes()).as_bytes()
}

fn owner(i: u64) -> [u8; 32] {
    *blake3::hash(format!("owner {i}").as_bytes()).as_bytes()
}

fn val(i: u64) -> Vec<u8> {
    format!("value-{i}-{}", "y".repeat((i % 5) as usize * 80)).into_bytes()
}

/// Block `i` of the content `tag`: never zeros, and different for every (tag, i).
fn blk(tag: u64, i: u64) -> Block {
    let mut b = ZERO_BLOCK;
    let mut x = blake3::Hasher::new();
    x.update(&tag.to_le_bytes());
    x.update(&i.to_le_bytes());
    x.finalize_xof().fill(&mut b);
    b
}

fn content(tag: u64, from: u64, n: u64) -> Vec<Block> {
    (from..from + n).map(|i| blk(tag, i)).collect()
}

/// The BLAKE3 of the first `bytes` bytes of the content `tag`.
fn sum(tag: u64, bytes: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    let mut left = bytes as usize;
    let mut i = 0;
    while left > 0 {
        let n = left.min(BLOCK);
        h.update(&blk(tag, i)[..n]);
        left -= n;
        i += 1;
    }
    *h.finalize().as_bytes()
}

fn read(v: &mut V, n: &[u8; 32], from: u64, count: u64) -> Vec<Block> {
    let mut out = vec![ZERO_BLOCK; count as usize];
    v.extent_read(n, from, &mut out).unwrap();
    out
}

fn genesis(blocks: u64, power: &Arc<Power>) -> (V, MemDev, MemDev) {
    let (a, b) = (MemDev::new(blocks, power), MemDev::new(blocks, power));
    let v = Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    (v, a, b)
}

fn eager(a: &MemDev, b: &MemDev) -> manifestus::Result<V> {
    Vault::open_migrating(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 2, 2_000, DeletePolicy::UnlinkOnly)
}

fn lazy(a: &MemDev, b: &MemDev) -> manifestus::Result<V> {
    Vault::open_migrating_lazy(Mirror::new(a.clone(), b.clone()), geo(), R_LOG2, 2, 2_000, DeletePolicy::UnlinkOnly)
}

fn held(v: &V, e: &Extent) -> bool {
    v.held_runs().contains(&(e.first, e.blocks))
}

/// The two copies of the extent's first `blocks` blocks, as they lie on the devices, are the content `tag`.
fn on_both(v: &V, a: &MemDev, b: &MemDev, e: &Extent, tag: u64, blocks: u64) {
    for i in 0..blocks {
        let at = v.tract_base() + e.first + i;
        assert!(a.peek(at) == blk(tag, i) && b.peek(at) == blk(tag, i), "block {i} of the extent on both copies");
    }
}

/// Commits until the fence has let every removed extent's run go.
fn until_released(v: &mut V, t: &mut i64) {
    for _ in 0..4 * FENCE_K {
        if v.extent_blocks().unwrap().1 == 0 {
            return;
        }
        *t += 1;
        v.put(&key(900_000 + *t as u64), &val(*t as u64), *t).unwrap();
    }
    panic!("a removed extent's run was never given back");
}

/// Reserve, write, read, seal, read, remove, on both profiles, with values written all the while and a reopen at each stage.
#[test]
fn reserve_write_seal_read_remove() {
    for migrating in [false, true] {
        let power = Power::on();
        let (a, b) = (MemDev::new(4096, &power), MemDev::new(4096, &power));
        let open = |a: &MemDev, b: &MemDev, lazy: bool| -> V {
            let m = Mirror::new(a.clone(), b.clone());
            match (migrating, lazy) {
                (true, false) => Vault::open_migrating(m, geo(), R_LOG2, 2, 1_000, DeletePolicy::UnlinkOnly),
                (true, true) => Vault::open_migrating_lazy(m, geo(), R_LOG2, 2, 1_000, DeletePolicy::UnlinkOnly),
                (false, false) => Vault::open(m, R_LOG2, 1_000, DeletePolicy::UnlinkOnly),
                (false, true) => Vault::open_lazy(m, R_LOG2, 1_000, DeletePolicy::UnlinkOnly),
            }
            .unwrap()
        };
        let mut v = open(&a, &b, false);
        for i in 0..40 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
        assert_eq!(v.extents().unwrap(), vec![]);
        let room = v.extent_room().unwrap();
        assert!(room > 300, "a fresh tract has room for an extent: {room}");
        let e = v.extent_reserve(&name(0), &owner(0), 300, 2_000).unwrap();
        assert!(!e.sealed && e.blocks == 300 && e.bytes == 0 && held(&v, &e), "migrating {migrating}");
        assert_eq!(v.extent(&name(0)).unwrap(), Some(e));
        assert_eq!(v.extent_blocks().unwrap(), (300, 0));
        // Written in pieces, out of order, values put between them.
        v.extent_write(&name(0), 100, &content(7, 100, 100)).unwrap();
        for i in 40..80 {
            v.put(&key(i), &val(i), 2_000 + i as i64).unwrap();
        }
        v.extent_write(&name(0), 0, &content(7, 0, 100)).unwrap();
        assert_eq!(read(&mut v, &name(0), 0, 200), content(7, 0, 200));
        on_both(&v, &a, &b, &e, 7, 200);
        // What the caller may not do.
        assert!(matches!(v.extent_write(&name(0), 299, &content(7, 0, 2)), Err(Error::Bounds(_))));
        assert!(matches!(v.extent_write(&name(0), u64::MAX, &content(7, 0, 1)), Err(Error::Bounds(_))));
        assert!(matches!(v.extent_read(&name(0), 300, &mut [ZERO_BLOCK]), Err(Error::Bounds(_))));
        assert!(v.extent_write(&name(1), 0, &content(7, 0, 1)).is_err(), "no extent under that name");
        assert!(matches!(v.extent_seal(&name(0), 301 * BLOCK as u64, [0; 32], 2_500), Err(Error::Bounds(_))));
        assert!(v.extent_reserve(&name(2), &owner(0), 0, 2_500).is_err(), "an extent of no blocks");
        assert!(v.extent_reserve(&key(3), &owner(0), 8, 2_500).is_err(), "a value's key is not an extent's name");
        assert_eq!(v.get(&key(3)).unwrap(), Some(val(3)));
        // The values' calls refuse the extent's name, and it is no key of the vault's.
        assert!(v.get(&name(0)).is_err() && v.locate(&name(0)).is_err());
        assert!(v.put(&name(0), b"over", 2_500).is_err());
        assert!(v.delete(&name(0), 2_500).is_err());
        assert!(!v.live_keys().unwrap().contains(&name(0)));
        assert_eq!(v.extent(&name(0)).unwrap(), Some(e), "the refusals changed nothing");
        drop(v);
        // Open across a reopen: found by name before the walk, its blocks as written.
        let mut v = open(&a.rebooted(), &b.rebooted(), true);
        assert!(!v.settled());
        assert_eq!(v.extent(&name(0)).unwrap(), Some(e));
        assert_eq!(read(&mut v, &name(0), 0, 200), content(7, 0, 200));
        drop(v);
        let (a, b) = (a.rebooted(), b.rebooted());
        let mut v = open(&a, &b, false);
        assert!(held(&v, &e));
        let bytes = 199 * BLOCK as u64 + 17;
        let s = v.extent_seal(&name(0), bytes, sum(7, bytes), 3_000).unwrap();
        assert!(s.sealed && s.blocks == 200 && s.bytes == bytes && s.first == e.first && s.hash == sum(7, bytes));
        assert_eq!(v.extent_blocks().unwrap(), (200, 100), "the tail waits for the fence");
        on_both(&v, &a, &b, &s, 7, 200);
        assert!(v.extent_write(&name(0), 0, &content(8, 0, 1)).is_err(), "a sealed extent takes no write");
        assert!(v.extent_seal(&name(0), 1, [0; 32], 3_100).is_err(), "sealed once");
        let mut t = 3_100;
        until_released(&mut v, &mut t);
        assert!(v.held_runs().contains(&(s.first, 200)) && !v.held_runs().contains(&(e.first + 200, 100)));
        assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
        drop(v);
        let (a, b) = (a.rebooted(), b.rebooted());
        let mut v = open(&a, &b, true);
        assert_eq!(v.extent(&name(0)).unwrap(), Some(s));
        v.settle().unwrap();
        assert_eq!(v.extents().unwrap(), vec![s]);
        assert_eq!(read(&mut v, &name(0), 0, 200), content(7, 0, 200));
        // A reserve under a name that has an extent replaces it in the one commit.
        let e2 = v.extent_reserve(&name(0), &owner(1), 50, 4_000).unwrap();
        assert!(e2.first != s.first && !e2.sealed && e2.owner == owner(1));
        assert_eq!(v.extents().unwrap(), vec![e2]);
        assert_eq!(v.extent_blocks().unwrap(), (50, 200));
        assert!(v.extent_remove(&name(0), 4_100).unwrap());
        assert!(!v.extent_remove(&name(0), 4_200).unwrap(), "removed once");
        assert_eq!(v.extent(&name(0)).unwrap(), None);
        assert!(v.extent_read(&name(0), 0, &mut [ZERO_BLOCK]).is_err());
        let mut t = 4_200;
        until_released(&mut v, &mut t);
        assert!(!v.held_runs().iter().any(|&(f, _)| f == s.first || f == e2.first), "nothing of the removed extents is held");
        for i in 0..80 {
            assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "migrating {migrating} key {i}");
        }
        assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
        drop(v);
        let mut v = open(&a.rebooted(), &b.rebooted(), false);
        assert_eq!(v.extents().unwrap(), vec![]);
        assert_eq!(v.extent_blocks().unwrap(), (0, 0));
    }
}

/// The reap passes over an open extent and a sealed one, lap after lap: neither is moved, neither is read as anything, no append lands in them, and the values round them are moved as ever.
#[test]
fn a_reap_passing_over_an_open_extent() {
    let power = Power::on();
    let (mut v, a, b) = genesis(ROOT_PAGES + 2048, &power);
    for i in 0..30 {
        v.put(&key(i), &vec![i as u8; 3000], 1_000 + i as i64).unwrap();
    }
    let open = v.extent_reserve(&name(0), &owner(0), 300, 2_000).unwrap();
    v.extent_write(&name(0), 0, &content(1, 0, 300)).unwrap();
    for i in 30..60 {
        v.put(&key(i), &vec![i as u8; 3000], 1_000 + i as i64).unwrap();
    }
    v.extent_reserve(&name(1), &owner(0), 120, 2_100).unwrap();
    // A block of the sealed extent is, byte for byte, a sealed leaf of the vault's own index: raw blocks are never taken for what they look like.
    let mut body = content(2, 0, 120);
    let live_leaf = (0..2048).map(|p| a.peek(v.tract_base() + p)).find(|blk| manifestus::sealed_hp(blk).is_some()).unwrap();
    body[5] = live_leaf;
    v.extent_write(&name(1), 0, &body).unwrap();
    let sealed = v.extent_seal(&name(1), 120 * BLOCK as u64, [9; 32], 2_200).unwrap();
    assert_eq!(sealed.blocks, 120);
    let len = v.tract_blocks();
    let reaped = v.tract_blocks_reaped();
    // Churn: the same keys written over and over, so the plow and the reap go round the tract.
    let mut t = 3_000;
    let mut round = 0u64;
    while v.tract_blocks_reaped() < reaped + 3 * v.tract_blocks() {
        for i in 0..60 {
            t += 1;
            v.put(&key(i), &vec![(i + round) as u8; 3000], t).unwrap();
        }
        round += 1;
        assert!(round < 400, "the reap never went round");
        if round % 7 == 0 {
            assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "round {round}");
        }
    }
    assert_eq!(v.tract_blocks(), len, "the churn fitted the tract it had: every lap went round the extents");
    assert!(held(&v, &open) && held(&v, &sealed));
    assert_eq!(v.extent(&name(0)).unwrap(), Some(open));
    assert_eq!(v.extent(&name(1)).unwrap(), Some(sealed));
    assert_eq!(read(&mut v, &name(0), 0, 300), content(1, 0, 300));
    assert_eq!(read(&mut v, &name(1), 0, 120), body);
    on_both(&v, &a, &b, &open, 1, 300);
    for i in 0..60 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(vec![(i + round - 1) as u8; 3000]));
    }
    drop(v);
    // Reopened lazily, churned again from the first write, then sealed.
    let (a, b) = (a.rebooted(), b.rebooted());
    let mut v = lazy(&a, &b).unwrap();
    assert_eq!(read(&mut v, &name(0), 0, 300), content(1, 0, 300));
    let reaped = v.tract_blocks_reaped();
    while v.tract_blocks_reaped() < reaped + v.tract_blocks() {
        for i in 0..60 {
            t += 1;
            v.put(&key(i), &vec![(i + round) as u8; 3000], t).unwrap();
        }
        round += 1;
    }
    assert!(held(&v, &open) && held(&v, &sealed));
    let s = v.extent_seal(&name(0), 300 * BLOCK as u64, sum(1, 300 * BLOCK as u64), t).unwrap();
    on_both(&v, &a, &b, &s, 1, 300);
    assert_eq!(read(&mut v, &name(1), 0, 120), body);
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
    drop(v);
    let mut v = eager(&a.rebooted(), &b.rebooted()).unwrap();
    assert_eq!(v.extents().unwrap().len(), 2);
    assert_eq!(read(&mut v, &name(0), 0, 300), content(1, 0, 300));
    // Removed, and once the fence lets go the room is one a new extent takes.
    assert_eq!(v.extent_remove_owner(&owner(0), t + 1).unwrap(), 2);
    let mut t2 = t + 2;
    until_released(&mut v, &mut t2);
    assert_eq!(v.held_runs().iter().filter(|&&(f, _)| f == open.first || f == sealed.first).count(), 0);
    let e = v.extent_reserve(&name(2), &owner(0), 400, t2 + 1).unwrap();
    assert!(held(&v, &e));
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
}

/// A removed extent's blocks are not written over while the fence still covers a generation that had it.
#[test]
fn a_removed_extents_run_waits_for_the_fence() {
    let power = Power::on();
    let (mut v, a, b) = genesis(ROOT_PAGES + 2048, &power);
    let e = v.extent_reserve(&name(0), &owner(0), 200, 1_000).unwrap();
    v.extent_write(&name(0), 0, &content(4, 0, 200)).unwrap();
    assert!(v.extent_remove(&name(0), 1_100).unwrap());
    let removed_at = v.generation().unwrap();
    let mut t = 1_200;
    let mut waited = 0;
    while v.extent_blocks().unwrap().1 > 0 {
        assert!(held(&v, &e), "held while it waits");
        on_both(&v, &a, &b, &e, 4, 200);
        t += 1;
        v.put(&key(t as u64), &vec![3u8; 9000], t).unwrap();
        waited += 1;
        assert!(waited < 64);
        // Across a reopen the wait goes on: the tombstone is in the index.
        if waited == 2 {
            drop(v);
            v = lazy(&a, &b).unwrap();
            v.settle().unwrap();
            assert!(held(&v, &e) && v.extent_blocks().unwrap() == (0, 200));
        }
    }
    assert!(v.generation().unwrap() >= removed_at + FENCE_K, "the run was held for the fence's generations at least");
    assert!(!held(&v, &e));
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
}

/// The power cut at every block write of a session that reserves an extent, writes it in three pieces and seals it, beside a sealed extent and an open one that were there before: after each, a reopen (eager and lazy by turns) finds the extent in the state its last finished call left, every finished piece as written, the others untouched, and the vault takes the rest of the work.
#[test]
fn a_power_cut_during_a_reserve_a_write_and_a_seal() {
    let on = Power::on();
    let (mut v0, a0, b0) = genesis(ROOT_PAGES + 4096, &on);
    for i in 0..60 {
        v0.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
    }
    v0.extent_reserve(&name(0), &owner(1), 40, 1_100).unwrap();
    v0.extent_write(&name(0), 0, &content(1, 0, 40)).unwrap();
    let x0 = v0.extent_seal(&name(0), 40 * BLOCK as u64, sum(1, 40 * BLOCK as u64), 1_200).unwrap();
    let x1 = v0.extent_reserve(&name(1), &owner(1), 30, 1_300).unwrap();
    v0.extent_write(&name(1), 0, &content(2, 0, 10)).unwrap();
    drop(v0);
    const PIECE: u64 = 20;
    let sealed_bytes = 3 * PIECE * BLOCK as u64 - 100;
    // The session that is cut. What it returns: how many of its calls finished (the reserve, three writes, the seal, a put).
    let run = |a: &MemDev, b: &MemDev, lazily: bool| -> u64 {
        let Ok(mut v) = (if lazily { lazy(a, b) } else { eager(a, b) }) else {
            return 0;
        };
        if v.extent_reserve(&name(2), &owner(2), 100, 5_000).is_err() {
            return 0;
        }
        for p in 0..3 {
            if v.extent_write(&name(2), p * PIECE, &content(3, p * PIECE, PIECE)).is_err() {
                return 1 + p;
            }
        }
        if v.extent_seal(&name(2), sealed_bytes, sum(3, sealed_bytes), 5_100).is_err() {
            return 4;
        }
        if v.put(&key(500), &val(500), 5_200).is_err() {
            return 5;
        }
        6
    };
    let budget = 1 << 20;
    let power = Power::on();
    power.cut_after(budget, false);
    assert_eq!(run(&a0.forked(&power), &b0.forked(&power), false), 6);
    let writes = power.used(budget);
    assert!(writes > 2 * 3 * PIECE as i64, "the session writes every block of the extent on both copies: {writes}");
    let (mut cut_in_reserve, mut cut_in_write, mut cut_in_seal) = (0, 0, 0);
    for tear in [false, true] {
        for cut in 0..writes {
            let power = Power::on();
            let (a, b) = (a0.forked(&power), b0.forked(&power));
            power.cut_after(cut, tear);
            let lazily = cut % 2 == 1;
            let done = run(&a, &b, lazily);
            assert!(power.is_cut());
            let ctx = format!("tear {tear} cut {cut} done {done}");
            let (a, b) = (a.rebooted(), b.rebooted());
            let mut v = (if lazily { lazy(&a, &b) } else { eager(&a, &b) }).unwrap_or_else(|e| panic!("{ctx}: the vault did not open: {e}"));
            // Before any write of this session: the extents that were there, untouched.
            assert_eq!(v.extent(&name(0)).unwrap(), Some(x0), "{ctx}");
            assert_eq!(read(&mut v, &name(0), 0, 40), content(1, 0, 40), "{ctx}");
            assert_eq!(v.extent(&name(1)).unwrap(), Some(x1), "{ctx}");
            assert_eq!(read(&mut v, &name(1), 0, 10), content(2, 0, 10), "{ctx}");
            // The extent of the cut session.
            let e = v.extent(&name(2)).unwrap();
            match done {
                0 => {
                    cut_in_reserve += 1;
                    assert!(e.is_none_or(|e| !e.sealed && e.blocks == 100), "{ctx}: the reserve in flight landed whole or not at all");
                }
                1..=3 => {
                    cut_in_write += 1;
                    let e = e.unwrap_or_else(|| panic!("{ctx}: a reserved extent is there"));
                    assert!(!e.sealed && e.blocks == 100 && e.owner == owner(2), "{ctx}");
                }
                4 => {
                    cut_in_seal += 1;
                    let e = e.unwrap();
                    assert!(e.blocks == 100 && !e.sealed || e.sealed && e.blocks == 3 * PIECE && e.bytes == sealed_bytes && e.hash == sum(3, sealed_bytes), "{ctx}: open or sealed, never between");
                }
                _ => {
                    let e = e.unwrap();
                    assert!(e.sealed && e.bytes == sealed_bytes, "{ctx}");
                }
            }
            // Every piece whose write returned is there, block for block.
            let pieces = (done.max(1) - 1).min(3);
            if let Some(e) = e {
                assert_eq!(read(&mut v, &name(2), 0, pieces * PIECE), content(3, 0, pieces * PIECE), "{ctx}");
                v.settle().unwrap_or_else(|e| panic!("{ctx}: the walk refused: {e}"));
                assert!(held(&v, &e), "{ctx}");
            }
            v.settle().unwrap_or_else(|e| panic!("{ctx}: the walk refused: {e}"));
            assert!(held(&v, &x0) && held(&v, &x1), "{ctx}");
            // The writer's recovery: what it finds open it seals at what it knows it wrote; what is not there it reserves again.
            let kept = match e {
                Some(e) if e.sealed => e,
                Some(_) => {
                    let bytes = pieces * PIECE * BLOCK as u64;
                    v.extent_seal(&name(2), bytes, sum(3, bytes), 6_000).unwrap_or_else(|e| panic!("{ctx}: the seal after the cut: {e}"))
                }
                None => {
                    v.extent_reserve(&name(2), &owner(2), 100, 6_000).unwrap();
                    v.extent_write(&name(2), 0, &content(3, 0, 5)).unwrap();
                    v.extent_seal(&name(2), 5 * BLOCK as u64, sum(3, 5 * BLOCK as u64), 6_100).unwrap()
                }
            };
            // A sealed extent's kept blocks are the same on both copies, whatever the cut left of the piece in flight.
            for i in 0..kept.bytes.div_ceil(BLOCK as u64) {
                let at = v.tract_base() + kept.first + i;
                assert!(a.peek(at) == b.peek(at), "{ctx}: block {i} of the sealed extent differs between the copies");
                assert!(a.peek(at) == blk(3, i), "{ctx}: block {i} of the sealed extent");
            }
            // The extent left open before the session: sealed now, its two copies made the same.
            let s1 = v.extent_seal(&name(1), 10 * BLOCK as u64, sum(2, 10 * BLOCK as u64), 6_200).unwrap();
            on_both(&v, &a, &b, &s1, 2, 10);
            for k in 0..2 * FENCE_K + 4 {
                v.put(&key(7_000 + k), &val(k), 6_300 + k as i64).unwrap();
            }
            assert_eq!(v.extent_blocks().unwrap().1, 0, "{ctx}: the tails were given back");
            assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "{ctx}");
            drop(v);
            let mut v = (if lazily { eager(&a.rebooted(), &b.rebooted()) } else { lazy(&a.rebooted(), &b.rebooted()) }).unwrap();
            assert_eq!(v.extent(&name(2)).unwrap(), Some(kept), "{ctx}");
            assert_eq!(v.extent(&name(1)).unwrap(), Some(s1), "{ctx}");
            assert_eq!(read(&mut v, &name(0), 0, 40), content(1, 0, 40), "{ctx}");
            for i in (0..60).step_by(7) {
                assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "{ctx}");
            }
            v.settle().unwrap();
            assert_eq!(v.extents().unwrap().len(), 3, "{ctx}");
        }
    }
    assert!(cut_in_reserve > 0 && cut_in_write > 0 && cut_in_seal > 0, "the cut fell in each: {cut_in_reserve} {cut_in_write} {cut_in_seal}");
}

/// An owner removed with extents open and sealed: all of the owner's go in one commit and no one else's, with the power cut at every write of the removal and a reopen after each.
#[test]
fn an_owner_removed_with_extents_open_and_sealed() {
    let on = Power::on();
    let (mut v0, a0, b0) = genesis(ROOT_PAGES + 4096, &on);
    for i in 0..40 {
        v0.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
    }
    // Owner 1: one sealed, one open. Owner 2: one sealed, one open.
    for (n, o) in [(0, 1), (1, 1), (2, 2), (3, 2)] {
        v0.extent_reserve(&name(n), &owner(o), 50, 1_100 + n as i64).unwrap();
        v0.extent_write(&name(n), 0, &content(10 + n, 0, 30)).unwrap();
    }
    for n in [0, 2] {
        v0.extent_seal(&name(n), 30 * BLOCK as u64, sum(10 + n, 30 * BLOCK as u64), 1_200).unwrap();
    }
    // The seals' tails given back before the session that is cut.
    let mut t = 1_300;
    until_released(&mut v0, &mut t);
    let before: Vec<Extent> = (0..4).map(|n| v0.extent(&name(n)).unwrap().unwrap()).collect();
    assert_eq!(v0.extent_blocks().unwrap(), (160, 0));
    drop(v0);
    let run = |a: &MemDev, b: &MemDev| -> bool {
        let Ok(mut v) = eager(a, b) else {
            return false;
        };
        matches!(v.extent_remove_owner(&owner(1), 5_000), Ok(2))
    };
    let budget = 1 << 20;
    let power = Power::on();
    power.cut_after(budget, false);
    assert!(run(&a0.forked(&power), &b0.forked(&power)));
    let writes = power.used(budget);
    let (mut stayed, mut went) = (0, 0);
    // One past the last write: the removal whole, then the power gone.
    for tear in [false, true] {
        for cut in 0..=writes {
            let power = Power::on();
            let (a, b) = (a0.forked(&power), b0.forked(&power));
            power.cut_after(cut, tear);
            let done = run(&a, &b);
            let ctx = format!("tear {tear} cut {cut} done {done}");
            let (a, b) = (a.rebooted(), b.rebooted());
            let mut v = (if cut % 2 == 0 { lazy(&a, &b) } else { eager(&a, &b) }).unwrap_or_else(|e| panic!("{ctx}: the vault did not open: {e}"));
            let now: Vec<Option<Extent>> = (0..4).map(|n| v.extent(&name(n)).unwrap()).collect();
            // The other owner's, untouched whatever happened.
            assert_eq!((now[2], now[3]), (Some(before[2]), Some(before[3])), "{ctx}");
            assert_eq!(read(&mut v, &name(2), 0, 30), content(12, 0, 30), "{ctx}");
            assert_eq!(read(&mut v, &name(3), 0, 30), content(13, 0, 30), "{ctx}");
            // The removed owner's: both there, as they were, or both gone.
            match (now[0], now[1]) {
                (Some(x), Some(y)) => {
                    assert!(!done, "{ctx}: a removal that returned is durable");
                    assert_eq!((x, y), (before[0], before[1]), "{ctx}");
                    assert_eq!(read(&mut v, &name(0), 0, 30), content(10, 0, 30), "{ctx}");
                    assert_eq!(read(&mut v, &name(1), 0, 30), content(11, 0, 30), "{ctx}");
                    stayed += 1;
                    assert_eq!(v.extent_remove_owner(&owner(1), 6_000).unwrap(), 2, "{ctx}: removed again after the cut");
                }
                (None, None) => went += 1,
                other => panic!("{ctx}: one of the owner's extents without the other: {other:?}"),
            }
            v.settle().unwrap_or_else(|e| panic!("{ctx}: the walk refused: {e}"));
            assert_eq!(v.extents().unwrap().len(), 2, "{ctx}");
            assert_eq!(v.extent_blocks().unwrap(), (80, 80), "{ctx}: the removed runs wait for the fence");
            assert!(held(&v, &before[0]) && held(&v, &before[1]), "{ctx}");
            assert_eq!(v.extent_remove_owner(&owner(1), 6_100).unwrap(), 0, "{ctx}");
            let mut t = 6_200;
            until_released(&mut v, &mut t);
            assert!(!held(&v, &before[0]) && !held(&v, &before[1]) && held(&v, &before[2]) && held(&v, &before[3]), "{ctx}");
            // The room is room: a new extent and more values.
            v.extent_reserve(&name(9), &owner(1), 90, t + 1).unwrap();
            assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "{ctx}");
            drop(v);
            let mut v = eager(&a.rebooted(), &b.rebooted()).unwrap();
            assert_eq!(v.extents().unwrap().len(), 3, "{ctx}");
            assert_eq!(read(&mut v, &name(2), 0, 30), content(12, 0, 30), "{ctx}");
            for i in (0..40).step_by(9) {
                assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "{ctx}");
            }
        }
    }
    assert!(stayed > 0 && went > 0, "the cut fell before the removal's commit and after it: {stayed} {went}");
}

/// A reserve larger than the tract grows it; on a device of a fixed size, one that cannot fit says so and leaves the vault as it was.
#[test]
fn a_reserve_grows_the_tract_or_says_full() {
    let power = Power::on();
    let (mut v, a, b) = genesis(ROOT_PAGES + 1024, &power);
    for i in 0..30 {
        v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
    }
    let len = v.tract_blocks();
    let e = v.extent_reserve(&name(0), &owner(0), 5 * len, 2_000).unwrap();
    assert!(v.tract_blocks() > 6 * len && held(&v, &e));
    v.extent_write(&name(0), 5 * len - 3, &content(5, 0, 3)).unwrap();
    v.extent_write(&name(0), 0, &content(6, 0, 3)).unwrap();
    for i in 30..90 {
        v.put(&key(i), &val(i), 2_000 + i as i64).unwrap();
    }
    drop(v);
    let mut v = lazy(&a.rebooted(), &b.rebooted()).unwrap();
    assert_eq!(read(&mut v, &name(0), 5 * len - 3, 3), content(5, 0, 3));
    assert_eq!(read(&mut v, &name(0), 0, 3), content(6, 0, 3));
    for i in 0..90 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)));
    }
    v.settle().unwrap();
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));

    // A fixed device.
    let power = Power::on();
    let (a, b) = (MemDev::fixed(ROOT_PAGES + 8192, &power), MemDev::fixed(ROOT_PAGES + 8192, &power));
    let mut v = eager(&a, &b).unwrap();
    for i in 0..30 {
        v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
    }
    assert!(matches!(v.extent_reserve(&name(0), &owner(0), 9000, 2_000), Err(Error::TractFull)));
    assert_eq!(v.extents().unwrap(), vec![]);
    let e = v.extent_reserve(&name(0), &owner(0), 4000, 2_100).unwrap();
    assert!(held(&v, &e) && v.tract_blocks() <= 8192);
    assert!(matches!(v.extent_reserve(&name(1), &owner(0), 4000, 2_200), Err(Error::TractFull)), "what is left is not room for a second");
    v.extent_write(&name(0), 3990, &content(5, 0, 10)).unwrap();
    for i in 30..60 {
        v.put(&key(i), &val(i), 2_300 + i as i64).unwrap();
    }
    assert_eq!(v.extents().unwrap(), vec![e]);
    assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]));
    drop(v);
    let mut v = eager(&a.rebooted(), &b.rebooted()).unwrap();
    assert_eq!(read(&mut v, &name(0), 3990, 10), content(5, 0, 10));
}

/// The power cut at every block write of a reserve that has to grow the tract: the vault opens, its values are whole, the extent is there whole or not at all, and the reserve is made again.
#[test]
fn a_power_cut_during_a_reserve_that_grows() {
    let on = Power::on();
    let (mut v0, a0, b0) = genesis(ROOT_PAGES + 1024, &on);
    for i in 0..50 {
        v0.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
    }
    let len = v0.tract_blocks();
    drop(v0);
    let run = |a: &MemDev, b: &MemDev| -> bool {
        let Ok(mut v) = eager(a, b) else {
            return false;
        };
        v.extent_reserve(&name(0), &owner(0), 3 * len, 5_000).is_ok()
    };
    let budget = 1 << 20;
    let power = Power::on();
    power.cut_after(budget, false);
    assert!(run(&a0.forked(&power), &b0.forked(&power)));
    let writes = power.used(budget);
    // Where the devices' growing is itself block writes (zeros, thousands of them, each the same to the vault), the cut falls on every 2^6th of the session's writes and on each of its first and last 2^7; where it is not, on every write.
    let cuts: Vec<i64> = (0..writes).filter(|c| *c < 1 << 7 || writes - *c <= 1 << 7 || c % (1 << 6) == 0).collect();
    eprintln!("a reserve that grows: {writes} block writes, the cut at {} of them", cuts.len());
    let (mut there, mut absent) = (0, 0);
    for tear in [false, true] {
        for &cut in &cuts {
            let power = Power::on();
            let (a, b) = (a0.forked(&power), b0.forked(&power));
            power.cut_after(cut, tear);
            let done = run(&a, &b);
            let ctx = format!("tear {tear} cut {cut} done {done}");
            let (a, b) = (a.rebooted(), b.rebooted());
            let mut v = (if cut % 2 == 0 { lazy(&a, &b) } else { eager(&a, &b) }).unwrap_or_else(|e| panic!("{ctx}: the vault did not open: {e}"));
            for i in 0..50 {
                assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "{ctx}");
            }
            v.settle().unwrap_or_else(|e| panic!("{ctx}: the walk refused: {e}"));
            match v.extent(&name(0)).unwrap() {
                Some(e) => {
                    assert!(e.blocks == 3 * len && !e.sealed && held(&v, &e), "{ctx}");
                    there += 1;
                }
                None => {
                    assert!(!done, "{ctx}: a reserve that returned is durable");
                    assert_eq!(v.extent_blocks().unwrap(), (0, 0), "{ctx}: nothing held for a reserve that never landed");
                    absent += 1;
                }
            }
            let e = v.extent_reserve(&name(0), &owner(0), 3 * len, 6_000).unwrap_or_else(|e| panic!("{ctx}: the reserve after the cut: {e}"));
            v.extent_write(&name(0), 3 * len - 2, &content(1, 0, 2)).unwrap();
            for i in 50..70 {
                v.put(&key(i), &val(i), 6_100 + i as i64).unwrap();
            }
            assert_eq!(v.live_map_divergence().unwrap(), (vec![], vec![]), "{ctx}");
            drop(v);
            let mut v = eager(&a.rebooted(), &b.rebooted()).unwrap();
            assert_eq!(v.extent(&name(0)).unwrap(), Some(e), "{ctx}");
            assert_eq!(read(&mut v, &name(0), 3 * len - 2, 2), content(1, 0, 2), "{ctx}");
            assert_eq!(v.get(&key(69)).unwrap(), Some(val(69)), "{ctx}");
        }
    }
    assert!(there > 0 && absent > 0, "the cut fell before the reserve's commit and after it: {there} {absent}");
}

/// A session on one copy writes an extent; the replication at the next open carries its blocks to the copy that was away, though the session committed nothing after its writes.
#[test]
fn replication_carries_an_extents_blocks() {
    let power = Power::on();
    let (mut v, a, b) = genesis(ROOT_PAGES + 2048, &power);
    for i in 0..10 {
        v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
    }
    let e = v.extent_reserve(&name(0), &owner(0), 64, 1_100).unwrap();
    v.extent_write(&name(0), 0, &content(1, 0, 16)).unwrap();
    drop(v);
    // The second copy alone: more of the extent written, nothing committed by the caller after.
    {
        let mirror: Mirror<MemDev, MemDev> = Mirror::from_parts(None, Some(b.clone())).unwrap();
        let mut v = Vault::open_migrating(mirror, geo(), R_LOG2, 2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        v.extent_write(&name(0), 16, &content(1, 16, 40)).unwrap();
    }
    assert!(a.peek(ROOT_PAGES + e.first + 20) != blk(1, 20), "the first copy was away");
    let (out, sides) = verified_replicate_migrating(&mut a.clone(), &mut b.clone(), geo()).unwrap();
    assert!(out.tract_copied >= 40 && !sides.unwrap().a_into_b, "the copy that wrote is the newer: {out:?}");
    let mut v = eager(&a, &b).unwrap();
    on_both(&v, &a, &b, &e, 1, 56);
    let s = v.extent_seal(&name(0), 56 * BLOCK as u64, sum(1, 56 * BLOCK as u64), 3_000).unwrap();
    on_both(&v, &a, &b, &s, 1, 56);
    assert_eq!(read(&mut v, &name(0), 0, 56), content(1, 0, 56));
    // Converged now: nothing more to copy.
    drop(v);
    let (out, _) = verified_replicate_migrating(&mut a.clone(), &mut b.clone(), geo()).unwrap();
    assert_eq!((out.spine_copied, out.tract_copied), (0, 0));
}
