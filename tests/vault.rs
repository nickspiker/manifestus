//! The composition: genesis ladder, KV durability, cold resume, replication, spin, and the final-form kill -9 test — murder mid-commit, reopen, assert the committed prefix is exactly intact.

use manifestus::{DeletePolicy, verified_replicate, BlockDev, FileDev, Mirror, Vault, ZERO_BLOCK, HOST_RING_LOG2};
use tempfile::TempDir;

const RING: u64 = 1 << HOST_RING_LOG2;

fn key(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

fn val(i: u64) -> Vec<u8> {
    format!("value-{i}-{}", "x".repeat((i % 7) as usize * 100)).into_bytes()
}

fn paths(dir: &TempDir, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    (
        dir.path().join(format!("{name}-a.vsf")),
        dir.path().join(format!("{name}-b.vsf")),
    )
}

fn open_vault(pa: &std::path::Path, pb: &std::path::Path, blocks: u64) -> Vault<FileDev, FileDev> {
    let a = FileDev::create(pa, blocks).unwrap();
    let b = FileDev::create(pb, blocks).unwrap();
    Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap()
}

#[test]
fn genesis_kv_and_resume() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "g");
    {
        let mut v = open_vault(&pa, &pb, RING + 128);
        assert_eq!(v.generation(), Some(0), "genesis is generation 0");
        v.put(&key(1), b"alpha", 1_001).unwrap();
        v.put(&key(2), b"beta", 1_002).unwrap();
        assert_eq!(v.generation(), Some(2), "commit-per-write");
        assert_eq!(v.get(&key(1)).unwrap(), Some(b"alpha".to_vec()));
        assert!(v.delete(&key(1), 1_003).unwrap());
        assert_eq!(v.get(&key(1)).unwrap(), None);
        assert!(!v.delete(&key(1), 1_004).unwrap(), "absent delete is a no-op, no commit");
        assert_eq!(v.generation(), Some(3));
    }
    // Cold resume: geometry/index/live from the head entry alone.
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(v.generation(), Some(3));
    assert_eq!(v.get(&key(2)).unwrap(), Some(b"beta".to_vec()));
    assert_eq!(v.get(&key(1)).unwrap(), None);
    assert!(v.live_blocks() > 0);
}

#[test]
fn open_ladder_genesis_over_trash_refuses_real() {
    let dir = TempDir::new().unwrap();

    // Pure trash everywhere: whole-file scan finds nothing sealed → zero ring → genesis.
    let (pa, pb) = paths(&dir, "trash");
    for p in [&pa, &pb] {
        let mut dev = FileDev::create(p, RING + 32).unwrap();
        let mut junk = ZERO_BLOCK;
        junk.fill(0x6B);
        for lba in 0..dev.block_count() {
            dev.write(lba, &junk).unwrap();
        }
        dev.flush().unwrap();
    }
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
    v.put(&key(9), b"reborn over trash", 1_001).unwrap();
    assert_eq!(v.get(&key(9)).unwrap(), Some(b"reborn over trash".to_vec()));
    drop(v);

    // One sealed block hiding in the tract area with an empty ring → REAL → refuse to format.
    let (pc, pd) = paths(&dir, "real");
    {
        let mut dev = FileDev::create(&pc, RING + 32).unwrap();
        // Steal a sealed block from the trash-vault we just built.
        let mut donor = FileDev::open(&pa).unwrap();
        let mut buf = ZERO_BLOCK;
        let mut found = None;
        for lba in RING..donor.block_count() {
            donor.read(lba, &mut buf).unwrap();
            if manifestus::sealed_hp(&buf).is_some() {
                found = Some(buf);
                break;
            }
        }
        dev.write(RING + 5, &found.expect("donor vault has sealed tract blocks")).unwrap();
        dev.flush().unwrap();
        FileDev::create(&pd, RING + 32).unwrap();
    }
    let c = FileDev::open(&pc).unwrap();
    let d = FileDev::open(&pd).unwrap();
    let err = Vault::open(Mirror::new(c, d), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly);
    assert!(err.is_err(), "sealed block anywhere = real vault = never format");
}

#[test]
fn many_keys_cold_resume_with_big_values() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "many");
    {
        let mut v = open_vault(&pa, &pb, RING + 2048);
        for i in 0..60 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
        let big = vec![0xCD; 18_000]; // direct leaf + furrows
        v.put(&key(777), &big, 2_000).unwrap();
    }
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    for i in 0..60 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "key {i}");
    }
    assert_eq!(v.get(&key(777)).unwrap(), Some(vec![0xCD; 18_000]));
}

#[test]
fn replication_converges_stale_mirror() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "repl");
    // Build in sync.
    {
        let mut v = open_vault(&pa, &pb, RING + 256);
        for i in 0..10 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
    }
    // B goes stale: continue on A alone (degraded session).
    {
        let a = FileDev::open(&pa).unwrap();
        let mirror: Mirror<FileDev, FileDev> = Mirror::from_parts(Some(a), None).unwrap();
        let mut v = Vault::open(mirror, HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        for i in 10..20 {
            v.put(&key(i), &val(i), 2_000 + i as i64).unwrap();
        }
    }
    // Converge B from A, block-level, verified, no file copy.
    let mut a = FileDev::open(&pa).unwrap();
    let mut b = FileDev::open(&pb).unwrap();
    let out = verified_replicate(&mut a, &mut b, HOST_RING_LOG2).unwrap();
    assert!(out.spine_copied > 0, "stale spine slots copied");
    assert!(out.tract_copied > 0, "diverged live blocks copied");

    // Idempotent: a second pass copies nothing.
    let out2 = verified_replicate(&mut a, &mut b, HOST_RING_LOG2).unwrap();
    assert_eq!((out2.spine_copied, out2.tract_copied), (0, 0));

    // The converged pair opens and serves everything.
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    for i in 0..20 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "key {i} after replication");
    }
}

#[test]
fn churn_triggers_reap_and_reclaims() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "spin");
    let mut v = open_vault(&pa, &pb, RING + 64); // tiny tract: 64 blocks
    // Churn: every overwrite kills the old leaf + index path → dead piles up fast; the >25% trigger must spin and the tract must never report Full.
    for round in 0..30 {
        for k in 0..4u64 {
            v.put(&key(k), &val(round * 4 + k), 10_000 + round as i64).unwrap();
        }
    }
    for k in 0..4u64 {
        assert_eq!(v.get(&key(k)).unwrap(), Some(val(29 * 4 + k)), "latest value survives churn");
    }
    assert!(v.tract_blocks() == 64);
}

#[test]
fn grow_expands_full_tract_and_survives_resume() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "grow");
    let mut written: Vec<u64> = Vec::new();
    {
        // Tiny tract: fill with distinct keys until it refuses.
        let mut v = open_vault(&pa, &pb, RING + 24);
        let mut i = 0u64;
        loop {
            match v.put(&key(i), &val(i), 1_000 + i as i64) {
                Ok(()) => {
                    written.push(i);
                    i += 1;
                }
                // A saturated tract surfaces as TractFull, or as Fenced when even the heartbeat ladder can't slide the window.
                Err(manifestus::Error::TractFull) | Err(manifestus::Error::Fenced(_)) => break,
                Err(e) => panic!("unexpected error while filling: {e}"),
            }
            assert!(i < 10_000, "tiny tract never filled");
        }
        let old_len = v.tract_blocks();
        v.grow(old_len * 4, 5_000).unwrap();
        assert_eq!(v.tract_blocks(), old_len * 4);

        // Everything written before the grow is intact.
        for &j in &written {
            assert_eq!(v.get(&key(j)).unwrap(), Some(val(j)), "key {j} lost across grow");
        }
        // The key that hit the wall, plus fresh ones, now land.
        for j in i..i + 20 {
            v.put(&key(j), &val(j), 6_000 + j as i64).unwrap();
            written.push(j);
        }
    }
    // Cold resume adopts the grown geometry from the head entry alone.
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 9_000, DeletePolicy::UnlinkOnly).unwrap();
    for &j in &written {
        assert_eq!(v.get(&key(j)).unwrap(), Some(val(j)), "key {j} lost across resume");
    }
}

#[test]
fn grow_mid_lap_after_churn_keeps_data() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "growlap");
    let mut v = open_vault(&pa, &pb, RING + 64);
    // Push the plow well past several laps so the monotone/wrapped distinction is live, then grow mid-lap.
    for round in 0..30 {
        for k in 0..4u64 {
            v.put(&key(k), &val(round * 4 + k), 10_000 + round as i64).unwrap();
        }
    }
    v.grow(64 * 3, 20_000).unwrap();
    assert_eq!(v.tract_blocks(), 192);
    for k in 0..4u64 {
        assert_eq!(v.get(&key(k)).unwrap(), Some(val(29 * 4 + k)), "value survives mid-lap grow");
    }
    // Keep writing into the enlarged tract, across the old wrap point.
    for round in 30..80 {
        for k in 0..8u64 {
            v.put(&key(k), &val(round * 8 + k), 20_000 + round as i64).unwrap();
        }
    }
    for k in 0..8u64 {
        assert_eq!(v.get(&key(k)).unwrap(), Some(val(79 * 8 + k)));
    }
}

#[test]
fn replication_grows_smaller_loser() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "growrepl");
    // Build in sync, then grow + advance on A alone (B absent = degraded session).
    {
        let mut v = open_vault(&pa, &pb, RING + 32);
        for i in 0..5 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
    }
    {
        let a = FileDev::open(&pa).unwrap();
        let mirror: Mirror<FileDev, FileDev> = Mirror::from_parts(Some(a), None).unwrap();
        let mut v = Vault::open(mirror, HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        v.grow(1024, 2_100).unwrap();
        for i in 5..40 {
            v.put(&key(i), &val(i), 2_200 + i as i64).unwrap();
        }
    }
    // B is both stale AND smaller than A's committed geometry; replication must extend it, then converge.
    let mut a = FileDev::open(&pa).unwrap();
    let mut b = FileDev::open(&pb).unwrap();
    assert!(b.block_count() < a.block_count(), "precondition: loser smaller");
    verified_replicate(&mut a, &mut b, HOST_RING_LOG2).unwrap();
    assert_eq!(b.block_count(), a.block_count(), "loser extended to winner's extent");

    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(v.tract_blocks(), 1024);
    for i in 0..40 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)), "key {i} after grow+replicate");
    }
}

#[test]
fn converged_mirrors_replicate_nothing_and_a_same_gen_split_brain_still_reconciles() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "conv");
    {
        let mut v = open_vault(&pa, &pb, RING + 256);
        for i in 0..8 {
            v.put(&key(i), &val(i), 1_000 + i as i64).unwrap();
        }
    }
    // In sync: the fast path answers without touching the live set.
    let mut a = FileDev::open(&pa).unwrap();
    let mut b = FileDev::open(&pb).unwrap();
    let out = verified_replicate(&mut a, &mut b, HOST_RING_LOG2).unwrap();
    assert_eq!((out.spine_copied, out.tract_copied), (0, 0));
    drop((a, b));
    // Split brain: each side commits ONE generation alone, different content — same gen, different roots. The head-block compare must send this down the full walk, and the walk must converge on one side.
    {
        let a = FileDev::open(&pa).unwrap();
        let mirror: Mirror<FileDev, FileDev> = Mirror::from_parts(Some(a), None).unwrap();
        let mut v = Vault::open(mirror, HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        v.put(&key(100), &val(100), 2_001).unwrap();
    }
    {
        let b = FileDev::open(&pb).unwrap();
        let mirror: Mirror<FileDev, FileDev> = Mirror::from_parts(Some(b), None).unwrap();
        let mut v = Vault::open(mirror, HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        v.put(&key(200), &val(200), 2_001).unwrap();
    }
    let mut a = FileDev::open(&pa).unwrap();
    let mut b = FileDev::open(&pb).unwrap();
    let out = verified_replicate(&mut a, &mut b, HOST_RING_LOG2).unwrap();
    assert!(out.spine_copied > 0, "a split brain reconciles thru the full walk");
    let out2 = verified_replicate(&mut a, &mut b, HOST_RING_LOG2).unwrap();
    assert_eq!((out2.spine_copied, out2.tract_copied), (0, 0));
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    for i in 0..8 {
        assert_eq!(v.get(&key(i)).unwrap(), Some(val(i)));
    }
    // Exactly one of the two lone commits survived — the winner's.
    let survivors = [100, 200].iter().filter(|k| v.get(&key(**k)).unwrap().is_some()).count();
    assert_eq!(survivors, 1);
}

#[test]
fn huge_value_survives_reap_laps() {
    // THE regression test for the v0 furrow-rot bug: a write-once multi-megabyte value must stay readable while churn drives the reap through multiple full migrations of its blocks. Under the old engine this value (a) exceeded the per-value cap and (b) would have rotted when relocation left its leaf pointing at trampled slots.
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "huge");
    let big: Vec<u8> = (0..3_000_000u32).map(|i| i.wrapping_mul(2654435761) as u8).collect();
    {
        let mut v = open_vault(&pa, &pb, RING + 2048); // 8MB tract
        v.put(&key(9000), &big, 1_000).unwrap();
        assert_eq!(v.get(&key(9000)).unwrap().as_deref(), Some(&big[..]), "fresh read");

        // Churn: overwrite a small working set until the plow has lapped several times — every big-value block is force-migrated by the reap at least once per lap.
        let lap = 2048u64;
        let start_lap = 0u64;
        let mut round = 0u64;
        while (v.tract_blocks_plowed() / lap) < start_lap + 3 {
            for k in 0..8u64 {
                v.put(&key(k), &val(round * 8 + k), 10_000 + round as i64).unwrap();
            }
            round += 1;
            assert!(round < 200_000, "never lapped — reap starved?");
        }
        assert_eq!(v.get(&key(9000)).unwrap().as_deref(), Some(&big[..]), "read after {round} churn rounds and 3+ laps");
        for k in 0..8u64 {
            assert_eq!(v.get(&key(k)).unwrap(), Some(val((round - 1) * 8 + k)));
        }
    }
    // Cold resume: extent leaves + migrated runs all reconstruct from the head alone.
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 99_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(v.get(&key(9000)).unwrap().as_deref(), Some(&big[..]), "read after cold resume");
}

#[test]
fn legacy_direct_value_migrates_thru_reap() {
    // A value written in the pre-extent per-lba format must stay readable, survive the reap (which rewrites it into extent form), and survive a cold resume after that.
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "legacy");
    let old: Vec<u8> = (0..60_000u32).map(|i| i.wrapping_mul(97) as u8).collect();
    {
        let mut v = open_vault(&pa, &pb, RING + 256);
        v.put_legacy_direct_for_tests(&key(7000), &old, 1_000).unwrap();
        assert_eq!(v.get(&key(7000)).unwrap().as_deref(), Some(&old[..]), "legacy decode");

        // Churn until the reap has passed the legacy blocks at least once.
        let mut round = 0u64;
        while v.tract_blocks_reaped() < 32 {
            for k in 0..4u64 {
                v.put(&key(k), &val(round * 4 + k), 10_000 + round as i64).unwrap();
            }
            round += 1;
            assert!(round < 100_000, "reap never advanced");
        }
        assert_eq!(v.get(&key(7000)).unwrap().as_deref(), Some(&old[..]), "readable after migration");
    }
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 99_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(v.get(&key(7000)).unwrap().as_deref(), Some(&old[..]), "readable after cold resume");
}

// ============================================================================ kill -9, final form =====================================================

/// Child: open (resume or genesis) and put sequential keys forever, one commit each.
#[test]
fn vault_kill_child_worker() {
    let Ok(base) = std::env::var("CUSTODES_VAULT_KILL") else {
        return;
    };
    let a = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
    let b = FileDev::open(std::path::Path::new(&format!("{base}-b.vsf"))).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 5_000, DeletePolicy::UnlinkOnly).unwrap();
    // Resume the sequence where the committed puts end: the first key absent. Not the generation — reaps and fence heartbeats commit generations of their own, so it runs ahead of the puts.
    let mut i = 0u64;
    while v.get(&key(i)).unwrap().is_some() {
        i += 1;
    }
    loop {
        let _ = v.put(&key(i), &val(i), 5_000 + i as i64);
        i += 1;
    }
}

#[test]
fn vault_survives_kill_nine_with_exact_committed_prefix() {
    use std::time::Duration;
    use vsf::types::eagle_time::eagle_time_oscillations;
    let exe = std::env::current_exe().unwrap();
    let dir = TempDir::new().unwrap();
    let base = dir.path().join("kill").to_str().unwrap().to_string();
    FileDev::create(std::path::Path::new(&format!("{base}-a.vsf")), RING + 4096).unwrap();
    FileDev::create(std::path::Path::new(&format!("{base}-b.vsf")), RING + 4096).unwrap();
    // Genesis once, cleanly, so the child only ever resumes.
    {
        let a = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
        let b = FileDev::open(std::path::Path::new(&format!("{base}-b.vsf"))).unwrap();
        Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 4_000, DeletePolicy::UnlinkOnly).unwrap();
    }

    let mut last_gen = 0u64;
    for round in 0..3 {
        let mut child = std::process::Command::new(&exe)
            .args(["vault_kill_child_worker", "--exact", "--nocapture", "--test-threads=1"])
            .env("CUSTODES_VAULT_KILL", &base)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Pseudo-random kill delay 32..160ms from the eagle clock's low oscillation bits — no rand dep, no UNIX epoch.
        let jitter = eagle_time_oscillations() as u64 % (1 << 7);
        std::thread::sleep(Duration::from_millis((1 << 5) + jitter));
        child.kill().unwrap();
        child.wait().unwrap();

        // Reopen the whole stack cold. The committed generation G defines EXACTLY which puts are visible: keys 0..G present with correct values, key G absent (the in-flight put died provisional).
        let a = FileDev::open(std::path::Path::new(&format!("{base}-a.vsf"))).unwrap();
        let b = FileDev::open(std::path::Path::new(&format!("{base}-b.vsf"))).unwrap();
        let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 6_000, DeletePolicy::UnlinkOnly).unwrap();
        let g = v.generation().expect("a committed head must survive");
        assert!(g >= last_gen, "round {round}: generations must be monotone");
        last_gen = g;

        // The committed puts are EXACTLY a prefix: keys 0..k intact, every key after absent (the in-flight put died provisional, never partially visible). The generation only bounds k — reaps and fence heartbeats commit generations of their own.
        let mut k = 0u64;
        while let Some(got) = v.get(&key(k)).unwrap() {
            assert_eq!(got, val(k), "round {round}: committed put {k} must be intact");
            k += 1;
        }
        assert!(k <= g, "round {round}: {k} puts visible under generation {g}");
        for i in k..k + 64 {
            assert_eq!(v.get(&key(i)).unwrap(), None, "round {round}: put {i}, past the committed prefix of {k}, must be absent");
        }
    }
    assert!(last_gen > 0, "at least one put committed across the rounds");
}

#[test]
fn live_keys_enumerates_every_committed_entry() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "keys");
    let mut v = open_vault(&pa, &pb, RING + 512);
    // Small (Lone), medium (Direct), and big-enough-to-extent values so every leaf variant is walked.
    for i in 0..40u64 {
        v.put(&key(i), &val(i), 1_100 + i as i64).unwrap();
    }
    v.put(&key(100), &vec![0xEE; 200_000], 1_200).unwrap();
    assert!(v.delete(&key(7), 1_300).unwrap());
    let mut keys = v.live_keys().unwrap();
    keys.sort();
    let mut expect: Vec<[u8; 32]> = (0..40u64).filter(|i| *i != 7).map(key).collect();
    expect.push(key(100));
    expect.sort();
    assert_eq!(keys, expect, "live_keys is the complete committed entry set — the migration walk's contract");
    // Migration-by-enumeration round trip: raw-copy every enumerated (key, value) into a fresh vault.
    let (pc, pd) = paths(&dir, "keys-dest");
    let mut dest = open_vault(&pc, &pd, RING + 512);
    for k in &keys {
        let value = v.get(k).unwrap().expect("live key reads back");
        dest.put(k, &value, 2_000).unwrap();
    }
    for i in (0..40u64).filter(|i| *i != 7) {
        assert_eq!(dest.get(&key(i)).unwrap(), Some(val(i)));
    }
    assert_eq!(dest.get(&key(100)).unwrap(), Some(vec![0xEE; 200_000]));
    assert_eq!(dest.get(&key(7)).unwrap(), None);
}

#[test]
fn put_batch_is_one_generation_and_survives_resume() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "batch");
    {
        let mut v = open_vault(&pa, &pb, RING + 256);
        let items: Vec<([u8; 32], Vec<u8>)> = (0..20).map(|i| (key(i), val(i))).collect();
        let refs: Vec<(&[u8; 32], &[u8])> = items.iter().map(|(k, d)| (k, d.as_slice())).collect();
        v.put_batch(&refs, 1_001).unwrap();
        // THE point of the batch: one spine commit for the whole burst, not one per entry.
        assert_eq!(v.generation(), Some(1), "20 puts, ONE generation");
        for (k, d) in &items {
            assert_eq!(v.get(k).unwrap().as_deref(), Some(d.as_slice()));
        }
        // A later single put still advances normally alongside batch entries.
        v.put(&key(100), b"solo", 1_002).unwrap();
        assert_eq!(v.generation(), Some(2));
        // Overwrites inside a batch behave like puts (last value wins on read-back).
        let newv = b"rewritten".to_vec();
        let refs2: Vec<(&[u8; 32], &[u8])> = vec![(&items[0].0, newv.as_slice())];
        v.put_batch(&refs2, 1_003).unwrap();
        assert_eq!(v.get(&items[0].0).unwrap(), Some(newv.clone()));
        // Empty batch is a free no-op — no generation burned.
        let g = v.generation();
        v.put_batch(&[], 1_004).unwrap();
        assert_eq!(v.generation(), g);
    }
    // Cold resume sees every batch entry — the single commit really carried them all.
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    for i in 1..20 {
        assert_eq!(v.get(&key(i)).unwrap().as_deref(), Some(val(i).as_slice()));
    }
    assert_eq!(v.get(&key(100)).unwrap(), Some(b"solo".to_vec()));
}

#[test]
fn apply_batch_mixes_puts_and_deletes_in_one_generation() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "apply");
    {
        let mut v = open_vault(&pa, &pb, RING + 256);
        // Seed rows the batch will delete/overwrite.
        v.put(&key(0), &val(0), 1_000).unwrap();
        v.put(&key(1), &val(1), 1_001).unwrap();
        let g0 = v.generation().unwrap();
        // One mixed batch: overwrite k0, delete k1, insert k2 — ONE generation for the lot.
        let newv = b"overwritten".to_vec();
        let ins = val(2);
        let keys: Vec<[u8; 32]> = (0..3).map(key).collect();
        let ops: Vec<(&[u8; 32], Option<&[u8]>)> = vec![
            (&keys[0], Some(newv.as_slice())),
            (&keys[1], None),
            (&keys[2], Some(ins.as_slice())),
        ];
        v.apply_batch(&ops, 1_002).unwrap();
        assert_eq!(v.generation().unwrap(), g0 + 1, "mixed batch = ONE spine commit");
        assert_eq!(v.get(&keys[0]).unwrap(), Some(newv.clone()));
        assert_eq!(v.get(&keys[1]).unwrap(), None, "batched delete landed");
        assert_eq!(v.get(&keys[2]).unwrap(), Some(ins.clone()));
        // All-skipped batch (identical put + delete of an absent key) burns NO generation.
        let g1 = v.generation();
        let ops: Vec<(&[u8; 32], Option<&[u8]>)> =
            vec![(&keys[0], Some(newv.as_slice())), (&keys[1], None)];
        v.apply_batch(&ops, 1_003).unwrap();
        assert_eq!(v.generation(), g1, "no-op batch commits nothing");
    }
    // Cold resume: the single commit carried put, overwrite, and delete alike.
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(v.get(&key(0)).unwrap(), Some(b"overwritten".to_vec()));
    assert_eq!(v.get(&key(1)).unwrap(), None);
    assert_eq!(v.get(&key(2)).unwrap(), Some(val(2)));
}

#[test]
fn churn_grows_never_wedges_and_loses_nothing() {
    // THE NEW LAW (2026-08-25, born of the field wedges at plows 422745 / 307312 / 1110637): batched churn on a tiny tract must never reach a terminal refusal — the ladder reaps what is dead, grows thru the airlock (the wedge parks the reap head ON the live index cluster with clean≈3, so survivors have nowhere to stage), and every rescue preserves every survivor. The 2026-08-24 grind lost 214 live blocks to repoint descents hunting thru a half-mutated arena; the ladder now rolls the in-flight put back to the committed root before reaping, and a repoint that swaps nothing is an ERROR, never a silent orphaning. Old-era wedged vaults heal thru the same rescue at open — the Linux box is the field test.
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "law");
    let big = |r: u64, k: u64| format!("law-{r}-{k}-{}", "y".repeat(9000)).into_bytes();
    {
        let mut v = open_vault(&pa, &pb, RING + 64);
        for round in 0..120u64 {
            let vals: Vec<Vec<u8>> = (0..4).map(|k| big(round, k)).collect();
            let keys: Vec<[u8; 32]> = (0..4u64).map(key).collect();
            let items: Vec<(&[u8; 32], &[u8])> =
                keys.iter().zip(vals.iter().map(|v| v.as_slice())).collect();
            v.put_batch(&items, 1_000 + round as i64).unwrap();
        }
        // Growth is allowed, ballooning is not: four ~3-block values live at once.
        assert!(v.tract_blocks() <= 64 * 16, "tract ballooned to {}", v.tract_blocks());
        for k in 0..4u64 {
            assert_eq!(v.get(&key(k)).unwrap(), Some(big(119, k)), "latest value lost in churn");
        }
    }
    // Strict reopen: walk_live dies loudly on any dangling; every key resolves; fresh puts flow.
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 50_000, DeletePolicy::UnlinkOnly).unwrap();
    for k in 0..4u64 {
        assert_eq!(v.get(&key(k)).unwrap(), Some(big(119, k)), "value lost across reopen");
    }
    for j in 500..510u64 {
        v.put(&key(j), &val(j), 60_000 + j as i64).unwrap();
    }
}

#[test]
fn identical_overwrites_append_nothing() {
    // Same-value churn was pure plow pressure toward the fence cliff (fstate ping-pong, phonebook re-adoption — field 2026-08-24/25): a log-structured store pays a fresh append + ~4 drive flushes for a byte-identical overwrite unless it looks first. Committed-match skips must not move the plow.
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "idem");
    let mut v = open_vault(&pa, &pb, RING + 64);
    v.put(&key(1), &val(1), 1_000).unwrap();
    let plow_after_first = v.tract_blocks_plowed();
    for i in 0..50u64 {
        v.put(&key(1), &val(1), 2_000 + i as i64).unwrap();
    }
    assert_eq!(v.tract_blocks_plowed(), plow_after_first, "identical overwrites moved the plow");
    v.put(&key(1), &val(2), 9_000).unwrap();
    assert!(v.tract_blocks_plowed() > plow_after_first, "a REAL overwrite must append");
    assert_eq!(v.get(&key(1)).unwrap(), Some(val(2)));
}

/// The field bug of 2026-09-08 (photon, a fresh phone vault filling from history recovery): a key written TWICE inside one group commit left the first leaf live in the map with no index route, and the plow's repoint guard refused to move it — forever, at that block. The live map must agree with the index after every commit, and the plow must run to completion over such a vault.
#[test]
fn same_key_twice_in_one_batch_leaves_no_unrouted_live_block() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "twice");
    let mut v = open_vault(&pa, &pb, RING + 512);
    // A burst shaped like a history restore: many keys, each rewritten within the SAME batch (the row table re-persisted as pages land).
    for round in 0..6u64 {
        let keys: Vec<[u8; 32]> = (0..8).map(|i| key(1_000 + round * 8 + i)).collect();
        let first: Vec<Vec<u8>> = keys.iter().enumerate().map(|(i, _)| val(round * 8 + i as u64)).collect();
        let second: Vec<Vec<u8>> = keys.iter().enumerate().map(|(i, _)| val(round * 8 + i as u64 + 100)).collect();
        let mut items: Vec<(&[u8; 32], &[u8])> = Vec::new();
        for (k, a) in keys.iter().zip(&first) {
            items.push((k, a.as_slice()));
        }
        for (k, b) in keys.iter().zip(&second) {
            items.push((k, b.as_slice()));
        }
        v.put_batch(&items, 2_000 + round as i64).unwrap();
        let (unrouted, missing) = v.live_map_divergence().unwrap();
        assert!(unrouted.is_empty(), "round {round}: live map holds blocks the index cannot reach: {unrouted:?}");
        assert!(missing.is_empty(), "round {round}: index reaches blocks the live map lacks: {missing:?}");
        for (k, b) in keys.iter().zip(&second) {
            assert_eq!(v.get(k).unwrap().as_deref(), Some(b.as_slice()), "the second write wins");
        }
    }
    // The plow is a perpetual ring compactor (survivors re-append ahead of the cursor), so drive it across the region occupied NOW and require every window to pass the repoint guard and keep the map honest. On the old order this is where the field failed: "relocation repointed nothing … refusing to orphan a live block".
    let target = v.tract_blocks_reaped() + 4 * 8 * 6;
    let mut windows = 0i64;
    while v.tract_blocks_reaped() < target && windows < 512 {
        v.reap_one_window(9_000 + windows).unwrap();
        windows += 1;
        let (unrouted, missing) = v.live_map_divergence().unwrap();
        assert!(unrouted.is_empty() && missing.is_empty(), "window {windows}: unrouted {unrouted:?} missing {missing:?}");
    }
    assert!(windows > 0, "the plow must have run at least once");
    // And a reopen — which rebuilds the map from the index — agrees with the map we carried.
    let carried = v.live_blocks();
    drop(v);
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let reopened = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 20_000, DeletePolicy::UnlinkOnly).unwrap();
    assert_eq!(reopened.live_blocks(), carried, "the carried live map must match what a fresh walk finds");
}

/// The same ordering hazard through apply_batch: a put and a delete of one key in ONE batch. Under UnlinkOnly the deleted leaf's bytes stay intact, so a stale live entry would read as a movable live block.
#[test]
fn put_then_delete_in_one_batch_leaves_no_unrouted_live_block() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "putdel");
    let mut v = open_vault(&pa, &pb, RING + 256);
    let k1 = key(77);
    let k2 = key(78);
    let v1 = val(77);
    let v2 = val(78);
    let items: Vec<(&[u8; 32], Option<&[u8]>)> = vec![(&k1, Some(v1.as_slice())), (&k2, Some(v2.as_slice())), (&k1, None)];
    v.apply_batch(&items, 3_000).unwrap();
    assert_eq!(v.get(&k1).unwrap(), None);
    assert_eq!(v.get(&k2).unwrap(), Some(v2.clone()));
    let (unrouted, missing) = v.live_map_divergence().unwrap();
    assert!(unrouted.is_empty(), "live map holds blocks the index cannot reach: {unrouted:?}");
    assert!(missing.is_empty(), "index reaches blocks the live map lacks: {missing:?}");
    let target = v.tract_blocks_reaped() + 16;
    let mut n = 0i64;
    while v.tract_blocks_reaped() < target && n < 64 {
        v.reap_one_window(9_000 + n).unwrap();
        n += 1;
        let (unrouted, missing) = v.live_map_divergence().unwrap();
        assert!(unrouted.is_empty() && missing.is_empty(), "window {n}: unrouted {unrouted:?} missing {missing:?}");
    }
}


/// A block device that counts reads, wrapped around a FileDev — the tree-only open's KAT needs to know what was NOT read.
struct Counted {
    inner: FileDev,
    reads: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl BlockDev for Counted {
    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }
    fn read(&mut self, lba: u64, buf: &mut manifestus::Block) -> manifestus::Result<()> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.read(lba, buf)
    }
    fn write(&mut self, lba: u64, buf: &manifestus::Block) -> manifestus::Result<()> {
        self.inner.write(lba, buf)
    }
    fn discard(&mut self, lba: u64, count: u64) -> manifestus::Result<()> {
        self.inner.discard(lba, count)
    }
    fn flush(&mut self) -> manifestus::Result<()> {
        self.inner.flush()
    }
    fn grow(&mut self, new_blocks: u64) -> manifestus::Result<()> {
        self.inner.grow(new_blocks)
    }
}

/// TREE-ONLY OPEN (2026-09-12): an ordinary open reads the index, never the data. A vault holding a few large values reopens with a read count that is a small constant plus the index, not the furrow count; the reopened vault still serves every value, still counts every data block live, and a value's delete still frees its furrows.
#[test]
fn open_reads_the_tree_not_the_data() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "treed");
    let big: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let live_after_puts = {
        let mut v = open_vault(&pa, &pb, RING + 4096);
        for i in 0..4u64 {
            v.put(&key(i), &big, 1_001 + i as i64).unwrap();
        }
        v.live_blocks()
    };
    assert!(live_after_puts > 900, "four ~1 MB values should occupy hundreds of blocks, got {live_after_puts}");
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let a = Counted { inner: FileDev::open(&pa).unwrap(), reads: reads.clone() };
    let b = Counted { inner: FileDev::open(&pb).unwrap(), reads: reads.clone() };
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    let open_reads = reads.load(std::sync::atomic::Ordering::Relaxed);
    println!("tree-only open: {open_reads} reads for {live_after_puts} live blocks");
    assert!(open_reads < 200, "a tree-only open must not read the data blocks: {open_reads} reads for {live_after_puts} live blocks");
    assert_eq!(v.live_blocks(), live_after_puts, "every furrow is still counted live from the tree alone");
    for i in 0..4u64 {
        assert_eq!(v.get(&key(i)).unwrap().as_deref(), Some(big.as_slice()), "value {i} reads back whole");
    }
    assert!(v.delete(&key(0), 3_000).unwrap());
    assert!(v.live_blocks() < live_after_puts - 200, "the deleted value's furrows left the live set: {} of {live_after_puts}", v.live_blocks());
    assert_eq!(v.get(&key(1)).unwrap().as_deref(), Some(big.as_slice()));
}

/// Counts the lap guard's confessions — the test-side twin of kete's LogSink line "LIVE-LAP AVERTED".
struct LapCount(std::sync::Arc<std::sync::atomic::AtomicU64>);

impl manifestus::EventSink for LapCount {
    fn emit(&mut self, event: manifestus::StorageEvent) {
        if let manifestus::StorageEvent::LiveLapAverted { .. } = event {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// kete's apply_growing, the caller law under test: one ordered batch, doubling thru TractFull.
fn apply_growing(v: &mut Vault<FileDev, FileDev>, items: &[([u8; 32], Option<Vec<u8>>)], now: i64) {
    let refs: Vec<(&[u8; 32], Option<&[u8]>)> = items.iter().map(|(k, x)| (k, x.as_deref())).collect();
    for _ in 0..40 {
        match v.apply_batch(&refs, now) {
            Err(manifestus::Error::TractFull) => {
                let t = v.tract_blocks() * 2;
                v.grow(t, now).unwrap();
            }
            r => return r.unwrap(),
        }
    }
    panic!("growth never stuck");
}

/// FIELD 2026-10-21 (Emma's new phone, attachment intake): "LIVE-LAP AVERTED at lba 19" inside a 3.3 s single-chunk commit.
/// Kete-shaped intake — 256 KiB chunks among overwritten table values, small rows and deletes, batches of 1 to 50 — on a 16 MB tract that starts too small, so every ladder runs: reap, rescue, airlock, grow.
/// Two engine defects reproduced here (deterministic, pre-fix: an acknowledged entry read back absent at step 19, the lap guard fired at step 21):
/// 1. The reap advanced its cursor before the retiring commit landed, so that commit's own flush saw the window's originals as clean; with the fence waived (rescue) only the lap guard stood between it and blocks the committed head still referenced.
/// 2. The put ladder rolled the arena back to the committed head (rescue) or grew (a barrier) while earlier entries of the same batch existed only in that arena — dropped, and the batch still reported success.
#[test]
fn kete_shaped_intake_never_laps_and_loses_nothing() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "intake");
    let laps = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let a = FileDev::create(&pa, RING + 4096).unwrap();
    let b = FileDev::create(&pb, RING + 4096).unwrap();
    let mut v = Vault::open(Mirror::new(a, b).with_events(Box::new(LapCount(laps.clone()))), HOST_RING_LOG2, 1, DeletePolicy::UnlinkOnly).unwrap();
    let mut x = 0x9E37_79B9_7F4A_7C15u64 | 1;
    let mut rnd = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    let bytes = |tag: u64, len: usize| -> Vec<u8> {
        let mut s = tag | 1;
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            out.extend_from_slice(&s.to_le_bytes());
        }
        out.truncate(len);
        out
    };
    let ns = |ns: u64, i: u64| -> [u8; 32] { *blake3::hash(&[ns.to_le_bytes(), i.to_le_bytes()].concat()).as_bytes() };
    let mut model: std::collections::HashMap<[u8; 32], Vec<u8>> = std::collections::HashMap::new();
    let mut chunks = 0u64;
    for step in 0..30u64 {
        let shape = rnd(10);
        let count = if shape < 4 { 1 } else { 1 + rnd(50) };
        let mut batch: Vec<([u8; 32], Option<Vec<u8>>)> = Vec::new();
        for _ in 0..count {
            let r = rnd(100);
            if r < 30 && shape < 6 {
                chunks += 1;
                batch.push((ns(1, chunks), Some(bytes(chunks * 7919 + 1, 262_184))));
            } else if r < 55 {
                let k = ns(2, rnd(12));
                let len = 3_000 + rnd(40_000) as usize;
                batch.push((k, Some(bytes(rnd(u64::MAX), len))));
            } else if r < 90 {
                let k = ns(3, rnd(200));
                let len = 40 + rnd(1_500) as usize;
                batch.push((k, Some(bytes(rnd(u64::MAX), len))));
            } else if r < 95 && chunks > 0 {
                batch.push((ns(1, 1 + rnd(chunks)), None));
            } else {
                let k = if rnd(2) == 0 { ns(2, rnd(12)) } else { ns(3, rnd(200)) };
                batch.push((k, None));
            }
        }
        apply_growing(&mut v, &batch, 10 + step as i64);
        for (k, x) in &batch {
            match x {
                Some(x) => {
                    model.insert(*k, x.clone());
                }
                None => {
                    model.remove(k);
                }
            }
        }
        assert_eq!(laps.load(std::sync::atomic::Ordering::SeqCst), 0, "step {step}: an append targeted a block the committed index references");
        for (k, x) in &model {
            assert_eq!(v.get(k).unwrap().as_deref(), Some(x.as_slice()), "step {step}: an acknowledged value must read back");
        }
    }
    let (unrouted, missing) = v.live_map_divergence().unwrap();
    assert!(unrouted.is_empty() && missing.is_empty(), "unrouted {unrouted:?} missing {missing:?}");
}

/// An overwrite and a reap in ONE uncommitted epoch: the old value's furrows are still live in the committed set when the put ladder's reap window reaches them, and the reap used to look up their key, find the NEW extent, and splice the old furrows into it at their indexes — the overwrite silently undone (pre-fix: the key read back the OLD bytes).
#[test]
fn overwrite_then_reap_in_one_batch_keeps_the_new_value() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "splice");
    let mut v = open_vault(&pa, &pb, RING + 128);
    let k = key(1);
    let old = vec![0xAAu8; 20_000];
    v.put(&k, &old, 2).unwrap();
    for i in 0..25u64 {
        v.put(&key(100 + i), &vec![i as u8; 5_000], 3 + i as i64).unwrap();
    }
    let new = vec![0xBBu8; 20_000];
    let y = vec![0xCCu8; 80_000];
    let k2 = key(2);
    v.apply_batch(&[(&k, Some(&new[..])), (&k2, Some(&y[..]))], 500).unwrap();
    assert_eq!(v.get(&k).unwrap().as_deref(), Some(&new[..]), "the overwrite must stand");
    assert_eq!(v.get(&k2).unwrap().as_deref(), Some(&y[..]));
    let (unrouted, missing) = v.live_map_divergence().unwrap();
    assert!(unrouted.is_empty() && missing.is_empty(), "unrouted {unrouted:?} missing {missing:?}");
}

/// RECLAIM AHEAD: the reap an embedder runs at its idle edge.
/// Churn leaves the tract short of clean space with plenty of dead; stepping reclaim_ahead until it is comfortable restores an eighth of clean space, and the next put that fits lands in exactly one generation — no ladder inside the caller's commit.
#[test]
fn reclaim_ahead_restores_headroom_before_the_next_commit() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "ahead");
    let mut v = open_vault(&pa, &pb, RING + 1024);
    let mut now = 1_000i64;
    // Two thirds live (inline maybe_reap keeps dead under a quarter, so only a live-dense tract can run short), then churn a few of those keys: every overwrite leaves its old extent dead.
    let mut n = 0u64;
    while (v.live_blocks() as u64) * 3 < v.tract_blocks() * 2 {
        v.put(&key(n), &vec![n as u8; 30_000], now + n as i64).unwrap();
        n += 1;
    }
    now += n as i64;
    let clean = |v: &Vault<FileDev, FileDev>| {
        let st = v.engine_stats();
        st.tract_blocks - (st.plow - st.reap)
    };
    let mut churn = 0;
    while clean(&v) >= v.tract_blocks() / 8 {
        now += 1;
        churn += 1;
        assert!(churn < 4_096, "churn must run the tract short");
        v.put(&key(churn % 4), &vec![churn as u8; 30_000], now).unwrap();
    }
    let mut steps = 0;
    loop {
        now += 1;
        match v.reclaim_ahead(now).unwrap() {
            manifestus::Reclaim::Reaped => steps += 1,
            manifestus::Reclaim::Comfortable => break,
            other => panic!("a dead-heavy tract must reap its way to comfort, got {other:?} after {steps} steps"),
        }
        assert!(steps < 512, "reclaim must converge");
    }
    assert!(steps > 0, "a short tract must have reaped");
    assert!(clean(&v) >= v.tract_blocks() / 8, "an eighth of the tract is clean again");
    let g = v.generation().unwrap();
    v.put(&key(10_000), &vec![7u8; 30_000], now + 1).unwrap();
    assert_eq!(v.generation().unwrap(), g + 1, "a put that fits commits once — no reap, rescue or grow inside it");
    for i in 4..n {
        assert_eq!(v.get(&key(i)).unwrap(), Some(vec![i as u8; 30_000]), "untouched value {i} survives the reclaim");
    }
}

/// A lazy open reads at once and settles to exactly what an eager open knows: the same live set and reap; a write before it settles settles first; a reopen sees every value.
#[test]
fn lazy_open_reads_at_once_and_settles_to_the_eager_state() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "lazy");
    {
        let mut v = open_vault(&pa, &pb, RING + 8192);
        // Enough entries for the walk to take several steps (WALK_STEP pointers a step), small and large values both.
        let items: Vec<([u8; 32], Vec<u8>)> = (0..3000u64).map(|i| (key(i), if i % 50 == 0 { vec![i as u8; 20_000] } else { val(i) })).collect();
        for chunk in items.chunks(250) {
            let refs: Vec<(&[u8; 32], &[u8])> = chunk.iter().map(|(k, v)| (k, v.as_slice())).collect();
            v.put_batch(&refs, 2_000).unwrap();
        }
        assert!(v.delete(&key(7), 2_100).unwrap());
    }
    let eager_stats = {
        let a = FileDev::open(&pa).unwrap();
        let b = FileDev::open(&pb).unwrap();
        let v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
        let s = v.engine_stats();
        (s.live_entries, s.reap, s.plow)
    };
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open_lazy(Mirror::new(a, b), HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly).unwrap();
    assert!(!v.settled(), "a lazy open returns before its walk");
    assert_eq!(v.get(&key(5)).unwrap(), Some(val(5)), "reads are served before the walk");
    assert_eq!(v.get(&key(7)).unwrap(), None);
    let mut steps = 0;
    while !v.settle_step().unwrap() {
        steps += 1;
        assert_eq!(v.get(&key(2999)).unwrap(), Some(val(2999)), "and between its steps");
    }
    assert!(steps > 1, "the walk took several steps");
    assert!(v.settled());
    let s = v.engine_stats();
    assert_eq!((s.live_entries, s.reap, s.plow), eager_stats, "settled, the lazy open knows what the eager one does");
    let (missing, extra) = v.live_map_divergence().unwrap();
    assert!(missing.is_empty() && extra.is_empty(), "the live set agrees with the index");
    drop(v);

    // A removal before the walk is done finishes it first, then lands. A put goes before the walk (tests/early.rs) and the walk still ends where the eager open does.
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open_lazy(Mirror::new(a, b), HOST_RING_LOG2, 4_000, DeletePolicy::UnlinkOnly).unwrap();
    v.put(&key(5000), &val(5000), 4_000).unwrap();
    assert!(v.delete(&key(8), 4_001).unwrap());
    assert!(v.settled());
    v.put(&key(8), &val(8), 4_002).unwrap();
    drop(v);
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 5_000, DeletePolicy::UnlinkOnly).unwrap();
    for i in (0..3000u64).filter(|&i| i != 7) {
        let want = if i % 50 == 0 { vec![i as u8; 20_000] } else { val(i) };
        assert_eq!(v.get(&key(i)).unwrap(), Some(want), "value {i}");
    }
    assert_eq!(v.get(&key(5000)).unwrap(), Some(val(5000)));
}

/// A device the shape of ferros's vault window: a fixed space larger than the vault's extent, stale bytes past it, `grow` refused, and `grow_from` zeroing exactly the blocks it is told are new.
#[derive(Clone)]
struct WindowDev {
    blocks: std::sync::Arc<std::sync::Mutex<Vec<manifestus::Block>>>,
}

impl BlockDev for WindowDev {
    fn block_count(&self) -> u64 {
        self.blocks.lock().unwrap().len() as u64
    }
    fn read(&mut self, lba: u64, buf: &mut manifestus::Block) -> manifestus::Result<()> {
        *buf = self.blocks.lock().unwrap()[lba as usize];
        Ok(())
    }
    fn write(&mut self, lba: u64, buf: &manifestus::Block) -> manifestus::Result<()> {
        self.blocks.lock().unwrap()[lba as usize] = *buf;
        Ok(())
    }
    fn flush(&mut self) -> manifestus::Result<()> {
        Ok(())
    }
    fn grow(&mut self, _new_blocks: u64) -> manifestus::Result<()> {
        Err(manifestus::Error::Corrupt("a window grows only from a known extent".into()))
    }
    fn grow_from(&mut self, old_blocks: u64, new_blocks: u64) -> manifestus::Result<()> {
        assert!(old_blocks <= new_blocks, "grow_from {old_blocks}..{new_blocks} shrinks");
        if new_blocks > self.block_count() {
            return Err(manifestus::Error::Corrupt("the window is full".into()));
        }
        for b in &mut self.blocks.lock().unwrap()[old_blocks as usize..new_blocks as usize] {
            *b = ZERO_BLOCK;
        }
        Ok(())
    }
}

/// 2026-11-08, ferros's Pro: a vault in a window larger than its extent filled up, grew while opening, and its device, guessing where the old extent ended, zeroed the whole vault. Every grow now tells the device the old extent (`grow_from`): a full vault reopened in a larger window grows (at open and in use, several times over), its device zeroing only the new blocks, and every value written before and after survives a reopen.
#[test]
fn window_device_grows_from_the_old_extent() {
    let small = RING + 24;
    let window = small * 16;
    let new_dev = || WindowDev { blocks: std::sync::Arc::new(std::sync::Mutex::new(vec![ZERO_BLOCK; small as usize])) };
    let (a, b) = (new_dev(), new_dev());
    let mut written: Vec<u64> = Vec::new();
    let mut t0 = 0;
    {
        let mut v = Vault::open(Mirror::new(a.clone(), b.clone()), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        let mut i = 0u64;
        loop {
            match v.put(&key(i), &val(i), 1_000 + i as i64) {
                Ok(()) => {
                    written.push(i);
                    i += 1;
                }
                Err(manifestus::Error::TractFull) | Err(manifestus::Error::Fenced(_)) => break,
                // The small window full: what the Pro's first session (bounded at 512 MiB) met.
                Err(manifestus::Error::Corrupt(m)) if m.contains("window is full") => break,
                Err(e) => panic!("unexpected error while filling: {e}"),
            }
            assert!(i < 10_000, "the small vault never filled");
        }
        t0 = v.tract_blocks();
    }
    // The window: the same blocks, then stale bytes up to its end, as a partition holds.
    for d in [&a, &b] {
        d.blocks.lock().unwrap().resize(window as usize, [0xA5; 4096]);
    }
    {
        let mut v = Vault::open(Mirror::new(a.clone(), b.clone()), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
        for &j in &written {
            assert_eq!(v.get(&key(j)).unwrap(), Some(val(j)), "key {j} lost at the reopen in the window");
        }
        let first = written.len() as u64;
        for j in first..first * 6 {
            v.put(&key(j), &val(j), 3_000 + j as i64).unwrap();
            written.push(j);
        }
        assert!(v.tract_blocks() > t0, "the vault never grew into the window");
    }
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 9_000, DeletePolicy::UnlinkOnly).unwrap();
    for &j in &written {
        assert_eq!(v.get(&key(j)).unwrap(), Some(val(j)), "key {j} lost across the grows");
    }
}

/// `locate` + `read_tract_run` + `check_furrows` (the furrows checked apart from the walk, on any thread) give what `get` gives; a lone value comes back whole, an absent key absent; furrows checked under another key or out of place, or tampered on the disk, are refused, as `get` refuses them.
#[test]
fn locate_then_check_matches_get() {
    use manifestus::{check_furrows, furrows_whole, Block, Located};
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "locate");
    let mut v = open_vault(&pa, &pb, RING + 4096);
    let big: Vec<u8> = (0..70_000u32).map(|i| (i * 7 + 3) as u8).collect();
    v.put(&key(1), &big, 1_000).unwrap();
    v.put(&key(2), &val(2), 1_001).unwrap();
    let checked = |v: &mut Vault<FileDev, FileDev>, k: &[u8; 32], with: &[u8; 32], first: usize| -> manifestus::Result<Vec<u8>> {
        let Located::Furrows { size, furrows } = v.locate(k)? else { panic!("not furrows") };
        let mut blocks: Vec<Block> = vec![ZERO_BLOCK; furrows.len()];
        for (b, &lba) in blocks.iter_mut().zip(furrows.iter()) {
            v.read_tract_run(lba, core::slice::from_mut(b))?;
        }
        let mut out = Vec::new();
        check_furrows(&blocks, with, first, &mut out)?;
        furrows_whole(size, &out)?;
        Ok(out)
    };
    assert_eq!(checked(&mut v, &key(1), &key(1), 0).unwrap(), big);
    assert_eq!(v.get(&key(1)).unwrap(), Some(big.clone()));
    assert_eq!(v.locate(&key(2)).unwrap(), Located::Lone(val(2)));
    assert_eq!(v.locate(&key(3)).unwrap(), Located::Absent);
    assert!(checked(&mut v, &key(1), &key(2), 0).is_err(), "another key's furrows");
    assert!(checked(&mut v, &key(1), &key(1), 1).is_err(), "furrows out of place");
    // One furrow's byte flipped on both mirrors: the check and `get` both refuse it.
    let Located::Furrows { furrows, .. } = v.locate(&key(1)).unwrap() else { panic!("not furrows") };
    let base = v.tract_base();
    drop(v);
    for p in [&pa, &pb] {
        let mut d = FileDev::open(p).unwrap();
        let mut b = ZERO_BLOCK;
        d.read(base + furrows[1], &mut b).unwrap();
        b[2048] ^= 1;
        d.write(base + furrows[1], &b).unwrap();
        d.flush().unwrap();
    }
    let a = FileDev::open(&pa).unwrap();
    let b = FileDev::open(&pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    assert!(checked(&mut v, &key(1), &key(1), 0).is_err());
    assert!(v.get(&key(1)).is_err());
}

/// A FileDev that counts its single reads and its scattered reads (`read_many` calls), for `locate_many_matches_locate`.
struct Batched {
    inner: FileDev,
    singles: std::sync::Arc<std::sync::atomic::AtomicU64>,
    many: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl BlockDev for Batched {
    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }
    fn read(&mut self, lba: u64, buf: &mut manifestus::Block) -> manifestus::Result<()> {
        self.singles.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.read(lba, buf)
    }
    fn read_many(&mut self, lbas: &[u64], out: &mut [manifestus::Block]) -> manifestus::Result<()> {
        self.many.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.read_many(lbas, out)
    }
    fn write(&mut self, lba: u64, buf: &manifestus::Block) -> manifestus::Result<()> {
        self.inner.write(lba, buf)
    }
    fn flush(&mut self) -> manifestus::Result<()> {
        self.inner.flush()
    }
}

/// `locate_many` gives what `locate` gives key by key (lone values, furrowed values, absent keys, a deleted key, a key named twice), and reads the index a level a call: no single-block reads, and as many scattered reads as the tree is deep (ferros's Pro, 2026-11-28: a 49 MB capsule's pieces walked one at a time, about two thousand single-block reads).
#[test]
fn locate_many_matches_locate() {
    use manifestus::Located;
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "many");
    {
        let mut v = open_vault(&pa, &pb, RING + (1 << 14));
        let big: Vec<u8> = (0..9_000u32).map(|i| (i * 13 + 1) as u8).collect();
        let items: Vec<([u8; 32], Vec<u8>)> = (0..(1u64 << 11)).map(|i| (key(i), if i % 5 == 0 { big.clone() } else { val(i) })).collect();
        for chunk in items.chunks(1 << 8) {
            let refs: Vec<(&[u8; 32], &[u8])> = chunk.iter().map(|(k, x)| (k, x.as_slice())).collect();
            v.put_batch(&refs, 1_000).unwrap();
        }
        assert!(v.delete(&key(7), 1_001).unwrap());
    }
    let singles = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let many = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let a = Batched { inner: FileDev::open(&pa).unwrap(), singles: singles.clone(), many: many.clone() };
    let b = Batched { inner: FileDev::open(&pb).unwrap(), singles: singles.clone(), many: many.clone() };
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    // Present keys spread over the tree, the deleted one, two never stored, and one named twice.
    let mut keys: Vec<[u8; 32]> = (0..(1u64 << 4)).map(|i| key(i * 97 + 3)).collect();
    keys.push(key(7));
    keys.push(key(1 << 20));
    keys.push(key(1 << 21));
    keys.push(key(3));
    let (s0, m0) = (singles.load(std::sync::atomic::Ordering::Relaxed), many.load(std::sync::atomic::Ordering::Relaxed));
    let got = v.locate_many(&keys).unwrap();
    let (s1, m1) = (singles.load(std::sync::atomic::Ordering::Relaxed), many.load(std::sync::atomic::Ordering::Relaxed));
    assert_eq!(s1 - s0, 0, "the walk reads no block on its own");
    assert!(m1 - m0 <= 6, "a scattered read a level: {} for a tree of 2^11 keys", m1 - m0);
    for (k, g) in keys.iter().zip(&got) {
        assert_eq!(g, &v.locate(k).unwrap());
    }
    assert_eq!(got[keys.len() - 4], Located::Absent, "the deleted key");
    assert_eq!(got[keys.len() - 3], Located::Absent);
    assert!(matches!(got[0], Located::Furrows { .. } | Located::Lone(_)));
    assert!(got.iter().filter(|g| matches!(g, Located::Furrows { .. })).count() > 0, "some furrowed values among them");
    // Once cached, a second call reads nothing at all.
    let m2 = many.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(v.locate_many(&keys).unwrap(), got);
    assert_eq!(many.load(std::sync::atomic::Ordering::Relaxed), m2, "every block of the walk in the index cache");
    assert!(v.locate_many(&[]).unwrap().is_empty());
}

/// A lazy open's walk that refuses (a torn leaf) refuses every time it is asked again, and every write with it: the vault never settles on a live set that lacks what lay under the refused step's pointers.
/// Until 2026-12-10 the refused step had already taken its pointers off the walk's list, the next call walked on without them, and the vault settled and took writes.
#[test]
fn a_refused_walk_step_stays_refused() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = paths(&dir, "refused");
    {
        let mut v = open_vault(&pa, &pb, RING + 4096);
        let items: Vec<([u8; 32], Vec<u8>)> = (0..600u64).map(|i| (key(i), val(i))).collect();
        for chunk in items.chunks(100) {
            let refs: Vec<(&[u8; 32], &[u8])> = chunk.iter().map(|(k, v)| (k, v.as_slice())).collect();
            v.put_batch(&refs, 2_000).unwrap();
        }
    }
    // One value's leaf torn on both copies: found by the value's bytes, which a lone leaf carries in the clear.
    let needle = val(333);
    for p in [&pa, &pb] {
        let mut d = FileDev::open(p).unwrap();
        let mut buf = ZERO_BLOCK;
        let at = (RING..RING + 4096).find(|&lba| {
            d.read(lba, &mut buf).unwrap();
            buf.windows(needle.len()).any(|w| w == &needle[..])
        });
        let at = at.expect("the leaf is on the device");
        buf[1 << 11..(1 << 11) + 64].fill(0xFF);
        d.write(at, &buf).unwrap();
        d.flush().unwrap();
    }
    let open = |lazy: bool| {
        let (a, b) = (FileDev::open(&pa).unwrap(), FileDev::open(&pb).unwrap());
        if lazy {
            Vault::open_lazy(Mirror::new(a, b), HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly)
        } else {
            Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 3_000, DeletePolicy::UnlinkOnly)
        }
    };
    assert!(open(false).is_err(), "the eager open refuses the torn leaf");
    let mut v = open(true).unwrap();
    assert_eq!(v.get(&key(5)).unwrap(), Some(val(5)));
    for ask in 0..4 {
        let refused = loop {
            match v.settle_step() {
                Ok(false) => {}
                Ok(true) => panic!("the walk settled over a torn leaf, asked {ask} times"),
                Err(e) => break e,
            }
        };
        assert!(matches!(refused, manifestus::Error::Corrupt(_)), "{refused}");
        assert!(!v.settled());
        assert!(v.put(&key(9_000 + ask), b"no", 3_000).is_err(), "a write meets the walk's refusal, asked {ask} times");
        assert!(v.delete(&key(5), 3_000).is_err());
    }
    assert_eq!(v.get(&key(5)).unwrap(), Some(val(5)), "and reads go on");
}
