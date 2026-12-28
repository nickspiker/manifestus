![manifestus](manifestus.webp)

# manifestus

**Struck by the hand.** An unverified byte is not a written byte. Nothing exists until contact with the medium is confirmed.

The vault answers one question per key. Hold it, the object answers. Don't hold it, the object doesn't exist — not "permission denied," which would at least confirm something's there. Silence. The 2²⁵⁶ keyspace makes guessing equivalent to not trying. Internally it's a 32-way hash-mapped trie (HAMT, copy-on-write) built from VSF-sealed blocks on a log-structured ring, with the index living in the tract it indexes. Three operations: `put`, `get`, `delete`.

The ferros storage engine: a crash-proof keyed object store over mirrored 4KB block devices.
Built host-first — applications back it with plain files (Photon rides it today), and the same engine code is designed to sit directly on UFS/SD HAL devices inside the ferros kernel.
There is no other I/O surface: the engine sees `read(lba)`, `write(lba)`, `flush()`, and nothing else.

Three traditions that never shared a layer, fused into one: capability-model access semantics, log-structured flash physics, and archival self-verification.
Security people built capabilities above storage and ignored the medium; filesystem people did wear and GC but trusted their own metadata; archival people hashed everything but assumed clean shutdowns.
This engine has no someone-else's-layer to defer to, so it does all three jobs with the same handful of invariants.

**Two orthogonal properties — don't conflate them.** *Redundancy* and *crash-proofness* are separate here, bought by separate mechanisms, and only one is the unusual one.

- **Redundancy** — surviving a bad block or a dead device — is what the two mirror rings buy, and it rests on the founding trade: *flash is cheap, correctness is not.* Two full rings + write-then-read-back-verify + relocate-don't-repair is ~2× flash, ~2× write bandwidth, ~2× write power, spending the abundant resource to insure the scarce one. On commodity flash that is nearly free. But this part is **old** — RAID-1, ZFS `copies=2` (mirroring), T10-PI (verify-on-write), ZFS/btrfs (content-seal + COW). The only twist is the *altitude*: running it unprivileged, per-app, in userspace on one handheld-class device an FTL already manages, instead of in the kernel or a volume manager.

- **Crash-proofness** — a kill at *any* byte boundary leaves the store committed-or-absent, deterministically, with **no recovery pass** — is a property of the *commit protocol*, not the redundancy. It would hold on a **single** ring with no mirror at all. The spine entry is the atomic transaction point; generations + the rollback fence + heartbeat give "put `0..G` intact, put `G` fully absent, never partial." There is no journal, no fsck, no separate recovery code, because **the recovery path *is* the open path**, run on every boot. The kill harness is the proof, not a slogan: kill -9 at every byte offset across a write, reopen, and it comes up correct **100% of the time, every time** — plus the pinned counter-example that a single corrupt spine slot can't deflect the head-search bisect to a stale generation.

Redundancy protects against the medium; crash-proofness protects against the interruption. RAID gives you the first and says nothing about the second (it will faithfully mirror a torn write). The uncommon thing here is the **second, done with zero recovery code and pinned by an exhaustive kill harness** — a commit-protocol achievement, independent of and additive to the mirror. Neither is a new primitive on its own; the combination, at this altitude, is where the novelty (if any) lives — a claim worth a real prior-art search before it's staked, not asserted.

```
┌─────────────────────────────────────────────────────────────┐
│  Vault         keyed object store: put / get / delete       │
│                commit-per-write, durable on return          │
├─────────────────────────────────────────────────────────────┤
│  HAMT          COW 32-way trie — the index lives in the     │
│                tract it indexes and is plowed like          │
│                everything else                              │
├─────────────────────────────────────────────────────────────┤
│  Tract         two-cursor log ring: blind appends at the    │
│                plow, windowed cleaning at the reap,         │
│                rollback fence                               │
├─────────────────────────────────────────────────────────────┤
│  Ring (spine)  generation-numbered commit objects,          │
│                hash-chained, binary-searched head;          │
│                optionally MIGRATING thru residences taken   │
│                from the tract, behind an append root ring   │
├─────────────────────────────────────────────────────────────┤
│  Mirror        write → verify → THEN the second device      │
│  BlockDev      4KB blocks; FileDev (host) / HAL (kernel)    │
└─────────────────────────────────────────────────────────────┘
```

## Extents in the tract

`src/vault/extents.rs` (2026-12-10, the owner's one-vault decision: a large writer's blocks lie in the vault, no area beside it).
A writer of gigabytes at the medium's rate reserves a run of consecutive blocks of the tract (`Vault::extent_reserve`), writes raw blocks into it as they come (`extent_write`), and seals it with the content's length and BLAKE3 (`extent_seal`, which gives the unwritten tail back); `extent_read`, `extent`, `extents`, `extent_room`, `extent_blocks`, `extent_remove` and `extent_remove_owner` are the rest.

- The reservation is a leaf of its own schema (`manifestus.raw`) under the extent's name, committed before a byte of the run is written: the placeholder. The run comes from the tract's clean space under the rollback fence, as a spine residence does, and the reserve reaps, commits or grows the tract to find it; a tract that cannot says `TractFull`.
- The run is a held run of the tract for as long as the leaf stands: the plow steps over it and the reap passes over it unread. An extent is never moved and its blocks are never classified by what they hold (a writer's bytes may look like anything). The leaf is an ordinary sealed index block and moves with the reap like any leaf.
- Writes go to both copies, each block written and read back, with no commit. This is the mirrored path; the one-copy split write for RAW video is not built here.
- A removed extent (and a seal's tail) is not given back at once. Its leaf becomes a tombstone that keeps the run held until every generation the fence covers has the removal, then one commit deletes the tombstone and the run is ordinary tract space (`extent_tend`, run by every write's commit). The fence's promise holds for extents as for values, across a reopen too: the tombstone is in the index.
- A power cut during a reserve leaves the extent whole or absent; during a write, an open extent with every finished write in it; during a seal, open or sealed. An extent found open at an open is sealed from the first copy to both, since the block in flight at the cut can differ between them. A session on one copy commits a generation around its first extent write, so the replication at the next open takes that copy for the newer and copies every standing extent's blocks from it.
- The values' calls (`get`, `locate`, `put`, `delete`) refuse an extent's name, and `live_keys` does not list it.
- An extent's blocks carry no seal of their own: the integrity of the content is the BLAKE3 the seal records, checked by whoever reads the whole of it.

## Single-copy extents (opt-in)

`manifestus::extent` (2026-11-19, for ferros's RAW video): bulk data written once, at the medium's full rate, into an area the embedder gives it outside the tract, with no mirror and no write-verify (the owner: "single, no dual write").
The vault keeps only the record: one table value under a key of its own (`extent::table_key`), committed and mirrored like any value, naming each extent's stretch of the area, its owner tag, its length and its BLAKE3 once sealed.
The embedder writes the data to its area device itself; a crash mid-write leaves an open extent whose blocks stay taken until its owner seals or drops it.
A vault that never calls it is untouched: no new block format, no change to the tract, the HAMT, the ring or the mirror, and the table is an ordinary value no other key can reach.

## No permissions

There are no permission bits, no ACLs, no owners, and no path hierarchy — because there is nothing for them to protect that the address space doesn't already protect better.

- **The key IS the access.** Objects live at 32-byte addresses in a 2²⁵⁶ space. Hold the key and the object answers; don't, and it *does not exist* — not "permission denied," which confirms existence and invites escalation, but silence indistinguishable from absence.
- **Keys are derived, never stored.** Capability systems historically hit the rootcap problem — the capability strings themselves need a safe place to live. Here they don't live anywhere: keys fall out of `derive_key` over identity material the caller already holds. Nothing to steal at rest, nothing to lose, nothing to back up.
- **Non-enumerability is structural, not policy.** The index answers exactly one question — *what bytes live under this key* — and supports no iteration, no ranges, no list operation. On disk, leaves store key hashes and ciphertext. Even an attacker holding the raw device can confirm a guessed key at best; enumerating what's there is not an operation that exists.

Permissions were scaffolding for humans browsing shared timesharing machines.
The consumers here are programs holding secrets; kill the browsing and the entire apparatus is dead weight.

## Built for the killswitch (and the cosmic ray)

ferros has a hardware killswitch: flip that switch and power is instantly cut to ALL circuits, with ZERO notice to software.
There is no concept of shutdown, no such thing as unmount, there is no journal, no fsck, and no separate recovery because the recovery path *is* the open path, exercised on every start:

- Power loss at any byte boundary is **normal operation**, not an exceptional event with its own code.
- A spine entry is the transaction commit point; everything between commits is provisional, and orphans classify dead on the next plow pass.
- The committed generation defines *exactly* what exists: kill -9 mid-write, reopen, and puts `0..G` are intact while put `G` is fully absent — never partial. This is a test, not a slogan.
- The rollback fence keeps the last K=4 generations fully restorable with one integer compare: appends stay below min(reap_i + len_i) over the window — inside space that was already clean (live-free) at every windowed generation, which therefore contains nothing any of them references. Reap copies land *before* the commit that retires their window; the originals stay sealed in place until that commit is K generations deep.
- The fence cannot deadlock a tight tract, even tho flushing the index needs tract appends, appends can be fenced, and raising the fence needs new generations. Heartbeat generations break the cycle: a commit re-asserting the head verbatim (root, reap, geometry — never in-flight cursors, which would raise the fence past what the committed root survives), written into the ring region the fence never covers, sliding old entries out of the K-window.
- A torn or scribbled block reads as Corrupt, and the head search bisects around it, branching both halves — an ambiguous read prunes nothing. Rank a corrupt slot as "oldest" instead and a single bad block deflects a naive bisect to a stale generation; the counter-example is a pinned test.

A 15ms power cut, a cosmic-ray bit flip, and a tampered byte all produce the identical symptom — a block whose seal fails — and receive the identical treatment: classify Corrupt.
The engine never needs to know which one happened, so there is one defense instead of three.
(The residual risk is the same bit flipping in the same block on both mirrors; the hash chain still *detects* that loudly, which is all physics permits anyone.)

> **Detection is built; per-block inline heal is not yet — see "Bad-block relocation" under "What this is not (yet)".** Today a corrupt block is detected (seal fails) and a whole stale/missing ring is reconciled by explicit `verified_replicate`, but the read path does not yet serve a corrupt block's good sibling copy inline or repair the bad one. The intended design is relocation, not repair (below).

On the host, `kill -9` is the same event, and the test suite treats it that way: three kill-harnesses (block, ring, and vault layers) SIGKILL a child mid-write loop and assert the survivor's exact committed state.

## Security posture

One verification rule covers the entire engine.
Every 4KB block is a sealed VSF document — `RÅ< hp{BLAKE3(body)} >` — or it is Empty (zeroed) or Corrupt.
The same seal check classifies spine entries, index nodes, leaves, and furrows; there is no second format to audit.

- **The spine is a hash chain.** Every generation carries its parent's hash and the BLAKE3 Merkle root of the entire vault state. Verifying the head entry authenticates everything beneath it.
- **A block cannot lie about its generation.** Generation g lives only at slot `g mod N`, so the expected residue is known before a read is trusted; a sealed-but-misplaced entry classifies Corrupt.
- **The OS is a witness, never the authority.** There is no superblock to forge and no file metadata to trust: geometry (ring exponent, tract length, write head) rides inside every spine entry, and a truncated device is detected against the *committed* geometry, not the other way around.
- **An unverified byte is not a written byte.** Every write is flushed, read back thru the page-cache bypass (O_DIRECT on Linux/Android, F_NOCACHE on macOS), and byte-compared before it counts — verification that reaches media, not verification theater against RAM. The second mirror is not touched until the first verifies.
- **A valid block is its own proof.** Trash-vs-real is decided by scanning the whole device for any sealed block (false-positive rate 2⁻²⁵⁶). A vault whose spine was destroyed but whose tract holds sealed data is detected and refused — the engine never formats over something real.
- **Mirror resync is never a file copy.** `verified_replicate` picks the winner by highest valid generation, then converges the loser block-by-block: hash-compare-skip, write-verified, idempotent, I/O proportional to what actually diverged.

The seal is integrity, not confidentiality — encryption belongs to the layer above (Photon wraps values before they arrive).

## The commit object

A generation is one 4KB spine entry — a complete commit object, sealed like every other block:

```
gen      full-EWE generation counter — no ceiling
prev     hp of the parent entry's body — the hash chain
ring     ring exponent r (N = 1 << r)
tract    tract length in blocks — arbitrary, full EWE
hamt     BLAKE3 Merkle root of the entire vault state
hamtat   tract-relative lba of that root
plow     append head, as a monotone total of blocks since genesis
reap     cleaning head, same monotone domain — the fence input
live     live tract block count — feeds the reap trigger
time     caller clock (eagle oscillations); the engine never interprets it
xn       how many runs of the tract are held for extents, then xs and xc (start, blocks) for each
```

About 160 bytes of the 4096 are used; the rest is zero padding, and the seal covers the padding — a tampered tail reads Corrupt.

- **The exponent rule.** Quantities that are power-of-two by law are stored as their log2, so an invalid ring size is *unrepresentable*, not merely rejected. The tract length is deliberately full-EWE arbitrary — the kernel tract is "whatever remains of the device," which is never a power of two.
- **Both cursors are monotone totals.** Wrapped positions are lap-ambiguous; totals are not. Positions and lap counts are derived (`cursor % len`, `cursor / len`), and the rollback fence becomes a pure integer compare. A legacy entry without a reap field contributes zero append budget and ages out over K generations — old vaults migrate themselves thru ordinary cleaning, no format break.
- **Tract-relative addressing.** Every lba in entries and index nodes is 0-based within the tract: a pointer into the ring region is unrepresentable, and the same bytes are valid wherever the tract physically sits — host file today, raw partition on ferros.
- **No genesis entry, no privileged slot.** An all-Empty ring *is* the pre-genesis state; generation 0 lands at slot 0 and the first lap fills the ring in order. Empty is a verification state, not a number — None sorts below Some(0), and every value on the number line is legal.
- **Unknown fields are parsed and skipped.** The kernel profile appends its own fields (ledger head, kernel hash, signature) to the same wire format and host readers ride thru them. One format, both worlds.

## Threat model, stated plainly

manifestus stores only ciphertext and hashes — it never sees plaintext.
Encryption is the layer above; the engine guarantees structure: never a block without a seal, never an unverified byte.
Open source means no security-thru-obscurity — the attacker knows every derivation step, so security rests entirely on which *inputs* are secret.

- **Leaked vault files (backup, cloud sync): safe.** The files hold ciphertext, and the key-derivation inputs live outside the vault directory — a copy of the files cannot derive its own key.
- **Another local user: safe.** Vault files are created mode 0600 — the one defense crypto cannot provide, since machine identity is shared across UIDs.
- **Other apps on a sandboxed OS (Android): strong-ish.** App-private storage plus per-signing-key identity: a malicious app is signed by a different key, derives different secrets, and cannot reach the files anyway. The "ish": ANDROID_ID's keyspace is tiny, so the strength is the sandbox, not the entropy — the platform secret gates access, it does not survive an attacker who already holds the files *and* the device identity.
- **A full-disk image with a known handle: broken — use FDE.** Machine identity travels with the image, so the derivation inputs do too. Full-disk encryption is the answer there, not this layer.
- **Same-user malware on the desktop: not defended, and no file-based scheme can.** A process with your UID has your files, your machine identity, and your public handle — it can recompute every key you can. That is the Unix permission model, not an engine flaw; sandboxed packaging is the real fix on desktops.

The endgame for that last hole is hardware: a write-once key in a physically isolated enclave (PIPE — the ferros hardware anchor) makes the derivation input something no process can read at any privilege.
Until then the honest posture is the one every desktop user already lives, acknowledged or not: trust your software and your device.
People install and run literally everything with sudo all day, and that trust — not the permission bits — is the actual security boundary.
Photon, for the record, never asks for it: the whole stack runs unprivileged.

## Wear is arithmetic, GC is a side effect

There is no wear-leveling subsystem and no garbage collector, in the same way there is no recovery mode: the jobs are done by the shape of the thing.

- The spine rotates by `generation & (N−1)` — every slot written exactly once per N commits, uniformity as a mathematical property, no counter block to hot-spot, no mechanism by which wear *could* concentrate. On raw (FTL-less) flash even the spine's REGION moves: an append root ring of whole erase blocks at the start of each device (its geometry the board's, given at every open) records its residence, the spine hops after a fixed number of rotations into a run of the tract's own clean space reserved ahead (the residence it leaves goes back to the tract once the rollback fence no longer reads it), and each indirection level multiplies endurance by slots × P/E (RING.md "Migrating Rings"). Existing fixed-ring vaults are the degenerate case and stay valid.
- The tract has exactly one write mechanism: blind appends at the plow into clean space (live-free by invariant) — no read-before, no classification, no relocation on the write path, and every multi-block value lands as one contiguous run. Sequential, log-structured, exactly what flash wants (TRIM hooks fire on wrap in the kernel profile).
- Dead space is reclaimed by the REAP: a second cursor trailing the plow by at most a lap, retiring occupied space in bounded windows. Survivors re-append at the plow (source and target can never overlap — the target is clean, so redundancy never blinks), garbage is left behind, and the retiring commit advances the reap. Windows run under space pressure and proactively past 25% dead — incremental and capped, never saved up, nothing ever stops the world.
- The reap repairs its own index in the same pass: survivors self-address (leaves carry their key, furrows their owner and index, index nodes their depth and route), so each names its repair path — extent lists rebuilt, nodes and leaves re-anchored thru the COW machinery. No reverse-pointer maps, nothing to lose in a crash.
- Wear leveling still falls out free, now with teeth: the reap forcibly migrates even never-rewritten cold data once per lap, so no position can sit out the rotation.

## Unlimited

Every quantity on disk is EWE-encoded (vsf's exponential width encoding): integers that grow with reality and never hit a ceiling.

- The generation counter never wraps, never saturates, never needs a migration. Generation 10¹⁸ encodes in a few more bytes than generation 10.
- Full generations are also what make two mirrors comparable after unbounded divergence: a restored backup or a stale SD card is internally perfect on both sides, and only an unbounded counter can say which one is newer.
- Tract length is arbitrary — grow the device, fallocate, commit the new geometry in the next spine entry; growth is a transaction with the same killswitch semantics as every other write.
- Full is full. A device of a fixed size says so (`BlockDev::max_blocks`; a host file has no bound): the vault grows its tract into the last blocks and then answers `Error::TractFull`, never a guess. A sixteenth of such a tract is kept from a value's own blocks (`Tract::put_reserve`), so a full vault can always delete and reap the space back; a removal's own index writes run inside `Vault::with_reserve_waived`.
- The plow position is a monotone total that counts forever; its wrapped position and lap count are derived, not stored.
- No field anywhere in the format has a "we'll widen it later." There is no year-ten 2³² surprise because there is no 2³² anything.

Values are unlimited too: an extent leaf records (start, count) runs, not per-block pointers, so one 4KB leaf declares a value of any size — fresh writes are one run (two at a ring wrap), and only reap-window boundaries add fragments, which consecutive windows re-coalesce.

## The write path

`put` returns durable, every time, and the price is a handful of sequential 4KB writes:

1. The value lands first — one sealed leaf block for values up to ~3.9KB, or one contiguous run of furrow blocks plus an extent leaf above that.
2. The copy-on-write index path follows — typically 2–4 nodes for the touched path; untouched subtrees are shared, not copied.
3. One spine entry commits the generation.

Data is written **once**.
There is no journal, so there is no double-write tax and no replay on open.
Delete unlinks the value from the index (copy-on-write, like a put) and commits; the reap retires the slots. What else it does is the embedder's stated choice, a required argument of every open (`DeletePolicy`): `UnlinkOnly` leaves the blocks as they are, for a host file or any flash with a vendor FTL under it, where a zero-write erases nothing; `ZeroIsErase` zeroes every block on both mirrors first, and is right only where the engine commands raw NAND whose erased state is zero.
Open finds the head in ~9 reads regardless of vault size: one bootstrap read plus a binary search over the 256-slot ring, with no dependence on the OS for so much as the file length.

## What isn't here

The design is what was removed:

- **No permissions.** The key is the capability; absence is the denial.
- **No superblock.** Geometry rides in every commit object.
- **No journal.** Data is written once, where it lives.
- **No allocator, no free list.** Appends land at the plow; the reap retires dead space behind it.
- **No tombstones.** A delete unlinks; nothing marks where the value was.
- **No reverse maps.** Blocks self-address.
- **No wear-leveling subsystem.** Rotation is arithmetic.
- **No garbage collector.** Advancing is collecting.
- **No recovery mode.** Opening is recovering.
- **No ownership.** The vault has no provenance metadata. Blocks belonging to an uninstalled app are indistinguishable from live blocks — the plow will not reclaim them. The layer above must maintain a bundle: a VSF object keyed to the app's ihi, recording every key written, consumed as the uninstall manifest.

Three runtime dependencies (blake3, vsf and hashbrown, plus libc on a unix host), about 7,200 lines in `src`, and every structural decision falls out of one rule: a block is sealed, empty, or corrupt, and nothing else is believed.

## Quick start

```rust
use manifestus::{DeletePolicy, FileDev, Mirror, Vault, HOST_RING_LOG2};

let a = FileDev::create(path_a, 256 + 16384)?;   // 256-slot ring + 64MB tract
let b = FileDev::create(path_b, 256 + 16384)?;
let mut vault = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, now, DeletePolicy::UnlinkOnly)?;

vault.put(&key, b"value", now)?;                  // durable on return
let v = vault.get(&key)?;
vault.delete(&key, now)?;                         // durable on return; false if the key was absent
```

`now` is the caller's clock as an `i64` (Eagle Time oscillations by the stack's convention); the engine records it and never interprets it.

A write call that answers with an error leaves the open vault at its committed head, in RAM as on the device: every value committed before reads, a later write that fits lands, and one that meets the same fault fails the same way again.
Nothing is left staged and the index names no block that did not land, so a vault that met a device's refusal or a failed write needs no reopen (tests/refused.rs: a fault at every write of every kind of call).
The committed head is the newest spine entry that landed, which can be the failed call's own: where the entry landed and the upkeep after it failed (the spine's move on the migrating profile, the fence's read back), the call answers with the error and its value is there, as after a power cut at that point, and a `get` tells.

Keys are 32-byte hashes — deriving them is your job (`blake3::derive_key` over your logical key, or a tohu-derived key).
Values up to ~3.9KB live inline in a single leaf; larger values shard into furrows transparently.
A vault opens from whatever it finds: an existing spine resumes at its committed head, a genuinely empty device gets genesis, and anything in between is refused, loudly.

Beside the three operations:

- `Vault::open_lazy` returns after the head search and serves reads at once; the walk that finds what is live is the caller's to step (`settle_step`), and every write but a put finishes it first. A put (a batch of puts too) goes before the walk where the head's entry says its reap and its held runs (`Vault::puts_early`): it appends into the clean space the entry records, under the fence, leaving half of that space, and commits; the walk reads the index as the open found it and ends with each early commit's delta applied. Until the walk ends the lap guard knows only the live blocks the walk has reached, so an entry whose recorded reap is wrong is found at the walk's end and not before the append, where the open refuses. `Vault::open_migrating_lazy` is the same for the migrating profile: the root ring, the head, an unfinished move and the held residences are dealt with before it returns, the walk after. A step the walk refuses (a torn block behind a committed pointer) leaves the walk to do, so it refuses again however often it is asked and no write is taken, an early put included from then on.
- `put_batch` and `apply_batch` (puts and deletes together) land many keys in one commit.
- `locate` gives a value's index walk apart from its furrows' checks, so a reader may check the furrows on other threads; `locate_many` and `read_tract_many` look up and read many pieces in batched reads.
- `Vault::open_repairing` is the explicit salvage for an index with stale or dangling pointers: it prunes them, commits, and reports what was dropped. Never the default open.
- `reclaim_ahead` reaps one window when the embedder is idle; `engine_stats`, `live_bytes` and `live_counts` report.

Two host tools come with the crate. `vaultinfo` decodes a ring file (or both mirror sides) structurally and runs a spec checklist, with no decryption. `vaultfix` runs `open_repairing` on the files it is given and WRITES to them: operate on copies.

## Boundaries

Know what you're holding:

- **Version 0.0.5.** The API will move. The on-disk format is governed by per-entry schema ids and can evolve at generation boundaries, but don't mistake either for stable.
- **`FileDev` is unix and Windows.** Linux and Android open O_DIRECT, macOS sets F_NOCACHE; Windows is buffered with a data-sync flush (std exposes no cache bypass there), as is a filesystem that refuses O_DIRECT, so on those the read-back verifies thru the cache. `FileDev::direct` says which mode is live. The engine itself only needs a `BlockDev` — bring your own anywhere else.
- **One process, one writer.** A `FileDev` holds an exclusive advisory lock on its file for the life of the handle (flock on unix, LockFileEx on Windows), and a second open fails with `Error::Busy`. Inside the process there is no concurrent access; the application layer serializes (Photon uses a mutex).
- **Point lookups only.** No ranges, no iteration, no queries — deliberately. The vault answers one question: what bytes live under this key.
- **Recovery ladder is v0-shallow.** A spine-destroyed vault with sealed tract data is detected and protected, but the full tract-scan rebuild is specified, not yet implemented.
- **Bad-block relocation is designed, not built — and splits on the storage profile.** Today `Mirror::read` routes to the first present device and does not consult the sibling when a block reads Corrupt; healing a bad block requires an explicit whole-ring `verified_replicate`. The intended fix is **relocation, not repair** — deliberately, because repair means reconciliation (block N differs between rings: which is truth, rewrite A from B or B from A, what about a mid-torn-write, what about generations) and that is a hairball. Relocation never creates two competing versions of one logical block, so there is nothing to reconcile. The mechanics differ by whether something below us already remaps bad blocks:

  **Host profile (managed flash — handheld devices, SSDs; the case today).** The FTL under us already does wear-leveling + bad-block remapping, and owns the physical truth. So we stay **stateless**: write → verify → on failure relocate forward and rewrite the ref (tract) or burn a generation (ring), and just re-try the sector on the next pass — a slot that failed once may well succeed next time because the FTL remapped it. No tombstone map of our own; the layer below is the map.

  **Kernel profile (raw NAND we manage ourselves — the ferros destination).** Now *we* are the FTL: no layer below remaps, so a bad block stays bad forever. Here the tombstone earns its keep — a **bad-block tombstone** (distinct from the deleted-zero: zero = free/deleted; a bad-block marker = "never hand this slot out again"). Both paths **read/check-for-tombstone, then write/verify**, so a persistent bad slot isn't re-paid every pass. *Only if* that per-write check proves too costly at scale does an explicit bad-block **map** (or a RAM cache rebuilt at open, like `TODO(scale)`) become worth its complexity — not before.

  Common to both, and to both the tract and the ring:
  - A block that fails write-verify (or is found Corrupt on read) is **not fought**. The data lands elsewhere: the tract's plow writes the **next free block** (free-choice address); the ring **burns a generation** — slot is `gen mod N` by construction ([ring.rs](src/ring.rs)), so G's slot can't be reused for other data; commit as G+1, which lands at a *different* physical slot, and the bisect already branches around the abandoned/Corrupt slot ([README head-search](#) — "an ambiguous read prunes nothing").
  - Both rings **lock-step relocate** and stay byte-identical (a block address means the same thing on both rings — the invariant read-repair leans on). A bad block on *either* ring burns that slot on *both*; a 4KB slot / one generation is a cheap price for the invariant, and bad blocks are rare.
  - The **index/extent re-point (tract) or the new spine entry (ring) is the commit**; any tombstone is advisory. If a tombstone write to bad media *also* fails, that is more confirmation, not a problem — the orphaned block is dead the moment the reference moved off it.

  This is the append-only/COW grain the store already has (the plow writes forward; the ring's generation counter has no ceiling), and it composes with the reap (a dead/tombstoned block is another slot to retire). Tracked as `TODO(read-repair)` in `src/mirror.rs`. Needed before the calls/attachments layer, where one bad block in a multi-thousand-block recording must self-heal rather than surface as Corrupt.
- **Kernel profile: the core is there, raw NAND is not.** Without the `std` feature the engine is no_std + alloc, and ferros runs it in its vault process over its own `BlockDev`. That is still managed flash (UFS); the raw-NAND profile described above is the destination, not the claim.
- **Petabyte tracts are a format reality, not yet an implementation one.** The on-disk format has no size ceiling anywhere (EWE integers, constant-fragment extent leaves, size-independent spine), but the host implementation keeps a RAM live-map (one entry per live block) and rebuilds it with an index walk at open (`Vault::open_lazy` defers that walk, it does not remove it). Both are caches — blocks self-address, so liveness is answerable from the index itself — and both retire with the kernel-profile port. Tracked in `src/vault.rs` (`TODO(scale)`).
- **Packs are opt-in and are a format step** (2026-12-13). With `Vault::set_packing(true)` the reap writes lone values that are leaves of one index node into shared blocks (`manifestus.pack`), as many whole entries as fit, each key's slot naming its block; `ordered_key(family, n)` names the entries of a sequence so that consecutive ones are such neighbours. Packing is off at every open: a vault whose embedder never asks holds no pack and stays readable by 0.0.6 and earlier, which refuse a pack as an unknown schema. A put over a packed key or a delete of one leaves the entry's bytes in the block until the reap next moves it, under `ZeroIsErase` too (the block is zeroed with its last key). Host-tested, power cuts at every write included (`tests/pack.rs`); not yet run on a device.
- **Migrating rings are built for managed flash, not yet for raw NAND** (2026-12-10). Residences are runs of the tract's clean space (one wear pool, the whole device), the root ring erases each block before its first entry and passes over a torn page, and the spine erases ahead of itself; but the tract still rewrites pages in place, and a spine page torn by a power cut on a device that cannot rewrite it is not yet passed over. The spine entry also places the kernels (`store_kernel`, `activate_kernel`, `prove_kernel`, `Kernels::to_start`), so a boot reads the kernel to start from the newest entry alone; the mark of an unproven kernel having been tried once is a root entry naming that kernel's hash (`RootEntry::tried`, written by `append_tried`, read by `Vault::try_once_mark`, carried by every later root entry and dropped when the kernel it names is activated again). `vaultinfo` and `vaultfix` read the host profile only.
- **Bundle maintenance is required for clean uninstall.** manifestus cannot enumerate blocks by provenance. Without a bundle, uninstalled app data persists in the HAMT until explicitly deleted. This is a ferros integration concern, not an engine concern — but ignoring it leaks storage permanently.

## Specs

The design contract is the ferros specification set — `RING.md`, `VAULT.md`, `HAMT.md`, `VAULT_ROOT.md` — with the host-profile resolutions recorded in this README.
Deviations from spec (uniform body-hash sealing, monotone cursors, heartbeat generations, extent leaves in place of HAMT.md's chained mode) are flagged in the module docs where they occur.

## Status

Engine complete and kill-tested on the host profile: 165 tests across nineteen suites, including the kill -9 harnesses (block, ring, vault, mid-migration, and the lazy migrating open), the power cut at every block write of a spine move, a lazy session and an extent's reserve, write, seal and removal, a multi-lap large-value migration test, a legacy-format self-migration test, and the full-vault and memory tests that came from ferros's devices.
Photon rides it thru kete, and ferros's vault process runs the no_std core.

## Terminology

manifestus stores bytes and asks no names, but the layer above keys its bundle on the app's ***ihi*** — the provable identity (handle-layer: `handle_proof`) under which an app's written keys are recorded for the uninstall manifest (see "No ownership", above). The shared identity vocabulary (*ihi*, *ira*, *wairua*, *whakaira*, the chip states) is defined in the cross-stack glossary: `docs/GLOSSARY.md` in the ferros repo.

---

## License

MIT OR Apache-2.0, at your option.