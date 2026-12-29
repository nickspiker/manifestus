//! The ring — generation-numbered commit objects, binary-searched. RING.md / VAULT_ROOT.md mechanics; host-profile resolutions in the README.
//!
//! Each entry is a complete commit object: parent pointer (prev_hash), content root (hamt_root), geometry (ring/tract), write head (plow), health (live), sealed by hp. Generation g lives at slot `g & (N-1)`. Empty is a verification state, not a generation number — None < Some(0), and generation 0 is legal (first commit, slot 0).
//!
//! Three-way block classification is load-bearing:
//! - Valid(entry): RÅ magic, hp passes, schema matches, congruence g & (N-1) == slot holds.
//! - Empty: zeroed / no magic — expected state (sparse ring, pre-genesis), sorts below all valid.
//! - Corrupt: magic present but hp fails, OR valid-but-misplaced (congruence fails) — AMBIGUOUS, never compared; head search branches both halves around it.

use alloc::{format, vec, vec::Vec};
use crate::block::{Block, BlockDev, BLOCK, ZERO_BLOCK};
use crate::error::{Error, Result};
use crate::mirror::Mirror;
use vsf::decoding::parse::parse;
use vsf::types::{EtType, VsfType};

/// "RÅ<" — R, Å (UTF-8 two bytes), '<'. The only magic in the file.
pub const MAGIC: [u8; 4] = [0x52, 0xC3, 0x85, 0x3C];

/// Spine schema identifier. A wire break publishes a new name — per-entry dialect, no superblock.
pub const SCHEMA: &str = "manifestus.spine";

/// Host + kernel-STEM ring exponent: N = 256.
pub const HOST_RING_LOG2: u8 = 8;

/// Rollback fence depth: the last K generations are always fully restorable.
pub const FENCE_K: u64 = 1 << 2;

/// One spine commit object. See README "The commit object".
#[derive(Debug, Clone, PartialEq)]
pub struct SpineEntry {
    pub gen: u64,
    /// hp of the previous entry's body; genesis = [0u8; 32].
    pub prev_hash: [u8; 32],
    /// Ring exponent r: N = 1 << r. Exponent-encoded — power-of-two BY LAW.
    pub ring_log2: u8,
    /// Tract length in blocks — arbitrary, full EWE (kernel tract is "rest of device").
    pub tract_blocks: u64,
    /// Merkle root of the entire vault state (BLAKE3) + its tract-relative lba.
    pub hamt_hash: [u8; 32],
    pub hamt_lba: u64,
    /// Tract append head — monotone total since genesis.
    pub plow: u64,
    /// Tract cleaning head — monotone total since genesis. None on pre-reap entries (legacy format), which contribute the maximally restrictive fence budget.
    pub reap: Option<u64>,
    /// Live tract blocks — feeds the spin trigger.
    pub live: u64,
    /// Caller-clock timestamp (eagle oscillations); the engine never interprets it.
    pub eagle_time: i64,
    /// Where the kernels lie ([`Kernels`]): nothing on a vault that stores none, and then the entry's bytes are what they were before the field existed.
    pub kernels: Kernels,
    /// The runs of the tract held for extents as this generation has them, as (tract position, blocks): what the plow must step over, so an open can append before its walk of the index has found the extents' leaves (`Vault::puts_early`).
    /// It may name more than the generation's own index does (a run whose leaf this commit removes, the blocks a seal gives back): a run held too long costs room and nothing else.
    /// None where the entry does not say: one written before the field existed, or one whose block had no room left for the list. An open that finds None walks the index before its first write, as every open did.
    pub held: Option<Vec<(u64, u64)>>,
    /// Whether the vault is woven: one copy of the tract with row and column parity in it ([`crate::parity`]). Said by the entry's `woven` field, and the same in every entry of a vault.
    /// A field and not a schema name of its own (the owner, 2026-12-28): the seed reads the spine by this one name and steps over a field it does not know, so it boots a woven vault unchanged, reading only the spine and the kernels' blocks, which a woven vault keeps twice.
    /// What that gives up: an engine from before the profile does not refuse a woven vault, and would append into the positions kept for parity. No such vault was written before this engine, and none is to be opened by an older one.
    /// 0 for a mirrored vault; 1 for a woven one on one device; 2 for a woven one whose copy alternates block by block over two devices ([`crate::Mirror::alternate_from`]), the tract's length then counting both.
    pub woven: u8,
}

/// Where one kernel lies, as a spine entry carries it: enough to read the kernel and check it with no index walk.
/// The kernel is an ordinary value of the vault under [`kernel_key`] of its hash, stored as furrows (sealed blocks of the tract, each naming that key and its own index, the payloads in order being the kernel's bytes), and the reap moves those furrows like any others: each commit writes the runs as they then lie.
#[derive(Debug, Clone, PartialEq)]
pub struct KernelPlace {
    /// BLAKE3 of the kernel's bytes.
    pub hash: [u8; 32],
    /// The signature over it, the embedder's: one of VSF's signature types (ge, gm, gp, gd, gs, gf), carried and never interpreted here.
    pub sig: VsfType,
    /// The kernel's length in bytes.
    pub size: u64,
    /// The furrows in order, as (start, count) runs of tract positions (a device block is the tract's base plus the position).
    pub runs: Vec<(u64, u64)>,
}

/// The kernels a spine entry places: the active one, whether it has proven itself, and the one before it.
/// `before` is always a kernel that was proven while it was active: an active kernel that never proved itself is replaced, never kept (`Vault::activate_kernel`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Kernels {
    pub active: Option<KernelPlace>,
    /// The active kernel has run and said so (`Vault::prove_kernel`).
    pub proven: bool,
    pub before: Option<KernelPlace>,
}

/// Whether a boot has already tried the active kernel while it stands unproven: the try-once mark (the owner, 2026-12-10: "add the try once mark").
/// On the migrating profile the mark is a field of the newest root entry ([`RootEntry::tried`]): before a boot starts an unproven kernel it appends a root entry naming that kernel's hash ([`append_tried`]), and a boot that finds the active kernel unproven and named there starts the one before ([`Kernels::to_start`]). [`Vault::try_once_mark`](crate::Vault::try_once_mark) reads it.
/// The host profile has no root ring and no mark: a boot path there passes `Untried`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TryOnceMark {
    Untried,
    Tried,
}

impl Kernels {
    /// Which kernel a boot should start, from this entry alone: the active one if it is proven or has not been tried yet; the one before it if the active one was tried and never proved itself; the active one again where there is none before it (the only kernel there is). None on a vault that places no kernel.
    pub fn to_start(&self, mark: TryOnceMark) -> Option<&KernelPlace> {
        match (&self.active, &self.before) {
            (Some(_), Some(before)) if !self.proven && mark == TryOnceMark::Tried => Some(before),
            (active, _) => active.as_ref(),
        }
    }

    /// The fields the kernels add to a spine entry, in the order they are written; none for a vault with no kernel.
    fn pairs(&self) -> Vec<(&'static str, VsfType)> {
        let mut p = Vec::new();
        let places = [(&self.active, ["khash", "ksig", "ksize", "ks", "kc"]), (&self.before, ["bhash", "bsig", "bsize", "bs", "bc"])];
        for (place, [hash, sig, size, start, count]) in places {
            let Some(k) = place else { continue };
            p.push((hash, VsfType::hb(k.hash.to_vec())));
            p.push((sig, k.sig.clone()));
            p.push((size, VsfType::u(k.size as usize, false)));
            for &(s, c) in &k.runs {
                p.push((start, VsfType::u(s as usize, false)));
                p.push((count, VsfType::u(c as usize, false)));
            }
        }
        if self.active.is_some() && self.proven {
            p.push(("kproven", VsfType::u0(true)));
        }
        p
    }

    /// The bytes the kernels' fields take in an entry: what the vault holds to the entry's room before a commit ([`KERNEL_ROOM`]).
    pub fn encoded_len(&self) -> usize {
        self.pairs().into_iter().map(|(name, value)| VsfType::d(vsf::Ascii::name(name)).flatten().len() + value.flatten().len()).sum()
    }
}

/// The bytes of a spine entry the kernels' fields may take: the block less 1 << 9 for everything else.
/// Everything else is at most the magic (4), the seal (35), the header's end (1), the schema (under 32), seven counts (a name of at most 8 bytes and a value of at most 10 each: 126), two hashes (a name and 35 bytes each: under 90) and the time (under 20): under 320 bytes.
pub const KERNEL_ROOM: usize = BLOCK - (1 << 9);

/// The vault key a kernel is stored under: derived from its hash, so a kernel is found from an entry's `hash` alone and the same kernel stored twice is one value.
pub fn kernel_key(hash: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("manifestus 2026-12-10 kernel", hash)
}

/// Read a kernel from its place alone, no index walk: each furrow of each run read from one device (`tract_base` is the tract's first device block: the root ring's pages on the migrating profile), held to its seal, to the kernel's key and to its index, and the whole to the place's size and hash.
/// What a seed does with its own reader and no allocator: the same blocks, the same checks, in the same order.
pub fn read_kernel_at<D: BlockDev>(dev: &mut D, tract_base: u64, place: &KernelPlace) -> Result<Vec<u8>> {
    let key = kernel_key(&place.hash);
    let mut out = Vec::new();
    let mut buf = [ZERO_BLOCK];
    let mut index = 0usize;
    for &(start, count) in &place.runs {
        for j in 0..count {
            dev.read(tract_base + start + j, &mut buf[0])?;
            crate::hamt::check_furrows(&buf, &key, index, &mut out)?;
            index += 1;
        }
    }
    if out.len() as u64 != place.size || blake3::hash(&out).as_bytes() != &place.hash {
        return Err(Error::Seal);
    }
    Ok(out)
}

/// Whether a value is one of VSF's signature types: what a kernel's signature may be.
pub fn is_signature(v: &VsfType) -> bool {
    matches!(v, VsfType::ge(_) | VsfType::gm(_) | VsfType::gp(_) | VsfType::gd(_) | VsfType::gs(_) | VsfType::gf(_))
}

/// One kernel's fields as they come off a block, before they are held to each other.
#[derive(Default)]
struct PlaceFields {
    hash: Option<[u8; 32]>,
    sig: Option<VsfType>,
    size: Option<u64>,
    starts: Vec<u64>,
    counts: Vec<u64>,
}

impl PlaceFields {
    /// The place, or None where no field of it was written. A place with some fields and not others, runs that leave the tract, or a size its furrows cannot carry is refused: the block's seal is an unkeyed hash, so every field is untrusted input.
    fn finish(self, tract_blocks: u64, what: &str) -> Result<Option<KernelPlace>> {
        if self.hash.is_none() && self.sig.is_none() && self.size.is_none() && self.starts.is_empty() && self.counts.is_empty() {
            return Ok(None);
        }
        let bad = |why: &str| Error::Corrupt(format!("{what} kernel: {why}"));
        let (Some(hash), Some(sig), Some(size)) = (self.hash, self.sig, self.size) else {
            return Err(bad("a hash, a signature or a size is missing"));
        };
        if self.starts.len() != self.counts.len() || self.starts.is_empty() {
            return Err(bad("run starts and counts do not pair"));
        }
        // WHY/PROOF: a reader adds a run's start and count and reads those tract positions; a crafted run past the tract would be read from another part of the device (or wrap), and a total above the tract's length names blocks twice. Each check is the refusal of one such entry.
        let mut total = 0u64;
        for (&s, &c) in self.starts.iter().zip(&self.counts) {
            let end = s.checked_add(c).ok_or_else(|| bad("a run past the end of numbers"))?;
            if c == 0 || end > tract_blocks {
                return Err(bad("a run of no blocks or past the tract"));
            }
            total = total.checked_add(c).filter(|&t| t <= tract_blocks).ok_or_else(|| bad("runs longer than the tract"))?;
        }
        // The size is what its furrows carry: each one full but the last.
        let cap = crate::hamt::furrow_capacity() as u64;
        if size == 0 || size.div_ceil(cap) != total {
            return Err(bad("a size its furrows do not carry"));
        }
        Ok(Some(KernelPlace { hash, sig, size, runs: self.starts.into_iter().zip(self.counts).collect() }))
    }
}

impl SpineEntry {
    /// Encode into a full 4KB block: RÅ< hp{body} > schema, then named EWE fields, zero padding. hp covers everything after '>' INCLUDING the padding — tampered padding reads Corrupt.
    pub fn encode(&self) -> Block {
        let mut buf = ZERO_BLOCK;
        buf[..4].copy_from_slice(&MAGIC);

        // Placeholder hp to fix the header length, patched after the body hash is known.
        let hp_placeholder = VsfType::hp(vec![0u8; 32]).flatten();
        let hp_len = hp_placeholder.len();
        buf[4..4 + hp_len].copy_from_slice(&hp_placeholder);
        buf[4 + hp_len] = b'>';
        let body_start = 4 + hp_len + 1;

        let mut cursor = body_start;
        let mut put = |bytes: Vec<u8>, cursor: &mut usize| {
            buf[*cursor..*cursor + bytes.len()].copy_from_slice(&bytes);
            *cursor += bytes.len();
        };

        // Schema id first, standalone — then name:value pairs.
        put(VsfType::d(vsf::Ascii::lit(SCHEMA)).flatten(), &mut cursor);
        let pairs: Vec<(&str, VsfType)> = vec![
            ("gen", VsfType::u(self.gen as usize, false)),
            ("prev", VsfType::hp(self.prev_hash.to_vec())),
            ("ring", VsfType::u(self.ring_log2 as usize, false)),
            ("tract", VsfType::u(self.tract_blocks as usize, false)),
            ("hamt", VsfType::hp(self.hamt_hash.to_vec())),
            ("hamtat", VsfType::u(self.hamt_lba as usize, false)),
            ("plow", VsfType::u(self.plow as usize, false)),
            ("live", VsfType::u(self.live as usize, false)),
            ("time", VsfType::e(EtType::e6(self.eagle_time))),
        ];
        let mut pairs: Vec<(&str, VsfType)> = match self.reap {
            Some(r) => {
                let mut p = pairs;
                p.push(("reap", VsfType::u(r as usize, false)));
                p
            }
            None => pairs,
        };
        // The kernels' place next, and nothing at all where there is none. The vault holds these fields to KERNEL_ROOM before it builds an entry, so the block has room for them.
        pairs.extend(self.kernels.pairs());
        if self.woven != 0 {
            pairs.push(("woven", VsfType::u(self.woven as usize, false)));
        }
        for (name, value) in pairs {
            put(VsfType::d(vsf::Ascii::name(name)).flatten(), &mut cursor);
            put(value.flatten(), &mut cursor);
        }
        // The held runs last, whole or not at all: their count, then each run's start and its blocks.
        if let Some(bytes) = self.held_bytes() {
            // WHY the comparison: the list is as long as the vault has extents, and the block is one block. PROOF: a list written past the block's end would be a write outside `buf`; a list written in part would name some runs as held and leave the rest to be appended over. Left out whole, the entry says nothing of them and the open walks first.
            if cursor + bytes.len() < BLOCK {
                put(bytes, &mut cursor);
            }
        }
        debug_assert!(cursor < BLOCK, "spine entry overflowed 4KB");

        // Seal: hp = BLAKE3(body incl. padding), patched into the header.
        let hash = blake3::hash(&buf[body_start..]);
        let hp = VsfType::hp(hash.as_bytes().to_vec()).flatten();
        debug_assert_eq!(hp.len(), hp_len);
        buf[4..4 + hp_len].copy_from_slice(&hp);
        buf
    }

    /// The held runs' fields as bytes: `xn` their count, then `xs` and `xc` for each. None where the entry does not say.
    fn held_bytes(&self) -> Option<Vec<u8>> {
        let runs = self.held.as_ref()?;
        let mut out = Vec::new();
        let mut field = |name: &str, v: u64| {
            out.extend(VsfType::d(vsf::Ascii::name(name)).flatten());
            out.extend(VsfType::u(v as usize, false).flatten());
        };
        field("xn", runs.len() as u64);
        for &(s, c) in runs {
            field("xs", s);
            field("xc", c);
        }
        Some(out)
    }

    /// Decode + verify a block. Errors are CLASSIFICATION inputs, not diagnostics — callers map any failure to Corrupt.
    pub fn decode(block: &Block) -> Result<Self> {
        if block[..4] != MAGIC {
            return Err(Error::BadMagic);
        }
        let mut ptr = 4usize;
        let VsfType::hp(stored) = parse(block, &mut ptr).map_err(decode_err)? else {
            return Err(Error::Corrupt("expected hp after magic".into()));
        };
        if block.get(ptr) != Some(&b'>') {
            return Err(Error::Corrupt("expected '>' after hp".into()));
        }
        ptr += 1;

        // Seal check before believing a single field.
        if blake3::hash(&block[ptr..]).as_bytes() != stored.as_slice() {
            return Err(Error::Seal);
        }

        let VsfType::d(schema) = parse(block, &mut ptr).map_err(decode_err)? else {
            return Err(Error::Corrupt("expected schema id".into()));
        };
        let mut woven = 0u8;
        if schema != SCHEMA {
            return Err(Error::Corrupt(format!("foreign schema: {schema}")));
        }

        let mut gen = None;
        let mut prev = None;
        let mut ring = None;
        let mut tract = None;
        let mut hamt = None;
        let mut hamtat = None;
        let mut plow = None;
        let mut live = None;
        let mut time = None;
        let mut reap = None;
        let mut active = PlaceFields::default();
        let mut before = PlaceFields::default();
        let mut proven = false;
        let mut held_n = None;
        let mut held_starts: Vec<u64> = Vec::new();
        let mut held_counts: Vec<u64> = Vec::new();

        // Named pairs until zero padding ('d' = 0x64; padding = 0x00). Unknown names are parsed-and-skipped — kernel-profile fields ride thru.
        while block.get(ptr) == Some(&b'd') {
            let VsfType::d(name) = parse(block, &mut ptr).map_err(decode_err)? else {
                return Err(Error::Corrupt("expected field name".into()));
            };
            let value = parse(block, &mut ptr).map_err(decode_err)?;
            match (name.as_str(), value) {
                ("gen", v) if as_u64(&v).is_some() => gen = as_u64(&v),
                ("prev", VsfType::hp(h)) => prev = Some(to32(&h)?),
                ("ring", v) if as_u64(&v).is_some() => ring = as_u64(&v),
                ("tract", v) if as_u64(&v).is_some() => tract = as_u64(&v),
                ("hamt", VsfType::hp(h)) => hamt = Some(to32(&h)?),
                ("hamtat", v) if as_u64(&v).is_some() => hamtat = as_u64(&v),
                ("plow", v) if as_u64(&v).is_some() => plow = as_u64(&v),
                ("reap", v) if as_u64(&v).is_some() => reap = as_u64(&v),
                ("live", v) if as_u64(&v).is_some() => live = as_u64(&v),
                ("time", VsfType::e(EtType::e6(t))) => time = Some(t),
                ("khash", VsfType::hb(h)) => active.hash = Some(to32(&h)?),
                ("bhash", VsfType::hb(h)) => before.hash = Some(to32(&h)?),
                ("ksig", v) if is_signature(&v) => active.sig = Some(v),
                ("bsig", v) if is_signature(&v) => before.sig = Some(v),
                ("ksize", v) if as_u64(&v).is_some() => active.size = as_u64(&v),
                ("bsize", v) if as_u64(&v).is_some() => before.size = as_u64(&v),
                ("ks", v) if as_u64(&v).is_some() => active.starts.extend(as_u64(&v)),
                ("kc", v) if as_u64(&v).is_some() => active.counts.extend(as_u64(&v)),
                ("bs", v) if as_u64(&v).is_some() => before.starts.extend(as_u64(&v)),
                ("bc", v) if as_u64(&v).is_some() => before.counts.extend(as_u64(&v)),
                ("kproven", v) if as_u64(&v).is_some() => proven = as_u64(&v) == Some(1),
                // WHY the match: the value is read off the block and names one of two layouts. PROOF: any other number is a layout this engine does not have, and reading its tract as one of these two would take other blocks for a value's.
                ("woven", v) if as_u64(&v).is_some() => {
                    woven = match as_u64(&v) {
                        Some(1) => 1,
                        Some(2) => 2,
                        other => return Err(Error::Corrupt(format!("a woven layout this engine does not have: {other:?}"))),
                    }
                }
                ("xn", v) if as_u64(&v).is_some() => held_n = as_u64(&v),
                ("xs", v) if as_u64(&v).is_some() => held_starts.extend(as_u64(&v)),
                ("xc", v) if as_u64(&v).is_some() => held_counts.extend(as_u64(&v)),
                _ => {} // forward-compat: unknown field or unexpected type — skip
            }
        }

        // WHY/PROOF: the exponent is read off the block, whose seal is an unkeyed hash, and is narrowed to a u8 and shifted by; held to its range here on the wide value, before the narrowing, a crafted 2^8 + 8 is refused where it would otherwise pass as 8, and one above 32 would shift past the type.
        let ring = ring.ok_or_else(|| Error::Corrupt("missing ring".into()))?;
        if ring == 0 || ring > 32 {
            return Err(Error::Corrupt(format!("insane ring exponent {ring}")));
        }
        let tract_len = tract.ok_or_else(|| Error::Corrupt("missing tract".into()))?;
        let active = active.finish(tract_len, "active")?;
        let before = before.finish(tract_len, "earlier")?;
        if active.is_none() && (before.is_some() || proven) {
            return Err(Error::Corrupt("a kernel before, or a proof, of no active kernel".into()));
        }
        // The held runs: all of them, sound, or the entry says nothing of them (None, and the open walks before its first write as every open did).
        // WHY/PROOF: the fields are read off the block, whose seal is an unkeyed hash, and an open appends around exactly these runs before its walk. A count that does not match its runs is a list cut short, whose missing runs would be appended over; a run past the tract, or one whose end wraps, would be stepped over at positions that are not the tract's.
        // None and not a refusal: the seed on a device reads these blocks with its own reader, which knows nothing of the field, and it must never start from an entry this decoder refuses (ferros crates/seedcore tests/boot.rs `the_seed_reads_no_entry_the_engine_refuses`); the entries taken are exactly those taken before the field existed.
        let held = match held_n {
            Some(n) if held_starts.len() as u64 == n && held_counts.len() as u64 == n => {
                let sound = held_starts.iter().zip(&held_counts).all(|(&s, &c)| c != 0 && s.checked_add(c).is_some_and(|end| end <= tract_len));
                sound.then(|| held_starts.into_iter().zip(held_counts).collect())
            }
            _ => None,
        };
        let entry = Self {
            held,
            woven,
            kernels: Kernels { active, proven, before },
            gen: gen.ok_or_else(|| Error::Corrupt("missing gen".into()))?,
            prev_hash: prev.ok_or_else(|| Error::Corrupt("missing prev".into()))?,
            ring_log2: ring as u8,
            tract_blocks: tract.ok_or_else(|| Error::Corrupt("missing tract".into()))?,
            hamt_hash: hamt.ok_or_else(|| Error::Corrupt("missing hamt".into()))?,
            hamt_lba: hamtat.ok_or_else(|| Error::Corrupt("missing hamtat".into()))?,
            plow: plow.ok_or_else(|| Error::Corrupt("missing plow".into()))?,
            reap,
            live: live.ok_or_else(|| Error::Corrupt("missing live".into()))?,
            eagle_time: time.ok_or_else(|| Error::Corrupt("missing time".into()))?,
        };
        // WHY/PROOF: the geometry fields are read off the block and its seal is an unkeyed hash, so a crafted entry passes classification; a tract of zero blocks divides by zero in `plow % len` (derive_reap, Tract::position) at open.
        if entry.tract_blocks == 0 {
            return Err(Error::Corrupt("tract of zero blocks".into()));
        }
        // WHY/PROOF: a woven tract is whole spans, since a position's row and column are its low bits; a length read off the block that is not would put the grid's last span past the tract's end, and the plow's step over that span's last row would wrap into the first.
        if entry.woven != 0 && entry.tract_blocks % crate::parity::SPAN != 0 {
            return Err(Error::Corrupt(format!("a woven tract of {} blocks is not whole spans", entry.tract_blocks)));
        }
        // WHY/PROOF: the cursors obey reap ≤ plow ≤ reap + len in every committed generation (append refuses past clean space, the grow realigns to old_len ≤ new_len, the derived reap is at most the plow and at least plow − len); `clean_blocks` subtracts by that invariant and would wrap on an entry that breaks it.
        if let Some(reap) = entry.reap {
            if reap > entry.plow || entry.plow - reap > entry.tract_blocks {
                return Err(Error::Corrupt(format!(
                    "cursors reap {reap} plow {} break reap ≤ plow ≤ reap + {}",
                    entry.plow, entry.tract_blocks
                )));
            }
        }
        // WHY/PROOF: `plow + tract_blocks` is the fence budget and the grow's realignment; a crafted plow near u64::MAX wraps it in release and panics in debug, and reap + tract_blocks is at most it (reap ≤ plow above).
        if entry.plow.checked_add(entry.tract_blocks).is_none() {
            return Err(Error::Corrupt(format!(
                "plow {} + tract {} overflows the monotone domain",
                entry.plow, entry.tract_blocks
            )));
        }
        Ok(entry)
    }

    /// This generation's contribution to the rollback fence: appends must stay below reap + len (space that was clean when this generation committed contains nothing it references). A legacy entry without a reap contributes its plow — zero append budget — and K subsequent generations age it out.
    /// The sum cannot overflow: `decode` admits an entry only when plow + tract_blocks fits and reap ≤ plow.
    pub fn fence_budget(&self) -> u64 {
        match self.reap {
            Some(r) => r + self.tract_blocks,
            None => self.plow,
        }
    }

    /// hp of this entry's encoded body — what the NEXT entry's prev_hash must be.
    pub fn body_hash(&self) -> [u8; 32] {
        let block = self.encode();
        let mut ptr = 4usize;
        let _ = parse(&block, &mut ptr); // hp
        ptr += 1; // '>'
        *blake3::hash(&block[ptr..]).as_bytes()
    }
}

/// The auto-sized writer (`VsfType::u`) flattens to a concrete EWE size class; parse returns the sized variant. Collapse them all back to u64.
fn as_u64(v: &VsfType) -> Option<u64> {
    match v {
        VsfType::u(x, _) => Some(*x as u64),
        VsfType::u0(b) => Some(*b as u64),
        VsfType::u3(x) => Some(*x as u64),
        VsfType::u4(x) => Some(*x as u64),
        VsfType::u5(x) => Some(*x as u64),
        VsfType::u6(x) => Some(*x),
        VsfType::u7(x) => u64::try_from(*x).ok(),
        _ => None,
    }
}

fn to32(v: &[u8]) -> Result<[u8; 32]> {
    v.try_into()
        .map_err(|_| Error::Corrupt(format!("hash length {} != 32", v.len())))
}

fn decode_err<E: core::fmt::Debug>(e: E) -> Error {
    Error::Corrupt(format!("vsf parse: {e:?}"))
}

/// Three-way classification. Misplaced-but-sealed entries (congruence failure) are Corrupt — a block cannot lie about its generation because the slot's expected residue is known before the read is trusted.
pub enum Classified {
    Valid(SpineEntry),
    Empty,
    Corrupt,
}

/// Classify a block READ FROM `slot` in a ring of `1 << ring_log2` slots. Pass `None` for bootstrap reads where N is not yet known (congruence deferred).
pub fn classify(block: &Block, slot: u64, ring_log2: Option<u8>) -> Classified {
    if block == &ZERO_BLOCK {
        return Classified::Empty;
    }
    if block[..4] != MAGIC {
        // Non-zero, non-VSF: trash.
        return Classified::Corrupt;
    }
    match SpineEntry::decode(block) {
        Ok(e) => {
            let r = ring_log2.unwrap_or(e.ring_log2);
            if e.ring_log2 != r {
                return Classified::Corrupt; // claims a different geometry than this ring
            }
            let n = 1u64 << r;
            if e.gen & (n - 1) != slot {
                return Classified::Corrupt; // misplaced — cannot lie about generation
            }
            Classified::Valid(e)
        }
        Err(_) => Classified::Corrupt,
    }
}

/// A spine ring over a mirrored block device, occupying blocks [base, base + N). The legacy/host profile has base = 0; the migrating profile (RING.md "Migrating Rings") re-bases the ring as residences retire.
pub struct Ring<A: BlockDev, B: BlockDev> {
    mirror: Mirror<A, B>,
    ring_log2: u8,
    base: u64,
    /// Cached head after open/append: (slot, entry).
    head: Option<(u64, SpineEntry)>,
    /// Migrating profile: the residence before this one and the first generation written here. Generations below it lie at the old base, where the fence's look back reads them ([`Self::recent_fences`]). None on the host profile and in a vault's first residence.
    prev: Option<(u64, u64)>,
    /// Pages in an erase block of the device, as an exponent, where a page cannot be rewritten in place (raw NAND); 0 where it can (a host file, managed flash), and then nothing here erases.
    erase_log2: u8,
    /// The first generation written at this base, whose residence was erased whole before it ([`Self::arrive`]); 0 for a ring that never moved.
    since: u64,
}

impl<A: BlockDev, B: BlockDev> Ring<A, B> {
    pub fn n(&self) -> u64 {
        1u64 << self.ring_log2
    }

    pub fn ring_log2(&self) -> u8 {
        self.ring_log2
    }

    pub fn head(&self) -> Option<&SpineEntry> {
        self.head.as_ref().map(|(_, e)| e)
    }

    /// The mirror, to look at (its devices' size).
    pub fn mirror_ref(&self) -> &Mirror<A, B> {
        &self.mirror
    }

    pub fn mirror(&mut self) -> &mut Mirror<A, B> {
        &mut self.mirror
    }

    pub fn into_mirror(self) -> Mirror<A, B> {
        self.mirror
    }

    /// Bootstrap: discover the ring exponent from the file itself. Slot 0 holds generation 0 from the very first commit and is rewritten every lap, so it is Valid in any vault with history; walk a few slots forward past killswitch damage. Returns None on an apparently-empty/trash region — the caller escalates to the whole-file scan (genesis rule).
    pub fn bootstrap_n(mirror: &mut Mirror<A, B>) -> Result<Option<u8>> {
        let mut buf = ZERO_BLOCK;
        let probe = (1u64 << 4).min(mirror.block_count());
        for slot in 0..probe {
            mirror.read(slot, &mut buf)?;
            if let Classified::Valid(e) = classify(&buf, slot, None) {
                return Ok(Some(e.ring_log2));
            }
        }
        Ok(None)
    }

    /// Open a ring at block 0 (legacy/host profile).
    pub fn open(mirror: Mirror<A, B>, ring_log2: u8) -> Result<Self> {
        Self::open_at(mirror, ring_log2, 0)
    }

    /// Open a ring at an arbitrary base (migrating profile) and find its head.
    pub fn open_at(mirror: Mirror<A, B>, ring_log2: u8, base: u64) -> Result<Self> {
        Self::open_residence(mirror, ring_log2, base, 0, 0, None)
    }

    /// Open a ring in a residence of the migrating profile and find its head: `erase_log2`, the pages in an erase block as an exponent (0 where pages rewrite in place); `since`, the first generation written at this base (the root entry's); `prev`, the base before this one, if the spine has moved.
    /// `since` matters to the search: the residence was erased whole and its first entry went to slot `since` modulo N, so until the first pass is complete the entries begin there and not at slot 0 ([`Self::head_search`]).
    pub fn open_residence(mirror: Mirror<A, B>, ring_log2: u8, base: u64, erase_log2: u8, since: u64, prev: Option<u64>) -> Result<Self> {
        let mut ring = Self {
            mirror,
            ring_log2,
            base,
            head: None,
            prev: prev.map(|old| (old, since)),
            erase_log2,
            since,
        };
        ring.head = ring.head_search()?;
        Ok(ring)
    }

    /// Append the next generation. Enforces the chain: gen = head+1 (or 0 at genesis), prev_hash = head's body hash (or zeros). Slot = gen & (N-1) — the congruence is by construction here and re-verified by every future read.
    pub fn append(&mut self, entry: &SpineEntry) -> Result<()> {
        match &self.head {
            Some((_, h)) => {
                if entry.gen != h.gen + 1 {
                    return Err(Error::Corrupt(format!(
                        "append gen {} after head {}",
                        entry.gen, h.gen
                    )));
                }
                if entry.prev_hash != h.body_hash() {
                    return Err(Error::Corrupt("prev_hash does not chain to head".into()));
                }
            }
            None => {
                if entry.gen != 0 {
                    return Err(Error::Corrupt(format!("genesis must be gen 0, got {}", entry.gen)));
                }
                if entry.prev_hash != [0u8; 32] {
                    return Err(Error::Corrupt("genesis prev_hash must be zeros".into()));
                }
            }
        }
        if entry.ring_log2 != self.ring_log2 {
            return Err(Error::Corrupt("entry geometry does not match ring".into()));
        }

        let slot = entry.gen & (self.n() - 1);
        let block = entry.encode();
        // Raw NAND (an erase block of more than a page): a page cannot be programmed twice, so the erase block is erased before the first entry of a lap goes into it, exactly as the root ring's is. What it held is the oldest entries of the ring, a whole lap less a block behind the head, and the vault refuses at genesis a ring too short for that to clear the rollback fence's look back.
        // Not on the first pass thru a residence: it was erased whole on arrival ([`Self::arrive`]), and its blocks are still erased until the pass comes back round to the block it started in.
        if self.erase_log2 > 0 {
            let pages = 1u64 << self.erase_log2;
            let started_in_block = self.since & (pages - 1);
            let first_pass = entry.gen >= self.since && entry.gen - self.since < self.n() - started_in_block;
            if slot & (pages - 1) == 0 && !first_pass {
                self.mirror.erase(self.base + slot, pages)?;
            }
        }
        self.mirror.write_verified(self.base + slot, &block)?;
        self.head = Some((slot, entry.clone()));
        Ok(())
    }

    /// Move the ring to a fresh residence (migrating profile). The caller has erased the whole region and recorded the move in the root ring; the cached head (an entry, not an address) rides across unchanged, and the next append lands at the new base. The old base is kept: the generations up to the head lie there, and the fence's look back reads them from it.
    pub fn arrive(&mut self, base: u64) {
        let since = self.head.as_ref().map_or(0, |(_, h)| h.gen + 1);
        self.prev = Some((self.base, since));
        self.since = since;
        self.base = base;
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    /// Plow positions of the last `k` generations (newest first) — the rollback fence input. Fewer than k exist near genesis; returns what's there.
    pub fn recent_plows(&mut self, k: u64) -> Result<Vec<u64>> {
        Ok(self.recent_entries(k)?.into_iter().map(|e| e.map(|e| e.plow).unwrap_or(0)).collect())
    }

    /// Fence budgets (reap_i + tract_blocks_i) of the last `k` generations, newest first. Each generation permits appends only into space that was already clean when it committed — see SpineEntry::fence_budget. A corrupt/lapped slot inside the window contributes 0 (maximally restrictive; heartbeat generations slide it out).
    pub fn recent_fences(&mut self, k: u64) -> Result<Vec<u64>> {
        Ok(self
            .recent_entries(k)?
            .into_iter()
            .map(|e| e.map(|e| e.fence_budget()).unwrap_or(0))
            .collect())
    }

    /// The last `k` generations' entries, newest first; None for a corrupt/lapped slot inside the window.
    fn recent_entries(&mut self, k: u64) -> Result<Vec<Option<SpineEntry>>> {
        let Some((_, head)) = &self.head else {
            return Ok(Vec::new());
        };
        let head_gen = head.gen;
        let n = self.n();
        let mut out = Vec::new();
        let mut buf = ZERO_BLOCK;
        let count = k.min(head_gen + 1);
        for back in 0..count {
            let gen = head_gen - back;
            let slot = gen & (n - 1);
            // A generation from before the spine arrived here lies in the residence before this one, which the vault holds until the look back no longer reaches it.
            let base = match self.prev {
                Some((old, since)) if gen < since => old,
                _ => self.base,
            };
            self.mirror.read(base + slot, &mut buf)?;
            match classify(&buf, slot, Some(self.ring_log2)) {
                Classified::Valid(e) if e.gen == gen => out.push(Some(e)),
                _ => out.push(None),
            }
        }
        Ok(out)
    }

    /// Find the newest valid entry: bisect on the rotated-maximum invariant, branching BOTH halves around Corrupt blocks (no pruning decision is possible on an ambiguous read). Returns None for a ring with no valid entries.
    ///
    /// The slots are searched in the order they were first written: from slot `since` modulo N round to the slot before it (slot 0 round to slot N - 1 for a ring that never moved, where `since` is 0). A residence the spine arrived in part way round holds, on its first pass, entries from that slot on and nothing before it; counted from that slot it is the same picture as a young ring that began at slot 0, and once the pass is complete any starting slot serves.
    pub fn head_search(&mut self) -> Result<Option<(u64, SpineEntry)>> {
        let n = self.n();
        self.search(0, n - 1)
    }

    fn gen_at(&mut self, slot: u64) -> Result<Classified> {
        let mut buf = ZERO_BLOCK;
        self.mirror.read(self.base + slot, &mut buf)?;
        Ok(classify(&buf, slot, Some(self.ring_log2)))
    }

    fn search(&mut self, lo: u64, hi: u64) -> Result<Option<(u64, SpineEntry)>> {
        let mask = self.n() - 1;
        let first = self.since & mask;
        let found = search_head(lo, hi, &mut |place| {
            Ok(match self.gen_at((place + first) & mask)? {
                Classified::Valid(e) => Probe::Valid(e.gen, e),
                Classified::Empty => Probe::Empty,
                Classified::Corrupt => Probe::Corrupt,
            })
        })?;
        Ok(found.map(|(place, _, e)| ((place + first) & mask, e)))
    }
}

/// What one slot of an append ring holds, to the head search: a valid entry and its generation, nothing (erased or never written: below every generation), or something that cannot be compared.
pub(crate) enum Probe<T> {
    Valid(u64, T),
    Empty,
    Corrupt,
}

/// The newest valid entry among slots `lo..=hi` of an append ring (generation g at slot g modulo the ring's length), as (slot, generation, entry): the one search the spine and the root ring share.
/// It bisects on the rotated-maximum invariant (from slot 0 up to the head the generations rise and are above everything after the head) and searches BOTH halves around a Corrupt slot, where no pruning decision is possible, keeping the higher generation.
/// A ring that is part erased is the same picture: an erased slot is Empty, which sorts below every generation exactly as a slot of the lap before does, so a whole erased block ahead of the head, a block cut short mid erase (some of its slots Empty, some still the oldest lap's entries, some noise) and an erased first block with the lap before behind it all leave the head where the bisection ends.
pub(crate) fn search_head<T>(mut lo: u64, hi: u64, at: &mut dyn FnMut(u64) -> Result<Probe<T>>) -> Result<Option<(u64, u64, T)>> {
    // Restore the anchor: advance lo past Corrupt blocks (killswitch bounds this to ~1).
    let mut lo_entry = loop {
        if lo > hi {
            return Ok(None);
        }
        match at(lo)? {
            Probe::Corrupt => lo += 1,
            Probe::Empty => break None,
            Probe::Valid(g, e) => break Some((g, e)),
        }
    };

    let mut lo_slot = lo;
    let mut hi = hi;
    while lo < hi {
        let mid = (lo + hi + 1) >> 1;
        match at(mid)? {
            Probe::Corrupt => {
                // Ambiguous: no pruning decision possible — search both halves, take the higher generation.
                let left = search_head(lo, mid - 1, at)?;
                let right = search_head(mid, hi, at)?;
                return Ok(match (left, right) {
                    (Some(x), Some(y)) => Some(if x.1 >= y.1 { x } else { y }),
                    (x, None) => x,
                    (None, y) => y,
                });
            }
            probe => {
                let mid_gen = match &probe {
                    Probe::Valid(g, _) => Some(*g),
                    _ => None,
                };
                let lo_gen = lo_entry.as_ref().map(|(g, _)| *g);
                if mid_gen > lo_gen {
                    lo = mid;
                    lo_slot = mid;
                    lo_entry = match probe {
                        Probe::Valid(g, e) => Some((g, e)),
                        _ => None,
                    };
                } else {
                    hi = mid - 1;
                }
            }
        }
    }
    Ok(lo_entry.map(|(g, e)| (lo_slot, g, e)))
}

/// Generic "is anything real here" check for the whole-file trash scan: RÅ magic + self-hash valid, ANY schema (spine entries, HAMT nodes, furrows all count). 2^-256 false-positive rate — a valid block is its own proof.
pub fn block_is_sealed(block: &Block) -> bool {
    if block[..4] != MAGIC {
        return false;
    }
    let mut ptr = 4usize;
    let Ok(VsfType::hp(stored)) = parse(block, &mut ptr) else {
        return false;
    };
    if block.get(ptr) != Some(&b'>') {
        return false;
    }
    blake3::hash(&block[ptr + 1..]).as_bytes() == stored.as_slice()
}

/// Whole-file scan (genesis rule): true if ANY 4KB block on the device is a sealed VSF document. Cost ~tens of ms for host vaults; paid only on the path that ends in "this file contains nothing".
pub fn any_sealed_block<D: BlockDev>(dev: &mut D) -> Result<bool> {
    let mut buf = ZERO_BLOCK;
    for lba in 0..dev.block_count() {
        dev.read(lba, &mut buf)?;
        if block_is_sealed(&buf) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Zero the ring region (Corrupt → Empty) so post-genesis head searches never pay branch-on-corrupt tax for stale wreckage. Used only after the whole-file scan proved emptiness.
pub fn zero_ring<A: BlockDev, B: BlockDev>(mirror: &mut Mirror<A, B>, ring_log2: u8) -> Result<()> {
    zero_ring_at(mirror, ring_log2, 0)
}

/// Zero a ring region at an arbitrary base — genesis, and residence preparation before a migration.
pub fn zero_ring_at<A: BlockDev, B: BlockDev>(
    mirror: &mut Mirror<A, B>,
    ring_log2: u8,
    base: u64,
) -> Result<()> {
    for slot in 0..(1u64 << ring_log2) {
        mirror.write_verified(base + slot, &ZERO_BLOCK)?;
    }
    Ok(())
}

// ============================================================================ root ring (migrating profile) ==========================================

/// The root ring's geometry: a board value the embedder gives at every open and at genesis.
/// It is never discovered from the device: a reader must know which blocks are the ring, and where an erase block ends, before it reads the first of them.
///
/// The ring is an append ring of whole erase blocks, at least two (the owner, 2026-12-10).
/// Why not the four fixed slots it was: raw NAND cannot rewrite a page in place, and four adjacent 4 KiB slots share one erase block, so rewriting one of them erases the newest valid entry with it; the same cells would also take every erase the ring ever makes.
/// Only the newest root entry points at the live spine, the older ones are history, not copies, so the newest must survive every step of writing its successor: with two erase blocks or more, the block being erased is never the one that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootGeometry {
    block_pages_log2: u8,
    blocks_log2: u8,
}

impl RootGeometry {
    /// The least the design allows, and what managed flash uses: two erase blocks of one page each.
    pub const SMALLEST: RootGeometry = RootGeometry { block_pages_log2: 0, blocks_log2: 1 };

    /// A ring of `1 << blocks_log2` erase blocks of `1 << block_pages_log2` pages (4 KiB blocks) each.
    pub fn new(block_pages_log2: u8, blocks_log2: u8) -> Result<Self> {
        // WHY/PROOF: a ring of one erase block has nowhere to keep the newest entry while that block is erased for the next one, so every lap would pass thru a moment with no root at all.
        if blocks_log2 == 0 {
            return Err(Error::Corrupt("root ring of one erase block: the newest entry would be erased with it".into()));
        }
        // WHY/PROOF: the two exponents are added and shifted into a u64 block count; a sum of 64 or more is a shift past the type (a panic in debug, a wrapped count in release), and a ring of 2^32 pages is already 16 TiB.
        if block_pages_log2 as u32 + blocks_log2 as u32 > 32 {
            return Err(Error::Corrupt(format!("root ring of 2^{} pages", block_pages_log2 as u32 + blocks_log2 as u32)));
        }
        Ok(Self { block_pages_log2, blocks_log2 })
    }

    pub fn block_pages_log2(&self) -> u8 {
        self.block_pages_log2
    }

    pub fn blocks_log2(&self) -> u8 {
        self.blocks_log2
    }

    /// Pages in one erase block.
    pub fn block_pages(&self) -> u64 {
        1u64 << self.block_pages_log2
    }

    /// Pages in the whole ring: the blocks `0..pages()` of each device, and where the tract begins.
    pub fn pages(&self) -> u64 {
        1u64 << (self.block_pages_log2 + self.blocks_log2)
    }
}

/// Root schema identifier.
pub const SCHEMA_ROOT: &str = "manifestus.root";

/// One root entry: where the spine ring lives now, where it lived before and where it goes next, plus the residency bookkeeping that decides when it moves.
/// A residence is a run of `1 << ring_log2` blocks of the tract's own clean space (the owner, 2026-12-10: no band), named here by its first block on the device; the tract begins right after the root ring.
#[derive(Debug, Clone, PartialEq)]
pub struct RootEntry {
    pub gen: u64,
    /// hp of the previous root entry's body; first migration chain start = [0u8; 32].
    pub prev_hash: [u8; 32],
    /// The root ring's own geometry, as the writer was given it: a reader given another board's value is told so instead of reading a ring that is not there.
    pub geometry: RootGeometry,
    /// Spine ring exponent (N = 1 << r) — identical at every residence.
    pub ring_log2: u8,
    /// CURRENT spine residence base (absolute block).
    pub at: u64,
    /// PREVIOUS spine residence base — the A/B fallback at boot.
    pub was: u64,
    /// Spine generation at arrival: rotations here = (spine_gen - since) >> ring_log2.
    pub since: u64,
    /// The residence reserved ahead for the next move (absolute block), so a migration never has to find a clean run. None while the tract has had no room for one: the vault tries again at later commits, and a migration that comes due meanwhile is put off.
    pub next: Option<u64>,
    /// Rotations per residence before migrating.
    pub residency: u64,
    pub eagle_time: i64,
    /// The try-once mark: the BLAKE3 of the kernel a boot was about to start while that kernel stood unproven ([`append_tried`]). None where no boot has recorded one.
    /// It says something only while it names the active kernel and that kernel is unproven ([`TryOnceMark`]); naming any other kernel it is history. Every later root entry carries it forward as it stands, so a move of the spine does not forget a trial, and [`Vault::activate_kernel`](crate::Vault::activate_kernel) of the kernel it names drops it (the kernel is to be tried again).
    /// Written only when present, as `next` is: an entry with none has the bytes it had before the field existed.
    pub tried: Option<[u8; 32]>,
}

impl RootEntry {
    pub fn encode(&self) -> Block {
        let mut buf = ZERO_BLOCK;
        buf[..4].copy_from_slice(&MAGIC);
        let hp_placeholder = VsfType::hp(vec![0u8; 32]).flatten();
        let hp_len = hp_placeholder.len();
        buf[4..4 + hp_len].copy_from_slice(&hp_placeholder);
        buf[4 + hp_len] = b'>';
        let body_start = 4 + hp_len + 1;
        let mut cursor = body_start;
        let mut put = |bytes: Vec<u8>, cursor: &mut usize| {
            buf[*cursor..*cursor + bytes.len()].copy_from_slice(&bytes);
            *cursor += bytes.len();
        };
        put(VsfType::d(vsf::Ascii::lit(SCHEMA_ROOT)).flatten(), &mut cursor);
        let pairs: Vec<(&str, VsfType)> = vec![
            ("gen", VsfType::u(self.gen as usize, false)),
            ("prev", VsfType::hp(self.prev_hash.to_vec())),
            ("erase", VsfType::u(self.geometry.block_pages_log2 as usize, false)),
            ("blocks", VsfType::u(self.geometry.blocks_log2 as usize, false)),
            ("ring", VsfType::u(self.ring_log2 as usize, false)),
            ("at", VsfType::u(self.at as usize, false)),
            ("was", VsfType::u(self.was as usize, false)),
            ("since", VsfType::u(self.since as usize, false)),
            ("stay", VsfType::u(self.residency as usize, false)),
            ("time", VsfType::e(EtType::e6(self.eagle_time))),
        ];
        // `next` is written only when a residence is reserved: no reserved number stands for "none".
        let next = self.next.map(|n| ("next", VsfType::u(n as usize, false)));
        // `tried` last, and likewise only when present: a boot path with no allocator makes the entry that carries it from the newest entry's own bytes, every other pair in the order it found them, and this one at the end (ferros crates/seedcore).
        let tried = self.tried.map(|h| ("tried", VsfType::hb(h.to_vec())));
        for (name, value) in pairs.into_iter().chain(next).chain(tried) {
            put(VsfType::d(vsf::Ascii::name(name)).flatten(), &mut cursor);
            put(value.flatten(), &mut cursor);
        }
        debug_assert!(cursor < BLOCK, "root entry overflowed 4KB");
        let hash = blake3::hash(&buf[body_start..]);
        let hp = VsfType::hp(hash.as_bytes().to_vec()).flatten();
        buf[4..4 + hp_len].copy_from_slice(&hp);
        buf
    }

    pub fn decode(block: &Block) -> Result<Self> {
        if block[..4] != MAGIC {
            return Err(Error::BadMagic);
        }
        let mut ptr = 4usize;
        let VsfType::hp(stored) = parse(block, &mut ptr).map_err(decode_err)? else {
            return Err(Error::Corrupt("expected hp after magic".into()));
        };
        if block.get(ptr) != Some(&b'>') {
            return Err(Error::Corrupt("expected '>' after hp".into()));
        }
        ptr += 1;
        if blake3::hash(&block[ptr..]).as_bytes() != stored.as_slice() {
            return Err(Error::Seal);
        }
        let VsfType::d(schema) = parse(block, &mut ptr).map_err(decode_err)? else {
            return Err(Error::Corrupt("expected schema id".into()));
        };
        if schema != SCHEMA_ROOT {
            return Err(Error::Corrupt(format!("foreign schema: {schema}")));
        }
        let mut gen = None;
        let mut prev = None;
        let mut erase = None;
        let mut blocks = None;
        let mut ring = None;
        let mut at = None;
        let mut was = None;
        let mut since = None;
        let mut next = None;
        let mut stay = None;
        let mut time = None;
        let mut tried = None;
        while block.get(ptr) == Some(&b'd') {
            let VsfType::d(name) = parse(block, &mut ptr).map_err(decode_err)? else {
                return Err(Error::Corrupt("expected field name".into()));
            };
            let value = parse(block, &mut ptr).map_err(decode_err)?;
            match (name.as_str(), value) {
                ("gen", v) if as_u64(&v).is_some() => gen = as_u64(&v),
                ("prev", VsfType::hp(h)) => prev = Some(to32(&h)?),
                ("tried", VsfType::hb(h)) => tried = Some(to32(&h)?),
                ("erase", v) if as_u64(&v).is_some() => erase = as_u64(&v),
                ("blocks", v) if as_u64(&v).is_some() => blocks = as_u64(&v),
                ("ring", v) if as_u64(&v).is_some() => ring = as_u64(&v),
                ("at", v) if as_u64(&v).is_some() => at = as_u64(&v),
                ("was", v) if as_u64(&v).is_some() => was = as_u64(&v),
                ("since", v) if as_u64(&v).is_some() => since = as_u64(&v),
                ("next", v) if as_u64(&v).is_some() => next = as_u64(&v),
                ("stay", v) if as_u64(&v).is_some() => stay = as_u64(&v),
                ("time", VsfType::e(EtType::e6(t))) => time = Some(t),
                _ => {}
            }
        }
        let erase = erase.ok_or_else(|| Error::Corrupt("root: missing erase".into()))?;
        let blocks = blocks.ok_or_else(|| Error::Corrupt("root: missing blocks".into()))?;
        let ring = ring.ok_or_else(|| Error::Corrupt("root: missing ring".into()))?;
        // WHY/PROOF: the three exponents are read off the block, whose seal is an unkeyed hash; each is narrowed to a u8 and shifted by, so a crafted 2^8 + 4 would pass as 4 and a crafted 200 would shift past the type. `RootGeometry::new` holds the first two; the ring's is held as SpineEntry::decode holds it.
        if erase > 32 || blocks > 32 || ring == 0 || ring > 32 {
            return Err(Error::Corrupt(format!("root: exponents erase {erase} blocks {blocks} ring {ring}")));
        }
        Ok(Self {
            gen: gen.ok_or_else(|| Error::Corrupt("root: missing gen".into()))?,
            prev_hash: prev.ok_or_else(|| Error::Corrupt("root: missing prev".into()))?,
            geometry: RootGeometry::new(erase as u8, blocks as u8)?,
            ring_log2: ring as u8,
            at: at.ok_or_else(|| Error::Corrupt("root: missing at".into()))?,
            was: was.ok_or_else(|| Error::Corrupt("root: missing was".into()))?,
            since: since.ok_or_else(|| Error::Corrupt("root: missing since".into()))?,
            next,
            residency: stay.ok_or_else(|| Error::Corrupt("root: missing stay".into()))?,
            eagle_time: time.ok_or_else(|| Error::Corrupt("root: missing time".into()))?,
            tried,
        })
    }

    /// hp of this entry's encoded body — the NEXT root entry's prev_hash.
    pub fn body_hash(&self) -> [u8; 32] {
        let block = self.encode();
        let mut ptr = 4usize;
        let _ = parse(&block, &mut ptr);
        ptr += 1;
        *blake3::hash(&block[ptr..]).as_bytes()
    }
}

/// One root slot classified, as the spine's slots are: a sealed root entry of this geometry at the slot its generation names is Valid, a zero block is Empty, anything else Corrupt.
fn probe_root(block: &Block, slot: u64, geometry: RootGeometry) -> Probe<RootEntry> {
    if block == &ZERO_BLOCK {
        return Probe::Empty;
    }
    match RootEntry::decode(block) {
        Ok(e) if e.geometry == geometry && e.gen & (geometry.pages() - 1) == slot => Probe::Valid(e.gen, e),
        _ => Probe::Corrupt,
    }
}

/// The newest valid root entry on one device, or None (an empty device, or one that is not of the migrating profile): the spine's own binary search ([`search_head`]) over the ring's pages, which may be part erased.
/// `geometry` is the embedder's board value; an entry written under another geometry is not valid here.
pub fn read_root<D: BlockDev>(dev: &mut D, geometry: RootGeometry) -> Result<Option<RootEntry>> {
    // WHY the min: a device shorter than the ring (an empty file about to be refused, a truncated copy) has no blocks past its end to read; the slots it does have are searched and the caller's own size check says the rest.
    let pages = geometry.pages().min(dev.block_count());
    if pages == 0 {
        return Ok(None);
    }
    let mut buf = ZERO_BLOCK;
    let found = search_head(0, pages - 1, &mut |slot| {
        dev.read(slot, &mut buf)?;
        Ok(probe_root(&buf, slot, geometry))
    })?;
    Ok(found.map(|(_, _, e)| e))
}

/// The newest valid root entry of a mirror: each present copy searched ([`read_root`]), the higher generation kept.
/// An append torn on one copy leaves that copy one entry behind the other until the next append or a replication pass; reading both means the session starts from the entry that was written, whichever copy holds it.
pub fn read_root_mirrored<A: BlockDev, B: BlockDev>(mirror: &mut Mirror<A, B>, geometry: RootGeometry) -> Result<Option<RootEntry>> {
    let (a, b) = mirror.devices();
    let ra = match a {
        Some(a) => read_root(a, geometry)?,
        None => None,
    };
    let rb = match b {
        Some(b) => read_root(b, geometry)?,
        None => None,
    };
    Ok(match (ra, rb) {
        (Some(x), Some(y)) => Some(if x.gen >= y.gen { x } else { y }),
        (x, None) => x,
        (None, y) => y,
    })
}

/// Append a root entry at the page its generation names (generation modulo the ring's pages), on every present device, each verified before the next ([`Mirror::write_verified`]).
/// When that page is the first of its erase block the whole block is erased first ([`Mirror::erase`]): the block holds the oldest entries of the ring, and the newest entry is the last page of the block before it, which no step here touches.
/// A crash mid erase, after the erase and before the write, or with the write torn on one copy therefore leaves the entry before this one valid and findable ([`read_root`]).
///
/// A page that is not the first of its block and does not read erased on every present copy is passed over: the entry takes the next generation, and with it the next page, until it meets an erased page or a block's first (which is erased for it). That is the page an append was torn on before a power cut: it holds no valid entry, and on raw NAND it cannot be programmed a second time. `entry.gen` is the generation written when this returns; the search reads round the page left behind as it reads round any corrupt one.
pub fn append_root<A: BlockDev, B: BlockDev>(
    mirror: &mut Mirror<A, B>,
    geometry: RootGeometry,
    entry: &mut RootEntry,
) -> Result<()> {
    if entry.geometry != geometry {
        return Err(Error::Corrupt("root entry of another geometry than its ring".into()));
    }
    mirror.drain()?;
    // It ends: the generation rises a page at a time and reaches a block's first page within one erase block.
    loop {
        let slot = entry.gen & (geometry.pages() - 1);
        if slot & (geometry.block_pages() - 1) == 0 {
            mirror.erase(slot, geometry.block_pages())?;
            return mirror.write_verified(slot, &entry.encode());
        }
        let mut erased = true;
        let mut buf = ZERO_BLOCK;
        let (a, b) = mirror.devices();
        if let Some(a) = a {
            a.read(slot, &mut buf)?;
            erased &= buf == ZERO_BLOCK;
        }
        if let Some(b) = b {
            b.read(slot, &mut buf)?;
            erased &= buf == ZERO_BLOCK;
        }
        if erased {
            return mirror.write_verified(slot, &entry.encode());
        }
        entry.gen += 1;
    }
}

/// Record the try-once mark: append a root entry that is the newest one again, naming `kernel` as tried ([`RootEntry::tried`]). What a boot does before it starts an unproven kernel, by the ring's own append ([`append_root`]: both copies, each verified, the entry before it intact at every step).
/// Everything else of the newest entry is carried as it stands, its time too (a boot may have no clock): only the generation, the chain hash and the mark change.
/// Returns the entry written. Refused where the device has no root entry.
pub fn append_tried<A: BlockDev, B: BlockDev>(mirror: &mut Mirror<A, B>, geometry: RootGeometry, kernel: &[u8; 32]) -> Result<RootEntry> {
    let Some(newest) = read_root_mirrored(mirror, geometry)? else {
        return Err(Error::Corrupt("no root entry to record a trial after".into()));
    };
    let mut marked = RootEntry { gen: newest.gen + 1, prev_hash: newest.body_hash(), tried: Some(*kernel), ..newest };
    append_root(mirror, geometry, &mut marked)?;
    Ok(marked)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(tract_blocks: u64, plow: u64, reap: Option<u64>) -> SpineEntry {
        SpineEntry {
            gen: 3,
            prev_hash: [1u8; 32],
            ring_log2: 8,
            tract_blocks,
            hamt_hash: [2u8; 32],
            hamt_lba: 0,
            plow,
            reap,
            live: 0,
            eagle_time: 1,
            kernels: Kernels::default(),
            held: None,
            woven: 0,
        }
    }

    fn decoded(e: &SpineEntry) -> Result<SpineEntry> {
        SpineEntry::decode(&e.encode())
    }

    /// LIB-06: a sealed entry whose geometry would divide by zero, wrap the fence, or break the cursor invariant is Corrupt at decode, so it never classifies Valid and never becomes a head.
    #[test]
    fn crafted_geometry_is_refused_at_decode() {
        assert!(decoded(&entry(1 << 10, 12, Some(4))).is_ok(), "a sound entry decodes");
        assert!(decoded(&entry(1 << 10, 12, None)).is_ok(), "a legacy entry without a reap decodes");
        assert!(matches!(decoded(&entry(0, 0, Some(0))), Err(Error::Corrupt(_))), "a tract of zero blocks");
        assert!(matches!(decoded(&entry(1 << 10, 4, Some(12))), Err(Error::Corrupt(_))), "reap past the plow");
        assert!(matches!(decoded(&entry(1 << 4, 40, Some(4))), Err(Error::Corrupt(_))), "plow more than a tract past the reap");
        assert!(matches!(decoded(&entry(1 << 4, u64::MAX - 4, Some(u64::MAX - 8))), Err(Error::Corrupt(_))), "plow + tract overflows");
        // The classifier agrees: the block is Corrupt, not Valid, at its own slot.
        let block = entry(0, 0, Some(0)).encode();
        assert!(matches!(classify(&block, 3, Some(8)), Classified::Corrupt));
    }

    /// A sealed block of `schema` with `pairs` as its fields, laid out as the two encoders lay theirs: for the values a typed entry cannot hold (an exponent above a u8).
    fn sealed(schema: &'static str, pairs: Vec<(&str, VsfType)>) -> Block {
        let mut buf = ZERO_BLOCK;
        buf[..4].copy_from_slice(&MAGIC);
        let hp_len = VsfType::hp(vec![0u8; 32]).flatten().len();
        buf[4 + hp_len] = b'>';
        let body_start = 4 + hp_len + 1;
        let mut cursor = body_start;
        let mut bytes = VsfType::d(vsf::Ascii::lit(schema)).flatten();
        for (name, value) in pairs {
            bytes.extend(VsfType::d(vsf::Ascii::name(name)).flatten());
            bytes.extend(value.flatten());
        }
        buf[cursor..cursor + bytes.len()].copy_from_slice(&bytes);
        cursor += bytes.len();
        assert!(cursor < BLOCK);
        let hp = VsfType::hp(blake3::hash(&buf[body_start..]).as_bytes().to_vec()).flatten();
        buf[4..4 + hp_len].copy_from_slice(&hp);
        buf
    }

    fn spine_block(ring: usize) -> Block {
        sealed(
            SCHEMA,
            vec![
                ("gen", VsfType::u(3, false)),
                ("prev", VsfType::hp(vec![1u8; 32])),
                ("ring", VsfType::u(ring, false)),
                ("tract", VsfType::u(1 << 10, false)),
                ("hamt", VsfType::hp(vec![2u8; 32])),
                ("hamtat", VsfType::u(0, false)),
                ("plow", VsfType::u(12, false)),
                ("live", VsfType::u(0, false)),
                ("time", VsfType::e(EtType::e6(1))),
                ("reap", VsfType::u(4, false)),
            ],
        )
    }

    fn root_block(erase: usize, blocks: usize, ring: usize) -> Block {
        sealed(
            SCHEMA_ROOT,
            vec![
                ("gen", VsfType::u(0, false)),
                ("prev", VsfType::hp(vec![0u8; 32])),
                ("erase", VsfType::u(erase, false)),
                ("blocks", VsfType::u(blocks, false)),
                ("ring", VsfType::u(ring, false)),
                ("at", VsfType::u(2, false)),
                ("was", VsfType::u(2, false)),
                ("since", VsfType::u(0, false)),
                ("stay", VsfType::u(2, false)),
                ("time", VsfType::e(EtType::e6(1))),
            ],
        )
    }

    /// The helper writes what the encoders write: a block it makes with an entry's own values is that entry's block, so the refusals below are of the one field changed and nothing else.
    #[test]
    fn the_hand_sealed_blocks_are_the_encoders_blocks() {
        assert_eq!(spine_block(8), entry(1 << 10, 12, Some(4)).encode());
        let root = RootEntry { gen: 0, prev_hash: [0; 32], geometry: RootGeometry::new(0, 1).unwrap(), ring_log2: 8, at: 2, was: 2, since: 0, next: None, residency: 2, eagle_time: 1, tried: None };
        assert_eq!(root_block(0, 1, 8), root.encode());
        assert_eq!(RootEntry::decode(&root_block(0, 1, 8)).unwrap(), root);
    }

    /// A spine entry's ring exponent is held to its range before it is narrowed: 2^8 + 8 is not 8.
    #[test]
    fn a_spine_ring_exponent_past_a_byte_is_refused() {
        assert_eq!(SpineEntry::decode(&spine_block(8)).unwrap().ring_log2, 8);
        for ring in [0, 33, 255, 256, 256 + 8, (1 << 16) + 8, (1usize << 32) + 8] {
            assert!(matches!(SpineEntry::decode(&spine_block(ring)), Err(Error::Corrupt(_))), "ring {ring}");
            assert!(matches!(classify(&spine_block(ring), 3, None), Classified::Corrupt), "ring {ring} classified");
        }
    }

    /// The root entry's erase block exponent, wide.
    #[test]
    fn a_root_erase_exponent_past_a_byte_is_refused() {
        for erase in [33, 256, 256 + 1, (1usize << 32) + 1] {
            assert!(matches!(RootEntry::decode(&root_block(erase, 1, 8)), Err(Error::Corrupt(_))), "erase {erase}");
        }
        assert!(RootEntry::decode(&root_block(1, 1, 8)).is_ok());
    }

    /// The root entry's block count exponent, wide; a ring of one erase block is refused too.
    #[test]
    fn a_root_blocks_exponent_past_a_byte_is_refused() {
        for blocks in [0, 33, 256 + 1, (1usize << 32) + 1] {
            assert!(matches!(RootEntry::decode(&root_block(0, blocks, 8)), Err(Error::Corrupt(_))), "blocks {blocks}");
        }
    }

    /// The root entry's spine ring exponent, wide.
    #[test]
    fn a_root_ring_exponent_past_a_byte_is_refused() {
        for ring in [0, 33, 256 + 8, (1usize << 32) + 8] {
            assert!(matches!(RootEntry::decode(&root_block(0, 1, ring)), Err(Error::Corrupt(_))), "ring {ring}");
        }
    }
}
