//! The host profile's bytes on the device, held still: a vault made by a fixed run of calls is the same image, byte for byte, as the engine made before the root ring, the residences in the tract and the kernel's place were built (the owner, 2026-12-10: every existing vault is the host profile and must keep opening and working unchanged).
//!
//! The run stays clear of a reap of furrows on purpose: their owners are walked in a hash table's order, which is not the same from run to run, and the image would differ for a reason that is not a format change.
//! It does run one reap window (16 blocks, by the dead-space trigger), over lone values and nodes.

use manifestus::{DeletePolicy, FileDev, Mirror, Vault, HOST_RING_LOG2};
use tempfile::TempDir;

const BLOCKS: u64 = (1 << HOST_RING_LOG2) + (1 << 9);

fn key(i: u64) -> [u8; 32] {
    *blake3::hash(&i.to_le_bytes()).as_bytes()
}

/// A value of `len` bytes that no two indices share.
fn val(i: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut reader = blake3::Hasher::new().update(&i.to_le_bytes()).finalize_xof();
    out.resize(len, 0);
    reader.fill(&mut out);
    out
}

/// The fixed run: genesis, lone values, a value of several furrows, an overwrite, a delete, a batch, a reopen, a grow and one more put.
fn make(pa: &std::path::Path, pb: &std::path::Path) {
    {
        let a = FileDev::create(pa, BLOCKS).unwrap();
        let b = FileDev::create(pb, BLOCKS).unwrap();
        let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 1_000, DeletePolicy::UnlinkOnly).unwrap();
        for i in 0..8u64 {
            v.put(&key(i), &val(i, 40 + i as usize * 300), 1_001 + i as i64).unwrap();
        }
        v.put(&key(100), &val(100, 50_000), 1_100).unwrap();
        v.put(&key(3), &val(33, 900), 1_101).unwrap();
        assert!(v.delete(&key(5), 1_102).unwrap());
        let (k0, k1, v0, v1) = (key(200), key(201), val(200, 5_000), val(201, 77));
        v.put_batch(&[(&k0, &v0), (&k1, &v1)], 1_103).unwrap();
    }
    let a = FileDev::open(pa).unwrap();
    let b = FileDev::open(pb).unwrap();
    let mut v = Vault::open(Mirror::new(a, b), HOST_RING_LOG2, 2_000, DeletePolicy::UnlinkOnly).unwrap();
    v.put(&key(300), &val(300, 12_345), 2_001).unwrap();
    v.grow(v.tract_blocks() << 1, 2_002).unwrap();
    v.put(&key(301), &val(301, 10), 2_003).unwrap();
    assert_eq!(v.get(&key(100)).unwrap(), Some(val(100, 50_000)));
}

/// BLAKE3 of a copy's whole image (the two copies are the same image), captured from the engine at 01f367f (2026-12-10, before the change).
/// Still the image with the packs in the engine (2026-12-13): the run's reap window packs nothing unless the embedder turns packing on (`Vault::set_packing`), and this run does not. With it on the image is another from that window on.
/// Changed once, 2026-12-28, on the owner's word for puts before the open's walk (`Vault::puts_early`): every spine entry now says its held runs (`xn`, then `xs` and `xc` for each), four bytes on a vault with no extent. Nothing else of the image moved: the image before was [49, 143, 17, 254, 93, 243, 229, 130, ...], and an engine from before reads the new entries, passing over the names it does not know.
const IMAGE: [u8; 32] = [242, 239, 251, 15, 34, 54, 177, 222, 223, 15, 122, 154, 159, 219, 50, 129, 175, 43, 29, 236, 138, 31, 74, 180, 180, 138, 30, 227, 10, 254, 183, 160];

#[test]
fn host_profile_image_is_byte_for_byte_what_it_was() {
    let dir = TempDir::new().unwrap();
    let (pa, pb) = (dir.path().join("a.vsf"), dir.path().join("b.vsf"));
    make(&pa, &pb);
    let a = *blake3::hash(&std::fs::read(&pa).unwrap()).as_bytes();
    let b = *blake3::hash(&std::fs::read(&pb).unwrap()).as_bytes();
    assert_eq!(a, IMAGE, "the first copy's image changed: the host profile's bytes on the device are not what they were");
    assert_eq!(b, IMAGE, "the second copy's image changed");
}
