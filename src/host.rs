//! Host file-backed block device.
//!
//! The file offset grid IS the block grid: `pwrite(4096, lba * 4096)` covers whole filesystem blocks on every modern fs, reaching the device as whole-sector writes — same property the kernel profile gets from raw LBAs.
//!
//! Page cache vs the verify discipline: a buffered read-back verifies RAM, not media — verification theater. FileDev therefore opens O_DIRECT on Linux/Android (4096-aligned scratch buffer satisfies the alignment contract), F_NOCACHE on macOS (Darwin has no O_DIRECT), and falls back to buffered + a data-sync flush everywhere else — Windows (std exposes no cache-bypass) and O_DIRECT-refusing filesystems (tmpfs in CI). [`FileDev::direct`] reports which mode is live.
//!
//! The warm descriptor (2026-12-27): where the first descriptor is O_DIRECT, a second one on the same file is read-only and buffered, and only [`BlockDev::read_many_warm`] reads by it. The open's index walk is its one caller: every block it reads is checked against the hash its parent names, and one that does not check is read again by the first descriptor before the walk decides anything on it, so a page the host kept from before a block was written costs one more read and can hide nothing. Nothing is ever written by it and no read-back goes by it, so a write is still verified against the media. What it buys: the walk of an index the host has read before comes from RAM (Photon's desktop vault, 11.8 thousand blocks: 4.3 s an open by the first descriptor, where reads in flight together gain nothing).
//!
//! Durability: `flush` is fdatasync on Linux/Android, F_FULLFSYNC on macOS (Darwin's plain fsync does not flush the drive cache), and `File::sync_data` (→ FlushFileBuffers) on Windows.
//!
//! Positioned I/O: Unix uses `FileExt::{read_exact_at, write_all_at}` (these loop internally); Windows uses `FileExt::{seek_read, seek_write}` looped here to fill a whole block (the Windows calls may return short).
//!
//! Torn writes: 4KB atomicity is never assumed. A torn block reads as Corrupt at the validation layer (BLAKE3 fails) and the killswitch theorems handle it.

use std::fs::{File, OpenOptions};
// `as_raw_fd` is only reached by the raw libc calls: macOS F_FULLFSYNC / F_NOCACHE and linux/android fallocate. Other unix-ish targets (Redox) take none of those paths, so gate the import to exactly where it's used or it warns there.
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::block::{Block, BlockDev, BLOCK};
#[cfg(test)]
use crate::block::ZERO_BLOCK;
use crate::error::{Error, Result};

/// O_DIRECT requires buffer alignment to the logical block size; 4096 satisfies every real device. (Unused on Windows, which is always buffered, but cheap to keep.)
#[repr(C, align(4096))]
struct AlignedBlock([u8; BLOCK]);

pub struct FileDev {
    file: File,
    blocks: u64,
    direct: bool,
    scratch: Box<AlignedBlock>,
    /// The aligned bounce buffer for runs (O_DIRECT wants aligned memory), grown to the longest run seen.
    run: Vec<AlignedBlock>,
    /// A second, read-only, BUFFERED descriptor on the same file, held where the first one bypasses the page cache: [`BlockDev::read_many_warm`] reads by it (the module doc, "The warm descriptor").
    warm: Option<File>,
}

impl FileDev {
    /// Create the device file at `blocks` 4KB blocks (zeroed), or ADOPT an existing one (growing it to at least `blocks` if short, never truncating). The path is passless-derived — a 43-char blake3 name in our app dir is definitionally ours — so there is no foreign file to protect at this layer. Data-aware protection lives at the ring level: genesis only over zero-Valid rings, decided at mirror scope.
    ///
    /// On Unix the file is created mode 0600 (the one defense against other local users, since machine identity is shared across UIDs and crypto cannot help there — README threat model). Windows leans on the per-user profile ACL instead.
    pub fn create(path: &Path, blocks: u64) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let f = opts.open(path)?;
        let len = f.metadata()?.len();
        let want = blocks * BLOCK as u64;
        if len < want {
            preallocate(&f, want)?;
        }
        f.sync_all()?;
        drop(f);
        Self::open(path)
    }

    /// Open an existing device file. Length must be block-aligned — anything else was not written by us.
    pub fn open(path: &Path) -> Result<Self> {
        let (file, direct) = open_rw(path)?;
        lock_exclusive(&file, path)?;
        let len = file.metadata()?.len();
        if len % BLOCK as u64 != 0 {
            return Err(Error::Corrupt(format!(
                "file length {} is not 4KB-aligned — not a manifestus device",
                len
            )));
        }
        Ok(Self {
            file,
            blocks: len / BLOCK as u64,
            direct,
            scratch: Box::new(AlignedBlock([0u8; BLOCK])),
            run: Vec::new(),
            warm: if direct { open_warm(path) } else { None },
        })
    }

    /// Extend the file to `new_blocks` (zeroed, preallocated). Tract growth: fallocate first, commit the new geometry in a spine entry second — power loss between the two leaves unclaimed zeros, which is harmless.
    pub fn grow(&mut self, new_blocks: u64) -> Result<()> {
        // At-or-below current is a NO-OP, never an error — by this file's own design: a crash between fallocate and the spine commit leaves the file LARGER than the committed geometry ("unclaimed zeros, harmless"), so the next legitimate grow computes a need smaller than the file and must simply find it already satisfied. The old refusal turned that harmless crash residue into a permanent wound: every chains persist on the Mac failed "grow cannot shrink: 35072 -> 18752" against a 143MB file whose committed tract was ~9K blocks (field 2026-08-27).
        if new_blocks <= self.blocks {
            return Ok(());
        }
        preallocate(&self.file, new_blocks * BLOCK as u64)?;
        self.file.sync_all()?;
        self.blocks = new_blocks;
        Ok(())
    }

    /// True when I/O bypasses the page cache (O_DIRECT / F_NOCACHE) — read-back verification reaches media. False = buffered (Windows, or the O_DIRECT-refused fallback): verification still catches wrong-offset and short-write bugs, but reads may be served from cache.
    pub fn direct(&self) -> bool {
        self.direct
    }

    fn bounds(&self, lba: u64) -> Result<()> {
        if lba >= self.blocks {
            Err(Error::Bounds(lba))
        } else {
            Ok(())
        }
    }

    /// Bounds of a run of `n` blocks from `lba`, formed without a sum.
    fn bounds_run(&self, lba: u64, n: usize) -> Result<()> {
        // WHY/PROOF: a run's lba reaches the device from pointers read off blocks (the tract adds its base to a furrow position); `lba + n - 1` wrapped for an lba near u64::MAX and passed `bounds`, so the I/O went to an unrelated block; checking lba first makes `blocks - lba` defined.
        if lba >= self.blocks || n as u64 > self.blocks - lba {
            Err(Error::Bounds(lba))
        } else {
            Ok(())
        }
    }
}

impl BlockDev for FileDev {
    fn block_count(&self) -> u64 {
        self.blocks
    }

    fn read(&mut self, lba: u64, buf: &mut Block) -> Result<()> {
        self.bounds(lba)?;
        let off = lba * BLOCK as u64;
        if self.direct {
            // O_DIRECT contract: aligned buffer, aligned offset, aligned length. Caller's buf may be unaligned — bounce thru the aligned scratch.
            read_block_at(&self.file, &mut self.scratch.0, off)?;
            buf.copy_from_slice(&self.scratch.0);
        } else {
            read_block_at(&self.file, buf, off)?;
        }
        Ok(())
    }

    fn write(&mut self, lba: u64, buf: &Block) -> Result<()> {
        self.bounds(lba)?;
        let off = lba * BLOCK as u64;
        if self.direct {
            self.scratch.0.copy_from_slice(buf);
            write_block_at(&self.file, &self.scratch.0, off)?;
        } else {
            write_block_at(&self.file, buf, off)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            // Darwin's fsync does not flush the drive cache; F_FULLFSYNC does.
            let r = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_FULLFSYNC) };
            if r != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            // Linux/Android: fdatasync. Windows: FlushFileBuffers. Both reached via sync_data.
            self.file.sync_data()?;
            Ok(())
        }
    }

    fn write_run(&mut self, lba: u64, blocks: &[&Block]) -> Result<()> {
        let n = blocks.len();
        if n == 0 {
            return Ok(());
        }
        self.bounds_run(lba, n)?;
        let buf = run_bytes(&mut self.run, n);
        for (i, b) in blocks.iter().enumerate() {
            buf[i * BLOCK..(i + 1) * BLOCK].copy_from_slice(&b[..]);
        }
        write_block_at(&self.file, buf, lba * BLOCK as u64)
    }

    fn read_run(&mut self, lba: u64, out: &mut [Block]) -> Result<()> {
        let n = out.len();
        if n == 0 {
            return Ok(());
        }
        self.bounds_run(lba, n)?;
        let buf = run_bytes(&mut self.run, n);
        read_block_at(&self.file, buf, lba * BLOCK as u64)?;
        for (i, b) in out.iter_mut().enumerate() {
            b.copy_from_slice(&buf[i * BLOCK..(i + 1) * BLOCK]);
        }
        Ok(())
    }

    fn read_many(&mut self, lbas: &[u64], out: &mut [Block]) -> Result<()> {
        for &lba in lbas {
            self.bounds(lba)?;
        }
        if lbas.len() < 2 * READERS {
            for (&lba, b) in lbas.iter().zip(out.iter_mut()) {
                self.read(lba, b)?;
            }
            return Ok(());
        }
        read_scattered(&self.file, self.direct, lbas, out)
    }

    fn read_many_warm(&mut self, lbas: &[u64], out: &mut [Block]) -> Result<bool> {
        let Some(warm) = self.warm.as_ref() else {
            self.read_many(lbas, out)?;
            return Ok(false);
        };
        for &lba in lbas {
            self.bounds(lba)?;
        }
        // What the host holds in RAM is taken on this thread, a copy each, and only the blocks it does not hold go to the readers: eight threads started for a step of blocks that were all in RAM cost more than the copies did (40 µs a block against 3, Photon's desktop vault).
        let mut missed: Vec<usize> = Vec::new();
        for (i, (&lba, b)) in lbas.iter().zip(out.iter_mut()).enumerate() {
            if !read_block_if_held(warm, b, lba * BLOCK as u64) {
                missed.push(i);
            }
        }
        if missed.is_empty() {
            return Ok(true);
        }
        if missed.len() < 2 * READERS {
            for &i in &missed {
                read_block_at(warm, &mut out[i], lbas[i] * BLOCK as u64)?;
            }
            return Ok(true);
        }
        let want: Vec<u64> = missed.iter().map(|&i| lbas[i]).collect();
        let mut got: Vec<Block> = vec![[0u8; BLOCK]; want.len()];
        read_scattered(warm, false, &want, &mut got)?;
        for (&i, b) in missed.iter().zip(&got) {
            out[i] = *b;
        }
        Ok(true)
    }

    fn grow(&mut self, new_blocks: u64) -> Result<()> {
        FileDev::grow(self, new_blocks)
    }
}

/// Scattered blocks of `file` with [`READERS`] positioned reads in flight, `out[i]` from `lbas[i]`; `direct` says the descriptor bypasses the page cache and wants aligned memory. The caller has checked every lba against the device.
fn read_scattered(file: &File, direct: bool, lbas: &[u64], out: &mut [Block]) -> Result<()> {
    let per = lbas.len().div_ceil(READERS).max(1);
    // Positioned reads share the one descriptor; each reader has its own aligned bounce block (O_DIRECT).
    std::thread::scope(|s| {
        let jobs: Vec<_> = lbas
            .chunks(per)
            .zip(out.chunks_mut(per))
            .map(|(ls, bs)| {
                s.spawn(move || -> Result<()> {
                    let mut scratch = Box::new(AlignedBlock([0u8; BLOCK]));
                    for (&lba, b) in ls.iter().zip(bs.iter_mut()) {
                        let off = lba * BLOCK as u64;
                        if direct {
                            read_block_at(file, &mut scratch.0, off)?;
                            b.copy_from_slice(&scratch.0);
                        } else {
                            read_block_at(file, b, off)?;
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        for j in jobs {
            j.join().map_err(|_| Error::Corrupt("reader thread panicked".into()))??;
        }
        Ok(())
    })
}

/// Reads in flight at once for `FileDev::read_many`: flash serves a queue of random 4KB reads faster than one at a time where its stack lets reads overlap (btrfs over dm-crypt on a SATA SSD does not: about 110 µs a read either way, 2026-10-25).
const READERS: usize = 8;


/// The run buffer at `n` blocks, as one byte slice.
fn run_bytes(run: &mut Vec<AlignedBlock>, n: usize) -> &mut [u8] {
    if run.len() < n {
        run.resize_with(n, || AlignedBlock([0u8; BLOCK]));
    }
    // SAFETY: AlignedBlock is repr(C) over [u8; BLOCK] with BLOCK a multiple of its alignment, so n of them are n * BLOCK contiguous bytes.
    unsafe { std::slice::from_raw_parts_mut(run.as_mut_ptr() as *mut u8, n * BLOCK) }
}

/// Read exactly `buf.len()` bytes at file offset `off`. Unix `read_exact_at` loops internally; Windows `seek_read` may return short, so loop until the block is filled (a 0-length read mid-block is a torn/truncated device — Corrupt).
#[cfg(unix)]
fn read_block_at(file: &File, buf: &mut [u8], off: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, off)?;
    Ok(())
}

#[cfg(windows)]
fn read_block_at(file: &File, buf: &mut [u8], off: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.seek_read(&mut buf[done..], off + done as u64)?;
        if n == 0 {
            return Err(Error::Corrupt(format!(
                "short read: {} of {} bytes at offset {}",
                done,
                buf.len(),
                off
            )));
        }
        done += n;
    }
    Ok(())
}

/// Write all of `buf` at file offset `off`. Unix `write_all_at` loops internally; Windows `seek_write` may return short, so loop until the whole block is written.
#[cfg(unix)]
fn write_block_at(file: &File, buf: &[u8], off: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, off)?;
    Ok(())
}

#[cfg(windows)]
fn write_block_at(file: &File, buf: &[u8], off: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.seek_write(&buf[done..], off + done as u64)?;
        if n == 0 {
            return Err(Error::Corrupt(format!(
                "short write: {} of {} bytes at offset {}",
                done,
                buf.len(),
                off
            )));
        }
        done += n;
    }
    Ok(())
}

/// One block of a buffered descriptor if the host holds it in RAM, with no wait for the media (`preadv2` with `RWF_NOWAIT`); false where it does not, where the read came short, and where the kernel or the filesystem has no such read, and the caller reads it the waiting way.
fn read_block_if_held(file: &File, buf: &mut Block, off: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        let iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: BLOCK };
        // SAFETY: one iovec naming `buf`, a whole block this call alone borrows, on a descriptor open for the length of the call.
        let n = unsafe { libc::preadv2(file.as_raw_fd(), &iov, 1, off as libc::off_t, libc::RWF_NOWAIT) };
        return n == BLOCK as isize;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, buf, off);
        false
    }
}

/// The warm descriptor: the same file, read-only and buffered, told its reads are scattered so the kernel reads nothing ahead of them. None where the open is refused, and off Linux and Android (the first descriptor is the only one there).
fn open_warm(path: &Path) -> Option<File> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let f = OpenOptions::new().read(true).open(path).ok()?;
        // The advice is a hint: a kernel that refuses it reads ahead of some reads, and nothing read differs.
        unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM) };
        return Some(f);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = path;
        None
    }
}

/// Open read-write, preferring cache-bypass: O_DIRECT on Linux/Android, F_NOCACHE on macOS, buffered elsewhere (Windows, or when the filesystem refuses — tmpfs).
fn open_rw(path: &Path) -> Result<(File, bool)> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(f) = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)
        {
            return Ok((f, true));
        }
    }

    let f = OpenOptions::new().read(true).write(true).open(path)?;

    #[cfg(target_os = "macos")]
    {
        let direct = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1) } == 0;
        return Ok((f, direct));
    }

    #[cfg(not(target_os = "macos"))]
    Ok((f, false))
}

/// The one-engine-per-file rule, enforced by the kernel: an exclusive advisory lock held for the life of the handle (released when the file closes, so a dead process holds nothing). A second engine on the same ring — a second app instance, a tool run against live rings — commits stale state over the first's (the vault-destroying incident kete's `open_shared` documents, which only guarded within one process); the second open fails here with [`Error::Busy`] instead. flock on unix, LockFileEx on Windows, both tried without waiting.
#[cfg(unix)]
fn lock_exclusive(file: &File, path: &Path) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if r == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::WouldBlock {
        return Err(Error::Busy(path.display().to_string()));
    }
    Err(e.into())
}

#[cfg(windows)]
fn lock_exclusive(file: &File, path: &Path) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut core::ffi::c_void,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(file: *mut core::ffi::c_void, flags: u32, reserved: u32, bytes_low: u32, bytes_high: u32, overlapped: *mut Overlapped) -> i32;
    }
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1 << 0;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 1 << 1;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    let mut overlapped = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event: core::ptr::null_mut() };
    // The whole file: every byte of the range from offset zero, whatever the file's length becomes after a grow.
    let r = unsafe {
        LockFileEx(file.as_raw_handle() as *mut core::ffi::c_void, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, u32::MAX, u32::MAX, &mut overlapped)
    };
    if r != 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
        return Err(Error::Busy(path.display().to_string()));
    }
    Err(e.into())
}

/// Preallocate so ENOSPC fires at format/grow time, never mid-commit. fallocate on Linux/Android; set_len (sparse) as the portable fallback (macOS, Windows, fallocate-less filesystems).
fn preallocate(f: &File, len: u64) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let r = unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, len as libc::off_t) };
        if r == 0 {
            return Ok(());
        }
        // Filesystem without fallocate support — fall thru to sparse.
    }
    f.set_len(len)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LIB-06: a run whose lba is near u64::MAX is refused by the device, not wrapped onto block zero.
    #[test]
    fn run_bounds_do_not_wrap() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut dev = FileDev::create(&dir.path().join("run.bin"), 8).unwrap();
        let mut out = [ZERO_BLOCK; 2];
        assert!(matches!(dev.read_run(u64::MAX - 1, &mut out), Err(Error::Bounds(_))));
        assert!(matches!(dev.read_run(7, &mut out), Err(Error::Bounds(_))), "a run reaching past the end");
        dev.read_run(6, &mut out).unwrap();
        let one = ZERO_BLOCK;
        assert!(matches!(dev.write_run(u64::MAX, &[&one]), Err(Error::Bounds(_))));
    }

    /// LIB-07: a ring file open in one engine refuses a second open with Busy, and opens again once the first handle is gone.
    #[test]
    fn second_open_of_a_held_ring_is_busy() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ring.bin");
        let held = FileDev::create(&path, 8).unwrap();
        match FileDev::open(&path) {
            Err(Error::Busy(p)) => assert!(p.ends_with("ring.bin"), "the error names the ring: {p}"),
            Err(e) => panic!("expected Busy, got {e}"),
            Ok(_) => panic!("a second open of a held ring must fail"),
        }
        assert!(matches!(FileDev::create(&path, 8), Err(Error::Busy(_))), "create adopts thru open and is refused the same way");
        drop(held);
        FileDev::open(&path).unwrap();
    }
}
