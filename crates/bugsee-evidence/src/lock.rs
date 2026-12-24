//
//  lock.rs
//  bugsee-evidence
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Cross-process exclusive claims on on-disk work items, and session liveness.
//!
//! Several processes can share one data directory — a prefork server's master
//! and its workers, containers sharing a volume — and the work items in it (a
//! crashed session to recover, a queued report to upload) must each be handled
//! by exactly one of them, or the backend receives duplicates.
//!
//! A claim is an **OS byte-range lock** on a small `*.lock` file:
//!
//! * unix: `fcntl(F_SETLK)`, a *process-scoped* lock. The kernel releases it the
//!   instant the process dies, however it dies, and a `fork` child does not
//!   inherit it.
//! * Windows: `LockFileEx` on the handle, released when the handle closes or the
//!   process exits.
//!
//! Because the kernel is the arbiter there is nothing to go stale: no owner pid
//! to probe, no start time, no lease to expire, no takeover protocol. That is
//! also why it is correct across **pid namespaces** (two containers sharing a
//! volume, both with a pid 1) and across pid reuse, where recording a pid in a
//! file is not. The lock file itself may be left behind by a dead holder; it is
//! just an unlocked file, and anyone may lock it.
//!
//! Two costs of process-scoped locks, both handled here:
//!
//! * They do not exclude *threads* of one process, so an in-process registry of
//!   held paths does that.
//! * POSIX drops a process's locks on a file when it closes **any** descriptor
//!   for that file. So a lock file is never opened twice by one process: every
//!   open (claim or probe) registers the path first, and a claim closes its
//!   descriptor *before* leaving the registry. Registry keys are canonicalised
//!   (`/tmp` and `/private/tmp`, relative and absolute, are one file), and on
//!   unix the file's `(dev, ino)` is registered too, checked *before* the open,
//!   so a hard link or symlink to a claimed file is reported held without ever
//!   opening (and so closing) a descriptor of it.
//!
//! A lock file may be unlinked while a peer has it open (a cleanup, or a session
//! that ends). A claim therefore checks, once locked, that its handle is still the
//! file the name leads to, and retries (then reports unavailable) if not: on
//! unix by inode and link count, on Windows by file index, since recent Windows 10 on
//! NTFS lets an open file be unlinked and its name reused at once. The unix
//! alias key trusts `(dev, ino)`; a filesystem with colliding inode numbers would
//! report two distinct lock files as one and refuse the second.
//!
//! **Unsupported locks.** Some filesystems reject byte-range locks outright (NFS
//! without lockd: `ENOLCK`; FUSE/9p: `EOPNOTSUPP`/`ENOSYS`/`EINVAL`). The base
//! scheme (`O_EXCL` files) worked there, so refusing to claim would be a
//! regression: a queue that never drains. Instead such a claim degrades to
//! thread-only exclusion (announced once on stderr), and a probe reports
//! [`Probe::Unknown`] so the caller falls back to its pid check.
//!
//! **Locks that succeed but do not exclude** (Docker Desktop bind mounts, WSL2
//! drvfs/9p, NFS mounted `nolock`). [`probe_exclusion`] catches the ones that
//! grant overlapping locks to two handles of one process (Linux, Windows) and
//! the SDK can warn once at launch ([`warn_if_locks_do_not_exclude`]); a mount
//! that excludes locally but not across
//! hosts cannot be detected from one host. Processes sharing a directory over
//! such a mount can deliver a report twice; run one SDK host per directory there.
//!
//! Claims rely on no file timestamps.
//!
//! None of this runs on the crash path; it allocates freely.
//!
//! **Hooks.** The primitive depends on nothing outside this crate. Core adds
//! its "a fatal-crash handler has declared the process dying" refusal in front
//! of [`try_claim`], [`try_claim_lenient`] and [`remove_if_free`] (these three
//! are ungated here: a writer that can be dying must add its own check), and
//! calls [`reset_after_fork`] when it revives a fork child. Scratch-file names
//! and the once-only warnings use the small local helpers below.

use std::cell::UnsafeCell;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Holds a claim; dropping it releases the claim.
#[derive(Debug)]
pub struct Claim {
    reserved: Reserved,
    file: Option<File>,
    os_locked: bool,
}

impl Claim {
    /// Whether the kernel enforces this claim against other processes. `false`
    /// means the filesystem rejected locks and only threads are excluded.
    pub fn is_os_locked(&self) -> bool {
        self.os_locked
    }
}

impl Claim {
    /// Write `bytes` at `offset` of the claimed file through the claim's own
    /// descriptor, and cut the file off after them. For a file that is both
    /// locked and a record (`dump_claim.bgsmeta`): the record goes **after** the
    /// locked byte (so a reader can read it on Windows, where the lock is
    /// mandatory), and through this descriptor (a second one, closed, would drop
    /// a POSIX lock). `offset` must be at least 1, past the locked byte.
    pub fn write_record(&self, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        if offset == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the record must lie past the locked byte",
            ));
        }
        let file = self.file.as_ref().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "claim released")
        })?;
        write_all_at(file, bytes, offset)?;
        file.set_len(offset + bytes.len() as u64)
    }

    /// Read up to `max` bytes at `offset` through the claim's own descriptor (the
    /// way to read the record of a file this process holds: see [`read_record`]).
    pub fn read_record(&self, offset: u64, max: usize) -> std::io::Result<Vec<u8>> {
        let file = self.file.as_ref().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "claim released")
        })?;
        let mut buf = vec![0u8; max];
        let mut filled = 0;
        while filled < max {
            match read_at(file, &mut buf[filled..], offset + filled as u64) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        buf.truncate(filled);
        Ok(buf)
    }

    /// The length of the claimed file, through the claim's own descriptor.
    pub fn len(&self) -> std::io::Result<u64> {
        let file = self.file.as_ref().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotConnected, "claim released")
        })?;
        file.metadata().map(|m| m.len())
    }

    /// Whether the claimed file is empty.
    pub fn is_empty(&self) -> std::io::Result<bool> {
        self.len().map(|n| n == 0)
    }
}

#[cfg(unix)]
fn write_all_at(file: &File, bytes: &[u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(bytes, offset)
}

#[cfg(windows)]
fn write_all_at(file: &File, mut bytes: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !bytes.is_empty() {
        let n = file.seek_write(bytes, offset)?;
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn write_all_at(_file: &File, _bytes: &[u8], _offset: u64) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn read_at(_file: &File, _buf: &mut [u8], _offset: u64) -> std::io::Result<usize> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// What [`read_record`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadRecord {
    /// The bytes at the offset (empty if the file is shorter).
    Bytes(Vec<u8>),
    /// This process (another thread of it) holds the file. Not read: closing a
    /// descriptor of it would drop the holder's POSIX lock.
    HeldHere,
    /// There is no such file.
    Missing,
    /// It could not be read.
    Failed,
}

/// Read up to `max` bytes at `offset` of the file at `path`, never disturbing a
/// claim this process holds on it (see [`ReadRecord::HeldHere`]). Meant for the
/// record of a locked file, which lies past the locked byte, so a lock held by
/// another process does not get in the way.
pub fn read_record(path: &Path, offset: u64, max: usize) -> ReadRecord {
    let Some(mut reserved) = Reserved::new(path) else {
        return ReadRecord::HeldHere;
    };
    let result = match OpenOptions::new().read(true).open(path) {
        Ok(file) => match reserved.adopt(&file) {
            Err(holder) => {
                registry().park(&holder, file);
                ReadRecord::HeldHere
            }
            Ok(()) => {
                let mut buf = vec![0u8; max];
                let mut filled = 0;
                let outcome = loop {
                    if filled == max {
                        break Ok(());
                    }
                    match read_at(&file, &mut buf[filled..], offset + filled as u64) {
                        Ok(0) => break Ok(()),
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(e) => break Err(e),
                    }
                };
                reserved.begin_close();
                drop(file); // close before leaving the registry
                match outcome {
                    Ok(()) => {
                        buf.truncate(filled);
                        ReadRecord::Bytes(buf)
                    }
                    Err(_) => ReadRecord::Failed,
                }
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ReadRecord::Missing,
        Err(_) => ReadRecord::Failed,
    };
    reserved.release();
    result
}

impl Drop for Claim {
    fn drop(&mut self) {
        // Close (releasing the OS lock) strictly before leaving the registry, so
        // a thread that acquires next never has its lock dropped by our close.
        // Closing the last descriptor of a file with no link left frees its inode
        // number, and the file-id key must not read as held to a new file that
        // takes the number before the release below: say it is closing.
        self.reserved.begin_close();
        drop(self.file.take());
        #[cfg(any(test, feature = "test-hooks"))]
        // `try_with`: a claim dropped during thread teardown may outlive the hook's
        // storage.
        let _ = AFTER_CLOSE_BEFORE_RELEASE.try_with(|h| {
            if let Some(hook) = h.borrow().as_ref() {
                hook();
            }
        });
        self.reserved.release();
    }
}

/// Try to claim `path` (created if absent). `None` if another process, or another
/// thread of this one, holds it, or if it cannot be claimed.
pub fn try_claim(path: &Path) -> Option<Claim> {
    match acquire(path) {
        Acquire::Got(claim) => Some(claim),
        Acquire::Held | Acquire::Unavailable(_) => None,
    }
}

/// Why a claim could not be made at all (see [`ClaimOutcome::Unavailable`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unavailable {
    /// The error that stopped it.
    pub kind: std::io::ErrorKind,
    /// The OS error number, where the error came from the OS.
    pub raw_os_error: Option<i32>,
    /// Whether the lock file existed when the attempt failed. A creation that
    /// failed leaves it `false`.
    pub existed: bool,
}

impl Unavailable {
    /// The disk is full or the quota is used up (`ENOSPC`, `EDQUOT`, or the
    /// Windows equivalents).
    pub fn is_out_of_space(&self) -> bool {
        matches!(
            self.kind,
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
        )
    }

    /// The lock file's directory does not exist (`ENOENT`): whoever owned it was
    /// removed.
    pub fn is_missing_parent(&self) -> bool {
        !self.existed && self.kind == std::io::ErrorKind::NotFound
    }

    fn from_error(e: &std::io::Error, path: &Path) -> Self {
        Unavailable {
            kind: e.kind(),
            raw_os_error: e.raw_os_error(),
            existed: path.exists(),
        }
    }
}

/// What [`try_claim_cause`] found.
#[derive(Debug)]
pub enum ClaimOutcome {
    /// The claim is made (possibly thread-only: see [`Claim::is_os_locked`]).
    Got(Claim),
    /// Another process, or another thread of this one, holds it.
    Held,
    /// The lock file could not be opened or locked, and why.
    Unavailable(Unavailable),
}

/// [`try_claim`] and [`try_claim_lenient`] with the reason an unavailable claim
/// failed, so a caller can tell a missing directory or a full disk, where the
/// work may still be worth doing, from a permission failure, where a live holder
/// may exist.
pub fn try_claim_cause(path: &Path) -> ClaimOutcome {
    match acquire(path) {
        Acquire::Got(claim) => ClaimOutcome::Got(claim),
        Acquire::Held => ClaimOutcome::Held,
        Acquire::Unavailable(cause) => ClaimOutcome::Unavailable(cause),
    }
}

/// Like [`try_claim`] for a directory that may be full or read-only, where the
/// lock file cannot be created but the work (recover a crash, deliver a queued
/// report) is still worth doing: `Some(None)` means "no claim could be made,
/// proceed unclaimed". The cost is that two processes sharing such a directory
/// may both do the work, and the backend deduplicates. `None` means another
/// process (or thread) holds the claim.
pub fn try_claim_lenient(path: &Path) -> Option<Option<Claim>> {
    match acquire(path) {
        Acquire::Got(claim) => Some(Some(claim)),
        Acquire::Unavailable(_) => Some(None),
        Acquire::Held => None,
    }
}

/// Whether the lock file at `path` is held by a live process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// A live process (or another thread of this one) holds it.
    Held,
    /// Nobody holds it: a dead holder's leftover.
    Free,
    /// There is no lock file (any longer). Not the same as [`Probe::Free`]: a
    /// caller that saw the file exist and finds it gone must not conclude that its
    /// holder died, since a session without kernel locks unlinks its lock file.
    Vanished,
    /// The filesystem cannot say (it rejects locks): use another liveness signal.
    Unknown,
}

/// Is `path` currently claimed? A missing file is [`Probe::Vanished`]. A file that cannot be
/// inspected is [`Probe::Unknown`], never assumed held: a crashed session's
/// leftover lock file must not hide the crash on a volume that has become
/// read-only.
///
/// On unix this asks (`F_GETLK`) without taking the lock, so a probe can never
/// steal the lock from a creator that has made the file but not yet locked it.
pub fn probe(path: &Path) -> Probe {
    let Some(mut reserved) = Reserved::new(path) else {
        return Probe::Held; // held by a thread of this process, or being probed
    };
    // Read-only: a querying lock call needs no write access, and a leftover lock
    // file on a read-only volume (or with 0444 mode) must still be probeable.
    #[cfg(any(test, feature = "test-hooks"))]
    BEFORE_PROBE_OPEN.with(|h| {
        if let Some(hook) = h.borrow().as_ref() {
            hook();
        }
    });
    let result = match OpenOptions::new().read(true).open(path) {
        Ok(file) => match reserved.adopt(&file) {
            // The name now leads to a file this process holds under another
            // name. Closing our descriptor would drop that claim, so park it
            // until the holder lets go.
            Err(holder) => {
                registry().park(&holder, file);
                Probe::Held
            }
            Ok(()) => {
                let r = match test_is_locked(&file) {
                    Ok(Peek::Free) => Probe::Free,
                    Ok(Peek::Held) => Probe::Held,
                    // Cannot tell (no lock support, or the call failed): let the
                    // caller use another liveness signal rather than assume a live
                    // holder and hide a crash forever.
                    Ok(Peek::Unsupported) | Err(_) => Probe::Unknown,
                };
                reserved.begin_close();
                drop(file); // close before leaving the registry
                r
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Probe::Vanished,
        Err(_) => Probe::Unknown,
    };
    reserved.release();
    result
}

/// Remove the lock file at `path` if nobody holds it (a dead holder's leftover).
pub fn remove_if_free(path: &Path) {
    if let Some(claim) = try_claim(path) {
        let _ = std::fs::remove_file(path);
        drop(claim);
    }
}

/// What [`probe_exclusion`] found out about the locks on a data directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusion {
    /// A lock held through one handle kept another handle out: the filesystem
    /// enforces locks, at least within this host.
    Enforced,
    /// A lock was granted although another handle already held it: locks
    /// succeed here but exclude nothing.
    NotEnforced,
    /// The test could not run (no per-handle locks on this platform, the
    /// directory is not writable, or the filesystem rejects locks, which `acquire`
    /// reports on its own).
    Unknown,
}

/// Check, with a scratch file in `dir`, that a held lock really keeps a second
/// handle out: a filesystem (a FUSE daemon, say) can answer every lock request
/// with success.
///
/// This only catches a filesystem that grants overlapping locks *within* this
/// host. Most of the mounts that fail to exclude *between* hosts or between a VM
/// and its host (NFS `nolock`, Docker Desktop bind mounts, WSL2 drvfs/9p) take
/// the lock locally in the kernel and so pass; [`network_filesystem`] covers them
/// by name. It needs per-handle locks, so it runs on Linux and Windows only.
pub fn probe_exclusion(dir: &Path) -> Exclusion {
    reap_stale_probes(dir);
    let path = dir.join(format!(".lockprobe-{}", unique_suffix()));
    let open = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
    };
    let result = match (open(), open()) {
        (Ok(first), Ok(second)) => match test_try_lock_per_handle(&first) {
            Ok(Lock::Got) => match test_try_lock_per_handle(&second) {
                Ok(Lock::Contended) => Exclusion::Enforced,
                Ok(Lock::Got) => Exclusion::NotEnforced,
                _ => Exclusion::Unknown,
            },
            _ => Exclusion::Unknown,
        },
        _ => Exclusion::Unknown,
    };
    let _ = std::fs::remove_file(&path);
    result
}

/// Remove scratch files a process killed mid-probe left behind (older than a
/// minute, so a concurrent peer's probe is never touched).
fn reap_stale_probes(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let stale = entry
            .file_name()
            .to_string_lossy()
            .starts_with(".lockprobe-")
            && entry
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|age| age.as_secs() >= 60));
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The name of the network or virtualised filesystem `dir` is on, for the kinds
/// whose locks may be taken locally without excluding other hosts or a VM's host.
/// Linux only (`statfs`; not Android, whose shared storage is FUSE and would only
/// add noise); `None` elsewhere or when it cannot tell.
pub fn network_filesystem(dir: &Path) -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        // SAFETY: an all-zero `statfs` is valid plain data; `c` is NUL-terminated.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is a valid NUL-terminated path and `st` a valid out-pointer.
        if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        match (st.f_type as i64) & 0xFFFF_FFFF {
            0x6969 => Some("NFS"),
            0x0102_1997 => Some("9p"),
            0x6573_5546 => Some("FUSE/virtiofs"),
            0x517B | 0xFF53_4D42 | 0xFE53_4D42 => Some("SMB/CIFS"),
            _ => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        None
    }
}

/// Warn once per process if the locks under `dir` do not exclude, or if `dir`
/// is on a filesystem where they may not exclude other hosts.
pub fn warn_if_locks_do_not_exclude(dir: &Path) {
    if let Some(kind) = network_filesystem(dir) {
        static HINTED: AtomicBool = AtomicBool::new(false);
        warn_once(
            &HINTED,
            &format!(
                "the data directory is on a {kind} filesystem. If it is shared with processes \
                 on other hosts or VMs, file locks may not exclude them and a report can be \
                 delivered twice; use one SDK host per data directory"
            ),
        );
    }
    // Elsewhere there are no per-handle locks (see `os::try_lock_per_handle`), so
    // the probe could only answer `Unknown`. Skip it: it would still create and
    // delete a scratch file, in a directory the host may be removing right now.
    if cfg!(any(target_os = "linux", windows)) && probe_exclusion(dir) == Exclusion::NotEnforced {
        static ANNOUNCED: AtomicBool = AtomicBool::new(false);
        warn_once(
            &ANNOUNCED,
            "file locks in the data directory do not exclude (the filesystem grants \
             overlapping locks); processes sharing it may deliver the same report \
             twice. Run one SDK host per data directory on this filesystem",
        );
    }
}

/// Print `message` to stderr, once per `flag`.
fn warn_once(flag: &AtomicBool, message: &str) {
    use std::io::Write;
    if !flag.swap(true, Ordering::Relaxed) {
        let _ = writeln!(std::io::stderr(), "bugsee: {message}");
    }
}

/// A unique-enough hex suffix for a scratch file name: the pid, a clock reading
/// and a counter. Not a random source; it only has to avoid collisions between
/// concurrent probes.
fn unique_suffix() -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!(
        "{:08x}{:016x}{:08x}",
        std::process::id(),
        nanos as u64,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Forget every registry entry. Called in a `fork` child before it claims
/// anything: the child inherits the parent's registry (entries it does not own,
/// possibly mid-update under the parent's spin lock) and none of its locks.
///
/// # Safety
///
/// No other thread of this process may be using the lock registry (claiming,
/// probing, dropping a claim or calling this) while it runs, and the process's
/// own live claims are forgotten too, so none may be held. A fork child that has
/// not yet started any thread that claims satisfies both. It overwrites the
/// registry without taking its spin lock, because the lock word may have been
/// left held by a parent's thread that does not exist here, and leaks the old
/// contents because the parent's allocator state may be mid-update.
pub unsafe fn reset_after_fork() {
    registry().reset();
}

enum Acquire {
    Got(Claim),
    Held,
    Unavailable(Unavailable),
}

fn acquire(path: &Path) -> Acquire {
    acquire_n(path, 3)
}

/// Whether `file` (an open handle) is still the file `path` names. A cleanup that
/// unlinks a lock file while someone has it open leaves that someone holding a
/// lock on a deleted file, which no peer can see.
fn is_the_file_at(file: &std::fs::File, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Not `dev`: some layered filesystems report a different device for a
        // handle and for its path. A handle with no links left was unlinked; one
        // whose inode differs from the path's was replaced.
        match (file.metadata(), std::fs::metadata(path)) {
            (Ok(a), Ok(b)) => a.nlink() > 0 && a.ino() == b.ino(),
            _ => false,
        }
    }
    #[cfg(windows)]
    {
        // Recent Windows 10 on NTFS lets a file be unlinked while it is open and
        // locked: the name goes at once, and the next creator of it gets a new
        // file. Compare the handle's file index with what the name leads to now.
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_ALL: u32 = 7;
        let named = match OpenOptions::new()
            .access_mode(0)
            .share_mode(FILE_SHARE_ALL)
            .open(path)
        {
            Ok(f) => f,
            // The name is gone: unlinked, and not yet recreated.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            // Cannot tell (a delete-pending file, or a volume that refuses
            // the query): no one can have created the name over it, so keep
            // the claim rather than turn every claim there into a failure.
            Err(_) => return true,
        };
        match (os::file_id(file), os::file_id(&named)) {
            (Ok(a), Ok(b)) => a == b,
            _ => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, path);
        true
    }
}

fn acquire_n(path: &Path, retries: u32) -> Acquire {
    let Some(mut reserved) = Reserved::new(path) else {
        return Acquire::Held; // another thread of this process
    };
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(kind) = FORCE_UNAVAILABLE.with(|f| f.get()) {
        reserved.release();
        return Acquire::Unavailable(Unavailable::from_error(&std::io::Error::from(kind), path));
    }
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => {
            reserved.release();
            return Acquire::Unavailable(Unavailable::from_error(&e, path));
        }
    };
    if let Err(holder) = reserved.adopt(&file) {
        // The name now leads to a file this process holds under another name (a
        // link made between our check and our open). Closing our descriptor would
        // drop that claim, so park it with the holder: it is closed when the
        // holder lets go, so the leak is bounded by the claim's lifetime.
        registry().park(&holder, file);
        reserved.release();
        return Acquire::Held;
    }
    reserved.note_path(path);
    #[cfg(any(test, feature = "test-hooks"))]
    AFTER_ACQUIRE_OPEN.with(|h| {
        if let Some(hook) = h.borrow().as_ref() {
            hook();
        }
    });
    match test_try_lock(&file) {
        Ok(Lock::Got) if !is_the_file_at(&file, path) => {
            // The file was unlinked (or replaced) between our open and our lock.
            reserved.begin_close();
            drop(file);
            reserved.release();
            if retries > 0 {
                return acquire_n(path, retries - 1);
            }
            // Out of retries: say so rather than hand out a lock nobody can see.
            let e = std::io::Error::other("lock file replaced while it was being locked");
            Acquire::Unavailable(Unavailable::from_error(&e, path))
        }
        Ok(Lock::Got) => Acquire::Got(Claim {
            reserved,
            file: Some(file),
            os_locked: true,
        }),
        Ok(Lock::Contended) => {
            reserved.begin_close();
            drop(file);
            reserved.release();
            Acquire::Held
        }
        Ok(Lock::Unsupported) => {
            static ANNOUNCED: AtomicBool = AtomicBool::new(false);
            warn_once(
                &ANNOUNCED,
                "this filesystem does not support file locks; processes sharing the data \
                 directory cannot be kept from delivering the same report twice",
            );
            Acquire::Got(Claim {
                reserved,
                file: Some(file),
                os_locked: false,
            })
        }
        Err(e) => {
            reserved.begin_close();
            drop(file);
            reserved.release();
            Acquire::Unavailable(Unavailable::from_error(&e, path))
        }
    }
}

/// What a registry entry names: a path spelling, or (Unix) the file itself.
///
/// POSIX drops a process's locks on a file when it closes any descriptor for it,
/// whatever name the descriptor was opened by. So a hard link or symlink to a
/// claimed file must hit the same entry as the claimed name, and it must be found
/// *before* the file is opened. The path key serialises creators of a name that
/// does not exist yet; the id key covers every name of an existing file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    Path(PathBuf),
    /// `(st_dev, st_ino)`.
    File(u64, u64),
}

/// The registry entries one open or claim of a lock file owns.
#[derive(Debug)]
struct Reserved {
    /// `None` once released: a second release must not remove the key of a
    /// reservation that has taken the name since.
    path: Option<Key>,
    /// The file's id as `stat` gave it before the open, and as `fstat` gave it
    /// after (two entries only where a filesystem reports a different device for
    /// a path than for its handle).
    files: Vec<Key>,
}

impl Reserved {
    /// Reserve `path`, and the file it currently names. `None` if either is held
    /// by a thread of this process (or being probed).
    fn new(path: &Path) -> Option<Reserved> {
        let path_key = Key::Path(key_of(path));
        if !registry().insert(&path_key) {
            return None;
        }
        let mut files = Vec::new();
        if let Some((d, i)) = file_id_of_path(path) {
            let k = Key::File(d, i);
            if !registry().insert_file(&k) {
                registry().remove(&path_key);
                return None;
            }
            files.push(k);
        }
        Some(Reserved {
            path: Some(path_key),
            files,
        })
    }

    /// Reserve the file `file` really is, once it is open (it may have been
    /// created just now, or replaced since [`Reserved::new`]). `Err` names the key
    /// a thread of this process holds it under, by another name.
    fn adopt(&mut self, file: &File) -> Result<(), Key> {
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(())
        }
        #[cfg(unix)]
        self.adopt_unix(file)
    }

    #[cfg(unix)]
    fn adopt_unix(&mut self, file: &File) -> Result<(), Key> {
        let Ok((d, i)) = os::file_id(file) else {
            return Ok(());
        };
        let now = Key::File(d, i);
        if self.files.contains(&now) {
            return Ok(());
        }
        // What `stat` said before the open is kept only if it names this inode
        // (a filesystem that reports another device for a path than for its
        // handle: an alias is looked up by it). A different inode means the path
        // was replaced since, and that key would read as held for as long as the
        // claim lives, to whatever file reuses the number.
        self.files.retain(|k| match k {
            Key::File(_, ino) if *ino != i => {
                registry().remove(k);
                false
            }
            _ => true,
        });
        if registry().insert_file(&now) {
            self.files.push(now);
            Ok(())
        } else {
            Err(now)
        }
    }

    /// Also register what `stat` says the name is now, once the file is open and
    /// adopted, for a filesystem where that differs from the handle's id: an alias
    /// is looked up by `stat` before its open. Best effort.
    fn note_path(&mut self, path: &Path) {
        if let Some((d, i)) = file_id_of_path(path) {
            let k = Key::File(d, i);
            let same_inode = self
                .files
                .iter()
                .any(|f| matches!(f, Key::File(_, n) if *n == i));
            if same_inode && !self.files.contains(&k) && registry().insert_file(&k) {
                self.files.push(k);
            }
        }
    }

    /// Call just before closing the descriptor the file keys were taken for: the
    /// close may free the inode number, and a claimant of a new file that gets it
    /// must wait for [`Reserved::release`] instead of finding it held.
    fn begin_close(&self) {
        registry().mark_closing(&self.files);
    }

    fn release(&mut self) {
        // Idempotent, and also run on drop, so a panic between reserving and
        // releasing cannot leave a key that reads as held for good.
        for k in self.files.drain(..) {
            registry().remove(&k);
        }
        if let Some(k) = self.path.take() {
            registry().remove(&k);
        }
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        self.release();
    }
}

/// `(dev, ino)` of what `path` names (following symlinks), on Unix.
fn file_id_of_path(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// The registry key for `path`: its directory canonicalised, so every spelling of
/// one file maps to one key. Falls back to the path as given.
fn key_of(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            std::fs::canonicalize(parent)
                .map(|p| p.join(name))
                .unwrap_or_else(|_| path.to_path_buf())
        }
        _ => path.to_path_buf(),
    }
}

/// Outcome of an attempt to take a lock.
enum Lock {
    Got,
    Contended,
    Unsupported,
}

/// Outcome of asking whether a lock is held.
enum Peek {
    Free,
    Held,
    Unsupported,
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    /// Test hook: make this thread's lock calls behave as on a filesystem that
    /// rejects locks.
    #[doc(hidden)]
    pub static FORCE_UNSUPPORTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    /// Test hook: make this thread's per-handle lock calls always succeed, as on
    /// a filesystem that grants every lock.
    #[doc(hidden)]
    pub static FORCE_NONEXCLUSIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    /// Test hook: make this thread's claims fail to open their file with an error
    /// of this kind (`StorageFull` and `QuotaExceeded` for a full disk).
    #[doc(hidden)]
    pub static FORCE_UNAVAILABLE: std::cell::Cell<Option<std::io::ErrorKind>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-hooks"))]
type Hook = Box<dyn Fn()>;

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    /// Test hook: runs inside `probe` just before it opens the file, to simulate
    /// the lock file vanishing between a caller's existence check and the probe.
    #[doc(hidden)]
    pub static BEFORE_PROBE_OPEN: std::cell::RefCell<Option<Hook>> =
        const { std::cell::RefCell::new(None) };
    /// Test hook: runs in a claim's drop after its descriptor is closed and before
    /// its registry keys are released.
    #[doc(hidden)]
    pub static AFTER_CLOSE_BEFORE_RELEASE: std::cell::RefCell<Option<Hook>> =
        const { std::cell::RefCell::new(None) };
    /// Test hook: runs between a claim's open and its lock, so a test can unlink
    /// the file at exactly that point.
    #[doc(hidden)]
    pub static AFTER_ACQUIRE_OPEN: std::cell::RefCell<Option<Hook>> =
        const { std::cell::RefCell::new(None) };
}

fn test_try_lock(file: &File) -> std::io::Result<Lock> {
    #[cfg(any(test, feature = "test-hooks"))]
    if FORCE_UNSUPPORTED.with(|f| f.get()) {
        return Ok(Lock::Unsupported);
    }
    os::try_lock(file)
}

fn test_try_lock_per_handle(file: &File) -> std::io::Result<Lock> {
    #[cfg(any(test, feature = "test-hooks"))]
    if FORCE_NONEXCLUSIVE.with(|f| f.get()) {
        return Ok(Lock::Got);
    }
    os::try_lock_per_handle(file)
}

fn test_is_locked(file: &File) -> std::io::Result<Peek> {
    #[cfg(any(test, feature = "test-hooks"))]
    if FORCE_UNSUPPORTED.with(|f| f.get()) {
        return Ok(Peek::Unsupported);
    }
    os::is_locked(file)
}

/// The paths this process currently holds, keyed by pid so that a `fork` child,
/// which inherits a copy of this memory, ignores the parent's entries.
///
/// A hand-rolled spin lock rather than a `Mutex`: if another thread held a
/// `Mutex` at the instant of `fork`, the child's copy would stay locked forever
/// and its first claim would deadlock. The fork-child revival calls [`reset_after_fork`]
/// to clear it; as a second line the lock word records the holder's pid, so a
/// child that finds it held by a different pid breaks it.
struct Registry {
    owner: AtomicU32,
    held: UnsafeCell<Vec<Entry>>,
}

/// One held key of one process, and the descriptors parked on it: opened by a
/// caller that found, after the open, that the file is held under this key.
/// They stay open until the holder lets go, because closing one earlier would
/// drop the holder's POSIX lock.
///
/// The last field is set while the holder is closing its own descriptor: the file
/// may lose its last link to the inode number in that instant, so a key of a file
/// id read as held then may be the leftover of a file that is already gone (see
/// [`Registry::insert_file`]).
type Entry = (u32, Key, Vec<File>, bool);

// SAFETY: `held` is only touched while `owner` is held (see `with`).
unsafe impl Sync for Registry {}

static REGISTRY: Registry = Registry {
    owner: AtomicU32::new(0),
    held: UnsafeCell::new(Vec::new()),
};

/// Keys a claimant has had to wait for (unit tests: lets a test see the wait
/// begin). Unit tests only, so that no other build, such as a `test-hooks` test
/// binary that forks, can inherit this mutex locked in a child.
#[cfg(test)]
static WAITED: std::sync::Mutex<Vec<Key>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn note_wait(key: &Key) {
    WAITED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(key.clone());
}

fn registry() -> &'static Registry {
    &REGISTRY
}

impl Registry {
    fn with<R>(&self, f: impl FnOnce(&mut Vec<Entry>) -> R) -> R {
        let pid = std::process::id();
        loop {
            match self
                .owner
                .compare_exchange(0, pid, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(holder) if holder != pid => {
                    // Held by a pid that is not us: a parent's thread at the time
                    // of `fork`. It does not exist here. Take the lock, and
                    // discard (leak, never drop) the vector it may have left
                    // half-modified.
                    if self
                        .owner
                        .compare_exchange(holder, pid, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                    {
                        // SAFETY: we now hold the lock; the old value is leaked
                        // because its allocator state may be mid-update.
                        unsafe { std::ptr::write(self.held.get(), Vec::new()) };
                        break;
                    }
                }
                Err(_) => std::thread::yield_now(),
            }
        }
        // SAFETY: exclusive while `owner == pid` (held above).
        let out = f(unsafe { &mut *self.held.get() });
        self.owner.store(0, Ordering::Release);
        out
    }

    /// Record `key` as held by this process; `false` if it already is.
    fn insert(&self, key: &Key) -> bool {
        let pid = std::process::id();
        self.with(|held| {
            if held.iter().any(|(p, q, _, _)| *p == pid && q == key) {
                return false;
            }
            // Entries of a different pid are a forked-from parent's; drop them.
            held.retain(|(p, _, _, _)| *p == pid);
            held.push((pid, key.clone(), Vec::new(), false));
            true
        })
    }

    /// [`Registry::insert`] for a file-id key, which a holder that is only now
    /// closing its descriptor (see [`Registry::mark_closing`]) may still show as
    /// held although the inode number is already free for another file to reuse.
    /// That holder is about to leave the registry, so wait for it (it needs a
    /// `close`, which can be slow on a network filesystem, and one registry
    /// update, and it may be descheduled meanwhile) rather than report the new
    /// file as held. Waiting is also right if the key names the same file:
    /// our lock is taken only after the holder's close, which therefore cannot
    /// drop it. A holder that is not closing is really holding it: `false`.
    fn insert_file(&self, key: &Key) -> bool {
        let pid = std::process::id();
        // Bounded by time all the same: a bug must not turn into a hang.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut spins = 0u32;
        loop {
            let outcome =
                self.with(
                    |held| match held.iter().find(|(p, q, _, _)| *p == pid && q == key) {
                        None => {
                            held.retain(|(p, _, _, _)| *p == pid);
                            held.push((pid, key.clone(), Vec::new(), false));
                            Some(true)
                        }
                        Some((_, _, _, true)) => None,
                        Some(_) => Some(false),
                    },
                );
            match outcome {
                Some(taken) => return taken,
                None if std::time::Instant::now() >= deadline => return false,
                None if spins == 0 => {
                    #[cfg(test)]
                    note_wait(key);
                    spins += 1;
                    std::thread::yield_now();
                }
                None if spins < 100 => {
                    spins += 1;
                    std::thread::yield_now();
                }
                None => std::thread::sleep(std::time::Duration::from_micros(200)),
            }
        }
    }

    /// Say that the holder of `keys` is about to close its descriptor of the file.
    fn mark_closing(&self, keys: &[Key]) {
        let pid = std::process::id();
        self.with(|held| {
            for (p, q, _, closing) in held.iter_mut() {
                if *p == pid && keys.contains(q) {
                    *closing = true;
                }
            }
        });
    }

    fn remove(&self, key: &Key) {
        let pid = std::process::id();
        // Dropping an entry closes the descriptors parked on it. That happens
        // here, under the lock and while the key is still taken: a thread that
        // claims the file next (through another name) cannot have its lock
        // dropped by the close. A holder closes its own descriptor first.
        // `close` takes no registry lock, so this cannot deadlock.
        self.with(|held| held.retain(|(p, q, _, _)| !(*p == pid && q == key)));
    }

    /// Park `file` on `key`'s holder, to be closed when the holder is released.
    /// If the holder is already gone, nothing can be dropped by closing it, and
    /// it is closed at once (under the lock, so no new holder can intervene).
    fn park(&self, key: &Key, file: File) {
        let pid = std::process::id();
        self.with(|held| {
            if let Some((_, _, parked, _)) =
                held.iter_mut().find(|(p, q, _, _)| *p == pid && q == key)
            {
                parked.push(file);
            } else {
                drop(file);
            }
        });
    }

    /// How many descriptors are parked (tests).
    #[cfg(all(test, unix))]
    fn parked(&self) -> usize {
        self.with(|held| held.iter().map(|(_, _, f, _)| f.len()).sum())
    }

    /// Discard everything, including a lock word left held by a thread that does
    /// not exist in this process. Only for a freshly forked child with no other
    /// thread using the registry (see [`reset_after_fork`]).
    fn reset(&self) {
        // SAFETY: the caller guarantees no thread of this process is using the
        // registry, so nothing else can be inside `with`; the old vector is leaked,
        // not dropped, as its allocator state may be mid-update from the parent's
        // other threads.
        unsafe { std::ptr::write(self.held.get(), Vec::new()) };
        self.owner.store(0, Ordering::Release);
    }
}

#[cfg(unix)]
mod os {
    use super::{Lock, Peek};
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;

    fn whole() -> libc::flock {
        // SAFETY: an all-zero `flock` is a valid plain-data value.
        let mut fl: libc::flock = unsafe { std::mem::zeroed() };
        fl.l_type = libc::F_WRLCK as _;
        fl.l_whence = libc::SEEK_SET as _;
        fl.l_start = 0;
        fl.l_len = 1;
        fl
    }

    /// Errors meaning "this filesystem does not do byte-range locks".
    fn is_unsupported(errno: i32) -> bool {
        errno == libc::ENOLCK
            || errno == libc::ENOSYS
            || errno == libc::EINVAL
            || errno == libc::EOPNOTSUPP
            || errno == libc::ENOTSUP
    }

    /// `(st_dev, st_ino)` of an open file.
    pub fn file_id(file: &File) -> io::Result<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        Ok((m.dev(), m.ino()))
    }

    /// Take a non-blocking exclusive lock on byte 0.
    pub fn try_lock(file: &File) -> io::Result<Lock> {
        lock_with(file, libc::F_SETLK)
    }

    /// Take a non-blocking exclusive lock on byte 0 that belongs to this open file
    /// *description*, so a second handle in the same process contends with it
    /// (Linux open-file-description locks). Only for the exclusion self-test: the
    /// claims themselves are process-scoped.
    #[cfg(target_os = "linux")]
    pub fn try_lock_per_handle(file: &File) -> io::Result<Lock> {
        lock_with(file, libc::F_OFD_SETLK)
    }

    /// No per-handle locks here, so the self-test cannot run.
    #[cfg(not(target_os = "linux"))]
    pub fn try_lock_per_handle(_file: &File) -> io::Result<Lock> {
        Ok(Lock::Unsupported)
    }

    fn lock_with(file: &File, cmd: libc::c_int) -> io::Result<Lock> {
        let fl = whole();
        loop {
            // SAFETY: `fd` is a valid open descriptor and `fl` a valid `flock`.
            let ret = unsafe { libc::fcntl(file.as_raw_fd(), cmd, &fl) };
            if ret == 0 {
                return Ok(Lock::Got);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EACCES) => return Ok(Lock::Contended),
                Some(libc::EINTR) => continue,
                Some(e) if is_unsupported(e) => return Ok(Lock::Unsupported),
                _ => return Err(err),
            }
        }
    }

    /// Ask whether a peer holds the lock, without taking it.
    // `l_type` and `F_UNLCK` are different integer types per platform; widening
    // both to i32 is the portable spelling, a no-op cast on some of them.
    #[allow(clippy::unnecessary_cast)]
    pub fn is_locked(file: &File) -> io::Result<Peek> {
        let mut fl = whole();
        loop {
            // SAFETY: as above; `F_GETLK` only writes the conflicting lock into `fl`.
            let ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut fl) };
            if ret == 0 {
                return Ok(if i32::from(fl.l_type) == libc::F_UNLCK as i32 {
                    Peek::Free
                } else {
                    Peek::Held
                });
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(e) if is_unsupported(e) => return Ok(Peek::Unsupported),
                _ => return Err(err),
            }
        }
    }
}

#[cfg(windows)]
mod os {
    use super::{Lock, Peek};
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    // The filesystem has no byte-range locking (some network shares, FAT shims).
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_CALL_NOT_IMPLEMENTED: i32 = 120;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut c_void,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        attributes: u32,
        times: [u32; 6],
        volume_serial: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    extern "system" {
        fn GetFileInformationByHandle(file: *mut c_void, info: *mut ByHandleFileInformation)
            -> i32;
        fn LockFileEx(
            file: *mut c_void,
            flags: u32,
            reserved: u32,
            len_low: u32,
            len_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }

    /// `(volume serial, file index)` of an open file.
    pub fn file_id(file: &File) -> io::Result<(u64, u64)> {
        let mut info = ByHandleFileInformation::default();
        // SAFETY: the handle is valid for the call and `info` is a valid out-pointer.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            u64::from(info.volume_serial),
            (u64::from(info.index_high) << 32) | u64::from(info.index_low),
        ))
    }

    /// Take a non-blocking exclusive lock on byte 0.
    pub fn try_lock(file: &File) -> io::Result<Lock> {
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: std::ptr::null_mut(),
        };
        // SAFETY: the handle is valid for the call and `ov` outlives it.
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(Lock::Got);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(ERROR_LOCK_VIOLATION) => Ok(Lock::Contended),
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_CALL_NOT_IMPLEMENTED) => {
                Ok(Lock::Unsupported)
            }
            _ => Err(err),
        }
    }

    /// `LockFileEx` locks belong to the handle, so a second handle contends.
    pub fn try_lock_per_handle(file: &File) -> io::Result<Lock> {
        try_lock(file)
    }

    /// Windows has no query-only call, so this takes the lock; the caller closes
    /// the handle straight after, which releases it.
    pub fn is_locked(file: &File) -> io::Result<Peek> {
        Ok(match try_lock(file)? {
            Lock::Got => Peek::Free,
            Lock::Contended => Peek::Held,
            Lock::Unsupported => Peek::Unsupported,
        })
    }
}

/// No file locks: claims exclude threads of this process only.
#[cfg(not(any(unix, windows)))]
mod os {
    use super::{Lock, Peek};
    pub fn try_lock(_file: &std::fs::File) -> std::io::Result<Lock> {
        Ok(Lock::Unsupported)
    }
    pub fn is_locked(_file: &std::fs::File) -> std::io::Result<Peek> {
        Ok(Peek::Unsupported)
    }
    pub fn try_lock_per_handle(_file: &std::fs::File) -> std::io::Result<Lock> {
        Ok(Lock::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let p = std::env::temp_dir().join(format!("bugsee-lock-{}", unique_suffix()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn a_claim_reports_why_it_is_unavailable() {
        let dir = tmp();
        // A held lock is held, not unavailable.
        let path = dir.join("x.bgslock");
        let held = try_claim(&path).unwrap();
        assert!(matches!(try_claim_cause(&path), ClaimOutcome::Held));
        drop(held);
        assert!(matches!(try_claim_cause(&path), ClaimOutcome::Got(_)));

        // A directory that is gone: the lock file cannot be created.
        let gone = dir.join("gone").join("x.bgslock");
        match try_claim_cause(&gone) {
            ClaimOutcome::Unavailable(cause) => {
                assert!(cause.is_missing_parent(), "{cause:?}");
                assert!(!cause.existed && !cause.is_out_of_space());
            }
            other => panic!("expected unavailable, got {other:?}"),
        }
        assert!(!dir.join("gone").exists(), "nothing was created");

        // A full disk and an exhausted quota are told apart from a refusal.
        for (kind, space) in [
            (std::io::ErrorKind::StorageFull, true),
            (std::io::ErrorKind::QuotaExceeded, true),
            (std::io::ErrorKind::PermissionDenied, false),
            (std::io::ErrorKind::Other, false),
        ] {
            FORCE_UNAVAILABLE.with(|f| f.set(Some(kind)));
            let got = try_claim_cause(&dir.join("new.bgslock"));
            FORCE_UNAVAILABLE.with(|f| f.set(None));
            match got {
                ClaimOutcome::Unavailable(cause) => {
                    assert_eq!(cause.is_out_of_space(), space, "{kind:?}");
                    assert!(!cause.is_missing_parent(), "{kind:?}");
                    assert!(!cause.existed);
                }
                other => panic!("expected unavailable, got {other:?}"),
            }
        }
        // And the older entry points still read it as "no claim".
        FORCE_UNAVAILABLE.with(|f| f.set(Some(std::io::ErrorKind::StorageFull)));
        assert!(try_claim(&path).is_none());
        assert!(matches!(try_claim_lenient(&path), Some(None)));
        FORCE_UNAVAILABLE.with(|f| f.set(None));
    }

    #[test]
    fn probe_reports_held_free_vanished_and_unknown() {
        let dir = tmp();
        let path = dir.join("x.lock");
        assert!(matches!(probe(&path), Probe::Vanished));
        let claim = try_claim(&path).expect("claim");
        assert!(claim.is_os_locked());
        assert!(try_claim(&path).is_none());
        assert!(matches!(probe(&path), Probe::Held));
        drop(claim);
        assert!(matches!(probe(&path), Probe::Free));
        FORCE_UNSUPPORTED.with(|f| f.set(true));
        assert!(matches!(probe(&path), Probe::Unknown));
        FORCE_UNSUPPORTED.with(|f| f.set(false));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_lock_file_unlinked_between_open_and_lock_is_not_the_one_a_claim_holds() {
        let dir = tmp();
        let path = dir.join("unlinked.bgslock");
        let target = path.clone();
        let fired = std::sync::Arc::new(AtomicBool::new(false));
        let f2 = fired.clone();
        AFTER_ACQUIRE_OPEN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                if !f2.swap(true, Ordering::SeqCst) {
                    std::fs::remove_file(&target).unwrap();
                }
            }));
        });
        let claim = try_claim(&path).expect("claimed");
        AFTER_ACQUIRE_OPEN.with(|h| *h.borrow_mut() = None);
        assert!(fired.load(Ordering::SeqCst));
        let named = File::open(&path).expect("the retry made the file again");
        let held = claim.file.as_ref().unwrap();
        assert_eq!(
            os::file_id(&named).unwrap(),
            os::file_id(held).unwrap(),
            "the claim holds the file the name leads to"
        );
        drop(claim);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn a_lock_file_unlinked_on_every_try_is_reported_unavailable() {
        let dir = tmp();
        let path = dir.join("always.bgslock");
        let target = path.clone();
        AFTER_ACQUIRE_OPEN.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                let _ = std::fs::remove_file(&target);
            }));
        });
        let out = try_claim_cause(&path);
        AFTER_ACQUIRE_OPEN.with(|h| *h.borrow_mut() = None);
        assert!(
            matches!(out, ClaimOutcome::Unavailable(_)),
            "not a phantom lock"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The scenario of the report: a peer has the file open, the holder unlinks
    /// it and lets go, a third party recreates the name. The peer, which locks
    /// the unlinked file, must not be handed a claim next to the third party's.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_peer_that_locks_an_unlinked_file_does_not_claim_beside_a_new_one() {
        let dir = tmp();
        let path = dir.join("peer.bgslock");
        let holder = try_claim(&path).expect("holder");
        // The peer opened the file before the unlink, without registering it
        // (another process), and locks it once the holder lets go.
        let peer_handle = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        drop(holder);
        let newcomer = try_claim(&path).expect("the name is free again");
        // What a peer's `acquire` does with its handle.
        assert!(matches!(test_try_lock(&peer_handle), Ok(Lock::Got)));
        assert!(
            !is_the_file_at(&peer_handle, &path),
            "the peer's lock is on a file no one can see"
        );
        assert!(try_claim(&path).is_none(), "the newcomer's claim excludes");
        drop(newcomer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    fn held_by_another_process(path: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the child calls only async-signal-safe functions and `_exit`.
        match unsafe { libc::fork() } {
            -1 => panic!("fork failed"),
            0 => unsafe {
                let fd = libc::open(c.as_ptr(), libc::O_RDONLY);
                let mut fl: libc::flock = std::mem::zeroed();
                fl.l_type = libc::F_WRLCK as _;
                fl.l_whence = libc::SEEK_SET as _;
                fl.l_len = 1;
                let ok = fd >= 0 && libc::fcntl(fd, libc::F_GETLK, &mut fl) == 0;
                libc::_exit(if ok && i32::from(fl.l_type) != libc::F_UNLCK as i32 {
                    7
                } else {
                    0
                })
            },
            pid => {
                let mut status = 0;
                // SAFETY: `pid` is our child.
                unsafe { libc::waitpid(pid, &mut status, 0) };
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 7
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn probing_or_claiming_an_alias_of_a_claimed_file_leaves_the_claim_held() {
        let dir = tmp();
        let path = dir.join("real.bgslock");
        let hard = dir.join("hard.bgslock");
        let sym = dir.join("sym.bgslock");
        let claim = try_claim(&path).expect("claim");
        std::fs::hard_link(&path, &hard).unwrap();
        std::os::unix::fs::symlink(&path, &sym).unwrap();
        assert!(held_by_another_process(&path), "sanity: the lock is real");
        for alias in [&hard, &sym] {
            assert_eq!(probe(alias), Probe::Held, "{alias:?}");
            assert!(try_claim(alias).is_none(), "{alias:?}");
            assert!(matches!(try_claim_cause(alias), ClaimOutcome::Held));
            // Opening and closing a descriptor of the alias would have dropped
            // the process's lock on the file.
            assert!(
                held_by_another_process(&path),
                "the claim survived {alias:?}"
            );
            assert!(try_claim(&path).is_none());
        }
        drop(claim);
        assert!(!held_by_another_process(&path));
        // And the registry let go of the file with the claim.
        assert!(try_claim(&hard).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_claim_through_an_alias_excludes_the_other_names() {
        let dir = tmp();
        let path = dir.join("real.bgslock");
        let hard = dir.join("hard.bgslock");
        std::fs::write(&path, "").unwrap();
        std::fs::hard_link(&path, &hard).unwrap();
        let claim = try_claim(&hard).expect("claim by the alias");
        assert!(try_claim(&path).is_none());
        assert_eq!(probe(&path), Probe::Held);
        assert!(held_by_another_process(&path));
        drop(claim);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A link to a claimed file made between the registry check and the open:
    /// the probe cannot close its descriptor (that would drop the claim), so it
    /// parks it with the holder, and the holder's release closes it.
    #[cfg(unix)]
    #[test]
    fn an_alias_made_between_check_and_open_is_parked_not_leaked() {
        let dir = tmp();
        let path = dir.join("real.bgslock");
        let claim = try_claim(&path).expect("claim");
        let before = registry().parked();
        for n in 0..5 {
            let alias = dir.join(format!("late-{n}.bgslock"));
            let (src, dst) = (path.clone(), alias.clone());
            BEFORE_PROBE_OPEN.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || {
                    std::fs::hard_link(&src, &dst).unwrap();
                }));
            });
            assert_eq!(probe(&alias), Probe::Held);
            BEFORE_PROBE_OPEN.with(|h| *h.borrow_mut() = None);
            assert!(held_by_another_process(&path), "claim survives probe {n}");
        }
        assert_eq!(registry().parked(), before + 5);
        drop(claim);
        assert_eq!(registry().parked(), before, "closed with the holder");
        assert!(!held_by_another_process(&path));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A path replaced between the pre-open `stat` and the open: the dead
    /// inode's key must not stay on the claim.
    #[cfg(unix)]
    #[test]
    fn a_path_replaced_before_the_open_drops_the_stale_file_key() {
        use std::os::unix::fs::MetadataExt;
        let dir = tmp();
        let path = dir.join("replaced.bgslock");
        std::fs::write(&path, "").unwrap();
        let old = File::open(&path).unwrap(); // keeps the old inode from being reused
        let old_ino = old.metadata().unwrap().ino();
        let mut reserved = Reserved::new(&path).expect("reserved");
        std::fs::remove_file(&path).unwrap();
        let new = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        assert_ne!(new.metadata().unwrap().ino(), old_ino);
        assert!(reserved.adopt(&new).is_ok());
        assert!(
            reserved
                .files
                .iter()
                .all(|k| matches!(k, Key::File(_, n) if *n != old_ino)),
            "{:?}",
            reserved.files
        );
        // The old inode's key is free for another file.
        let dev = old.metadata().unwrap().dev();
        assert!(registry().insert(&Key::File(dev, old_ino)));
        registry().remove(&Key::File(dev, old_ino));
        drop(reserved);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Releasing twice (an explicit release, then the drop) must not remove the
    /// key of whoever reserved the name in between, nor of a claim made through a
    /// retry.
    #[test]
    fn a_reservation_released_twice_leaves_the_next_holders_key() {
        let dir = tmp();
        let path = dir.join("twice.bgslock");
        let mut first = Reserved::new(&path).expect("first");
        first.release();
        let second = Reserved::new(&path).expect("second");
        first.release();
        drop(first);
        assert!(
            Reserved::new(&path).is_none(),
            "second still holds the name"
        );
        drop(second);
        assert!(Reserved::new(&path).is_some());

        // A claim that succeeds through the unlinked-once retry keeps its name.
        #[cfg(any(unix, windows))]
        {
            let target = path.clone();
            let fired = std::sync::Arc::new(AtomicBool::new(false));
            let f2 = fired.clone();
            AFTER_ACQUIRE_OPEN.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || {
                    if !f2.swap(true, Ordering::SeqCst) {
                        std::fs::remove_file(&target).unwrap();
                    }
                }));
            });
            let claim = try_claim(&path).expect("claimed on the retry");
            AFTER_ACQUIRE_OPEN.with(|h| *h.borrow_mut() = None);
            assert!(!registry().insert(&Key::Path(key_of(&path))));
            drop(claim);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whether a claimant starts waiting for `key` within a few seconds.
    #[cfg(unix)]
    fn wait_until_waited_for(key: &Key) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if WAITED.lock().unwrap().contains(key) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        false
    }

    /// A file-id key read as held is really held, unless its holder is only now
    /// closing the descriptor: then a claimant waits for the release.
    #[cfg(unix)]
    #[test]
    fn a_file_id_key_of_a_closing_holder_is_waited_for_not_reported_held() {
        let key = Key::File(u64::MAX, 0x00C1_051D);
        assert!(registry().insert_file(&key));
        assert!(!registry().insert_file(&key), "a real holder keeps it");
        registry().mark_closing(std::slice::from_ref(&key));
        let waiter = {
            let key = key.clone();
            std::thread::spawn(move || registry().insert_file(&key))
        };
        // Release the key only once the claimant has been seen waiting for it.
        assert!(
            wait_until_waited_for(&key),
            "the claimant waits on the closing key"
        );
        assert!(!waiter.is_finished(), "and does not report it held");
        registry().remove(&key);
        assert!(waiter.join().unwrap(), "and takes the key once it is gone");
        registry().remove(&key);
    }

    /// The inode of a lock file that is unlinked while claimed is free the moment
    /// the claim closes it, and a new lock file may take the number before the
    /// claim leaves the registry. That file is not held.
    #[cfg(unix)]
    #[test]
    fn a_new_lock_file_that_reuses_a_just_freed_inode_is_not_reported_held() {
        use std::os::unix::fs::MetadataExt;
        let dir = tmp();
        let mut reused = 0;
        for round in 0..50 {
            let old = dir.join(format!("old-{round}.bgslock"));
            let claim = try_claim(&old).expect("claim");
            let old_ino = std::fs::metadata(&old).unwrap().ino();
            std::fs::remove_file(&old).unwrap();
            // Runs after the descriptor is closed and before the keys go: make
            // new lock files (the filesystem hands the freed number to one of
            // them, on those that reuse them at once) and claim them from
            // another thread, which has to wait for the release.
            let claimants = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let (d, c) = (dir.clone(), claimants.clone());
            let dev = std::fs::metadata(&dir).unwrap().dev();
            // Forget a wait for this number noted by an earlier round.
            WAITED
                .lock()
                .unwrap()
                .retain(|k| *k != Key::File(dev, old_ino));
            AFTER_CLOSE_BEFORE_RELEASE.with(|h| {
                *h.borrow_mut() = Some(Box::new(move || {
                    for n in 0..4 {
                        let path = d.join(format!("new-{round}-{n}.bgslock"));
                        std::fs::File::create(&path).unwrap();
                        let ino = std::fs::metadata(&path).unwrap().ino();
                        c.borrow_mut()
                            .push((ino, std::thread::spawn(move || try_claim(&path).is_some())));
                        if ino == old_ino {
                            // The claimant of the reused number must be seen
                            // waiting on the closing key before the release.
                            assert!(
                                wait_until_waited_for(&Key::File(dev, ino)),
                                "round {round}: no wait on the closing key"
                            );
                        }
                    }
                }));
            });
            drop(claim);
            AFTER_CLOSE_BEFORE_RELEASE.with(|h| *h.borrow_mut() = None);
            for (ino, handle) in claimants.take() {
                let got = handle.join().unwrap();
                assert!(got, "round {round}: a free lock file read as held");
                reused += usize::from(ino == old_ino);
            }
        }
        // Some filesystems never reuse a number at once (APFS, tmpfs): there the
        // test only checks that nothing is reported held, and says so.
        eprintln!("inode reused in {reused} of 50 rounds");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
