//
//  ipc_unix.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The session endpoint on Linux and macOS: a Unix domain stream socket in a
//! private directory, with peer-credential checks.
//!
//! # Location
//!
//! `<private dir>/<first 16 hex of the session>.s`, where the directory is the first
//! of `$XDG_RUNTIME_DIR/bgs` (Linux), `bgs` in the per-user temporary directory (macOS) and
//! `/tmp/bgs-<uid>` with a few numbered alternatives, that is ours or not there yet.
//! A short path, because
//! `sun_path` is 108 bytes on Linux and 104 on macOS and a data directory can be
//! longer. The directory is created `0700` and, when it already exists, accepted
//! only if it is a real directory (not a link) owned by this user; a looser mode
//! of our own directory is tightened to `0700`. The session id is random but is not the secret: the token is, and
//! it never appears in a name.
//!
//! # Crash-time rules
//!
//! [`Conn::try_send`], [`Conn::try_recv`], [`Conn::wait`] and [`Conn::neuter`] are
//! called from a signal handler: raw system calls on a descriptor, no allocation,
//! no locks. A write never raises `SIGPIPE` (`MSG_NOSIGNAL` on Linux,
//! `SO_NOSIGPIPE` on macOS), because a host runtime may have left that signal at
//! its default.

use std::ffi::c_int;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Longest accepted socket path. `sun_path` is 104 bytes on macOS.
const MAX_PATH: usize = 100;
/// How many sockets one bind probes at most, and how many names it looks at.
const SWEEP_LIMIT: usize = 64;
const SWEEP_NAMES: usize = 1024;
/// A socket younger than this is never swept (on macOS a live listener whose accept
/// queue is full also refuses a connect, so a monitor that stopped accepting could
/// be taken for dead; the queue holds a handful and a monitor accepts at once): between another monitor's `bind` and
/// its `listen` a live endpoint also refuses connections.
const SWEEP_MIN_AGE: Duration = Duration::from_secs(2);

#[cfg(target_os = "linux")]
const SEND_FLAGS: c_int = libc::MSG_NOSIGNAL;
#[cfg(not(target_os = "linux"))]
const SEND_FLAGS: c_int = 0;

fn euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions.
    unsafe { libc::geteuid() }
}

/// The private directories an endpoint may live in, best first. A directory a
/// stranger created under a predictable name in a shared place must not be able to
/// switch the monitor off for good, so there are several, and the first one that is
/// ours (or not there yet) is used. Only the host chooses; the monitor binds what it is given.
fn candidate_dirs() -> Vec<PathBuf> {
    let mut v = Vec::new();
    #[cfg(target_os = "linux")]
    if let Some(x) = std::env::var_os("XDG_RUNTIME_DIR") {
        let x = PathBuf::from(x);
        // Only a runtime directory that is ours (under `sudo -E` it is another
        // user's, and a root-owned `bgs` in it would be refused later anyway).
        // SAFETY: `geteuid` has no preconditions.
        let ours = std::fs::metadata(&x).is_ok_and(|m| m.uid() == unsafe { libc::geteuid() });
        if x.is_absolute() && ours {
            v.push(x.join("bgs"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0 as libc::c_char; 256];
        // SAFETY: a valid buffer of the stated length.
        let n =
            unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, buf.as_mut_ptr(), buf.len()) };
        if n > 0 && n <= buf.len() {
            // SAFETY: `confstr` NUL-terminated the string it wrote.
            let c = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
            if let Ok(t) = c.to_str() {
                v.push(PathBuf::from(t).join("bgs"));
            }
        }
    }
    let uid = euid();
    v.push(PathBuf::from(format!("/tmp/bgs-{uid}")));
    for n in 1..8 {
        v.push(PathBuf::from(format!("/tmp/bgs-{uid}-{n}")));
    }
    v
}

fn session_id(session: &str) -> io::Result<String> {
    let id: String = session.chars().take(16).collect();
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(id)
}

/// Host side, before the monitor is started: find or create a private directory
/// for the session's endpoint and return the endpoint path inside it. The host
/// chooses once and hands the path to the monitor, so the two never compute it
/// separately from an environment that may have changed in between, and the host
/// knows exactly what to check before it connects.
pub(crate) fn prepare_endpoint(session: &str) -> io::Result<PathBuf> {
    let id = session_id(session)?;
    let mut last = io::Error::new(
        io::ErrorKind::PermissionDenied,
        "no usable private directory",
    );
    for dir in candidate_dirs() {
        let path = dir.join(format!("{id}.s"));
        // The path travels in a line-based frame: no newline, and plain UTF-8.
        if path.as_os_str().len() > MAX_PATH || path.to_str().is_none_or(|p| p.contains('\n')) {
            continue;
        }
        match private_dir(&dir) {
            Ok(()) => return Ok(path),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The host's check before it says anything to whoever is at `path`: the directory
/// is a real directory of ours that nobody else can enter.
pub(crate) fn check_endpoint_dir(path: &Path) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let md = std::fs::symlink_metadata(dir)?;
    if !md.file_type().is_dir() || md.uid() != euid() || md.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "endpoint directory is not private to this user",
        ));
    }
    Ok(())
}

/// Make sure the endpoint's directory exists and is private to this user.
fn private_dir(dir: &Path) -> io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // `symlink_metadata`: a link planted by someone else is refused, not followed.
    let md = std::fs::symlink_metadata(dir)?;
    if !md.file_type().is_dir() || md.uid() != euid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "endpoint directory is not ours",
        ));
    }
    if md.permissions().mode() & 0o077 != 0 {
        // Ours but too open (an old umask): tighten rather than refuse.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Remove sockets of monitors that died without cleaning up (killed). A socket is
/// stale only when connecting to it is refused.
fn sweep(dir: &Path, keep: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut looked = 0;
    let mut probed = 0;
    for entry in rd.flatten() {
        let p = entry.path();
        if p == keep {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let ok = name.len() == 18
            && name.ends_with(".s")
            && name[..16].bytes().all(|b| b.is_ascii_hexdigit());
        if !ok {
            continue;
        }
        // A bound on the names looked at, and a smaller one on the sockets probed.
        looked += 1;
        if looked > SWEEP_NAMES {
            break;
        }
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !md.file_type().is_socket() || md.uid() != euid() {
            continue;
        }
        let young = md
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_none_or(|age| age < SWEEP_MIN_AGE);
        if young {
            continue;
        }
        probed += 1;
        if probed > SWEEP_LIMIT {
            break;
        }
        if refuses_connections(&p) {
            let _ = std::fs::remove_file(&p);
        }
    }
}

/// Whether connecting to the socket at `path` is refused: nothing listens there. A
/// non-blocking connect, so a live endpoint whose backlog is full (the call would
/// wait) is "alive", and the sweep cannot hang.
fn refuses_connections(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: an all-zero `sockaddr_un` is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return false;
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    // SAFETY: plain system calls on a socket created and closed here; the address
    // is valid for its stated length.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return false;
        }
        let flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        let r = libc::connect(
            fd,
            (&raw const addr).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        );
        let refused =
            r != 0 && io::Error::last_os_error().kind() == io::ErrorKind::ConnectionRefused;
        libc::close(fd);
        refused
    }
}

pub(crate) struct Listener {
    inner: UnixListener,
}

/// Create the private directory and bind the listening socket.
pub(crate) fn bind(path: &Path) -> io::Result<Listener> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    private_dir(dir)?;
    sweep(dir, path);
    // A leftover of this very name is a previous run that was killed.
    let _ = std::fs::remove_file(path);
    let inner = UnixListener::bind(path)?;
    // The directory already keeps others out; this keeps the socket itself private
    // for anything that reaches the directory by another route.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    inner.set_nonblocking(true)?;
    Ok(Listener { inner })
}

/// Remove the socket (and leave the shared per-user directory).
pub(crate) fn remove_endpoint(path: &Path) {
    let _ = std::fs::remove_file(path);
}

impl Listener {
    /// Accept one connection, waiting until `deadline`.
    pub(crate) fn accept(&self, deadline: Instant) -> io::Result<Option<Conn>> {
        loop {
            match self.inner.accept() {
                Ok((s, _)) => return Ok(Some(Conn::from_stream(s)?)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !wait_fd(self.inner.as_raw_fd(), false, deadline)? {
                        return Ok(None);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// One side of a connection.
pub(crate) struct Conn {
    fd: std::mem::ManuallyDrop<OwnedFd>,
    /// The descriptor number is no longer ours (this is a fork child): never close it.
    leaked: std::sync::atomic::AtomicBool,
}

impl Drop for Conn {
    fn drop(&mut self) {
        if !self.leaked.load(std::sync::atomic::Ordering::Acquire) {
            // SAFETY: dropped exactly once, here, and never used afterwards.
            unsafe { std::mem::ManuallyDrop::drop(&mut self.fd) };
        }
    }
}

/// What the kernel says about the other end, as it was when it connected.
pub(crate) struct Peer {
    pub pid: Option<u32>,
    pub same_user: bool,
}

impl Conn {
    fn from_stream(s: UnixStream) -> io::Result<Conn> {
        s.set_nonblocking(true)?;
        Conn::from_owned(OwnedFd::from(s))
    }

    fn from_owned(fd: OwnedFd) -> io::Result<Conn> {
        #[cfg(target_os = "macos")]
        {
            let one: c_int = 1;
            // SAFETY: a valid socket and a pointer to a live int of the stated size.
            let r = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&raw const one).cast(),
                    std::mem::size_of::<c_int>() as libc::socklen_t,
                )
            };
            // The only guard against SIGPIPE here: without it the socket is not
            // used, since a host runtime may have left that signal at its default.
            if r != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Conn {
            fd: std::mem::ManuallyDrop::new(fd),
            leaked: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Connect to a listening endpoint, retrying a missing or refused socket (and a
    /// full accept queue) until `deadline`. The connect itself never blocks.
    pub(crate) fn connect(path: &Path, deadline: Instant) -> io::Result<Conn> {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        // SAFETY: an all-zero `sockaddr_un` is valid.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if bytes.len() >= addr.sun_path.len() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (i, b) in bytes.iter().enumerate() {
            addr.sun_path[i] = *b as libc::c_char;
        }
        loop {
            #[cfg(target_os = "linux")]
            let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
            #[cfg(not(target_os = "linux"))]
            let kind = libc::SOCK_STREAM;
            // SAFETY: plain system calls on a descriptor created here and either
            // wrapped in an `OwnedFd` or closed on every path; the address is valid
            // for its stated length.
            let (fd, r, err) = unsafe {
                let fd = libc::socket(libc::AF_UNIX, kind, 0);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                #[cfg(not(target_os = "linux"))]
                {
                    // macOS has no atomic close-on-exec for `socket`; the window is
                    // the two calls below.
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                    let fl = libc::fcntl(fd, libc::F_GETFL);
                    libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
                let r = libc::connect(
                    fd,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                );
                (fd, r, io::Error::last_os_error())
            };
            // SAFETY: `fd` is a fresh descriptor owned by nobody else.
            let owned = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
            if r == 0 {
                return Conn::from_owned(owned);
            }
            drop::<OwnedFd>(owned);
            let retry = matches!(
                err.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::Interrupted
            ) || err.raw_os_error() == Some(libc::EINPROGRESS);
            if !retry || Instant::now() >= deadline {
                return Err(err);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The peer's credentials from the moment it connected.
    pub(crate) fn peer(&self) -> Peer {
        let fd = self.fd.as_raw_fd();
        #[cfg(target_os = "linux")]
        {
            let mut cred: libc::ucred = libc::ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            // SAFETY: `cred` is a valid out-buffer of `len` bytes.
            let r = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&raw mut cred).cast(),
                    &mut len,
                )
            };
            if r != 0 {
                return Peer {
                    pid: None,
                    same_user: false,
                };
            }
            Peer {
                pid: u32::try_from(cred.pid).ok().filter(|p| *p != 0),
                same_user: cred.uid == euid(),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let (mut uid, mut gid) = (0 as libc::uid_t, 0 as libc::gid_t);
            // SAFETY: valid out-parameters.
            let same_user =
                unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } == 0 && uid == euid();
            let mut pid: libc::pid_t = 0;
            let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            // SAFETY: `pid` is a valid out-buffer of `len` bytes.
            let r = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_LOCAL,
                    libc::LOCAL_PEERPID,
                    (&raw mut pid).cast(),
                    &mut len,
                )
            };
            Peer {
                pid: (r == 0)
                    .then_some(pid)
                    .and_then(|p| u32::try_from(p).ok())
                    .filter(|p| *p != 0),
                same_user,
            }
        }
    }

    /// One non-blocking read: `None` when nothing is there yet, `Some(0)` at end of
    /// stream. Async-signal-safe.
    pub(crate) fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            // SAFETY: `buf` is a valid writable slice of its length.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n >= 0 {
                return Ok(Some(n as usize));
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::WouldBlock => return Ok(None),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(e),
            }
        }
    }

    /// One non-blocking write; `None` when the buffer is full. Async-signal-safe.
    pub(crate) fn try_send(&self, buf: &[u8]) -> io::Result<Option<usize>> {
        loop {
            // SAFETY: `buf` is a valid readable slice of its length.
            let n = unsafe {
                libc::send(
                    self.fd.as_raw_fd(),
                    buf.as_ptr().cast(),
                    buf.len(),
                    SEND_FLAGS | libc::MSG_DONTWAIT,
                )
            };
            if n >= 0 {
                return Ok(Some(n as usize));
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::WouldBlock => return Ok(None),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(e),
            }
        }
    }

    /// Wait until readable (or writable) or `deadline`. `false` on timeout. An
    /// interrupted wait is retried against the same absolute deadline.
    /// Async-signal-safe.
    pub(crate) fn wait(&self, write: bool, deadline: Instant) -> io::Result<bool> {
        wait_fd(self.fd.as_raw_fd(), write, deadline)
    }

    /// Make this value's drop leave the descriptor alone: in a fork child the number
    /// may since have been reused by the application, and closing it would close
    /// the application's file.
    pub(crate) fn leak(&self) {
        self.leaked
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// The raw descriptor number (tests inspect it in a fork child).
    #[doc(hidden)]
    pub(crate) fn raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    /// Fork child only: make this descriptor useless to the child without closing
    /// it (a close could release a number another thread of the parent image
    /// reuses). The null device replaces the socket, so a stray write fails and a
    /// read sees end of file, and the parent's connection stays the parent's.
    /// Idempotent and async-signal-safe.
    pub(crate) fn neuter(&self) {
        // SAFETY: `open`, `dup2` and `close` on a path literal and descriptors this
        // process owns; a failure leaves the descriptor as it was.
        unsafe {
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            if null >= 0 {
                let target = self.fd.as_raw_fd();
                libc::dup2(null, target);
                // `dup2` clears close-on-exec; put it back, or every later exec of
                // this child inherits a stray descriptor.
                libc::fcntl(target, libc::F_SETFD, libc::FD_CLOEXEC);
                libc::close(null);
            }
        }
    }
}

fn wait_fd(fd: RawFd, write: bool, deadline: Instant) -> io::Result<bool> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        // Round up, so a deadline a fraction of a millisecond away is not a busy loop.
        let ms = left.as_micros().div_ceil(1000).min(i32::MAX as u128) as c_int;
        let mut p = libc::pollfd {
            fd,
            events: if write { libc::POLLOUT } else { libc::POLLIN },
            revents: 0,
        };
        // SAFETY: one valid `pollfd`.
        let n = unsafe { libc::poll(&mut p, 1, ms) };
        if n > 0 {
            return Ok(true);
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                // Re-ask, even past the deadline: the answer always comes from a
                // completed poll (with a zero timeout once the time is up), so a
                // reply that is already there is never reported as a timeout.
                continue;
            }
            return Err(e);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
    }
}

/// Whether the host is gone: the lifeline is closed or this process was re-parented.
/// Does not block.
pub(crate) fn host_gone_fd(token_fd: Option<c_int>, host_pid: u32) -> bool {
    // SAFETY: `getppid` has no preconditions.
    if unsafe { libc::getppid() as u32 } != host_pid {
        return true;
    }
    // No lifeline to watch means no host to wait for.
    let Some(fd) = token_fd else { return true };
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid `pollfd`; a zero timeout does not block.
    let n = unsafe { libc::poll(&mut p, 1, 0) };
    if n <= 0 {
        return false;
    }
    if p.revents & libc::POLLIN != 0 {
        // Readable: either data (ignored) or end of file. A pipe is read, not
        // received; the read cannot block because poll said it is ready.
        let mut buf = [0u8; 64];
        // SAFETY: a valid writable buffer.
        let r = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        // End of file ends the wait; so does a hard error (anything but a retry).
        return r == 0
            || (r < 0
                && !matches!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EINTR) | Some(libc::EAGAIN)
                ));
    }
    p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_is_send_and_sync() {
        fn is<T: Send + Sync>() {}
        is::<Conn>();
        is::<Listener>();
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bgs-ipc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_directory_is_private_and_a_loose_one_is_tightened() {
        let root = scratch("dir");
        let dir = root.join("d");
        private_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        private_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_planted_link_or_file_in_place_of_the_directory_is_refused() {
        let root = scratch("link");
        let target = root.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let link = root.join("d");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(private_dir(&link).is_err());
        let file = root.join("f");
        std::fs::write(&file, b"x").unwrap();
        assert!(private_dir(&file).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_socket_is_private_and_a_leftover_of_the_same_name_is_replaced() {
        let root = scratch("sock");
        let path = root.join("d").join("0123456789abcdef.s");
        let first = bind(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A previous run that was killed leaves its socket behind.
        drop(first);
        let second = bind(&path).unwrap();
        let c = Conn::connect(&path, Instant::now() + Duration::from_secs(1)).unwrap();
        let s = second
            .accept(Instant::now() + Duration::from_secs(1))
            .unwrap()
            .unwrap();
        // Both ends are this process and this user.
        let peer = s.peer();
        assert!(peer.same_user);
        assert_eq!(peer.pid, Some(std::process::id()));
        drop(c);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn no_descriptor_survives_an_exec_of_the_host() {
        let root = scratch("cloexec");
        let path = root.join("d").join("0123456789abcdef.s");
        let l = bind(&path).unwrap();
        let c = Conn::connect(&path, Instant::now() + Duration::from_secs(1)).unwrap();
        let s = l
            .accept(Instant::now() + Duration::from_secs(1))
            .unwrap()
            .unwrap();
        for fd in [l.inner.as_raw_fd(), c.fd.as_raw_fd(), s.fd.as_raw_fd()] {
            // SAFETY: a query on a descriptor this test owns.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(
                flags >= 0 && flags & libc::FD_CLOEXEC != 0,
                "fd {fd} leaks into an exec"
            );
        }
        let _ = std::fs::remove_dir_all(root);
    }

    static SIGPIPES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    extern "C" fn count_sigpipe(_: c_int) {
        SIGPIPES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn a_write_to_a_closed_peer_is_an_error_not_a_signal() {
        let root = scratch("pipe");
        let path = root.join("d").join("0123456789abcdef.s");
        let l = bind(&path).unwrap();
        let c = Conn::connect(&path, Instant::now() + Duration::from_secs(1)).unwrap();
        drop(
            l.accept(Instant::now() + Duration::from_secs(1))
                .unwrap()
                .unwrap(),
        );
        // A host runtime may leave SIGPIPE at its default. Count deliveries with a
        // harmless handler for the duration (not the default action, which would
        // end every test running in this process), then put the runtime's setting
        // back.
        // SAFETY: installs and later restores a process-wide disposition.
        let old = unsafe {
            libc::signal(
                libc::SIGPIPE,
                count_sigpipe as *const () as libc::sighandler_t,
            )
        };
        let mut failed = false;
        for _ in 0..50 {
            if c.try_send(&[0u8; 64]).is_err() {
                failed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        // SAFETY: back to what was there.
        unsafe { libc::signal(libc::SIGPIPE, old) };
        assert!(failed);
        assert_eq!(
            SIGPIPES.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a write raised SIGPIPE"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_host_picks_a_private_directory_and_checks_it_before_it_connects() {
        let dirs = candidate_dirs();
        // The last resorts are numbered, so a stranger holding one name does not
        // stop the monitor on its own.
        assert!(dirs.iter().filter(|d| d.starts_with("/tmp")).count() >= 8);
        let session = "0123456789abcdef0123456789abcdef";
        let path = prepare_endpoint(session).unwrap();
        assert!(path.as_os_str().len() < MAX_PATH);
        assert!(path.to_str().unwrap().ends_with("/0123456789abcdef.s"));
        check_endpoint_dir(&path).unwrap();
        let root = scratch("check");
        let loose = root.join("loose");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_endpoint_dir(&loose.join("x.s")).is_err());
        let link = root.join("link");
        std::os::unix::fs::symlink(&loose, &link).unwrap();
        assert!(check_endpoint_dir(&link.join("x.s")).is_err());
        // A directory owned by someone else (the system root) is refused.
        if euid() != 0 {
            assert!(check_endpoint_dir(Path::new("/x.s")).is_err());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn only_a_hex_session_makes_an_endpoint() {
        assert!(prepare_endpoint("../../etc").is_err());
        assert!(prepare_endpoint("").is_err());
    }
}
