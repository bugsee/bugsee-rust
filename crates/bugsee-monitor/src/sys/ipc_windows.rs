//
//  ipc_windows.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The session endpoint on Windows: an `AF_UNIX` stream socket (there is no named
//! pipe in this design) in a directory with an explicit protected DACL.
//!
//! # Location
//!
//! `<temp>\bgs-<first 16 hex of the session>\s`. The directory is created by this
//! module, never found: `CreateDirectoryW` with a security descriptor that grants
//! full control to the current user and to `SYSTEM` only, with inheritance turned
//! off (`P`), whatever the ACL of the temporary directory it sits in. A path over
//! 100 characters (a long temp path) is refused, because `sun_path` is 108.
//!
//! # Peer checks
//!
//! The directory's DACL is the access control; on top of it the connecting process
//! id is read with `SIO_AF_UNIX_GETPEERPID` (when the system has it) and its token's
//! user is compared with ours. The session secret in the first message is the third
//! check, in the server.
//!
//! # Crash-time rules
//!
//! `try_recv`, `try_send` and `wait` are `recv`, `send` and `WSAPoll` on a socket
//! that was set up beforehand: no allocation and no lock of ours.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Once;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, WAIT_TIMEOUT,
};
use windows_sys::Win32::Networking::WinSock::{
    accept, bind as ws_bind, closesocket, connect as ws_connect, getsockopt, ioctlsocket, listen,
    recv, send, WSAGetLastError, WSAIoctl, WSAPoll, WSASocketW, WSAStartup, AF_UNIX, FIONBIO,
    INVALID_SOCKET, POLLRDNORM, POLLWRNORM, SIO_AF_UNIX_GETPEERPID, SOCKADDR, SOCKADDR_UN, SOCKET,
    SOCKET_ERROR, SOCK_STREAM, SOL_SOCKET, SO_ERROR, WSADATA, WSAEINTR, WSAEWOULDBLOCK, WSAPOLLFD,
    WSA_FLAG_NO_HANDLE_INHERIT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::role::RoleEnv;

use super::windows::{handle_of, pipe_available};

/// Longest accepted socket path (`sun_path` is 108 bytes).
const MAX_PATH: usize = 100;

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn wsa_error() -> io::Error {
    // SAFETY: reads this thread's last socket error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn startup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: a zeroed `WSADATA` is a valid out-parameter.
        unsafe {
            let mut data: WSADATA = std::mem::zeroed();
            WSAStartup(0x0202, &mut data);
        }
    });
}

/// Host side, before the monitor is started: create the session's private
/// directory (protected DACL) and return the endpoint path inside it. The host
/// chooses once and hands the path to the monitor.
///
/// A path with a non-ASCII character is refused: `sun_path` is bytes, and which
/// code page the system reads them in is not something to depend on. The host then
/// stays on the in-process backend.
pub(crate) fn prepare_endpoint(session: &str) -> io::Result<PathBuf> {
    let id: String = session.chars().take(16).collect();
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let dir = std::env::temp_dir().join(format!("bgs-{id}"));
    let path = dir.join("s");
    let text = path.to_str().filter(|t| t.is_ascii());
    if text.is_none_or(|t| t.len() > MAX_PATH) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "endpoint path is long or not plain ASCII",
        ));
    }
    create_private_dir(&dir)?;
    Ok(path)
}

/// The directory's protected DACL is the access control on Windows; there is no
/// owner or mode to read back cheaply, so nothing more is checked here. The peer
/// check on the connection does the rest.
pub(crate) fn check_endpoint_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// A token's user as a SID string (`S-1-5-21-...`).
fn token_user_sid_string(token: HANDLE) -> Option<String> {
    let mut need = 0u32;
    // SAFETY: a size query with a null buffer.
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut need) };
    if need == 0 {
        return None;
    }
    // Aligned for TOKEN_USER.
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: `buf` is at least `need` bytes and suitably aligned.
    let ok =
        unsafe { GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), need, &mut need) };
    if ok == 0 {
        return None;
    }
    // SAFETY: filled in by the call above; the SID pointer points into `buf`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = null_mut();
    // SAFETY: `sid` is valid; `text` receives a LocalAlloc'd string.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return None;
    }
    // SAFETY: a NUL-terminated wide string that this function owns until `LocalFree`.
    let s = unsafe {
        let mut n = 0;
        while *text.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        s
    };
    Some(s)
}

fn own_sid_string() -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: this process's pseudo handle; `token` is an out-parameter.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let s = token_user_sid_string(token);
    // SAFETY: the handle just opened.
    unsafe { CloseHandle(token) };
    s.ok_or_else(|| io::Error::other("cannot read the user SID"))
}

/// Create `dir` with a protected DACL: this user and SYSTEM only, nothing
/// inherited. It must not exist.
fn create_private_dir(dir: &Path) -> io::Result<()> {
    let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)", own_sid_string()?)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: *mut c_void = null_mut();
    // SAFETY: a NUL-terminated SDDL string; `sd` receives a LocalAlloc'd descriptor.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let d = wide(dir);
    // SAFETY: a NUL-terminated path and a valid attribute block.
    let ok = unsafe { CreateDirectoryW(d.as_ptr(), &attrs) };
    let err = io::Error::last_os_error();
    // SAFETY: the descriptor was allocated by the conversion above.
    unsafe { LocalFree(sd) };
    if ok == 0 {
        return Err(err);
    }
    Ok(())
}

pub(crate) struct Listener {
    s: SOCKET,
}

// SAFETY: a socket handle is a plain integer the kernel keeps per process, usable
// from any thread; this type has no other state.
unsafe impl Send for Listener {}
// SAFETY: as above; `accept` and `WSAPoll` on one socket from several threads are
// safe at the system level, and the server calls them from one thread anyway.
unsafe impl Sync for Listener {}

fn sockaddr(path: &Path) -> io::Result<SOCKADDR_UN> {
    let bytes = path
        .to_str()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
        .as_bytes();
    // SAFETY: an all-zero `SOCKADDR_UN` is valid.
    let mut a: SOCKADDR_UN = unsafe { std::mem::zeroed() };
    if bytes.len() >= a.sun_path.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    a.sun_family = AF_UNIX;
    for (i, b) in bytes.iter().enumerate() {
        a.sun_path[i] = *b as i8;
    }
    Ok(a)
}

fn new_socket() -> io::Result<SOCKET> {
    startup();
    // SAFETY: plain system call. Created non-inheritable from the start: a host
    // thread that starts a child with inheritable handles at this moment must not
    // pass the connection on.
    let s = unsafe {
        WSASocketW(
            AF_UNIX as i32,
            SOCK_STREAM,
            0,
            null(),
            0,
            WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if s == INVALID_SOCKET {
        return Err(wsa_error());
    }
    if let Err(e) = no_inherit(s) {
        // SAFETY: closes the socket just created.
        unsafe { closesocket(s) };
        return Err(e);
    }
    Ok(s)
}

/// A socket is not inheritable: a host that starts an ordinary child process
/// (most scripting runtimes pass every inheritable handle on) must not hand it the
/// connection to its monitor.
fn no_inherit(s: SOCKET) -> io::Result<()> {
    // SAFETY: a socket is a kernel handle; the call only changes its flags.
    if unsafe { SetHandleInformation(s as HANDLE, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_nonblocking(s: SOCKET) -> io::Result<()> {
    let mut on = 1u32;
    // SAFETY: a valid socket and a pointer to a live u32.
    if unsafe { ioctlsocket(s, FIONBIO, &mut on) } == SOCKET_ERROR {
        return Err(wsa_error());
    }
    Ok(())
}

/// Bind the listening socket in the directory the host created.
pub(crate) fn bind(path: &Path) -> io::Result<Listener> {
    let s = new_socket()?;
    let guard = Listener { s };
    let addr = sockaddr(path)?;
    // SAFETY: a valid socket and address of the stated length.
    if unsafe {
        ws_bind(
            s,
            (&raw const addr).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_UN>() as i32,
        )
    } == SOCKET_ERROR
    {
        return Err(wsa_error());
    }
    // SAFETY: a bound socket.
    if unsafe { listen(s, 8) } == SOCKET_ERROR {
        return Err(wsa_error());
    }
    set_nonblocking(s)?;
    Ok(guard)
}

/// Remove the socket and its directory.
pub(crate) fn remove_endpoint(path: &Path) {
    let _ = std::fs::remove_file(path);
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir(dir);
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // SAFETY: closes the socket this value owns.
        unsafe { closesocket(self.s) };
    }
}

impl Listener {
    /// Accept one connection, waiting until `deadline`.
    pub(crate) fn accept(&self, deadline: Instant) -> io::Result<Option<Conn>> {
        loop {
            // SAFETY: a listening socket; null address out-parameters are allowed.
            let s = unsafe { accept(self.s, null_mut(), null_mut()) };
            if s != INVALID_SOCKET {
                let conn = Conn { s };
                no_inherit(s)?;
                set_nonblocking(s)?;
                return Ok(Some(conn));
            }
            // SAFETY: reads this thread's last socket error.
            let e = unsafe { WSAGetLastError() };
            if e == WSAEWOULDBLOCK || e == WSAEINTR {
                if !wait_socket(self.s, false, deadline)? {
                    return Ok(None);
                }
                continue;
            }
            return Err(io::Error::from_raw_os_error(e));
        }
    }
}

/// One side of a connection.
pub(crate) struct Conn {
    s: SOCKET,
}

// SAFETY: see `Listener`.
unsafe impl Send for Conn {}
// SAFETY: see `Listener`. The callers keep one reader and one writer per connection.
unsafe impl Sync for Conn {}

impl Conn {
    /// There is no fork on Windows; nothing is ever leaked.
    pub(crate) fn leak(&self) {}
}

impl Drop for Conn {
    fn drop(&mut self) {
        // SAFETY: closes the socket this value owns.
        unsafe { closesocket(self.s) };
    }
}

/// What the system says about the other end.
pub(crate) struct Peer {
    pub pid: Option<u32>,
    pub same_user: bool,
}

fn process_user_matches(pid: u32, ours: &str) -> bool {
    // SAFETY: opens a process by id with the least access that reads its token.
    let p = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if p.is_null() {
        return false;
    }
    let mut token: HANDLE = null_mut();
    // SAFETY: a process handle just opened; `token` is an out-parameter.
    let ok = unsafe { OpenProcessToken(p, TOKEN_QUERY, &mut token) };
    // SAFETY: the handle just opened.
    unsafe { CloseHandle(p) };
    if ok == 0 {
        return false;
    }
    let theirs = token_user_sid_string(token);
    // SAFETY: the handle just opened.
    unsafe { CloseHandle(token) };
    theirs.is_some_and(|t| t == ours)
}

impl Conn {
    /// Connect to a listening endpoint, retrying until `deadline`. The connect
    /// itself never blocks past it.
    pub(crate) fn connect(path: &Path, deadline: Instant) -> io::Result<Conn> {
        let addr = sockaddr(path)?;
        loop {
            let s = new_socket()?;
            let conn = Conn { s };
            set_nonblocking(s)?;
            // SAFETY: a valid socket and address of the stated length.
            let r = unsafe {
                ws_connect(
                    s,
                    (&raw const addr).cast::<SOCKADDR>(),
                    std::mem::size_of::<SOCKADDR_UN>() as i32,
                )
            };
            let mut err = None;
            if r == SOCKET_ERROR {
                // SAFETY: reads this thread's last socket error.
                let e = unsafe { WSAGetLastError() };
                if e == WSAEWOULDBLOCK {
                    // In progress: wait until writable, then read the outcome.
                    match wait_socket(s, true, deadline) {
                        Ok(true) => {
                            let mut code = 0i32;
                            let mut len = 4i32;
                            // SAFETY: a valid out-buffer of the stated size.
                            let g = unsafe {
                                getsockopt(
                                    s,
                                    SOL_SOCKET,
                                    SO_ERROR,
                                    (&raw mut code).cast(),
                                    &mut len,
                                )
                            };
                            if g != 0 {
                                err = Some(wsa_error());
                            } else if code != 0 {
                                err = Some(io::Error::from_raw_os_error(code));
                            }
                        }
                        Ok(false) => err = Some(io::Error::from(io::ErrorKind::TimedOut)),
                        Err(e) => err = Some(e),
                    }
                } else {
                    err = Some(io::Error::from_raw_os_error(e));
                }
            }
            match err {
                None => return Ok(conn),
                Some(e) => {
                    drop(conn);
                    if Instant::now() >= deadline {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    /// The peer's process id (when the system reports it) and whether it runs as
    /// this user.
    pub(crate) fn peer(&self) -> Peer {
        let mut pid = 0u32;
        let mut got = 0u32;
        // SAFETY: a valid socket and out-buffer of the stated size.
        let r = unsafe {
            WSAIoctl(
                self.s,
                SIO_AF_UNIX_GETPEERPID,
                null(),
                0,
                (&raw mut pid).cast(),
                4,
                &mut got,
                null_mut(),
                None,
            )
        };
        if r == SOCKET_ERROR || pid == 0 {
            // An older system does not say: the caller refuses what it cannot
            // verify, so no monitor is used there.
            return Peer {
                pid: None,
                same_user: false,
            };
        }
        let same_user = own_sid_string().is_ok_and(|ours| process_user_matches(pid, &ours));
        Peer {
            pid: Some(pid),
            same_user,
        }
    }

    /// One non-blocking read: `None` when nothing is there yet, `Some(0)` at end of
    /// stream.
    pub(crate) fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        loop {
            let len = buf.len().min(i32::MAX as usize) as i32;
            // SAFETY: `buf` is a valid writable slice of at least `len` bytes.
            let n = unsafe { recv(self.s, buf.as_mut_ptr(), len, 0) };
            if n >= 0 {
                return Ok(Some(n as usize));
            }
            // SAFETY: reads this thread's last socket error.
            let e = unsafe { WSAGetLastError() };
            match e {
                WSAEWOULDBLOCK => return Ok(None),
                WSAEINTR => continue,
                _ => return Err(io::Error::from_raw_os_error(e)),
            }
        }
    }

    /// One non-blocking write; `None` when the buffer is full.
    pub(crate) fn try_send(&self, buf: &[u8]) -> io::Result<Option<usize>> {
        loop {
            let len = buf.len().min(i32::MAX as usize) as i32;
            // SAFETY: `buf` is a valid readable slice of at least `len` bytes.
            let n = unsafe { send(self.s, buf.as_ptr(), len, 0) };
            if n >= 0 {
                return Ok(Some(n as usize));
            }
            // SAFETY: reads this thread's last socket error.
            let e = unsafe { WSAGetLastError() };
            match e {
                WSAEWOULDBLOCK => return Ok(None),
                WSAEINTR => continue,
                _ => return Err(io::Error::from_raw_os_error(e)),
            }
        }
    }

    /// Wait until readable (or writable) or `deadline`. `false` on timeout.
    pub(crate) fn wait(&self, write: bool, deadline: Instant) -> io::Result<bool> {
        wait_socket(self.s, write, deadline)
    }

    /// There is no `fork` on Windows; present so the sender is one piece of code.
    pub(crate) fn neuter(&self) {}
}

fn wait_socket(s: SOCKET, write: bool, deadline: Instant) -> io::Result<bool> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let ms = left.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32;
        let mut p = WSAPOLLFD {
            fd: s,
            events: if write { POLLWRNORM } else { POLLRDNORM },
            revents: 0,
        };
        // SAFETY: one valid `WSAPOLLFD`.
        let n = unsafe { WSAPoll(&mut p, 1, ms) };
        if n > 0 {
            return Ok(true);
        }
        if n == SOCKET_ERROR {
            // SAFETY: reads this thread's last socket error.
            let e = unsafe { WSAGetLastError() };
            if e == WSAEINTR {
                // Re-ask (with a zero timeout once the time is up), as on Unix.
                continue;
            }
            return Err(io::Error::from_raw_os_error(e));
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
    }
}

/// Whether the host is gone, without blocking: its process handle is signalled or
/// the host closed the token pipe.
pub(crate) fn host_gone(env: &RoleEnv, _host_pid: u32) -> bool {
    let Some(host) = handle_of(env.host) else {
        return true;
    };
    // SAFETY: the host handle was validated by `parent_is`.
    if unsafe { WaitForSingleObject(host, 0) } != WAIT_TIMEOUT {
        return true;
    }
    handle_of(env.token).is_some_and(|t| pipe_available(t).is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_is_short_and_needs_a_hex_session() {
        let session = crate::role::random_hex().unwrap();
        let p = prepare_endpoint(&session).unwrap();
        assert!(p.as_os_str().len() <= MAX_PATH);
        remove_endpoint(&p);
        assert!(prepare_endpoint("..\\..\\x").is_err());
        assert!(prepare_endpoint("").is_err());
    }

    #[test]
    fn no_socket_is_inheritable() {
        use windows_sys::Win32::Foundation::GetHandleInformation;
        let session = crate::role::random_hex().unwrap();
        let path = prepare_endpoint(&session).unwrap();
        let l = bind(&path).unwrap();
        let c = Conn::connect(&path, Instant::now() + Duration::from_secs(2)).unwrap();
        let s = l
            .accept(Instant::now() + Duration::from_secs(2))
            .unwrap()
            .unwrap();
        for sock in [l.s, c.s, s.s] {
            let mut flags = 0u32;
            // SAFETY: a socket handle and a valid out-pointer.
            assert_ne!(
                unsafe { GetHandleInformation(sock as HANDLE, &mut flags) },
                0
            );
            assert_eq!(
                flags & HANDLE_FLAG_INHERIT,
                0,
                "an inheritable socket leaks into a child"
            );
        }
        drop((c, s, l));
        remove_endpoint(&path);
    }

    #[test]
    fn a_connection_round_trips_and_names_its_peer() {
        let session = crate::role::random_hex().unwrap();
        let path = prepare_endpoint(&session).unwrap();
        let l = bind(&path).unwrap();
        let c = Conn::connect(&path, Instant::now() + Duration::from_secs(2)).unwrap();
        let s = l
            .accept(Instant::now() + Duration::from_secs(2))
            .unwrap()
            .unwrap();
        let peer = s.peer();
        assert!(peer.same_user);
        if let Some(pid) = peer.pid {
            assert_eq!(pid, std::process::id());
        }
        assert_eq!(c.try_send(b"hi").unwrap(), Some(2));
        assert!(s
            .wait(false, Instant::now() + Duration::from_secs(2))
            .unwrap());
        let mut b = [0u8; 8];
        assert_eq!(s.try_recv(&mut b).unwrap(), Some(2));
        drop(c);
        assert!(s
            .wait(false, Instant::now() + Duration::from_secs(2))
            .unwrap());
        assert_eq!(s.try_recv(&mut b).unwrap(), Some(0));
        drop(s);
        drop(l);
        remove_endpoint(&path);
        // (`Path::exists` cannot see a socket file here; the directory is the check.)
        assert!(!path.parent().unwrap().exists());
    }

    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AclSizeInformation, CreateRestrictedToken, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, ImpersonateLoggedOnUser, RevertToSelf, ACL,
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE,
        PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DUPLICATE,
    };

    /// Every allowed SID of a directory's DACL, and whether inheritance is off.
    fn dacl_of(dir: &Path) -> (Vec<String>, bool) {
        let w = wide(dir);
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: a NUL-terminated path and valid out-pointers.
        let r = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        assert_eq!(r, 0, "GetNamedSecurityInfoW");
        let mut ctrl = 0u16;
        let mut rev = 0u32;
        // SAFETY: the descriptor just returned.
        unsafe { GetSecurityDescriptorControl(sd, &mut ctrl, &mut rev) };
        let protected = ctrl & SE_DACL_PROTECTED != 0;
        let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: a valid ACL and a buffer of the stated size.
        unsafe {
            GetAclInformation(
                dacl,
                (&raw mut info).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        let mut sids = Vec::new();
        for i in 0..info.AceCount {
            let mut ace: *mut c_void = null_mut();
            // SAFETY: an index below the ACE count of a valid ACL.
            assert_ne!(unsafe { GetAce(dacl, i, &mut ace) }, 0);
            // An ACCESS_ALLOWED_ACE: header (4), mask (4), then the SID.
            // SAFETY: the SID starts 8 bytes into the ACE.
            let sid = unsafe { ace.cast::<u8>().add(8) };
            let mut text: *mut u16 = null_mut();
            // SAFETY: a valid SID; the string is freed below.
            assert_ne!(unsafe { ConvertSidToStringSidW(sid.cast(), &mut text) }, 0);
            // SAFETY: a NUL-terminated wide string owned until `LocalFree`.
            let t = unsafe {
                let mut n = 0;
                while *text.add(n) != 0 {
                    n += 1;
                }
                let t = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
                LocalFree(text.cast());
                t
            };
            sids.push(t);
        }
        // SAFETY: allocated by `GetNamedSecurityInfoW`.
        unsafe { LocalFree(sd) };
        sids.sort();
        (sids, protected)
    }

    #[test]
    fn the_directory_grants_this_user_and_system_only_with_inheritance_off() {
        let session = crate::role::random_hex().unwrap();
        let path = prepare_endpoint(&session).unwrap();
        let _l = bind(&path).unwrap();
        let dir = path.parent().unwrap();
        let (sids, protected) = dacl_of(dir);
        let mut want = vec![own_sid_string().unwrap(), "S-1-5-18".to_owned()];
        want.sort();
        assert_eq!(sids, want, "who is allowed");
        assert!(protected, "inheritance must be off");
        drop(_l);
        remove_endpoint(&path);
    }

    /// A stand-in for a second local account on a host where none may be created:
    /// this user's own token with the user SID turned into a deny-only SID and every
    /// privilege removed, which keeps all the groups (Users, Everyone,
    /// Authenticated Users, and Administrators where the user is one) that a second
    /// ordinary account would have. Impersonating it, the directory must be neither
    /// listable nor openable.
    #[test]
    fn a_token_without_the_users_own_sid_cannot_list_or_connect() {
        let session = crate::role::random_hex().unwrap();
        let path = prepare_endpoint(&session).unwrap();
        let _l = bind(&path).unwrap();
        let dir = path.parent().unwrap().to_owned();

        let mut token: HANDLE = null_mut();
        // SAFETY: this process's pseudo handle; `token` is an out-parameter.
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
                    &mut token,
                )
            },
            0
        );
        let own: Vec<u16> = own_sid_string()
            .unwrap()
            .encode_utf16()
            .chain([0])
            .collect();
        let mut sid: *mut c_void = null_mut();
        // SAFETY: a NUL-terminated SID string; the SID is freed below.
        assert_ne!(unsafe { ConvertStringSidToSidW(own.as_ptr(), &mut sid) }, 0);
        let disable = SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: 0,
        };
        let mut restricted: HANDLE = null_mut();
        // SAFETY: valid token, one SID to disable, nothing else.
        assert_ne!(
            unsafe {
                CreateRestrictedToken(
                    token,
                    DISABLE_MAX_PRIVILEGE,
                    1,
                    &disable,
                    0,
                    null(),
                    0,
                    null(),
                    &mut restricted,
                )
            },
            0,
            "CreateRestrictedToken"
        );
        // SAFETY: the SID allocated by the conversion.
        unsafe { LocalFree(sid) };

        // SAFETY: a valid token; the thread reverts before any assertion that could
        // unwind with the impersonation still in place.
        assert_ne!(unsafe { ImpersonateLoggedOnUser(restricted) }, 0);
        let listed = std::fs::read_dir(&dir).map(|mut d| d.next().is_some());
        let connected = Conn::connect(&path, Instant::now()).map(|_| ());
        // SAFETY: ends the impersonation started above.
        unsafe { RevertToSelf() };
        // SAFETY: the handles opened above.
        unsafe {
            CloseHandle(restricted);
            CloseHandle(token);
        }
        assert!(
            matches!(&listed, Err(e) if e.kind() == io::ErrorKind::PermissionDenied),
            "listing: {listed:?}"
        );
        assert!(
            connected.is_err(),
            "a token without the user must not connect"
        );
        // And the owner still can.
        assert!(Conn::connect(&path, Instant::now() + Duration::from_secs(2)).is_ok());
        drop(_l);
        remove_endpoint(&path);
    }
}
