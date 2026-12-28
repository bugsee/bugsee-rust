//
//  role.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The monitor's side of the start-up: deciding that this process was started as
//! a monitor, and doing so only when it really was.
//!
//! A host starts a monitor with three things together: the reserved environment
//! variable [`ROLE_ENV`], the hidden argument [`ROLE_ARG`] carrying the same
//! session id, and an inherited descriptor (a handle on Windows) holding a
//! one-shot frame with the session's secret, the host's pid, the generation's
//! `crash/` directory, the dump level and the size cap. The environment
//! variable alone proves nothing, since a host's child process inherits the host's
//! environment, so a process takes the monitor role only when all of the
//! following hold, and otherwise carries on as the program it is:
//!
//! 1. the variable parses and its session id equals the one on the command line;
//! 2. the descriptor it names yields a well-formed frame with the same session id;
//! 3. the process that started this one is the host named in the frame.
//!
//! Nothing here exits the process or reads a descriptor before (1) holds.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fmt;
use std::sync::Arc;

use bugsee_native_api::DumpLevel;

use crate::engine::{DumpSizeCap, NoopEngine, OopEngine};
use crate::handshake::{EngineHandler, OpenError, Session};
use crate::sys;

/// The reserved environment variable. Its value is `v1:<session>:<a>:<b>:<c>`,
/// where `a`, `b` and `c` are the numbers of the token, ready and host
/// descriptors (handle values on Windows).
pub const ROLE_ENV: &str = "BUGSEE_MONITOR_ROLE";

/// The hidden command-line argument, `--bugsee-monitor-child=<session>`.
pub const ROLE_ARG: &str = "--bugsee-monitor-child";

const FRAME_MAGIC: &str = "BGSMON4";
/// The most a frame may hold. The spawner writes it into an empty pipe before the
/// monitor exists, so it must fit the smallest pipe buffer, and the monitor reads
/// it in one call.
pub(crate) const FRAME_MAX: usize = 1024;

/// The session's secret. It travels only on the inherited descriptor, never in an
/// argument, the environment or a name, and it is not printed by `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    /// A fresh random token.
    pub fn generate() -> std::io::Result<Token> {
        Ok(Token(random_hex()?))
    }

    /// The token's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

pub(crate) fn random_hex() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The three inherited descriptors, parsed from [`ROLE_ENV`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoleEnv {
    pub session: String,
    pub token: u64,
    pub ready: u64,
    pub host: u64,
}

impl RoleEnv {
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", windows)),
        allow(dead_code)
    )]
    pub(crate) fn render(&self) -> String {
        format!(
            "v1:{}:{}:{}:{}",
            self.session, self.token, self.ready, self.host
        )
    }

    pub(crate) fn parse(value: &str) -> Option<RoleEnv> {
        let mut it = value.split(':');
        if it.next()? != "v1" {
            return None;
        }
        let session = it.next()?;
        if !valid_id(session) {
            return None;
        }
        let token = it.next()?.parse().ok()?;
        let ready = it.next()?.parse().ok()?;
        let host = it.next()?.parse().ok()?;
        if it.next().is_some() {
            return None;
        }
        Some(RoleEnv {
            session: session.to_owned(),
            token,
            ready,
            host,
        })
    }
}

fn valid_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The hidden argument for a session.
pub(crate) fn role_arg(session: &str) -> OsString {
    format!("{ROLE_ARG}={session}").into()
}

/// The session id on the command line, if any.
fn session_from_args(args: &[OsString]) -> Option<String> {
    let prefix = format!("{ROLE_ARG}=");
    args.iter()
        .skip(1)
        .find_map(|a| a.to_str()?.strip_prefix(&prefix).map(str::to_owned))
}

/// What the host tells the monitor, once, on the token descriptor.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    pub session: String,
    pub token: Token,
    pub host_pid: u32,
    pub endpoint: std::path::PathBuf,
    /// The generation's `crash/` directory, where the monitor holds its lock and
    /// writes its evidence.
    pub crash_dir: std::path::PathBuf,
    /// How much of a dump to take.
    pub level: DumpLevel,
    /// The per-dump size cap in bytes.
    pub cap: u64,
    /// The host ends its session cleanly at process exit (`flush_at_exit`), so a
    /// console Ctrl+C that reaches `ExitProcess` is a deliberate exit, not a kill
    /// (the exit observer records it as such).
    pub deliberate_ctrl_c: bool,
}

/// A path that survives the line-based frame: UTF-8, absolute, one line.
fn frame_path(p: &std::path::Path) -> Option<&str> {
    let s = p.to_str()?;
    (p.is_absolute() && !s.contains(['\n', '\r'])).then_some(s)
}

/// The frame the host writes on the token descriptor, or `None` when it does not
/// fit (a path that is not UTF-8, is not absolute, or is too long).
pub(crate) fn encode_frame(frame: &Frame) -> Option<Vec<u8>> {
    let bytes = format!(
        "{FRAME_MAGIC}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        frame.session,
        frame.token.as_str(),
        frame.host_pid,
        frame_path(&frame.endpoint)?,
        frame_path(&frame.crash_dir)?,
        crate::handshake::evidence_level(frame.level).as_str(),
        frame.cap,
        u8::from(frame.deliberate_ctrl_c)
    )
    .into_bytes();
    (bytes.len() <= FRAME_MAX).then_some(bytes)
}

pub(crate) fn decode_frame(bytes: &[u8]) -> Option<Frame> {
    if bytes.len() > FRAME_MAX {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split('\n');
    if lines.next()? != FRAME_MAGIC {
        return None;
    }
    let session = lines.next()?;
    let token = lines.next()?;
    let pid = lines.next()?;
    let endpoint = lines.next()?;
    let crash_dir = lines.next()?;
    let level = lines.next()?;
    let cap = lines.next()?;
    let deliberate = lines.next()?;
    if !lines.next()?.is_empty() || lines.next().is_some() {
        return None;
    }
    if !valid_id(session) || !valid_id(token) {
        return None;
    }
    let endpoint = std::path::PathBuf::from(endpoint);
    if !endpoint.is_absolute() || endpoint.as_os_str().len() > 120 {
        return None;
    }
    let crash_dir = std::path::PathBuf::from(crash_dir);
    if !crash_dir.is_absolute() {
        return None;
    }
    Some(Frame {
        endpoint,
        crash_dir,
        session: session.to_owned(),
        token: Token(token.to_owned()),
        host_pid: pid.parse().ok().filter(|p| *p != 0)?,
        level: crate::handshake::sdk_level(bugsee_evidence::format::DumpLevel::from_name(level)?),
        cap: cap.parse().ok()?,
        deliberate_ctrl_c: match deliberate {
            "0" => false,
            "1" => true,
            _ => return None,
        },
    })
}

/// What a validated monitor process knows about its session.
#[derive(Debug)]
pub struct Role {
    /// The session id.
    pub session: String,
    /// The session's secret.
    pub token: Token,
    /// The host's process id.
    pub host_pid: u32,
    /// Where the host asked the monitor to bind its endpoint.
    pub(crate) endpoint: std::path::PathBuf,
    /// The generation's `crash/` directory.
    pub(crate) crash_dir: std::path::PathBuf,
    /// The dump level the host runs at.
    pub(crate) level: DumpLevel,
    /// The per-dump size cap.
    pub(crate) cap: DumpSizeCap,
    /// See [`Frame::deliberate_ctrl_c`].
    pub(crate) deliberate_ctrl_c: bool,
    pub(crate) env: RoleEnv,
}

/// The outcome of looking for the monitor role.
pub(crate) enum Claim {
    /// Not started as a monitor: carry on as the program this is.
    No,
    /// Started as a monitor (the argument, the variable and the frame all agree)
    /// but the host is already gone. This is a monitor with nothing to monitor, and
    /// it must end rather than run on as a second copy of the application, which
    /// nobody is left to kill.
    Orphaned,
    /// Started as a monitor by a live host.
    Yes(Role),
    /// Started as a monitor, but by an SDK of another version (its frame has
    /// another layout): this executable is not the one that SDK ships with. It
    /// ends with a code and a message of its own, so a deployment that mixes the
    /// two can tell.
    OtherVersion,
}

/// Whether `bytes` are a frame of another version of this protocol.
pub(crate) fn is_other_version(bytes: &[u8]) -> bool {
    bytes.starts_with(b"BGSMON")
        && bytes.split(|b| *b == b'\n').next() != Some(FRAME_MAGIC.as_bytes())
}

/// Decide whether this process was started as a monitor.
pub(crate) fn claim_with(args: &[OsString], env_value: Option<&str>) -> Claim {
    fn inner(args: &[OsString], env_value: Option<&str>) -> Option<Claim> {
        let env = RoleEnv::parse(env_value?)?;
        // (1) The command line has to agree with the environment.
        if session_from_args(args)? != env.session {
            return None;
        }
        // (2) The one-shot frame.
        let bytes = sys::read_token_frame(&env)?;
        if is_other_version(&bytes) {
            return Some(Claim::OtherVersion);
        }
        let frame = decode_frame(&bytes)?;
        if frame.session != env.session {
            return None;
        }
        // (3) Started by the host the frame names, which is still its parent.
        if !sys::parent_is(frame.host_pid, &env) {
            return Some(Claim::Orphaned);
        }
        Some(Claim::Yes(Role {
            session: frame.session,
            token: frame.token,
            host_pid: frame.host_pid,
            endpoint: frame.endpoint,
            crash_dir: frame.crash_dir,
            level: frame.level,
            cap: DumpSizeCap::new(frame.cap),
            deliberate_ctrl_c: frame.deliberate_ctrl_c,
            env,
        }))
    }
    inner(args, env_value).unwrap_or(Claim::No)
}

fn claim_this_process() -> Claim {
    let args: Vec<OsString> = std::env::args_os().collect();
    let value = std::env::var(ROLE_ENV).ok();
    claim_with(&args, value.as_deref())
}

/// What ends a monitor that cannot serve. Distinct codes let a test (and an
/// operator reading a log) tell a refused second monitor from a failed start.
pub(crate) const EXIT_FAILED: i32 = 1;
/// Another live monitor holds this session's lock: never two on one session.
pub(crate) const EXIT_DUPLICATE: i32 = 3;
/// The host's SDK and this executable are different versions.
const EXIT_OTHER_VERSION: i32 = 4;

/// A monitor whose counter has stood still this long, once the monitor has decided to stop, is
/// wedged: it ends. Longer than the ten seconds after which recovery stops
/// waiting for a counter that does not move.
pub(crate) const WIND_DOWN_STALL: std::time::Duration = std::time::Duration::from_secs(20);
/// The most a monitor takes to wind down once it has decided to stop (its host is gone or said goodbye), whatever it is
/// doing: a dump that keeps advancing is left to finish, but not for ever.
pub(crate) const WIND_DOWN_CEILING: std::time::Duration = std::time::Duration::from_secs(600);

/// Return when `counter` has stood still for `stall`, or `ceiling` has passed since
/// the call, looking every `poll`.
pub(crate) fn watch_wind_down(
    counter: impl Fn() -> u64,
    stall: std::time::Duration,
    ceiling: std::time::Duration,
    poll: std::time::Duration,
) {
    let began = std::time::Instant::now();
    let mut seen = counter();
    let mut since = began;
    loop {
        std::thread::sleep(poll);
        let now = std::time::Instant::now();
        let value = counter();
        if value != seen {
            seen = value;
            since = now;
        }
        if now - since >= stall || now - began >= ceiling {
            return;
        }
    }
}

/// Serve as the monitor until the host is gone. Returns the process exit code.
fn serve(role: Role, engine: Box<dyn OopEngine>) -> i32 {
    sys::set_priority();
    // The session lock comes first, before anything is published: a second monitor
    // for a session that already has one must find that out before it binds, answers
    // or touches a file the first one is using. A monitor that cannot hold the lock
    // cannot honour the handshake with recovery, so it is not a monitor: it ends,
    // and the host stays on its in-process handler.
    let session = match Session::open(&role.crash_dir) {
        Ok(s) => Arc::new(s),
        Err(OpenError::Held) => return EXIT_DUPLICATE,
        Err(_) => return EXIT_FAILED,
    };
    let handler = Arc::new(EngineHandler::new(
        session.clone(),
        engine,
        role.level,
        role.cap,
    ));
    // The endpoint exists before the host is told the role was taken, so a host
    // that sees "ready" can connect at once. A monitor that cannot create it
    // (no private directory, a path too long) is not a monitor: it ends, and the
    // host's handshake sees that and falls back.
    let server = match crate::server::Server::bind_with(
        &role.session,
        &role.token,
        role.host_pid,
        &role.endpoint,
        Some(handler),
    ) {
        Ok(s) => s,
        Err(_) => return EXIT_FAILED,
    };
    if sys::signal_ready(&role.env).is_err() {
        // The host is gone or stopped listening: nothing to monitor. No done
        // marker: nothing was handled, and the lock goes with the process.
        return EXIT_FAILED;
    }
    // The host is gone or said goodbye: the monitor ends once its connection threads
    // have. A dump wedged in an engine would keep them (and so the process and its
    // lock) for ever, and nothing else ends such a monitor; so from the moment the
    // server decides to stop, a watchdog stands. It ends the process, without a done marker (recovery reads
    // that as a monitor that died), when the progress counter has not moved for
    // `WIND_DOWN_STALL`, or when `WIND_DOWN_CEILING` has passed whatever the
    // counter does. A dump that is slow but advancing is left to finish.
    let mut sampler = crate::observer::HostSampler::new();
    let observed = server.run_then(
        || {
            let gone = sys::host_gone(&role.env, role.host_pid);
            // Sampled only while the host is there to be read.
            if !gone {
                sampler.sample(&role.env);
            }
            gone
        },
        || crate::server::spawn_wind_down_watchdog(session.clone()),
    );
    // The exit observer: how did the host end? Evidence only, written under the
    // lock, before the done marker. Windows only; elsewhere it records nothing.
    crate::observer::observe(
        &session,
        &role.env,
        &observed,
        sampler.last_rss_kb(),
        role.deliberate_ctrl_c,
    );
    // Every connection thread is joined, so no write of this monitor is in flight:
    // the done marker is the last of them, and the lock goes after it.
    session.finish();
    0
}

/// For a host that re-executes itself as the monitor: call this first thing in
/// `main`, before parsing arguments or starting threads.
///
/// In a process started as a monitor it never returns. In every other process it
/// returns at once and does nothing, including a process whose environment merely
/// contains the reserved variable.
pub fn run_if_monitor() {
    run_if_monitor_with_engine(|| Box::new(NoopEngine));
}

/// [`run_if_monitor`] with a dump engine of the caller's choosing, for the tests
/// of the handshake and for the later changes that bring the real engines. `engine`
/// is called only in a process that turned out to be a monitor.
#[doc(hidden)]
pub fn run_if_monitor_with_engine(engine: impl FnOnce() -> Box<dyn OopEngine>) {
    match claim_this_process() {
        Claim::No => {}
        Claim::Yes(role) => std::process::exit(serve(role, engine())),
        Claim::Orphaned => std::process::exit(EXIT_FAILED),
        Claim::OtherVersion => std::process::exit(EXIT_OTHER_VERSION),
    }
}

/// The `main` of the separate monitor executable. Started by hand (no valid
/// session) it explains itself and exits with status 2. A monitor that serves
/// returns 0 when its host has ended; 1 when it could not start (no endpoint, no
/// lock, the host already gone); 3 when another monitor already holds the
/// session; 4 when the host's SDK is another version than this executable. A
/// monitor still wedged after its host died or said goodbye (its progress still for 20 seconds,
/// or ten minutes in all) is ended by the process with status 1, without
/// returning.
pub fn run_monitor_executable() -> i32 {
    match claim_this_process() {
        Claim::Yes(role) => serve(role, Box::new(NoopEngine)),
        Claim::Orphaned => EXIT_FAILED,
        Claim::OtherVersion => {
            eprintln!(
                "bugsee-monitor: the host's Bugsee SDK is another version than this \
                 executable; ship the monitor that belongs to the SDK."
            );
            EXIT_OTHER_VERSION
        }
        Claim::No => {
            eprintln!(
                "bugsee-monitor is started by the Bugsee SDK of a host application; \
                 it is not meant to be run by hand."
            );
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "0123456789abcdef0123456789abcdef";
    const T: &str = "fedcba9876543210fedcba9876543210";
    #[cfg(windows)]
    const EP: &str = "C:\\t\\bgs-0123456789abcdef\\s";
    #[cfg(not(windows))]
    const EP: &str = "/tmp/bgs-1/0123456789abcdef.s";
    #[cfg(windows)]
    const CRASH: &str = "C:\\data\\generations\\1-2\\crash";
    #[cfg(not(windows))]
    const CRASH: &str = "/data/generations/1-2/crash";

    #[test]
    fn the_wind_down_watch_ends_a_standstill_and_a_runaway_but_not_progress() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{Duration, Instant};
        let ms = Duration::from_millis;
        // A counter that never moves ends at the stall time.
        let t = Instant::now();
        watch_wind_down(|| 7, ms(150), ms(5_000), ms(10));
        assert!(t.elapsed() >= ms(150) && t.elapsed() < ms(3_000));
        // A counter that keeps moving is left alone until the ceiling.
        let n = AtomicU64::new(0);
        let t = Instant::now();
        watch_wind_down(
            || n.fetch_add(1, Ordering::Relaxed),
            ms(150),
            ms(500),
            ms(10),
        );
        assert!(t.elapsed() >= ms(500), "{:?}", t.elapsed());
    }

    #[test]
    fn the_environment_value_round_trips() {
        let e = RoleEnv {
            session: S.into(),
            token: 3,
            ready: 4,
            host: 0,
        };
        assert_eq!(RoleEnv::parse(&e.render()), Some(e));
    }

    #[test]
    fn malformed_environment_values_are_not_a_role() {
        for bad in [
            "",
            "v1",
            "v2:0123456789abcdef0123456789abcdef:3:4:0",
            "v1:short:3:4:0",
            "v1:0123456789abcdef0123456789abcdef:3:4",
            "v1:0123456789abcdef0123456789abcdef:3:4:0:9",
            "v1:0123456789abcdef0123456789abcdef:x:4:0",
            "v1:0123456789abcdef0123456789abcdeg:3:4:0",
            "v1:0123456789abcdef0123456789abcdef:-1:4:0",
        ] {
            assert_eq!(RoleEnv::parse(bad), None, "{bad:?}");
        }
    }

    fn frame(host_pid: u32, endpoint: &str, crash_dir: &str) -> Frame {
        Frame {
            session: S.into(),
            token: Token(T.into()),
            host_pid,
            endpoint: endpoint.into(),
            crash_dir: crash_dir.into(),
            level: DumpLevel::Stacks,
            cap: 2_097_152,
            deliberate_ctrl_c: true,
        }
    }

    #[test]
    fn the_frame_round_trips_and_rejects_everything_else() {
        let sent = frame(4242, EP, CRASH);
        let bytes = encode_frame(&sent).unwrap();
        assert_eq!(decode_frame(&bytes), Some(sent));
        // A relative endpoint or crash directory is not accepted, either way round.
        assert!(encode_frame(&frame(4242, "x.s", CRASH)).is_none());
        assert!(encode_frame(&frame(4242, EP, "crash")).is_none());
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(decode_frame(text.replace(CRASH, "crash").as_bytes()).is_none());

        assert!(decode_frame(b"").is_none());
        assert!(decode_frame(b"BGSMON4\n").is_none());
        // The previous frame layout is not this one.
        let old = String::from_utf8(bytes.clone())
            .unwrap()
            .replace("BGSMON4", "BGSMON2");
        assert!(decode_frame(old.as_bytes()).is_none());
        let mut long = bytes.clone();
        long.extend(std::iter::repeat_n(b'a', FRAME_MAX));
        assert!(decode_frame(&long).is_none());
        // A zero pid, trailing text, a missing newline and non-UTF-8.
        assert!(decode_frame(&encode_frame(&frame(0, EP, CRASH)).unwrap()).is_none());
        let mut extra = bytes.clone();
        extra.extend_from_slice(b"x");
        assert!(decode_frame(&extra).is_none());
        assert!(decode_frame(&bytes[..bytes.len() - 1]).is_none());
        assert!(decode_frame(&[0xff, 0xfe, b'\n']).is_none());
        // A level that is not one, and a cap that is not a number.
        assert!(decode_frame(text.replace("stacks", "all").as_bytes()).is_none());
        assert!(decode_frame(text.replace("2097152", "lots").as_bytes()).is_none());
        // The deliberate-Ctrl+C flag is "0" or "1" and nothing else, and present.
        let flag = text
            .trim_end_matches('\n')
            .rsplit('\n')
            .next()
            .unwrap()
            .to_string();
        assert_eq!(flag, "1");
        for bad in ["2", "", "true", "11"] {
            let mut t = text.trim_end_matches('\n').to_string();
            t.truncate(t.len() - 1);
            t.push_str(bad);
            t.push('\n');
            assert!(decode_frame(t.as_bytes()).is_none(), "{bad:?}");
        }
        let missing = text
            .trim_end_matches('\n')
            .rsplit_once('\n')
            .unwrap()
            .0
            .to_string()
            + "\n";
        assert!(decode_frame(missing.as_bytes()).is_none());
    }

    #[test]
    fn a_frame_of_another_version_is_told_apart_from_noise() {
        let current = encode_frame(&frame(1, EP, CRASH)).unwrap();
        assert!(!is_other_version(&current));
        assert!(is_other_version(b"BGSMON2\nwhatever"));
        assert!(is_other_version(b"BGSMON9"));
        assert!(!is_other_version(b""));
        assert!(!is_other_version(b"hello"));
    }

    #[test]
    fn a_crash_directory_that_does_not_fit_makes_no_frame() {
        // Too long for the frame, with a newline in it, and (on Unix) not UTF-8.
        let long = format!("{CRASH}/{}", "d".repeat(FRAME_MAX));
        assert!(encode_frame(&frame(1, EP, &long)).is_none());
        let line = format!("{CRASH}/a\nb");
        assert!(encode_frame(&frame(1, EP, &line)).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let mut f = frame(1, EP, CRASH);
            f.crash_dir = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff"));
            assert!(encode_frame(&f).is_none());
        }
        // A path as long as a deep home directory still fits.
        let deep = format!("{CRASH}/{}", "d".repeat(500));
        assert!(encode_frame(&frame(1, EP, &deep)).is_some());
    }

    #[test]
    fn a_frame_decoder_survives_arbitrary_bytes() {
        // A cheap, deterministic stand-in for a fuzzer.
        let mut x: u32 = 0x1234_5678;
        for len in 0..300usize {
            let buf: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (x >> 24) as u8
                })
                .collect();
            let _ = decode_frame(&buf);
        }
    }

    #[test]
    fn the_token_is_never_printed() {
        assert_eq!(format!("{:?}", Token(T.into())), "Token(..)");
    }

    #[test]
    fn the_session_comes_only_from_the_hidden_argument() {
        let args: Vec<OsString> = vec![
            "prog".into(),
            "--other".into(),
            role_arg(S),
            "--bugsee-monitor-child".into(),
        ];
        assert_eq!(session_from_args(&args).as_deref(), Some(S));
        // The program name position is not an argument.
        assert_eq!(session_from_args(&[role_arg(S)]), None);
        assert_eq!(session_from_args(&["prog".into()]), None);
    }

    #[test]
    fn an_environment_without_the_command_line_is_not_a_role() {
        let env = RoleEnv {
            session: S.into(),
            token: 3,
            ready: 4,
            host: 0,
        }
        .render();
        let no = |c: Claim| matches!(c, Claim::No);
        assert!(no(claim_with(&["prog".into()], Some(&env))));
        assert!(no(claim_with(&["prog".into(), role_arg(T)], Some(&env))));
        assert!(no(claim_with(&["prog".into(), role_arg(S)], None)));
        assert!(no(claim_with(
            &["prog".into(), role_arg(S)],
            Some("nonsense")
        )));
    }
}
