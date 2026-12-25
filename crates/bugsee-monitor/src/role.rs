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
//! one-shot frame with the session's secret and the host's pid. The environment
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

use crate::sys;

/// The reserved environment variable. Its value is `v1:<session>:<a>:<b>:<c>`,
/// where `a`, `b` and `c` are the numbers of the token, ready and host
/// descriptors (handle values on Windows).
pub const ROLE_ENV: &str = "BUGSEE_MONITOR_ROLE";

/// The hidden command-line argument, `--bugsee-monitor-child=<session>`.
pub const ROLE_ARG: &str = "--bugsee-monitor-child";

const FRAME_MAGIC: &str = "BGSMON2";
const FRAME_MAX: usize = 256;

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

/// The frame the host writes on the token descriptor.
pub(crate) fn encode_frame(
    session: &str,
    token: &Token,
    host_pid: u32,
    endpoint: &std::path::Path,
) -> Vec<u8> {
    format!(
        "{FRAME_MAGIC}\n{session}\n{}\n{host_pid}\n{}\n",
        token.as_str(),
        endpoint.display()
    )
    .into_bytes()
}

/// A decoded frame.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Frame {
    pub session: String,
    pub token: Token,
    pub host_pid: u32,
    pub endpoint: std::path::PathBuf,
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
    Some(Frame {
        endpoint,
        session: session.to_owned(),
        token: Token(token.to_owned()),
        host_pid: pid.parse().ok().filter(|p| *p != 0)?,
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

/// Serve as the monitor until the host is gone. Returns the process exit code.
fn serve(role: Role) -> i32 {
    sys::lower_priority();
    // The endpoint exists before the host is told the role was taken, so a host
    // that sees "ready" can connect at once. A monitor that cannot create it
    // (no private directory, a path too long) is not a monitor: it ends, and the
    // host's handshake sees that and falls back.
    let server = match crate::server::Server::bind(
        &role.session,
        &role.token,
        role.host_pid,
        &role.endpoint,
    ) {
        Ok(s) => s,
        Err(_) => return 1,
    };
    if sys::signal_ready(&role.env).is_err() {
        // The host is gone or stopped listening: nothing to monitor.
        return 1;
    }
    server.run(|| sys::host_gone(&role.env, role.host_pid));
    0
}

/// For a host that re-executes itself as the monitor: call this first thing in
/// `main`, before parsing arguments or starting threads.
///
/// In a process started as a monitor it never returns. In every other process it
/// returns at once and does nothing, including a process whose environment merely
/// contains the reserved variable.
pub fn run_if_monitor() {
    match claim_this_process() {
        Claim::No => {}
        Claim::Yes(role) => std::process::exit(serve(role)),
        Claim::Orphaned => std::process::exit(1),
    }
}

/// The `main` of the separate monitor executable. Started by hand (no valid
/// session) it explains itself and exits with status 2.
pub fn run_monitor_executable() -> i32 {
    match claim_this_process() {
        Claim::Yes(role) => serve(role),
        Claim::Orphaned => 1,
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

    #[test]
    fn the_frame_round_trips_and_rejects_everything_else() {
        let token = Token(T.into());
        let bytes = encode_frame(S, &token, 4242, std::path::Path::new(EP));
        let f = decode_frame(&bytes).unwrap();
        assert_eq!(f.session, S);
        assert_eq!(f.host_pid, 4242);
        assert_eq!(f.endpoint, std::path::PathBuf::from(EP));
        // A relative endpoint is not accepted.
        assert!(
            decode_frame(&encode_frame(S, &token, 4242, std::path::Path::new("x.s"))).is_none()
        );
        assert_eq!(f.token.as_str(), T);

        assert!(decode_frame(b"").is_none());
        assert!(decode_frame(b"BGSMON2\n").is_none());
        let mut long = bytes.clone();
        long.extend(std::iter::repeat_n(b'a', FRAME_MAX));
        assert!(decode_frame(&long).is_none());
        // A zero pid, trailing text, a missing newline and non-UTF-8.
        assert!(decode_frame(&encode_frame(S, &token, 0, std::path::Path::new(EP))).is_none());
        let mut extra = bytes.clone();
        extra.extend_from_slice(b"x");
        assert!(decode_frame(&extra).is_none());
        assert!(decode_frame(&bytes[..bytes.len() - 1]).is_none());
        assert!(decode_frame(&[0xff, 0xfe, b'\n']).is_none());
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
