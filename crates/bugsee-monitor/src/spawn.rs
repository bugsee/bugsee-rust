//
//  spawn.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Starting the monitor, and holding on to it safely.
//!
//! [`spawn_monitor`] reserves the monitor's start-up window on disk, starts the
//! process under the child-side contract of the design (clean signal mask and
//! dispositions, no inherited descriptors beyond the two it is given, stdio on the
//! null device, its own session), and waits a short deadline for the monitor to
//! confirm it took the role. On any failure it kills and reaps what it started and
//! gives the reservation back, so a host never has a half-started monitor.
//!
//! The returned [`MonitorProcess`] holds a process handle (a `pidfd` where the
//! kernel gives one, atomically with the spawn), never a bare pid that could be
//! reused by another process.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use bugsee_evidence::store;
use bugsee_native_api::DumpLevel;

use crate::engine::DumpSizeCap;

use crate::locate;
use crate::role::{self, RoleEnv, Token};
use crate::sys;

/// How long a started monitor has to confirm that it took the monitor role.
pub const DEFAULT_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(3);

/// The longest single wait this module performs, whatever a caller asks for, so an
/// absurd value (`Duration::MAX` as "no limit") can neither overflow a clock nor
/// hold the host for ever.
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(3600);

/// How often the start-up reservation is renewed while a monitor is being waited
/// for. Recovery treats the reservation as a live writer only while it is young
/// (a few seconds), so a slow start, or a deployer's long deadline, must not let
/// it lapse before the monitor exists.
const RESERVATION_RENEWAL: Duration = Duration::from_millis(500);

/// How the monitor process is started.
#[derive(Clone, Debug)]
pub enum LaunchModel {
    /// The separate `bugsee-monitor` executable: at the given path, or located
    /// next to the host's executable or through `BUGSEE_MONITOR`. The only model
    /// for hosts that do not own `main`, and the one `Auto` uses. The helper must
    /// be the very process the host starts: a launcher shim that starts the real
    /// helper as another process fails the pid check of the connection, and the
    /// host then stays on its in-process handler.
    SeparateBinary {
        /// An explicit path to the executable.
        helper: Option<PathBuf>,
    },
    /// The host's own executable again, with the reserved variable and the hidden
    /// argument. Only for a host that has opted in because its `main` calls
    /// [`run_if_monitor`](crate::run_if_monitor) first: a host whose `main` does
    /// not would start a second copy of the application, which is why the
    /// handshake deadline kills it.
    ReExec,
}

/// What [`spawn_monitor`] needs.
///
/// `#[non_exhaustive]`: it grows as the monitor does. Build one with
/// [`SpawnOptions::new`] or [`SpawnOptions::from_config`] and set the fields you
/// need; a struct literal outside this crate does not compile, so a new field is
/// never a breaking change.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SpawnOptions {
    /// The crash directory that holds `monitor_start.bgsmeta`. It must exist.
    pub crash_dir: PathBuf,
    /// How to start the monitor.
    pub model: LaunchModel,
    /// How long to wait for the monitor to confirm it took the role.
    pub handshake_deadline: Duration,
    /// How much of a dump the monitor takes. [`DumpLevel::Off`] makes it run no
    /// engine at all; it still holds the session lock and writes its markers.
    pub dump_level: DumpLevel,
    /// The size cap of one dump.
    pub dump_cap: DumpSizeCap,
    /// An absolute directory to look for the monitor executable in, after an
    /// explicit helper path and before the host executable's own directory. A C
    /// host passes the directory of the shared library, since its own executable
    /// is somebody else's (an interpreter). Only for
    /// [`LaunchModel::SeparateBinary`]; a relative path is ignored.
    pub search_dir: Option<PathBuf>,
    /// The host ends its session cleanly at process exit (`flush_at_exit`): a
    /// console Ctrl+C that reaches `ExitProcess` is then a deliberate exit, and the
    /// Windows exit observer records it as `UserRequested` instead of `Terminated`.
    pub deliberate_ctrl_c: bool,
    /// Skip the preferred spawn mechanism and use `std::process::Command` (tests).
    #[doc(hidden)]
    pub force_fallback: bool,
    /// Start even when a monitor holds the session's lock, as a start that raced
    /// one would (tests of the monitor's own refusal).
    #[doc(hidden)]
    pub skip_busy_probe: bool,
}

impl SpawnOptions {
    /// Options with the default handshake deadline.
    pub fn new(crash_dir: impl Into<PathBuf>, model: LaunchModel) -> SpawnOptions {
        SpawnOptions {
            crash_dir: crash_dir.into(),
            model,
            handshake_deadline: DEFAULT_HANDSHAKE_DEADLINE,
            dump_level: DumpLevel::default(),
            dump_cap: DumpSizeCap::default(),
            search_dir: None,
            deliberate_ctrl_c: false,
            force_fallback: false,
            skip_busy_probe: false,
        }
    }
}

impl SpawnOptions {
    /// Options for the session a backend configuration describes: its crash
    /// directory (the parent of the crash marker path) and its dump level. The
    /// size cap stays at its default; set [`dump_cap`](Self::dump_cap) to change it.
    ///
    /// `None` when the configuration's marker path has no parent directory.
    pub fn from_config(
        config: &bugsee_native_api::BackendConfig,
        model: LaunchModel,
    ) -> Option<SpawnOptions> {
        let dir = config.crash_info_path.parent()?;
        if dir.as_os_str().is_empty() {
            return None;
        }
        let mut o = SpawnOptions::new(dir, model);
        o.dump_level = config.dump_level;
        Some(o)
    }
}

/// The mechanism that actually started the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnPath {
    /// Linux `clone3` with `CLONE_PIDFD`: the handle came atomically with the child.
    PidfdClone,
    /// macOS `posix_spawn` with explicit attributes.
    PosixSpawn,
    /// `std::process::Command` with the same child-side contract applied in
    /// `pre_exec`: the fallback when the preferred mechanism is unavailable.
    Command,
    /// Windows `CreateProcessW` with an explicit handle list.
    CreateProcess,
}

/// How a monitor ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    /// It exited with this code.
    Code(i32),
    /// It was ended by this signal (Unix).
    Signal(i32),
    /// It is gone but its status was not available (reaped by someone else).
    Unknown,
}

/// Why a monitor was not started. None of these is fatal to the host: the facade
/// falls back to the in-process backend.
#[derive(Debug)]
pub enum SpawnError {
    /// This target cannot run a monitor.
    Unsupported(&'static str),
    /// No monitor executable was found.
    HelperNotFound,
    /// The start-up reservation could not be written, so nothing was started.
    Reservation(io::Error),
    /// The operating system refused to start the process.
    Spawn(io::Error),
    /// The process started but never confirmed the monitor role in time (it was
    /// killed). A re-exec host that does not call `run_if_monitor` ends here.
    HandshakeTimeout,
    /// The process ended before it confirmed the role.
    ExitedEarly(Option<ExitStatus>),
    /// A live monitor already holds this session's lock (never two monitors on one
    /// session): nothing was started. A start that raced a live one may have
    /// refreshed its reservation file; one that found the lock held first changed
    /// nothing.
    Busy,
    /// This process carries the reserved role variable, so it was itself started
    /// as a monitor and never diverted (a re-exec host without the
    /// `run_if_monitor` call). Spawning from it would start another copy of the
    /// application that its parent's deadline cannot reach, so it fails closed.
    NestedMonitor,
}

impl fmt::Display for SpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpawnError::Unsupported(why) => write!(f, "monitor unsupported: {why}"),
            SpawnError::HelperNotFound => f.write_str("monitor executable not found"),
            SpawnError::Reservation(e) => write!(f, "monitor start reservation failed: {e}"),
            SpawnError::Spawn(e) => write!(f, "monitor spawn failed: {e}"),
            SpawnError::Busy => f.write_str("a monitor already serves this session"),
            SpawnError::HandshakeTimeout => f.write_str("monitor did not confirm its role in time"),
            SpawnError::ExitedEarly(s) => write!(f, "monitor exited before its handshake: {s:?}"),
            SpawnError::NestedMonitor => {
                f.write_str("refusing to start a monitor from a process started as one")
            }
        }
    }
}

impl std::error::Error for SpawnError {}

/// The result of waiting for the monitor's confirmation.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code)
)]
pub(crate) enum Ready {
    Confirmed,
    Closed,
    TimedOut,
}

/// A running monitor.
pub struct MonitorProcess {
    child: sys::Child,
    session: String,
    token: Token,
    endpoint: PathBuf,
}

impl fmt::Debug for MonitorProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorProcess")
            .field("pid", &self.child.pid())
            .field("session", &self.session)
            .field("path", &self.child.path())
            .finish()
    }
}

impl MonitorProcess {
    /// The monitor's process id. Informational: every operation here goes through
    /// the process handle, never this number.
    pub fn pid(&self) -> u32 {
        self.child.pid()
    }

    /// The session id.
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The session's secret, for the endpoint authentication added later.
    pub fn token(&self) -> &Token {
        &self.token
    }

    /// Where the monitor's endpoint is: a path the host chose and prepared before it
    /// started the monitor.
    pub fn endpoint(&self) -> &std::path::Path {
        &self.endpoint
    }

    /// The mechanism that started the process.
    pub fn spawn_path(&self) -> SpawnPath {
        self.child.path()
    }

    /// Its exit status, once it has ended, without waiting. Reaps it.
    pub fn try_wait(&mut self) -> Option<ExitStatus> {
        self.child.try_wait()
    }

    /// Whether it is still running.
    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().is_none()
    }

    /// Wait up to `timeout` for it to end.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Option<ExitStatus> {
        self.child.wait_timeout(timeout)
    }

    /// End it now. Safe on a monitor that already ended or was reaped.
    pub fn kill(&mut self) {
        self.child.kill();
    }

    /// Tell the monitor to finish (the host is done with it), give it `grace` to
    /// do so, and end it if it has not. Returns how it ended.
    pub fn shutdown(mut self, grace: Duration) -> Option<ExitStatus> {
        self.child.close_lifeline();
        if let Some(s) = self.child.wait_timeout(grace) {
            return Some(s);
        }
        self.child.kill();
        self.child.wait_timeout(Duration::from_secs(2))
    }
}

/// Start the monitor, or say why it was not started.
///
/// Writes `monitor_start.bgsmeta` first and removes it again on any failure.
pub fn spawn_monitor(opts: &SpawnOptions) -> Result<MonitorProcess, SpawnError> {
    if let crate::Support::Unsupported(why) = crate::support() {
        return Err(SpawnError::Unsupported(why));
    }
    // A re-exec child that did not divert runs the host's start-up again, which
    // would reach this call: its own child would be an application instance that
    // nobody's deadline kills. The variable is only ever set for such a child.
    if std::env::var_os(role::ROLE_ENV).is_some() {
        return Err(SpawnError::NestedMonitor);
    }
    let exe = match &opts.model {
        LaunchModel::SeparateBinary { helper } => {
            locate::locate_helper(helper.as_deref(), opts.search_dir.as_deref())
                .ok_or(SpawnError::HelperNotFound)?
        }
        LaunchModel::ReExec => std::env::current_exe().map_err(SpawnError::Spawn)?,
    };
    spawn_exe(opts, exe)
}

fn spawn_exe(opts: &SpawnOptions, exe: PathBuf) -> Result<MonitorProcess, SpawnError> {
    let session = role::random_hex().map_err(SpawnError::Spawn)?;
    let token = Token::generate().map_err(SpawnError::Spawn)?;
    // The monitor learns where to hold its lock and write from the frame: an
    // absolute path, since the monitor's working directory is not the host's.
    let crash_dir = std::path::absolute(&opts.crash_dir).map_err(SpawnError::Spawn)?;

    // A session that has a live monitor gets no second one, and nothing of its
    // files is touched on the way to finding that out.
    let lock = opts
        .crash_dir
        .join(bugsee_evidence::layout::MONITOR_LOCK_NAME);
    if !opts.skip_busy_probe
        && bugsee_evidence::lock::probe(&lock) == bugsee_evidence::lock::Probe::Held
    {
        return Err(SpawnError::Busy);
    }

    // A directory that cannot be named in the frame at all (not UTF-8, longer than
    // the frame) is found out before any file of the session is touched; whether
    // the endpoint fits beside it is found below, and gives the reservation back.
    let trial = role::Frame {
        session: session.clone(),
        token: token.clone(),
        host_pid: std::process::id(),
        endpoint: PathBuf::from(if cfg!(windows) { "C:\\e" } else { "/e" }),
        crash_dir: crash_dir.clone(),
        level: opts.dump_level,
        cap: opts.dump_cap.bytes(),
        deliberate_ctrl_c: opts.deliberate_ctrl_c,
    };
    if role::encode_frame(&trial).is_none() {
        return Err(SpawnError::Spawn(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the crash directory path cannot be passed to the monitor",
        )));
    }

    // A done marker of a monitor that ended in this session would tell recovery,
    // while the lock is held, that the monitor has finished. The monitor removes it
    // too, as soon as it holds the lock; this is the earlier of the two.
    let _ = std::fs::remove_file(
        opts.crash_dir
            .join(bugsee_evidence::layout::MONITOR_DONE_NAME),
    );

    // The reservation first: recovery reads a monitor that started but never
    // finished as a failed monitor, and has to be able to tell it from none.
    store::write_monitor_start(&opts.crash_dir).map_err(SpawnError::Reservation)?;

    // The endpoint's private directory, made by the host and handed to the monitor.
    let endpoint = match sys::prepare_endpoint(&session) {
        Ok(p) => p,
        Err(e) => {
            store::remove_monitor_start(&opts.crash_dir);
            return Err(SpawnError::Spawn(e));
        }
    };

    let frame = role::Frame {
        session: session.clone(),
        token: token.clone(),
        host_pid: std::process::id(),
        endpoint: endpoint.clone(),
        crash_dir,
        level: opts.dump_level,
        cap: opts.dump_cap.bytes(),
        deliberate_ctrl_c: opts.deliberate_ctrl_c,
    };
    let Some(frame) = role::encode_frame(&frame) else {
        store::remove_monitor_start(&opts.crash_dir);
        sys::remove_endpoint(&endpoint);
        return Err(SpawnError::Spawn(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the crash directory path cannot be passed to the monitor",
        )));
    };
    let plan = sys::SpawnPlan {
        exe,
        args: vec![role::role_arg(&session)],
        env_template: RoleEnv {
            session: session.clone(),
            token: 0,
            ready: 0,
            host: 0,
        },
        frame,
        force_fallback: opts.force_fallback,
    };

    let mut child = match sys::spawn(&plan) {
        Ok(c) => c,
        Err(e) => {
            store::remove_monitor_start(&opts.crash_dir);
            sys::remove_endpoint(&endpoint);
            return Err(SpawnError::Spawn(e));
        }
    };

    let started = std::time::Instant::now();
    let deadline = opts.handshake_deadline.min(MAX_WAIT);
    let outcome = loop {
        let left = deadline.saturating_sub(started.elapsed());
        match child.await_ready(left.min(RESERVATION_RENEWAL)) {
            Ready::TimedOut if started.elapsed() < deadline => {
                // Still waiting: keep the reservation young.
                let _ = store::write_monitor_start(&opts.crash_dir);
            }
            other => break other,
        }
    };
    let failure = match outcome {
        Ready::Confirmed => {
            // The grace period recovery allows a starting monitor runs from the
            // confirmation, not from before the spawn.
            let _ = store::write_monitor_start(&opts.crash_dir);
            // The deadline kill is over: give up what only that needed.
            child.end_handshake();
            return Ok(MonitorProcess {
                child,
                session,
                token,
                endpoint,
            });
        }
        Ready::TimedOut => SpawnError::HandshakeTimeout,
        Ready::Closed => SpawnError::ExitedEarly(None),
    };
    // Whatever it is, it is not a monitor: end it, and what it started, before
    // anything reaps it, then reap it, so no second copy of an application outlives
    // the attempt.
    child.kill_tree();
    let status = child.wait_timeout(Duration::from_secs(2));
    // Two starts that raced: the monitor itself found the session held. Taken as
    // that only when its exit code says so and the lock is held now (a program that
    // merely exits with that status is a failed start like any other).
    let duplicate_code = matches!(failure, SpawnError::ExitedEarly(_))
        && status == Some(ExitStatus::Code(crate::role::EXIT_DUPLICATE));
    let probed = if duplicate_code {
        Some(bugsee_evidence::lock::probe(
            &opts
                .crash_dir
                .join(bugsee_evidence::layout::MONITOR_LOCK_NAME),
        ))
    } else {
        None
    };
    let raced = probed == Some(bugsee_evidence::lock::Probe::Held);
    // A lock that cannot be read says nothing about whose reservation this is: it
    // is left alone unless the lock is known to be free.
    let keep_reservation = duplicate_code
        && !matches!(
            probed,
            Some(bugsee_evidence::lock::Probe::Free | bugsee_evidence::lock::Probe::Vanished)
        );
    let failure = match failure {
        _ if raced => SpawnError::Busy,
        SpawnError::ExitedEarly(_) => SpawnError::ExitedEarly(status),
        other => other,
    };
    if !keep_reservation {
        // The reservation of a start that raced is the live monitor's.
        store::remove_monitor_start(&opts.crash_dir);
    }
    sys::remove_endpoint(&endpoint);
    Err(failure)
}
