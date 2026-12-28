//
//  unsupported.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The stub for targets that cannot run a monitor (Android, iOS, others).

#![allow(dead_code)]

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use crate::role::RoleEnv;
use crate::spawn::{ExitStatus, Ready, SpawnPath};

pub(crate) struct SpawnPlan {
    pub exe: PathBuf,
    pub args: Vec<OsString>,
    pub env_template: RoleEnv,
    pub frame: Vec<u8>,
    pub force_fallback: bool,
}

enum Never {}

/// There is no monitor to hold a lifeline on this target.
#[allow(dead_code)]
pub(crate) fn neuter_lifeline_in_fork_child() {}

pub(crate) struct Child(Never);

pub(crate) fn spawn(_plan: &SpawnPlan) -> io::Result<Child> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the out-of-process monitor does not run on this target",
    ))
}

impl Child {
    pub(crate) fn pid(&self) -> u32 {
        match self.0 {}
    }
    pub(crate) fn path(&self) -> SpawnPath {
        match self.0 {}
    }
    pub(crate) fn await_ready(&mut self, _deadline: Duration) -> Ready {
        match self.0 {}
    }
    pub(crate) fn try_wait(&mut self) -> Option<ExitStatus> {
        match self.0 {}
    }
    pub(crate) fn wait_timeout(&mut self, _timeout: Duration) -> Option<ExitStatus> {
        match self.0 {}
    }
    pub(crate) fn kill(&mut self) {
        match self.0 {}
    }
    pub(crate) fn kill_tree(&mut self) {
        match self.0 {}
    }
    pub(crate) fn close_lifeline(&mut self) {
        match self.0 {}
    }
    pub(crate) fn end_handshake(&mut self) {
        match self.0 {}
    }
}

pub(crate) fn read_token_frame(_env: &RoleEnv) -> Option<Vec<u8>> {
    None
}
pub(crate) fn parent_is(_pid: u32, _env: &RoleEnv) -> bool {
    false
}
pub(crate) fn signal_ready(_env: &RoleEnv) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
pub(crate) fn host_gone(_env: &RoleEnv, _host_pid: u32) -> bool {
    true
}
/// Windows only: the host's exit status once it has ended (see `observer`).
pub(crate) fn host_exit_code(_env: &RoleEnv, _settle: Duration) -> Option<u32> {
    None
}
/// Windows only: the host's resident memory in KiB.
pub(crate) fn host_rss_kb(_env: &RoleEnv) -> Option<u64> {
    None
}
pub(crate) fn set_priority() {}
pub(crate) fn terminate_now(code: i32) -> ! {
    std::process::exit(code)
}

// ----------------------------------------------------------------------------
// The endpoint: nothing to connect to on these targets
// ----------------------------------------------------------------------------

use std::path::Path;
use std::time::Instant;

fn unsupported<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the out-of-process monitor does not run on this target",
    ))
}

pub(crate) struct Listener(Never);
pub(crate) struct Conn(Never);
pub(crate) struct Peer {
    pub pid: Option<u32>,
    pub same_user: bool,
}

pub(crate) fn prepare_endpoint(_session: &str) -> io::Result<PathBuf> {
    unsupported()
}
pub(crate) fn check_endpoint_dir(_path: &Path) -> io::Result<()> {
    unsupported()
}
pub(crate) fn bind(_path: &Path) -> io::Result<Listener> {
    unsupported()
}
pub(crate) fn remove_endpoint(_path: &Path) {}

impl Listener {
    pub(crate) fn accept(&self, _deadline: Instant) -> io::Result<Option<Conn>> {
        match self.0 {}
    }
}

impl Conn {
    pub(crate) fn leak(&self) {
        match self.0 {}
    }
    pub(crate) fn connect(_path: &Path, _deadline: Instant) -> io::Result<Conn> {
        unsupported()
    }
    pub(crate) fn peer(&self) -> Peer {
        match self.0 {}
    }
    pub(crate) fn try_recv(&self, _buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self.0 {}
    }
    pub(crate) fn try_send(&self, _buf: &[u8]) -> io::Result<Option<usize>> {
        match self.0 {}
    }
    pub(crate) fn wait(&self, _write: bool, _deadline: Instant) -> io::Result<bool> {
        match self.0 {}
    }
    pub(crate) fn neuter(&self) {
        match self.0 {}
    }
}
