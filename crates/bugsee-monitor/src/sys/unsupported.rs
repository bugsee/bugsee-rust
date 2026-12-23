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
pub(crate) fn wait_host_gone(_env: &RoleEnv, _host_pid: u32) {}
pub(crate) fn lower_priority() {}
