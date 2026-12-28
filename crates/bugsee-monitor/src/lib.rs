//
//  lib.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The out-of-process crash monitor of the Bugsee SDK.
//!
//! A small companion process outlives the host, so a crash that leaves the host
//! unable to write anything (a stack overflow, a corrupted heap, an `abort`)
//! can still be recorded. This crate holds the monitor's building blocks; the
//! host side reaches them through the `out-of-process` feature of the `bugsee`
//! crate.
//!
//! This first piece carries the parts every later piece builds on:
//!
//! * [`engine`]: the [`OopEngine`] contract a dump engine implements, the
//!   per-dump size cap with its over-cap behaviour, and the [`NoopEngine`] that
//!   writes nothing;
//! * [`platform`]: which targets can run a monitor at all. Every other target
//!   compiles as an unsupported stub;
//! * [`handshake`]: the monitor's side of the handshake with next-launch recovery:
//!   the session lock, the progress counter, the dump published under the dump claim,
//!   and the done marker written last;
//!
//! * the exit observer (Windows): the host's exit status, recorded in
//!   `crash_exit.bgsfile` when the host ends without a goodbye;
//! * [`spawn`]: starting the monitor and holding its process handle: the
//!   child-side contract (clean signal state, no stray descriptors, the null
//!   device for stdio), the start-up reservation, the handshake deadline and the
//!   reap;
//! * [`locate`]: finding the separate monitor executable;
//! * [`role`]: how a process decides it was started as a monitor, and refuses to
//!   when it was not ([`run_if_monitor`], [`run_monitor_executable`]).
//!
//! * [`server`], [`link`], [`host`], [`proto`], [`budget`]: the session endpoint.
//!   The monitor binds a private endpoint and serves two authenticated connections
//!   (a context channel for heartbeats and the goodbye, and a crash channel for the
//!   one fatal record and its acknowledgement); the host side is a [`Link`], the
//!   [`MonitorSink`] that sends a fatal fault through
//!   `BackendConfig::with_sink`, and a [`MonitorHost`] that starts the monitor and
//!   restarts it within a [`RespawnBudget`].
//!
//! `unsafe` is confined to the `sys` module (the spawn, reap and endpoint code, one
//! file per operating system family) and the one-line `unsafe impl` of the sink
//! trait in `sender`, which forwards to safe code. A crate-level `forbid` cannot be relaxed for one module, so every other
//! module carries its own `#![forbid(unsafe_code)]` and the crate-level lint is
//! `deny`, which only `sys` and the one-line `unsafe impl` in `sender` override.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod budget;
pub mod engine;
pub mod handshake;
pub mod host;
mod ipc;
mod jobplan;
pub mod link;
pub mod locate;
mod observer;
pub mod platform;
pub mod proto;
pub mod role;
#[allow(unsafe_code)]
mod sender;
/// The monitor process's side of the endpoint. Monitor process only (the tests run
/// it in an ordinary process); nothing in it is for a host to call.
#[doc(hidden)]
pub mod server;
pub mod spawn;
#[allow(unsafe_code)]
mod sys;
#[doc(hidden)]
pub mod testing;

pub use budget::RespawnBudget;
pub use engine::{
    dump_engine_available, run_capped, CappedFile, DumpDest, DumpOutcome, DumpRequest, DumpSizeCap,
    EngineError, NoProgress, NoopEngine, OopEngine, Progress, DEFAULT_DUMP_SIZE_CAP,
};
pub use handshake::{DumpResult, EngineHandler, OpenError, Session, WriteError};
pub use host::{MonitorHost, StartError, Tick};
pub use link::{Link, LinkOptions, MonitorSink};
pub use platform::{support, Support};
pub use role::{
    run_if_monitor, run_if_monitor_with_engine, run_monitor_executable, Role, Token, ROLE_ARG,
    ROLE_ENV,
};
pub use spawn::{
    spawn_monitor, ExitStatus, LaunchModel, MonitorProcess, SpawnError, SpawnOptions, SpawnPath,
    DEFAULT_HANDSHAKE_DEADLINE,
};
