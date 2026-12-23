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
//!   compiles as an unsupported stub.
//!
//! * [`spawn`]: starting the monitor and holding its process handle: the
//!   child-side contract (clean signal state, no stray descriptors, the null
//!   device for stdio), the start-up reservation, the handshake deadline and the
//!   reap;
//! * [`locate`]: finding the separate monitor executable;
//! * [`role`]: how a process decides it was started as a monitor, and refuses to
//!   when it was not ([`run_if_monitor`], [`run_monitor_executable`]).
//!
//! `unsafe` is confined to the `sys` module (the spawn and reap code, one file per
//! operating system family) and more such modules will arrive with the endpoint
//! code. A crate-level `forbid` cannot be relaxed for one module, so every other
//! module carries its own `#![forbid(unsafe_code)]` and the crate-level lint is
//! `deny`, which only `sys` overrides.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod engine;
pub mod locate;
pub mod platform;
pub mod role;
pub mod spawn;
#[allow(unsafe_code)]
mod sys;

pub use engine::{
    run_capped, CappedFile, DumpDest, DumpOutcome, DumpRequest, DumpSizeCap, EngineError,
    NoProgress, NoopEngine, OopEngine, Progress, DEFAULT_DUMP_SIZE_CAP,
};
pub use platform::{support, Support};
pub use role::{run_if_monitor, run_monitor_executable, Role, Token, ROLE_ARG, ROLE_ENV};
pub use spawn::{
    spawn_monitor, ExitStatus, LaunchModel, MonitorProcess, SpawnError, SpawnOptions, SpawnPath,
    DEFAULT_HANDSHAKE_DEADLINE,
};
