//
//  mod.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The operating-system layer: spawn, reap, and the monitor side of the start-up
//! handshake. This is where this crate's `unsafe` lives (one file per operating
//! system family); every function here that is not `unsafe` carries its safety
//! argument in a comment, and the rest of the crate is `forbid(unsafe_code)`.

#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod ipc_unix;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use ipc_unix::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use unix::*;

#[cfg(windows)]
mod ipc_windows;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use ipc_windows::*;
#[cfg(windows)]
pub(crate) use windows::*;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod unsupported;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) use unsupported::*;
