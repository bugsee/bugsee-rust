//
//  facade.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The out-of-process monitor as an application uses it: the SDK launched through
//! `LaunchOptions`, a process that dies for real, the next launch recovering the
//! crash, and the monitor in every state it can be in (running, missing, of the
//! wrong version, killed, stopped, left behind by a fork).
//!
//! The in-process handler is the safety net, so every case that crashes ends in the
//! same assertion: exactly one report, a native crash with frames resolved to a
//! module, whatever happened to the monitor. The monitor is judged only on what it
//! adds or must not take away: it ends with its host, it costs the crash path
//! little, and a clean stop leaves nothing of it behind.
//!
//! `harness = false`: the crash must come from the real main thread, and the fork
//! cases need a process that has not started threads of a test harness.

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod imp;

fn main() {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    imp::main();
}
