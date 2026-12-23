//
//  main.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Process-level tests of spawn and reap, for the targets that can run a monitor.
//! On any other target this test compiles to nothing (there is no monitor to
//! start; the crate's stub is checked by `cargo check` and clippy there).

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod imp;

fn main() {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    imp::main();
}
