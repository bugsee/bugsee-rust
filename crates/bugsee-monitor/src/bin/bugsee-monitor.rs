//
//  bugsee-monitor.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The separate monitor executable: started by the Bugsee SDK of a host
//! application, never by hand.

#![forbid(unsafe_code)]

fn main() {
    std::process::exit(bugsee_monitor::run_monitor_executable());
}
