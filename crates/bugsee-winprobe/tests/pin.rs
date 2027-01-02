//! A DLL that pins itself, under a host that loads and unloads it the way a
//! PHP-style host does around its requests.

#![cfg(all(windows, target_env = "msvc"))]

mod common;

use common::*;
use std::process::Command;
use std::time::{Duration, Instant};

#[test]
fn a_pinned_dll_keeps_its_state_across_free_library() {
    let dir = Scratch::new("pin");
    let host = build_host(&dir.0, Crt::Dynamic);
    let (pinned, _) = host_case(&host, "requests_pinned");
    assert_eq!(pinned.code, Some(0), "{}", pinned.out);
    for n in 1..=3 {
        let line = format!("count={n} loaded_after_free=1");
        assert!(pinned.out.contains(&line), "{}", pinned.out);
    }
    // The control: without the pin the module really goes, and comes back new.
    let (unpinned, _) = host_case(&host, "requests_unpinned");
    assert_eq!(unpinned.code, Some(0), "{}", unpinned.out);
    assert_eq!(
        unpinned.out.matches("count=1 loaded_after_free=0").count(),
        3,
        "{}",
        unpinned.out
    );
}

#[test]
fn crash_capture_survives_free_library_when_pinned() {
    let dir = Scratch::new("pin-armed");
    let host = build_host(&dir.0, Crt::Dynamic);
    let (outcome, marker) = host_case(&host, "armed_free_pinned");
    assert!(
        outcome.out.contains("loaded_after_free=1"),
        "{}",
        outcome.out
    );
    assert_eq!(
        outcome.code,
        Some(STATUS_ACCESS_VIOLATION),
        "{}",
        outcome.out
    );
    assert!(marker, "{}", outcome.out);
}

/// What a host that unloads an armed, unpinned SDK gets. Only reported: the
/// process is left with hooks pointing at code that is no longer there, and how
/// that ends is not something to pin down.
#[test]
fn an_unpinned_armed_dll_observation() {
    let dir = Scratch::new("pin-unpinned");
    let host = build_host(&dir.0, Crt::Dynamic);
    let (outcome, marker) = host_case(&host, "armed_free_unpinned");
    println!("unpinned and armed: {outcome:x?}, marker {marker}");
    assert!(
        outcome.out.contains("loaded_after_free=0"),
        "{}",
        outcome.out
    );
}

/// Stop, then unload, then go on living, in a host that installed no handler of
/// its own over the SDK's: the SDK's parked thread has no code any more and does
/// not wake.
#[test]
fn a_stopped_then_unloaded_dll_leaves_the_host_as_it_was() {
    let dir = Scratch::new("pin-stopped");
    let host = build_host(&dir.0, Crt::Dynamic);
    for (name, code) in [
        ("stopped_free_exit", 0),
        ("stopped_free_fault", STATUS_ACCESS_VIOLATION),
    ] {
        let (outcome, marker) = host_case(&host, name);
        assert_eq!(outcome.code, Some(code), "{name}: {}", outcome.out);
        assert!(
            outcome.out.contains("loaded_after_free=0"),
            "{}",
            outcome.out
        );
        assert!(!marker, "{name}: {}", outcome.out);
        // The host reports each access violation after the unload. The only one
        // there may be is its own: a hook left behind would fault where the DLL
        // was, and end with the same status.
        let faults: Vec<_> = outcome
            .out
            .lines()
            .filter(|line| line.starts_with("fault:"))
            .collect();
        if name == "stopped_free_exit" {
            assert!(faults.is_empty(), "{}", outcome.out);
        } else {
            assert_eq!(faults.len(), 1, "{}", outcome.out);
            assert!(
                faults[0].starts_with("fault: main thread") && faults[0].contains("(elsewhere"),
                "{}",
                outcome.out
            );
        }
    }
}

/// The same without giving the SDK's thread time to reach its wait. Only
/// counted and reported: such a run has been seen to end in an access violation,
/// rarely, and nothing promises how it ends. A run that does not end is cut short
/// and ends the count.
#[test]
fn a_hasty_unload_observation() {
    const RUNS: usize = 100;
    let dir = Scratch::new("pin-hasty");
    let host = build_host(&dir.0, Crt::Dynamic);
    let dll = probe_dll();
    let started = Instant::now();
    let mut first = None;
    let (mut runs, mut faulted, mut hung) = (0, 0, 0);
    while runs < RUNS && hung == 0 && started.elapsed() < LIMIT {
        let data = Scratch::new("hasty");
        let mut command = Command::new(&host);
        command.arg(&dll).arg(&data.0).arg("hasty_free_exit");
        let outcome = run_within(command, Duration::from_secs(10));
        runs += 1;
        match outcome.code {
            Some(0) => continue,
            Some(_) => faulted += 1,
            None => hung += 1,
        }
        first.get_or_insert(outcome);
    }
    println!("hasty unload: of {runs} runs, {faulted} ended otherwise than with status 0, {hung} did not end");
    if let Some(outcome) = first {
        println!("the first of them: {outcome:x?}");
    }
}
