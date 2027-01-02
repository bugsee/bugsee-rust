//! The unhandled-exception filter, the vectored handler and the parked watchdog
//! thread of an early start, under a C host.

#![cfg(all(windows, target_env = "msvc"))]

mod common;

use common::*;

#[test]
fn an_early_start_covers_faults_of_any_thread() {
    let dir = Scratch::new("hooks");
    let host = build_host(&dir.0, Crt::Dynamic);
    for (name, code) in [
        ("fault", STATUS_ACCESS_VIOLATION),
        // A thread that ran before the library was loaded.
        ("thread_fault", STATUS_ACCESS_VIOLATION),
        // Reaches the vectored handler: heap corruption passes no filter.
        ("heap_corruption", STATUS_HEAP_CORRUPTION),
        // The host did nothing to its main thread for this.
        ("stack_overflow", STATUS_STACK_OVERFLOW),
    ] {
        let (outcome, marker) = host_case(&host, name);
        assert_eq!(outcome.code, Some(code), "{name}: {}", outcome.out);
        assert!(marker, "{name}: {}", outcome.out);
    }
}

#[test]
fn a_host_that_replaces_the_filter_loses_the_access_violation() {
    let dir = Scratch::new("hooks-replaced");
    let host = build_host(&dir.0, Crt::Dynamic);
    let (outcome, marker) = host_case(&host, "replaced_filter");
    assert_eq!(
        outcome.code,
        Some(STATUS_ACCESS_VIOLATION),
        "{}",
        outcome.out
    );
    assert!(!marker, "{}", outcome.out);
}

#[test]
fn an_early_start_adds_one_thread_of_its_own() {
    let dir = Scratch::new("hooks-threads");
    let host = build_host(&dir.0, Crt::Dynamic);
    let (outcome, _) = host_case(&host, "threads");
    assert_eq!(outcome.code, Some(0), "{}", outcome.out);
    println!("{}", outcome.out);
    let count = |key: &str| -> i32 {
        outcome
            .out
            .split_whitespace()
            .find_map(|word| word.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
            .unwrap_or_else(|| panic!("no {key} in {}", outcome.out))
    };
    assert_eq!(count("before"), 0);
    assert_eq!(count("early"), 1);
    assert_eq!(count("again"), count("early"));
    // A stop leaves the parked thread.
    assert_eq!(count("stopped"), 1);
}
