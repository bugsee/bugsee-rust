//! A DLL that pins itself, under a host that loads and unloads it the way a
//! PHP-style host does around its requests.

#![cfg(all(windows, target_env = "msvc"))]

mod common;

use common::*;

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
    }
}

/// The same without giving the SDK's thread time to reach its wait. Only
/// counted and reported: such a run has been seen to end in an access violation,
/// rarely, and nothing promises how it ends.
#[test]
fn a_hasty_unload_observation() {
    const RUNS: usize = 100;
    let dir = Scratch::new("pin-hasty");
    let host = build_host(&dir.0, Crt::Dynamic);
    let mut first = None;
    let mut faulted = 0;
    for _ in 0..RUNS {
        let (outcome, _) = host_case(&host, "hasty_free_exit");
        if outcome.code != Some(0) {
            faulted += 1;
            first.get_or_insert(outcome);
        }
    }
    println!("hasty unload: {faulted} of {RUNS} runs did not exit with status 0");
    if let Some(outcome) = first {
        println!("the first of them: {outcome:x?}");
    }
}
