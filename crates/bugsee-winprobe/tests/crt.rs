//! What the abort, invalid-parameter and pure-call hooks cover, by the host's C
//! runtime. The DLL uses the dynamic Universal CRT.

#![cfg(all(windows, target_env = "msvc"))]

mod common;

use common::*;
use std::path::Path;

fn case(host: &Path, name: &str, code: u32, captured: bool) {
    let (outcome, marker) = host_case(host, name);
    assert_eq!(outcome.code, Some(code), "{name}: {}", outcome.out);
    assert_eq!(marker, captured, "{name}: {}", outcome.out);
}

#[test]
fn a_host_on_the_dynamic_runtime_is_covered() {
    let dir = Scratch::new("crt-dynamic");
    let host = build_host(&dir.0, Crt::Dynamic);
    // The control of every marker check: a clean run leaves none.
    case(&host, "clean", 0, false);
    case(&host, "fault", STATUS_ACCESS_VIOLATION, true);
    case(&host, "abort", STATUS_FAIL_FAST, true);
    case(&host, "raise", STATUS_FAIL_FAST, true);
    case(&host, "invalid_parameter", STATUS_FAIL_FAST, true);
    case(&host, "purecall", STATUS_FAIL_FAST, true);
}

#[test]
fn a_host_with_a_static_runtime_is_not() {
    let dir = Scratch::new("crt-static");
    let host = build_host(&dir.0, Crt::Static);
    case(&host, "clean", 0, false);
    // A fault is not the C runtime's business, so it is captured all the same.
    case(&host, "fault", STATUS_ACCESS_VIOLATION, true);
    case(&host, "abort", STATUS_FAIL_FAST, false);
    case(&host, "raise", 3, false);
    case(&host, "invalid_parameter", STATUS_FAIL_FAST, false);
    case(&host, "purecall", STATUS_FAIL_FAST, false);
}
