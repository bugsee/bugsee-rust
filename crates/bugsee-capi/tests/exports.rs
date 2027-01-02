//! The Rust side of the gate: what a `cargo test` can see without a C compiler.
//! `scripts/capi-check.sh` does the rest (types against the header, the files the
//! build really produces).

use std::ffi::{c_char, CStr};

use bugsee_capi::*;

const EXPORTS: &str = include_str!("../bugsee.exports");
const HEADER: &str = include_str!("../include/bugsee.h");
const SOURCES: [&str; 4] = [
    include_str!("../src/exports.rs"),
    include_str!("../src/info.rs"),
    include_str!("../src/lifecycle.rs"),
    include_str!("../src/scope.rs"),
];

#[test]
fn every_exported_name_is_defined_once_with_the_c_abi() {
    let names: Vec<&str> = EXPORTS.lines().collect();
    assert!(!names.is_empty());
    for name in &names {
        let marker = format!("extern \"C\" fn {name}(");
        let n: usize = SOURCES.iter().map(|s| s.matches(&marker).count()).sum();
        assert_eq!(n, 1, "{name} must be defined exactly once");
    }
    // And nothing else is: no function for C outside the list, whatever its name.
    // (every file of src/, so an item added anywhere is counted)
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let no_mangle: usize = std::fs::read_dir(src)
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .map(|s| s.matches("#[no_mangle]").count())
        .sum();
    assert_eq!(no_mangle, names.len());
    let defined: usize = SOURCES
        .iter()
        .map(|s| s.matches("extern \"C\" fn bugsee_").count())
        .sum();
    assert_eq!(defined, names.len());
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, names, "the list is sorted");
}

fn last_error() -> String {
    let mut buf = [0 as c_char; 128];
    // SAFETY: `buf` has 128 writable bytes.
    let n = unsafe { bugsee_last_error(buf.as_mut_ptr(), buf.len()) };
    // SAFETY: the library wrote a NUL-terminated string.
    let s = unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(n, s.len());
    s
}

#[test]
fn a_function_that_is_not_built_yet_says_so() {
    assert_eq!(bugsee_relaunch(core::ptr::null()), UNSUPPORTED);
    assert_eq!(
        last_error(),
        "bugsee_relaunch is not available in this build yet"
    );
    assert_eq!(bugsee_log(3, b"x".as_ptr().cast(), 1), UNSUPPORTED);
    assert_eq!(bugsee_state(), 0);
    assert_eq!(bugsee_log_enabled(3), 0);
}

#[test]
fn only_what_is_built_is_claimed() {
    assert_eq!(bugsee_abi_version(), 0x0001_0000);
    assert!(!bugsee_version().is_null());
    for capability in 0..64 {
        let built = matches!(capability, 1 | 3 | 31);
        assert_eq!(bugsee_has_capability(capability), i32::from(built));
    }
}

#[test]
fn out_parameters_are_written_on_every_return() {
    // Filled with garbage first: a stub must not leave what the caller had there.
    let mut options = 0x10 as *mut BugseeOptions;
    let mut handle: isize = 99;
    let mut len: usize = 99;
    let mut accepted: u32 = 99;
    let mut count: i64 = 99;
    let mut buf = [0x55 as c_char; 4];
    // SAFETY: every pointer is valid for the write the header describes (or NULL).
    unsafe {
        assert_eq!(bugsee_options_new(0x0002_0000, &mut options), ABI_MISMATCH);
        assert!(options.is_null());
        assert_eq!(bugsee_dispatch_handle(&mut handle), UNSUPPORTED);
        assert_eq!(handle, -1);
        assert_eq!(
            bugsee_get_info(4, buf.as_mut_ptr(), 4, &mut len),
            UNSUPPORTED
        );
        assert_eq!((len, buf[0]), (0, 0));
        assert_eq!(
            bugsee_capture_batch(core::ptr::null(), 0, &mut accepted),
            UNSUPPORTED
        );
        assert_eq!(accepted, 0);
        assert_eq!(
            bugsee_report_get_int(core::ptr::null_mut(), 1, &mut count),
            UNSUPPORTED
        );
        assert_eq!(count, 0);
        // NULL out-parameters and a zero capacity are accepted too.
        assert_eq!(
            bugsee_options_new(0x0001_0000, core::ptr::null_mut()),
            INVALID_ARGUMENT
        );
        assert_eq!(
            bugsee_get_info(1, core::ptr::null_mut(), 0, core::ptr::null_mut()),
            INVALID_ARGUMENT
        );
    }
}

#[test]
fn the_clock_is_real() {
    assert!(bugsee_now_ms() > 1_700_000_000_000);
}

#[test]
fn every_status_of_the_header_has_its_name() {
    // `BUGSEE_STATUS_NAME = value,` lines of the header's status enum.
    let mut seen = 0;
    for line in HEADER.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("BUGSEE_STATUS_") else {
            continue;
        };
        let Some((name, value)) = rest.split_once(" = ") else {
            continue;
        };
        let Ok(value) = value.trim_end_matches(',').trim().parse::<i32>() else {
            continue;
        };
        // SAFETY: the pointer is to a static NUL-terminated string.
        let got = unsafe { CStr::from_ptr(bugsee_status_name(value)) };
        assert_eq!(got.to_str().unwrap(), name, "status {value}");
        seen += 1;
    }
    assert!(seen >= 21, "found only {seen} statuses in the header");
}

#[test]
fn the_fatal_call_leaves_the_last_error_alone() {
    // It may not use thread-local storage at all, so the message stays whatever an
    // earlier call left.
    assert_eq!(bugsee_relaunch(core::ptr::null()), UNSUPPORTED);
    let before = last_error();
    assert!(!before.is_empty());
    assert_eq!(bugsee_report_fatal(core::ptr::null(), 0), UNSUPPORTED);
    assert_eq!(last_error(), before);
}
