//
//  frame_names.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Frame hiding against the symbol names of the toolchain running this test.
//!
//! The unit tests use fixed strings. This one takes a real panic backtrace, so a
//! compiler that changes how names print breaks the build here instead of
//! silently leaving the panic machinery as every report's first visible frame.

use std::sync::Mutex;

use bugsee_core::model::crash::{is_internal_frame, symbol_display};

/// One resolved symbol: its name as `backtrace` prints it by default, and as
/// the SDK reports it.
struct Seen {
    raw: String,
    shown: String,
}

static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());

#[inline(never)]
fn app_crash_site() {
    panic!("boom");
}

#[inline(never)]
fn app_caller() {
    let site: fn() = app_crash_site;
    site();
}

fn capture_hook(_: &std::panic::PanicHookInfo<'_>) {
    let bt = backtrace::Backtrace::new();
    let mut seen = SEEN.lock().unwrap();
    for frame in bt.frames() {
        for symbol in frame.symbols() {
            if let Some(name) = symbol.name() {
                seen.push(Seen {
                    raw: name.to_string(),
                    shown: symbol_display(&name),
                });
            }
        }
    }
}

#[test]
fn first_visible_frame_of_a_real_panic_is_the_applications() {
    std::panic::set_hook(Box::new(capture_hook));
    let _ = std::panic::catch_unwind(app_caller);
    let _ = std::panic::take_hook();

    let seen = SEEN.lock().unwrap();
    let dump = || {
        seen.iter()
            .map(|s| format!("  {} | {}", s.raw, s.shown))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(seen.len() > 5, "no frames captured:\n{}", dump());

    // The hook is this test's own code, standing in for the SDK's (whose crate
    // is hidden by name). Everything above it is the backtrace machinery; the
    // panic runtime sits between it and the crash site. Both renderings must
    // hide all of that and pick the same first visible frame.
    for (what, pick) in [
        ("shown", (|s: &Seen| s.shown.clone()) as fn(&Seen) -> String),
        ("raw", |s: &Seen| s.raw.clone()),
    ] {
        let names: Vec<String> = seen.iter().map(pick).collect();
        let hook_end = names
            .iter()
            .rposition(|n| n.contains("capture_hook"))
            .unwrap_or_else(|| panic!("hook frame missing ({what}):\n{}", dump()));
        for n in &names[..hook_end] {
            if !n.contains("capture_hook") {
                assert!(
                    is_internal_frame(n),
                    "{n:?} ({what}) must be hidden:\n{}",
                    dump()
                );
            }
        }
        let first = names[hook_end + 1..]
            .iter()
            .find(|n| !is_internal_frame(n))
            .unwrap_or_else(|| panic!("every frame is hidden ({what}):\n{}", dump()));
        assert!(
            first.contains("frame_names") && first.contains("app_crash_site"),
            "first visible frame ({what}) is {first:?}, want the application's crash site:\n{}",
            dump()
        );
    }

    // The SDK's own rendering carries neither kind of compiler hash.
    for s in seen.iter() {
        assert!(
            !s.shown.contains("::h") || !has_legacy_hash(&s.shown),
            "legacy hash left in {:?}",
            s.shown
        );
        assert!(
            !has_crate_hash(&s.shown),
            "crate hash left in {:?}",
            s.shown
        );
    }
}

/// `::h` followed by 16 hex digits.
fn has_legacy_hash(s: &str) -> bool {
    s.match_indices("::h").any(|(i, _)| {
        let rest = &s[i + 3..];
        rest.len() >= 16 && rest[..16].bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// `ident[hex]::`.
fn has_crate_hash(s: &str) -> bool {
    s.match_indices("]::").any(|(i, _)| {
        let head = &s[..i];
        head.rfind('[').is_some_and(|open| {
            let body = &head[open + 1..];
            open > 0
                && !body.is_empty()
                && body.len() <= 16
                && body.bytes().all(|b| b.is_ascii_hexdigit())
        })
    })
}
