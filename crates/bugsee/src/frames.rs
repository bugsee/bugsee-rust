//
//  frames.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Backtrace capture → `crash.json` frames. Leading SDK-internal frames are
//! marked `hidden` so they don't pollute grouping.

use bugsee_core::model::crash::{is_internal_frame, symbol_display, Frame, FrameData};

/// Capture the current call stack as `crash.json` frames, resolving symbols.
pub fn capture() -> Vec<Frame> {
    let mut frames = Vec::new();
    // So a concurrent fork() waits this walk out instead of handing the child
    // a locked `backtrace` mutex (see `bugsee_core::fork::lock_backtrace`).
    let _walk = bugsee_core::fork::lock_backtrace();
    let bt = backtrace::Backtrace::new();
    for frame in bt.frames() {
        for symbol in frame.symbols() {
            let name = symbol
                .name()
                .map(|n| symbol_display(&n))
                .unwrap_or_else(|| "<unknown>".to_string());
            let file = symbol.filename().map(|p| p.to_string_lossy().into_owned());
            let line = symbol.lineno().map(|l| l as i64).unwrap_or(-1);

            let hidden = is_internal_frame(&name);
            let (member_class, member) = split_symbol(&name);
            let trace = match (&file, line) {
                (Some(f), l) if l >= 0 => format!("{name} ({f}:{l})"),
                (Some(f), _) => format!("{name} ({f})"),
                (None, _) => name.clone(),
            };
            frames.push(Frame {
                trace,
                hidden,
                data: FrameData {
                    source: file,
                    member_class,
                    member: Some(member),
                    line,
                },
            });
        }
    }
    frames
}

/// Split a symbol path into `(module_path, function)`.
fn split_symbol(name: &str) -> (Option<String>, String) {
    // Strip a trailing legacy rustc hash (`::h` and exactly 16 hex digits)
    // before splitting. Names rendered by `symbol_display` carry none, and a
    // function such as `app::hed` must keep its name.
    let stripped = match name.rfind("::h") {
        Some(idx)
            if name[idx + 3..].len() == 16
                && name[idx + 3..].chars().all(|c| c.is_ascii_hexdigit()) =>
        {
            &name[..idx]
        }
        _ => name,
    };
    match stripped.rfind("::") {
        Some(idx) => (
            Some(stripped[..idx].to_string()),
            stripped[idx + 2..].to_string(),
        ),
        None => (None, stripped.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_symbol_strips_only_a_real_hash() {
        assert_eq!(
            split_symbol("app::pay::h0123456789abcdef"),
            (Some("app".into()), "pay".into())
        );
        assert_eq!(split_symbol("app::hed"), (Some("app".into()), "hed".into()));
        assert_eq!(
            split_symbol("app::hface"),
            (Some("app".into()), "hface".into())
        );
    }

    /// A stack captured here starts inside the SDK, and must say so under the
    /// mangling of whichever toolchain runs the test.
    #[test]
    fn captured_frames_lead_with_hidden_sdk_frames_and_carry_no_hash() {
        let frames = capture();
        assert!(frames.len() > 3, "frames: {frames:?}");
        let leading = frames.iter().take_while(|f| f.hidden).count();
        assert!(leading >= 3, "leading hidden frames: {leading}: {frames:?}");
        for f in &frames {
            assert!(!f.trace.contains("]::"), "crate hash in {:?}", f.trace);
        }
    }
}
