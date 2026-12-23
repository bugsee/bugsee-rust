//
//  common/mod.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Golden-file support for the crash subprocess harnesses
//! (`crash_subprocess.rs`, `crash_matrix.rs`, `crash_windows.rs`).
//!
//! These goldens pin the exact bytes of the evidence a real crash leaves behind
//! (`crash_info.bgsfile`, `crash_modules.bgsfile`), so that later work on the writers can show
//! it changed nothing. They are characterization tests: they describe what the
//! code does today, not what it ought to do.
//!
//! # What is masked
//!
//! Only what legitimately differs between two runs of the same crash:
//!
//! * `crash_info.bgsfile`: the value of `time=`, the value of `address=`, the
//!   value of `sp=`, `tid=` and `thread=` (the thread names are asserted by the
//!   tests that spawn them), and every
//!   `frame=` address (consecutive frame lines collapse into one, because the
//!   depth depends on the build profile and the toolchain's own frames).
//!   Everything else, including the key order, the `signal=` and `code=`
//!   values and the line endings, is compared byte for byte.
//! * `crash_modules.bgsfile`: every line must have the four tab-separated columns
//!   `<base_hex>\t<size_hex>\t<code_id>\t<name>`. Base, size and code id are
//!   masked, and so is the directory of the path (it changes with every
//!   rebuild and runner). The set of modules is the machine's, so it is not
//!   compared; the line of the crashing test binary itself is, with the hash
//!   cargo appends to its file name stripped.
//!
//! # Regenerating
//!
//! Goldens are never rewritten implicitly. To regenerate them deliberately,
//! run the affected tests on the platform in question with `BUGSEE_BLESS=1`:
//!
//! ```text
//! BUGSEE_BLESS=1 cargo test -p bugsee-native --test crash_matrix
//! ```
//!
//! then review `git diff` before committing. Without the variable a missing or
//! differing golden fails the test. Goldens live under
//! `tests/goldens/<os>-<arch>/`, because signal codes and the set of faults
//! that exist differ by platform.

#![allow(dead_code)]

use std::path::PathBuf;

/// `<os>-<arch>`, the golden subdirectory for this build.
pub fn platform_dir() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("goldens")
        .join(platform_dir())
        .join(name)
}

/// Compare `actual` with the golden `name`, or rewrite the golden when
/// `BUGSEE_BLESS=1` is set (loudly, on stderr).
pub fn check_golden(name: &str, actual: &str) {
    let path = golden_path(name);
    // A host with no golden directory at all (a platform nobody has blessed)
    // skips loudly; CI and every blessed platform still fail on a missing file.
    if std::env::var_os("CI").is_none()
        && !path.parent().unwrap().exists()
        && !std::env::var("BUGSEE_BLESS").is_ok_and(|v| v == "1")
    {
        eprintln!(
            "SKIPPING golden {name}: no goldens for {} (run with BUGSEE_BLESS=1 to create them)",
            platform_dir()
        );
        return;
    }
    if std::env::var("BUGSEE_BLESS").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, actual).unwrap();
        eprintln!("BUGSEE_BLESS=1: wrote golden {}", path.display());
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "golden {} is unreadable ({e}); run with BUGSEE_BLESS=1 on this platform to \
             create it, then review it\nactual:\n{actual}",
            path.display()
        )
    });
    assert_eq!(
        expected,
        actual,
        "golden {} differs; if the change is deliberate, re-run with BUGSEE_BLESS=1 and review \
         the diff",
        path.display()
    );
}

/// Mask the run-dependent parts of a `crash_info.bgsfile` (see the module docs).
pub fn mask_crash_info(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut framed = false;
    for line in text.split('\n') {
        let masked = if let Some(v) = line.strip_prefix("time=") {
            if is_canonical_decimal(v) {
                "time=<TIME>".to_string()
            } else {
                line.to_string()
            }
        } else if let Some(v) = line.strip_prefix("address=0x") {
            mask_hex(line, v, "address=0x<ADDR>")
        } else if let Some(v) = line.strip_prefix("frame=0x") {
            mask_hex(line, v, "frame=0x<ADDR>")
        } else if let Some(v) = line.strip_prefix("sp=0x") {
            mask_hex(line, v, "sp=0x<ADDR>")
        } else if let Some(v) = line.strip_prefix("tid=") {
            if is_canonical_decimal(v) {
                "tid=<TID>".to_string()
            } else {
                line.to_string()
            }
        } else if line.starts_with("abort_message=") {
            // Starts with the program's own name.
            "abort_message=<MESSAGE>".to_string()
        } else if line.starts_with("thread=") {
            // The main thread is named after the test binary, hash and all.
            "thread=<NAME>".to_string()
        } else {
            line.to_string()
        };
        // Every frame line, wherever it sits, becomes ONE line after the other
        // keys: the writer appends identity lines between the header's frame and
        // the unwound ones, and how many frames unwinding finds depends on the
        // build profile, the toolchain and the platform.
        if masked == "frame=0x<ADDR>" {
            framed = true;
            continue;
        }
        out.push(masked);
    }
    if framed {
        // Before the empty piece after the final newline, if there is one.
        let at = if out.last().is_some_and(|l| l.is_empty()) {
            out.len() - 1
        } else {
            out.len()
        };
        out.insert(at, "frame=0x<ADDR>".to_string());
    }
    out.join("\n")
}

/// Digits only, no leading zero (except a bare `0`): the form the writers emit.
fn is_canonical_decimal(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0'))
}

/// Lowercase hex without leading zeros (except a bare `0`): the form the writers
/// emit. Anything else is left unmasked so a formatting change shows up.
fn mask_hex(line: &str, value: &str, masked: &str) -> String {
    let canonical = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && (value == "0" || !value.starts_with('0'));
    if canonical {
        masked.to_string()
    } else {
        line.to_string()
    }
}

/// The file stem of the running test binary with cargo's `-<16 hex>` hash and
/// any `.exe` removed.
pub fn test_binary_stem() -> String {
    let exe = std::env::current_exe().unwrap();
    stem_of(&exe.to_string_lossy())
}

fn stem_of(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let name = name.strip_suffix(".exe").unwrap_or(name);
    match name.rsplit_once('-') {
        Some((stem, hash)) if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            stem.to_string()
        }
        _ => name.to_string(),
    }
}

/// Mask a `crash_modules.bgsfile` and reduce it to the golden text: after checking that
/// every line has the four-column shape, only the line of the test binary
/// `binary_stem` is kept, with base, size, code id and directory masked.
///
/// Panics (so the test fails) when a line has the wrong shape, or when the
/// binary has no line or more than one.
pub fn mask_modules(text: &str, binary_stem: &str) -> String {
    let is_hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    let mut own = Vec::new();
    let mut lines = 0;
    assert!(
        text.ends_with('\n') && !text.contains('\r'),
        "crash_modules.bgsfile must be LF-terminated lines: {text:?}"
    );
    for line in text.split_terminator('\n') {
        lines += 1;
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            cols.len(),
            4,
            "crash_modules.bgsfile line is not 4 columns: {line:?}"
        );
        assert!(is_hex(cols[0]), "base is not hex: {line:?}");
        assert!(is_hex(cols[1]), "size is not hex: {line:?}");
        assert!(
            cols[2].bytes().all(|b| b.is_ascii_hexdigit()),
            "code id is not hex: {line:?}"
        );
        assert!(!cols[3].is_empty(), "empty name: {line:?}");
        if stem_of(cols[3]) == binary_stem {
            own.push(format!("<BASE>\t<SIZE>\t<CODEID>\t<DIR>/{binary_stem}\n"));
        }
    }
    assert!(lines > 0, "crash_modules.bgsfile is empty");
    assert_eq!(
        own.len(),
        1,
        "expected exactly one line for the test binary {binary_stem:?} in:\n{text}"
    );
    own.remove(0)
}
