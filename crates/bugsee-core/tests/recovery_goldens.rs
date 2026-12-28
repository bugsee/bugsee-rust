//
//  recovery_goldens.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Characterization (golden) tests for next-launch recovery: the `crash_json`,
//! the `ReportMeta`, the extra files and the session identity that
//! `find_pending` + `build_report` produce for each branch of `build_report`:
//!
//! * `native`: a native signal, a module map and a minidump;
//! * `correlated`: a `SIGABRT` plus a fresh panic snapshot (one managed event);
//! * `fatal_panic`: a lone panic snapshot of an unwinding panic;
//! * `abnormal_exit`: neither, with a context file and a capture window;
//! * `abnormal_exit_fast_fail`, `abnormal_exit_signaled`, `abnormal_exit_code`: the
//!   same, with the record an exit observer wrote (class, and the code or signal
//!   as attributes; the signature is the reason's own, and `abnormal_exit` (class `Unknown`) keeps
//!   the one every abnormal exit had before the reasons were told apart);
//! * `minidump_only`: a minidump and nothing else.
//!
//! They pin what the code does today so that a later refactor can show it
//! changed nothing. They are not a statement that this output is right.
//!
//! # Fixtures and the layout
//!
//! Every fixture tree is built by [`seed`], and every path in it comes from
//! [`layout`], the single function that knows where the evidence lives. The
//! goldens contain no paths, so a change of the on-disk layout is one edit to
//! [`layout`] and leaves the goldens as they are.
//!
//! The `ReportMeta` is rendered with `{:#?}`, which is not the wire format: a
//! renamed or added field changes the golden without changing anything sent.
//! `fatal_panic` takes the `panic_unwinding.bgsmeta` branch of `panic_is_recent`; the
//! file-time branch is not covered, since it depends on the clock.
//!
//! # What is masked
//!
//! Only what differs by host: the `source_platform` and `source_arch` values in
//! `crash_json`, and the random part of an extra file's name. Timestamps are
//! the fixtures' own, so they are exact.
//!
//! # Regenerating
//!
//! Goldens are never rewritten implicitly. To regenerate them deliberately:
//!
//! ```text
//! BUGSEE_BLESS=1 cargo test -p bugsee-core --test recovery_goldens
//! ```
//!
//! then review `git diff`. Without the variable a missing or differing golden
//! fails the test. The goldens are the same on every OS.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use bugsee_core::capture::record;
use bugsee_core::context::SessionContext;
use bugsee_core::layout::{self, GenerationId};
use bugsee_core::model::crash::{Frame, FrameData};
use bugsee_core::model::environment::{source_arch, source_platform, App};
use bugsee_core::panic_info::PanicInfo;
use bugsee_core::recovery::{build_report, find_pending};

/// The generation the fixtures crash in; recovery runs as the generation after it.
const CRASHED: GenerationId = GenerationId::new(1_699_999_000_000, 4242);
const CURRENT: GenerationId = GenerationId::new(1_700_000_000_000, 4343);
/// The `timestamp` handed to `build_report`.
const NOW: i64 = 1_700_000_000_000;
/// The crash time of the signal fixtures, and of the panic snapshots, so that
/// the correlation window holds.
const CRASH_TIME: i64 = 1_699_999_999_000;

/// Where a crashed generation's files live. The ONLY place that knows the
/// layout of the data directory.
struct Layout {
    /// The liveness marker of the crashed session.
    marker: PathBuf,
    /// The generation directory: capture parts, `crash/`, scope and context.
    generation: PathBuf,
    /// The directory holding the crash evidence (`crash/`).
    evidence: PathBuf,
}

impl Layout {
    fn crash_info(&self) -> PathBuf {
        self.evidence.join("crash_info.bgsfile")
    }
    fn modules(&self) -> PathBuf {
        self.evidence.join("crash_modules.bgsfile")
    }
    fn minidump(&self) -> PathBuf {
        self.evidence.join("minidump.bgsfile")
    }
    fn panic_info(&self) -> PathBuf {
        self.evidence.join("panic_info.bgsfile")
    }
    fn panic_unwinding(&self) -> PathBuf {
        self.evidence.join("panic_unwinding.bgsmeta")
    }
    /// A numbered capture part folder.
    fn part(&self, n: u32) -> PathBuf {
        layout::part_dir(&self.generation, u64::from(n))
    }
    /// Where `SessionContext` is written: the generation directory.
    fn context_dir(&self) -> &Path {
        &self.generation
    }
}

fn layout(data: &Path, generation: GenerationId) -> Layout {
    let dir = layout::generation_dir(data, generation);
    Layout {
        marker: layout::crash_dir(&dir).join(layout::ALIVE_NAME),
        evidence: layout::crash_dir(&dir),
        generation: dir,
    }
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "bugsee-golden-{tag}-{}-{}",
            std::process::id(),
            bugsee_core::util::random_hex(6)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Which pieces of evidence a fixture leaves.
#[derive(Default)]
struct Evidence {
    crash_info: Option<&'static str>,
    modules: Option<&'static str>,
    minidump: Option<&'static [u8]>,
    panic: Option<PanicInfo>,
    /// The `panic_unwinding.bgsmeta` marker.
    unwinding: bool,
    /// Write a context file and a capture window.
    context: bool,
    /// The text of `crash_exit.bgsfile`, as an exit observer wrote it.
    exit: Option<&'static str>,
}

/// Lay a crashed generation down under `data`: its dead liveness marker, one
/// capture part, and `ev`.
fn seed(data: &Path, ev: Evidence) {
    let l = layout(data, CRASHED);
    std::fs::create_dir_all(l.marker.parent().unwrap()).unwrap();
    // Marker records a dead owner: "0" is the portable "owner gone" sentinel.
    std::fs::write(&l.marker, "0").unwrap();
    std::fs::create_dir_all(l.part(0)).unwrap();

    if ev.context {
        let mut bytes = Vec::new();
        for (ts, msg) in [(100i64, "line A"), (200, "line B"), (300, "line C")] {
            let payload = format!(r#"{{"timestamp":{ts},"level":1,"source":2,"message":"{msg}"}}"#);
            record::frame(ts, payload.as_bytes(), &mut bytes);
        }
        std::fs::write(l.part(0).join("log.bgsfile"), &bytes).unwrap();

        let mut ctx = SessionContext {
            v: 1,
            started_at: NOW - 90_000,
            app: App {
                package_id: Some("golden-app".into()),
                version: Some("1.2.3".into()),
                build: Some("456".into()),
                ..Default::default()
            },
            errors: Vec::new(),
        };
        ctx.note_error(NOW - 5_000, "io::Error: disk full");
        ctx.note_error(NOW - 2_000, "ParseError: bad input");
        ctx.write(l.context_dir()).unwrap();
    }
    if let Some(text) = ev.exit {
        std::fs::write(l.evidence.join(layout::CRASH_EXIT_NAME), text).unwrap();
    }
    if let Some(text) = ev.crash_info {
        std::fs::write(l.crash_info(), text).unwrap();
    }
    if let Some(text) = ev.modules {
        std::fs::write(l.modules(), text).unwrap();
    }
    if let Some(bytes) = ev.minidump {
        std::fs::write(l.minidump(), bytes).unwrap();
    }
    if let Some(info) = ev.panic {
        info.write_to(&l.panic_info()).unwrap();
    }
    if ev.unwinding {
        std::fs::write(l.panic_unwinding(), b"").unwrap();
    }
}

/// A crash_info.bgsfile as the handler writes it: a SIGSEGV with three frames. The
/// first two fall in the first module, the third in the second.
const SEGV_INFO: &str = "signal=11\ncode=1\naddress=0x10\ntime=1699999999000\n\
                         frame=0x100001040\nframe=0x100001080\nframe=0x7ff800002010\n";
/// A SIGABRT as the handler writes it (no fault address).
const ABRT_INFO: &str = "signal=6\ncode=0\naddress=0x0\ntime=1699999999000\nframe=0x100001040\n";
/// `<base>\t<size>\t<code_id>\t<name>`: one module with a code id and one
/// without.
const MODULES: &str =
    "100000000\t10000\t0123456789abcdef0123456789abcdef01234567\t/app/golden-app\n\
                       7ff800000000\t4000\t\t/lib/libgolden.so\n";
const MINIDUMP: &[u8] = b"MDMP\x00golden-minidump-bytes";

fn panic_snapshot() -> PanicInfo {
    PanicInfo {
        reason: "index out of bounds".into(),
        file: Some("src/checkout.rs".into()),
        line: 42,
        column: 9,
        timestamp: CRASH_TIME,
        frames: vec![
            Frame {
                trace: "app::checkout::settle".into(),
                hidden: false,
                data: FrameData {
                    source: Some("src/checkout.rs".into()),
                    member_class: Some("app::checkout".into()),
                    member: Some("settle".into()),
                    line: 42,
                },
            },
            Frame {
                trace: "core::panicking::panic_bounds_check".into(),
                hidden: true,
                data: FrameData {
                    source: None,
                    member_class: None,
                    member: Some("panic_bounds_check".into()),
                    line: 0,
                },
            },
        ],
    }
}

/// Recover the one crashed session under `data` and render everything the
/// report holds.
fn render(data: &Path) -> String {
    let pending = find_pending(data, Some(CURRENT));
    assert_eq!(pending.len(), 1, "exactly one crashed session is found");
    let r = build_report(&pending[0], NOW);

    let mut out = String::new();
    writeln!(out, "== meta ==\n{:#?}\n", r.meta).unwrap();

    // `crash_json` verbatim (so key order and spacing are pinned), with the
    // host's platform and architecture masked.
    let raw = String::from_utf8(r.crash_json.clone()).expect("crash_json is UTF-8");
    let raw = raw
        .replace(
            &format!("\"source_platform\":\"{}\"", source_platform()),
            "\"source_platform\":\"<OS>\"",
        )
        .replace(
            &format!("\"source_arch\":\"{}\"", source_arch()),
            "\"source_arch\":\"<ARCH>\"",
        );
    assert!(
        raw.contains("<OS>") && raw.contains("<ARCH>"),
        "platform fields not found to mask: {raw}"
    );
    writeln!(out, "== crash_json (raw) ==\n{raw}\n").unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    writeln!(
        out,
        "== crash_json (pretty) ==\n{}\n",
        serde_json::to_string_pretty(&value).unwrap()
    )
    .unwrap();

    writeln!(out, "== extra_files ==").unwrap();
    for f in &r.extra_files {
        // The name is `<random hex>.<ext>`.
        let (stem, ext) = f.filename.split_once('.').expect("extra file extension");
        assert!(
            stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_hexdigit()),
            "random file stem: {}",
            f.filename
        );
        let hex: String = f.data.iter().map(|b| format!("{b:02x}")).collect();
        writeln!(
            out,
            "type={} filename=<RANDOM>.{ext} data={hex}",
            f.file_type
        )
        .unwrap();
    }
    writeln!(out, "\n== session_app ==\n{:#?}", r.session_app).unwrap();
    out
}

fn golden_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("goldens")
        .join("recovery")
        .join(format!("{name}.golden"))
}

/// Compare with the golden, or rewrite it when `BUGSEE_BLESS=1` (loudly).
fn check_golden(name: &str, actual: &str) {
    let path = golden_path(name);
    if std::env::var("BUGSEE_BLESS").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, actual).unwrap();
        eprintln!("BUGSEE_BLESS=1: wrote golden {}", path.display());
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "golden {} is unreadable ({e}); run with BUGSEE_BLESS=1 to create it, then review \
             it\nactual:\n{actual}",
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

fn run(name: &str, ev: Evidence) {
    let dir = TempDir::new(name);
    seed(&dir.0, ev);
    check_golden(name, &render(&dir.0));
}

#[test]
fn native() {
    run(
        "native",
        Evidence {
            crash_info: Some(SEGV_INFO),
            modules: Some(MODULES),
            minidump: Some(MINIDUMP),
            context: true,
            ..Default::default()
        },
    );
}

/// A fault on a named thread whose stack pointer is at the fault address: the
/// handler records who crashed (`tid=`, `thread=`) and where its stack was.
const IDENTITY_INFO: &str = "signal=11\ncode=2\naddress=0x7ffe00001000\ntime=1699999999000\n\
                             frame=0x100001040\ntid=4242\nsp=0x7ffe00001010\nthread=worker-3\n";
/// A Windows access violation: `code` is always 0 there, the exception code
/// says what it was.
const WINDOWS_INFO: &str = "signal=11\ncode=0\naddress=0x0\ntime=1699999999000\n\
                            tid=77\nexception=0xc0000005\nthread=ui\n";
/// An `abort()` that left a message. Written in the Windows form (a code of 0 is
/// a Windows marker's fixed value, and Linux and Apple name `abort()`'s code
/// differently), so the golden is the same on every host.
const ABORT_MESSAGE_INFO: &str = "signal=6\ncode=0\naddress=0x0\ntime=1699999999000\n\
                                  tid=9\nexception=0x40000015\n\
                                  abort_message=prog: a.c:3: main: Assertion `x' failed.\n";

#[test]
fn native_identity() {
    run(
        "native_identity",
        Evidence {
            crash_info: Some(IDENTITY_INFO),
            modules: Some(MODULES),
            ..Default::default()
        },
    );
}

#[test]
fn native_windows() {
    run(
        "native_windows",
        Evidence {
            crash_info: Some(WINDOWS_INFO),
            ..Default::default()
        },
    );
}

#[test]
fn native_abort_message() {
    run(
        "native_abort_message",
        Evidence {
            crash_info: Some(ABORT_MESSAGE_INFO),
            ..Default::default()
        },
    );
}

#[test]
fn correlated() {
    run(
        "correlated",
        Evidence {
            crash_info: Some(ABRT_INFO),
            minidump: Some(MINIDUMP),
            panic: Some(panic_snapshot()),
            context: true,
            ..Default::default()
        },
    );
}

#[test]
fn fatal_panic() {
    run(
        "fatal_panic",
        Evidence {
            panic: Some(panic_snapshot()),
            unwinding: true,
            context: true,
            ..Default::default()
        },
    );
}

#[test]
fn abnormal_exit() {
    run(
        "abnormal_exit",
        Evidence {
            context: true,
            ..Default::default()
        },
    );
}

/// A Windows fast fail as the observer records it. The class is written out, so
/// the golden does not depend on the host the test runs on. The exit code is the
/// UNSIGNED status, and rides as the number 3221226505.
const FAST_FAIL_EXIT: &str = "class=FastFail\nexit_code=3221226505\ntime=1699999999000\n";
/// A process killed by a Unix signal: the number rides as `bugsee.exit.signal`
/// and no code is known.
const SIGNALED_EXIT: &str = "class=Signaled\nsignal=11\ntime=1699999999000\n";
/// A plain non-zero exit code.
const EXIT_CODE_EXIT: &str = "class=ExitCode\nexit_code=7\ntime=1699999999000\n";

#[test]
fn abnormal_exit_fast_fail() {
    run(
        "abnormal_exit_fast_fail",
        Evidence {
            context: true,
            exit: Some(FAST_FAIL_EXIT),
            ..Default::default()
        },
    );
}

#[test]
fn abnormal_exit_signaled() {
    run(
        "abnormal_exit_signaled",
        Evidence {
            context: true,
            exit: Some(SIGNALED_EXIT),
            ..Default::default()
        },
    );
}

#[test]
fn abnormal_exit_code() {
    run(
        "abnormal_exit_code",
        Evidence {
            context: true,
            exit: Some(EXIT_CODE_EXIT),
            ..Default::default()
        },
    );
}

#[test]
fn minidump_only() {
    run(
        "minidump_only",
        Evidence {
            minidump: Some(MINIDUMP),
            ..Default::default()
        },
    );
}
