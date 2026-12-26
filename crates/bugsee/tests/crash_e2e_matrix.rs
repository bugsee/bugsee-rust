//
//  crash_e2e_matrix.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Every way a Rust process realistically dies, driven through the WHOLE client
//! path: launch the SDK, die for real in a child process, relaunch, recover, and
//! assert on the `crash.json` that would be delivered.
//!
//! The lower layers are covered separately — `bugsee-native/tests/crash_matrix.rs`
//! pins what the handler writes, `bugsee-core/tests/recovery_e2e.rs` pins what
//! recovery does with hand-written markers. Neither proves the pair, per case, and
//! the cases differ in exactly the ways that matter: a stack overflow leaves the
//! handler almost no stack, an aborting panic must correlate into ONE event, an
//! unwinding panic never produces a signal at all.
//!
//! `harness = false` (see `Cargo.toml`): the child must die from the real main
//! thread, which libtest's spawned test threads are not. This binary therefore
//! prints its own results and exits non-zero on any failure.

#![cfg(all(feature = "native", any(unix, windows)))]

use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions};
use serde_json::Value;
use zip::ZipArchive;

const KIND_ENV: &str = "BUGSEE_CRASH_E2E_KIND";
const DIR_ENV: &str = "BUGSEE_CRASH_E2E_DIR";
const PANIC_TEXT: &str = "bugsee-e2e-deliberate-panic";

// ---------------------------------------------------------------------------
// The child: launch, then die in the requested way.
// ---------------------------------------------------------------------------

#[inline(never)]
fn fault_null() {
    // SAFETY: deliberately faulting.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) }
}

#[inline(never)]
#[allow(unconditional_recursion)]
fn recurse(n: u64) -> u64 {
    let pad = [n as u8; 256];
    std::hint::black_box(&pad);
    recurse(n + 1) + pad[0] as u64
}

#[inline(never)]
fn fault_illegal_instruction() {
    // SAFETY: deliberately faulting.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("ud2");
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("udf #0");
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn fault_divide_by_zero() {
    // SAFETY: deliberately faulting.
    unsafe {
        std::arch::asm!(
            "xor edx, edx",
            "xor ecx, ecx",
            "mov eax, 1",
            "div ecx",
            out("eax") _, out("ecx") _, out("edx") _,
        );
    }
}

/// A real breakpoint trap (`int3` / `brk`): SIGTRAP on Unix, a breakpoint
/// exception on Windows.
#[inline(never)]
fn fault_breakpoint() {
    // SAFETY: deliberately trapping.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        std::arch::asm!("int3");
        #[cfg(target_arch = "aarch64")]
        std::arch::asm!("brk #0xf000");
    }
}

/// Panics from its destructor: a second panic while the first is unwinding.
struct PanicOnDrop(&'static str);
impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        panic!("{}", self.0);
    }
}

/// A value whose `Display` panics, so formatting a panic message built from it
/// panics too.
struct PanicOnDisplay;
impl std::fmt::Display for PanicOnDisplay {
    fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        panic!("display of the panic message panics")
    }
}

/// Panics from its destructor with a message whose formatting panics.
struct PanicOnDropDisplay;
impl Drop for PanicOnDropDisplay {
    fn drop(&mut self) {
        panic!("{}", PanicOnDisplay);
    }
}

/// An unwinding panic that reaches a frame that cannot unwind, which makes the
/// runtime raise its own "cannot unwind" panic and abort.
#[inline(never)]
extern "C-unwind" fn panics_unwinding() {
    panic!("{PANIC_TEXT}-through-ffi");
}
#[inline(never)]
extern "C" fn cannot_unwind() {
    panics_unwinding();
}

/// A destructor that contains a panic of its own with a guard. It runs while the
/// panic that is unwinding through its frame is still on its way.
struct GuardsANestedPanic;
impl Drop for GuardsANestedPanic {
    fn drop(&mut self) {
        let _ = bugsee::guard(|| panic!("bugsee-e2e-nested-caught"));
    }
}

/// The unwinding panic that the nested guard must not cost its evidence.
#[inline(never)]
extern "C-unwind" fn panics_past_a_nested_guard() {
    // Two, one after the other: the second must find what the first left.
    let _first = GuardsANestedPanic;
    let _second = GuardsANestedPanic;
    panic!("{PANIC_TEXT}-outer");
}
#[inline(never)]
extern "C" fn cannot_unwind_past_a_nested_guard() {
    panics_past_a_nested_guard();
}

/// A destructor whose guard returns normally, having caught a panic of its own
/// with a plain `catch_unwind` (not a guard): that panic still wrote a snapshot.
struct GuardsAPlainlyCaughtPanic;
impl Drop for GuardsAPlainlyCaughtPanic {
    fn drop(&mut self) {
        let _ = bugsee::guard(|| {
            let _ = std::panic::catch_unwind(|| panic!("bugsee-e2e-plainly-caught"));
        });
    }
}

#[inline(never)]
extern "C-unwind" fn panics_past_a_plain_catch_then_a_guard() {
    // Dropped in reverse order: the plain catch first, then a guard that catches.
    let _later = GuardsANestedPanic;
    let _first = GuardsAPlainlyCaughtPanic;
    panic!("{PANIC_TEXT}-after-plain");
}
#[inline(never)]
extern "C" fn cannot_unwind_past_a_plain_catch_then_a_guard() {
    panics_past_a_plain_catch_then_a_guard();
}

/// A destructor whose guard contains a panic, during which another destructor
/// holding a guard contains one more: a guard nested in a guard, in an unwind.
struct GuardsAGuard;
impl Drop for GuardsAGuard {
    fn drop(&mut self) {
        let _ = bugsee::guard(|| {
            let _inner = GuardsANestedPanic;
            panic!("bugsee-e2e-middle-caught")
        });
    }
}

#[inline(never)]
extern "C-unwind" fn panics_past_a_guard_in_a_guard() {
    let _destructor = GuardsAGuard;
    panic!("{PANIC_TEXT}-deepest-outer");
}
#[inline(never)]
extern "C" fn cannot_unwind_past_a_guard_in_a_guard() {
    panics_past_a_guard_in_a_guard();
}

fn run_child(kind: &str, dir: &str) -> ! {
    // A hook another component installed BEFORE the SDK, which the SDK chains to
    // and which itself panics (a panic inside the hook chain aborts the process).
    // Pins that the snapshot is persisted before the chained hook runs.
    if kind == "panic_in_chained_hook" {
        std::panic::set_hook(Box::new(|_| panic!("a chained hook panics too")));
    }
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .crash_signals(bugsee::CrashSignals::DEFAULT)
            // The child never delivers; the parent recovers and delivers.
            .with_transport(Arc::new(MockTransport::default())),
    )
    .expect("launch");

    // Let the recorder establish its generation and liveness marker first, so
    // the parent sees a session that ended abnormally.
    std::thread::sleep(Duration::from_millis(300));

    match kind {
        "segv" => fault_null(),
        "segv_thread" => {
            let _ = std::thread::spawn(fault_null).join();
        }
        "stack_overflow" => {
            recurse(0);
        }
        "stack_overflow_thread" => {
            let _ = std::thread::spawn(|| {
                recurse(0);
            })
            .join();
        }
        "illegal_instruction" => fault_illegal_instruction(),
        "breakpoint" => fault_breakpoint(),
        #[cfg(target_arch = "x86_64")]
        "divide_by_zero" => fault_divide_by_zero(),
        "abort" => std::process::abort(),
        // The Rust default: an uncaught panic UNWINDS out of main, dropping the
        // guard on the way. No signal is ever raised.
        "unwinding_panic" => {
            let _keep = &guard;
            panic!("{PANIC_TEXT}");
        }
        // What `panic = "abort"` does: the panic hook runs (the SDK snapshots the
        // panic), then the runtime aborts. Emulated with a chained hook because
        // the profile is per-build, not per-test.
        "aborting_panic" => {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                previous(info);
                std::process::abort();
            }));
            panic!("{PANIC_TEXT}");
        }
        // The same, but the process takes seconds to die, as a Windows fast-fail
        // abort can: the capture worker keeps sampling and rotating meanwhile, and
        // that must not read as a session that survived the panic. (On POSIX this
        // exercises the SIGABRT correlation window instead.)
        "aborting_panic_slow" => {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                previous(info);
                std::thread::sleep(std::time::Duration::from_secs(6));
                std::process::abort();
            }));
            panic!("{PANIC_TEXT}");
        }
        // The same on a worker thread: the SDK reports it inline (the process
        // "survives" as far as the hook knows) and must still keep the snapshot,
        // or the abort is recovered as a thin SIGABRT without the panic.
        "aborting_panic_thread" => {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                previous(info);
                std::process::abort();
            }));
            let _ = std::thread::spawn(|| panic!("{PANIC_TEXT}")).join();
        }
        // A second panic while the first is unwinding (a destructor that panics):
        // the runtime aborts. The snapshot must name a panic the user wrote, not
        // the runtime's "panic in a destructor during cleanup" notice.
        "double_panic" => {
            let _destructor = PanicOnDrop("bugsee-e2e-second-panic");
            panic!("{PANIC_TEXT}");
        }
        // The same, where formatting the second panic's message itself panics.
        "double_panic_display" => {
            let _destructor = PanicOnDropDisplay;
            panic!("{PANIC_TEXT}");
        }
        // The runtime's own "cannot unwind" notice must not replace the panic
        // that was unwinding.
        "panic_through_nounwind_frame" => cannot_unwind(),
        // A guard in a destructor catches a panic while the outer one unwinds; the
        // outer one then aborts the process. The guard must leave its evidence.
        "nested_guard_then_abort" => cannot_unwind_past_a_nested_guard(),
        "guard_in_guard_then_abort" => cannot_unwind_past_a_guard_in_a_guard(),
        "plain_catch_then_guard_then_abort" => cannot_unwind_past_a_plain_catch_then_a_guard(),
        // Another component's hook, chained after ours, panics.
        "panic_in_chained_hook" => panic!("{PANIC_TEXT}"),
        // The panic MESSAGE cannot be formatted: the runtime formats it inside
        // its hook region and aborts before any hook runs, so nothing in-process
        // can name this panic.
        "panic_message_display_panics" => panic!("{PANIC_TEXT} {}", PanicOnDisplay),
        // Dies without running any destructor: no clean shutdown, no signal.
        "exit_without_shutdown" => std::process::exit(3),
        other => panic!("unknown crash kind {other}"),
    }
    // Reached only if the platform failed to fault; exit cleanly so the parent
    // reports "did not die" rather than timing out.
    drop(guard);
    std::process::exit(0);
}

// ---------------------------------------------------------------------------
// The parent: crash it, relaunch it, read what would be delivered.
// ---------------------------------------------------------------------------

/// What a recovered report must look like for a given way of dying.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// Thin native variant carrying this signal.
    Native(&'static str),
    /// Managed panic event carrying [`PANIC_TEXT`].
    Panic,
    /// Managed panic event whose reason contains this text.
    PanicNamed(&'static str),
    /// "Application terminated abnormally" — a session that just stopped.
    AbnormalExit,
    /// Platform-dependent: any of these is an acceptable, honest report.
    /// (Constructed only where a platform has more than one honest outcome.)
    #[cfg_attr(unix, allow(dead_code))]
    OneOf(&'static [Expect]),
}

struct Case {
    kind: &'static str,
    expect: Expect,
}

/// A case whose process dies by the runtime's abort after a panic hook ran, and
/// whose report must name the panic containing `text`.
fn abort_case(kind: &'static str, text: &'static str) -> Case {
    Case {
        kind,
        expect: Expect::PanicNamed(text),
    }
}

/// The text the panic snapshot the dying child leaves must contain, when `expect`
/// calls for a panic report.
fn snapshot_text(expect: Expect) -> Option<&'static str> {
    match expect {
        Expect::Panic => Some(PANIC_TEXT),
        Expect::PanicNamed(text) => Some(text),
        Expect::OneOf(options) => options.iter().find_map(|o| snapshot_text(*o)),
        _ => None,
    }
}

/// The reason of the panic snapshot under `dir`, if the child left one.
fn snapshot_reason(dir: &std::path::Path) -> Option<String> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = snapshot_reason(&path) {
                return Some(found);
            }
        } else if path.file_name().is_some_and(|n| n == "panic_info.bgsfile") {
            let value: Value = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
            return value["reason"].as_str().map(str::to_string);
        }
    }
    None
}

fn cases() -> Vec<Case> {
    let mut v = vec![
        Case {
            kind: "segv",
            expect: Expect::Native("SIGSEGV"),
        },
        Case {
            kind: "segv_thread",
            expect: Expect::Native("SIGSEGV"),
        },
        // A stack overflow is a memory fault on every platform (Windows reports
        // STATUS_STACK_OVERFLOW as SIGSEGV on purpose).
        Case {
            kind: "stack_overflow",
            expect: Expect::Native("SIGSEGV"),
        },
        Case {
            kind: "stack_overflow_thread",
            expect: Expect::Native("SIGSEGV"),
        },
        Case {
            kind: "illegal_instruction",
            expect: Expect::Native("SIGILL"),
        },
        Case {
            kind: "breakpoint",
            expect: Expect::Native("SIGTRAP"),
        },
        Case {
            kind: "unwinding_panic",
            expect: Expect::Panic,
        },
        Case {
            kind: "exit_without_shutdown",
            expect: Expect::AbnormalExit,
        },
    ];
    #[cfg(target_arch = "x86_64")]
    v.push(Case {
        kind: "divide_by_zero",
        expect: Expect::Native("SIGFPE"),
    });

    // `abort()`: POSIX delivers SIGABRT, which the handler sees. Windows' Rust
    // abort is a fast-fail that no in-process handler can intercept, so there it
    // is an abnormal exit — an honest report, just a less specific one.
    #[cfg(unix)]
    v.push(Case {
        kind: "abort",
        expect: Expect::Native("SIGABRT"),
    });
    #[cfg(windows)]
    v.push(Case {
        kind: "abort",
        expect: Expect::OneOf(&[Expect::Native("SIGABRT"), Expect::AbnormalExit]),
    });

    // The panic is what the user needs, however the process then dies: SIGABRT
    // correlation on POSIX, the surviving snapshot on Windows.
    v.push(Case {
        kind: "aborting_panic",
        expect: Expect::Panic,
    });
    v.push(Case {
        kind: "aborting_panic_thread",
        expect: Expect::Panic,
    });
    v.push(Case {
        kind: "aborting_panic_slow",
        expect: Expect::Panic,
    });

    // A panic raised while the SDK's own hook is already handling one, or while
    // another is unwinding. Each kills the process through the runtime's abort, and
    // each must still leave a report that names the panic.
    v.push(abort_case("double_panic", "bugsee-e2e-second-panic"));
    // The second panic's message cannot be formatted, so no hook runs for it; the
    // first panic's snapshot is what remains (a pin: the old hook behaved alike).
    v.push(abort_case("double_panic_display", PANIC_TEXT));
    v.push(abort_case("panic_through_nounwind_frame", "-through-ffi"));
    // A guard that catches a panic in a destructor, during an outer panic that
    // then aborts the process, must not take the outer panic's snapshot with it.
    v.push(abort_case("nested_guard_then_abort", "-outer"));
    // The same with a guard nested inside another guard during the unwind.
    v.push(abort_case("guard_in_guard_then_abort", "-deepest-outer"));
    // A guard returning after a plain catch of a nested panic, then a guard that
    // catches one: the outer panic's snapshot must still be the one on disk.
    v.push(abort_case(
        "plain_catch_then_guard_then_abort",
        "-after-plain",
    ));
    v.push(abort_case("panic_in_chained_hook", PANIC_TEXT));
    // Known limit, pinned: a panic whose message cannot be formatted aborts
    // before any hook runs, so the honest report is the abort itself.
    #[cfg(unix)]
    v.push(Case {
        kind: "panic_message_display_panics",
        expect: Expect::Native("SIGABRT"),
    });
    #[cfg(windows)]
    v.push(Case {
        kind: "panic_message_display_panics",
        expect: Expect::OneOf(&[Expect::Native("SIGABRT"), Expect::AbnormalExit]),
    });
    v
}

fn crash_json_from(bundle: &[u8]) -> Value {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("bundle is a zip");
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).expect("zip entry");
        if entry.name().is_ok_and(|n| n == "crash.json") {
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw).expect("read crash.json");
            return serde_json::from_slice(&raw).expect("crash.json parses");
        }
    }
    panic!("no crash.json in the delivered bundle");
}

/// Notes on when each step of a case ran, printed with a failure: "the report was
/// lost" and "the report was late" look the same from the assertion alone.
struct Timeline {
    start: std::time::Instant,
    notes: Vec<String>,
}

impl Timeline {
    fn new() -> Self {
        Timeline {
            start: std::time::Instant::now(),
            notes: Vec::new(),
        }
    }

    fn mark(&mut self, what: impl std::fmt::Display) {
        let at = self.start.elapsed().as_millis();
        self.notes.push(format!(
            "+{at:>6} ms (epoch {}) {what}",
            bugsee::core::util::epoch_ms()
        ));
    }
}

/// Launch the SDK over `dir` with a mock transport and return what it delivered.
/// `tl` records how long each step took and, when nothing arrived, whether
/// anything did later.
fn relaunch_and_collect(
    dir: &std::path::Path,
    tl: &mut Timeline,
    diagnose_late: bool,
) -> Vec<Vec<u8>> {
    let mock = Arc::new(MockTransport::default());
    tl.mark("relaunch: launch begins");
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(mock.clone()),
    )
    .expect("relaunch");
    tl.mark(
        "relaunch: launch returned (the launch-path recovery pass is done, or its budget ran out)",
    );
    let delivered = || mock.uploaded_bundles.lock().unwrap().len();
    // Recovery runs on the worker thread; flush waits for the queue to drain.
    std::thread::sleep(Duration::from_millis(1500));
    tl.mark(format!(
        "relaunch: after the 1.5 s sleep, {} delivered",
        delivered()
    ));
    let drained = Bugsee::flush(Duration::from_secs(10));
    tl.mark(format!(
        "relaunch: flush returned {drained}, {} delivered",
        delivered()
    ));
    // What the assertion is made on: fixed here, before any diagnostic waiting.
    let bundles = mock.uploaded_bundles.lock().unwrap().clone();
    if diagnose_late && bundles.is_empty() {
        // Diagnostics only (the bundles above are what is judged): does a report
        // arrive if the test simply waits longer?
        for _ in 0..40 {
            std::thread::sleep(Duration::from_millis(250));
            if delivered() > 0 {
                break;
            }
        }
        tl.mark(format!(
            "relaunch: after waiting up to 10 s more, {} delivered",
            delivered()
        ));
    }
    drop(guard);
    bundles
}

/// What recovery makes of the session the child left, decided on a COPY of the
/// directory with the modification times kept (recovery judges liveness and the
/// age of a panic by them),
/// so the real run is untouched. Diagnostics only.
fn recovery_preview(dir: &std::path::Path) -> String {
    use bugsee::core::recovery;
    let copy = dir.with_extension("preview");
    let _ = std::fs::remove_dir_all(&copy);
    let copy_failures = copy_tree(dir, &copy);
    let pending = recovery::find_pending(&copy, None);
    let text = if pending.is_empty() {
        "no dead session found in the copy (alive, or no marker; a lock held on the original cannot be seen from a copy)".to_string()
    } else {
        pending
            .iter()
            .map(|p| {
                let report = recovery::build_report(p, bugsee::core::util::epoch_ms());
                let json: Value = serde_json::from_slice(&report.crash_json).unwrap_or_default();
                format!(
                    "{:?}: native evidence {}, panic snapshot {}, would report {} / {}",
                    p.generation,
                    p.crash_info.is_some() || p.minidump.is_some(),
                    p.panic_info.is_some(),
                    json["exception"]["name"],
                    json["exception"]["reason"]
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    let _ = std::fs::remove_dir_all(&copy);
    if copy_failures > 0 {
        format!("{text} (UNRELIABLE: {copy_failures} entries could not be copied)")
    } else {
        text
    }
}

fn check(expect: Expect, crash: &Value) -> Result<(), String> {
    match expect {
        Expect::OneOf(options) => {
            let mut why = Vec::new();
            for o in options {
                match check(*o, crash) {
                    Ok(()) => return Ok(()),
                    Err(e) => why.push(format!("{o:?}: {e}")),
                }
            }
            Err(format!("none of the acceptable shapes matched: {why:?}"))
        }
        Expect::Native(signal) => {
            if crash["exception_type"] != "native" {
                return Err(format!("not a native crash: {crash}"));
            }
            if crash["signal"]["name"] != signal {
                return Err(format!("signal is {}, want {signal}", crash["signal"]));
            }
            // The module map is what makes a native crash symbolicatable at all.
            let modules = crash["modules"].as_array().ok_or("no modules[]")?;
            if !modules
                .iter()
                .any(|m| m["code_id"].as_str().is_some_and(|s| !s.is_empty()))
            {
                return Err("no module carries a code_id: nothing could be symbolicated".into());
            }
            let frames = crash["frames"].as_array().ok_or("no frames[]")?;
            if frames.is_empty() {
                return Err("no frames captured".into());
            }
            if !frames
                .iter()
                .any(|f| f["module"].as_str().is_some_and(|s| !s.is_empty()))
            {
                return Err(format!("no frame resolved to a module: {frames:?}"));
            }
            Ok(())
        }
        Expect::Panic | Expect::PanicNamed(_) => {
            let text = match expect {
                Expect::PanicNamed(t) => t,
                _ => PANIC_TEXT,
            };
            if crash["exception_type"] != "exception" {
                return Err(format!("not a managed event: {crash}"));
            }
            if crash["exception"]["name"] != "panic" {
                return Err(format!("not a panic: {}", crash["exception"]));
            }
            let reason = crash["exception"]["reason"].as_str().unwrap_or_default();
            if !reason.contains(text) {
                return Err(format!("panic message lost: {reason:?}"));
            }
            Ok(())
        }
        Expect::AbnormalExit => {
            if crash["exception"]["name"] != "AppExit" {
                return Err(format!("not an abnormal exit: {}", crash["exception"]));
            }
            Ok(())
        }
    }
}

/// Every `crash_info.bgsfile` under `dir`, flattened onto one line (diagnostics only).
fn crash_info_files(dir: &std::path::Path) -> String {
    fn walk(dir: &std::path::Path, out: &mut Vec<String>) {
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in read.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.file_name().is_some_and(|n| n == "crash_info.bgsfile") {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                out.push(text.replace('\n', " | "));
            }
        }
    }
    let mut found = Vec::new();
    walk(dir, &mut found);
    if found.is_empty() {
        "<none>".into()
    } else {
        found.join(" ;; ")
    }
}

/// Every file under `dir` with its size and modification time (epoch ms), and the
/// panic snapshot's text if there is one (diagnostics only: says what the dying
/// child left for recovery to find, and how old each file was).
fn evidence_listing(dir: &std::path::Path) -> String {
    fn walk(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<String>) {
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in read.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            let meta = entry.metadata().ok();
            let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let mtime = meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis().to_string())
                .unwrap_or_else(|| "?".into());
            if path.file_name().is_some_and(|n| n == "panic_info.bgsfile") {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                let head: String = text.chars().take(160).collect();
                out.push(format!("{rel} ({len} bytes, mtime {mtime}): {head}"));
            } else {
                out.push(format!("{rel} ({len} bytes, mtime {mtime})"));
            }
        }
    }
    let mut found = Vec::new();
    walk(dir, dir, &mut found);
    found.join("\n      ")
}

/// Set the modification time of the file or directory at `path`; whether it was set.
fn set_mtime(path: &std::path::Path, modified: std::time::SystemTime) -> bool {
    let mut options = std::fs::File::options();
    options.write(true);
    // A directory can be opened for this on Windows only with backup semantics.
    #[cfg(windows)]
    if path.is_dir() {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0200_0000); // FILE_FLAG_BACKUP_SEMANTICS
    }
    #[cfg(unix)]
    if path.is_dir() {
        options.write(false).read(true);
    }
    options
        .open(path)
        .and_then(|f| f.set_modified(modified))
        .is_ok()
}

/// Copy `from` to `to`, keeping modification times of files and directories
/// (recovery judges liveness and the age of a panic by them). Returns how many
/// entries could not be copied or could not have their time set. Diagnostics only.
fn copy_tree(from: &std::path::Path, to: &std::path::Path) -> usize {
    let mut failed = usize::from(std::fs::create_dir_all(to).is_err());
    match std::fs::read_dir(from) {
        Ok(rd) => {
            for e in rd {
                let Ok(e) = e else {
                    failed += 1;
                    continue;
                };
                let p = e.path();
                let t = to.join(e.file_name());
                if p.is_dir() {
                    failed += copy_tree(&p, &t);
                } else if std::fs::copy(&p, &t).is_ok() {
                    match e.metadata().and_then(|m| m.modified()) {
                        Ok(modified) if set_mtime(&t, modified) => {}
                        _ => failed += 1,
                    }
                } else {
                    failed += 1;
                }
            }
        }
        Err(_) => failed += 1,
    }
    // After the contents: copying into a directory moves its time.
    match std::fs::metadata(from).and_then(|m| m.modified()) {
        Ok(modified) if set_mtime(to, modified) => {}
        _ => failed += 1,
    }
    failed
}

fn run_case(case: &Case) -> Result<(), String> {
    let mut tl = Timeline::new();
    let dir = std::env::temp_dir().join(format!(
        "bugsee-crash-e2e-{}-{}",
        case.kind,
        bugsee::core::util::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let result = (|| {
        // --- die for real, in a child process ------------------------------
        tl.mark("child spawned");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .env(KIND_ENV, case.kind)
            .env(DIR_ENV, &dir)
            .output()
            .map_err(|e| format!("spawn: {e}"))?;
        tl.mark(format!("child exited, status {:?}", output.status));
        if output.status.success() {
            return Err(format!(
                "child should have died; stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }

        // What the dying child left on disk, kept for the failure message:
        // recovery consumes it, and "no frames" alone does not say whether the
        // handler never ran, ran without unwinding, or was killed mid-write.
        let left_behind = format!(
            "{}\n    files the child left:\n      {}",
            crash_info_files(&dir),
            evidence_listing(&dir)
        );

        // The panic's evidence is on disk the moment the child dies, whatever
        // recovery later makes of it.
        if let Some(text) = snapshot_text(case.expect) {
            match snapshot_reason(&dir) {
                Some(reason) if reason.contains(text) => {}
                other => {
                    return Err(format!(
                        "the panic snapshot does not name {text:?}: {other:?}\n    files the child left:\n      {}",
                        evidence_listing(&dir)
                    ))
                }
            }
        }

        // What recovery decides about the session as the child left it. (The
        // preview itself takes time between the child's exit and the relaunch.)
        tl.mark("recovery preview begins");
        tl.mark(format!(
            "recovery, run on a copy of what the child left: {}",
            // Diagnostics should not end the run.
            std::panic::catch_unwind(|| recovery_preview(&dir))
                .unwrap_or_else(|_| "the preview itself panicked".into())
        ));

        // --- relaunch: exactly one usable report ---------------------------
        let mut bundles = relaunch_and_collect(&dir, &mut tl, true);
        let delivered = bundles.len();
        // A worker-thread panic is also reported inline as a handled error, and
        // the crash-time flush (#13) now lets that report survive the abort. It
        // is a separate, non-fatal issue; the crash is the unhandled one.
        // The nested panic the guard caught is a handled error of its own; the
        // abort is the unhandled one.
        if case.kind == "aborting_panic_thread"
            || case.kind == "nested_guard_then_abort"
            || case.kind == "guard_in_guard_then_abort"
            || case.kind == "plain_catch_then_guard_then_abort"
        {
            bundles.retain(|b| crash_json_from(b)["handled"] != true);
        }
        if bundles.len() != 1 {
            return Err(format!(
                "expected exactly one report, got {} ({delivered} delivered before any \
                 handled ones were set aside) (child stderr: {})\n    crash_info.bgsfile \
                 left by the child: {left_behind}\n    left behind by the relaunch:\n      {}",
                bundles.len(),
                String::from_utf8_lossy(&output.stderr),
                evidence_listing(&dir)
            ));
        }
        let crash = crash_json_from(&bundles[0]);
        check(case.expect, &crash).map_err(|e| {
            format!(
                "{e}\n    crash_info.bgsfile left by the child: {left_behind}\n    child status: {:?}, stderr: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )
        })?;

        // Common to every report, however the process died.
        if crash["source_sdk"] != "rust" {
            return Err(format!("report is not self-describing: {crash}"));
        }
        if !crash["signatures"]
            .as_array()
            .is_some_and(|s| !s.is_empty())
        {
            return Err("no client signature: a crash loop could not be suppressed".into());
        }

        // --- and it is reported ONCE, not on every launch ------------------
        let again = relaunch_and_collect(&dir, &mut tl, false);
        if !again.is_empty() {
            return Err(format!(
                "the crash was reported again on the next launch ({} bundles)",
                again.len()
            ));
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(dir.with_extension("preview"));
    result.map_err(|e| format!("{e}\n    timeline:\n      {}", tl.notes.join("\n      ")))
}

fn main() {
    if let Ok(kind) = std::env::var(KIND_ENV) {
        let dir = std::env::var(DIR_ENV).expect("data dir");
        run_child(&kind, &dir);
    }

    // `cargo test` passes libtest flags (`--nocapture`, a name filter); this
    // binary has no harness, so treat a positional argument as a substring filter.
    let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let mut failed = Vec::new();
    for case in cases() {
        if filter.as_deref().is_some_and(|f| !case.kind.contains(f)) {
            continue;
        }
        match run_case(&case) {
            Ok(()) => println!("test crash_e2e::{} ... ok", case.kind),
            Err(e) => {
                println!("test crash_e2e::{} ... FAILED\n    {e}", case.kind);
                failed.push(case.kind);
            }
        }
    }
    if !failed.is_empty() {
        println!("\ncrash e2e failures: {failed:?}");
        std::process::exit(1);
    }
}
