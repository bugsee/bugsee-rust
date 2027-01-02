//
//  crash_inflight.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Best-effort flush of in-flight events at crash time (issue #13).
//!
//! A producer only queues an entry; the capture worker appends it to disk a
//! little later. These tests die for real, in a child process, immediately after
//! emitting a burst of events, and read what the next launch recovers:
//!
//! * `burst_then_segv` — with a long flush budget (so the result does not depend
//!   on how fast this machine drains), every event emitted before the fault,
//!   including the ones still queued when it hit, is in the recovered report.
//!   Without the flush only a few dozen of the 1000 survive.
//! * `small_burst_real_budget` — the same under the real 50 ms budget, with a
//!   burst small enough to drain inside it. The budget is fixed, so before each
//!   attempt a separate calibration process times three drains of the same size
//!   beside plain work that hands the same events to a writer thread (so that
//!   load slows both alike). A drain over 40 ms that stays within a few times the
//!   plain work is a machine too slow for the budget (a loaded shared runner): the
//!   attempt is skipped and tried again, and the case is reported inconclusive
//!   only if every attempt finds the machine too slow. A drain far slower than the
//!   plain work is the SDK being slow, and the case goes on to run (calibration
//!   times `Bugsee::flush`, a little slower than the crash path's own flush, so it
//!   only decides whether the case may be skipped; the case itself is the check).
//! * `wedged_worker_then_segv` — the worker is stuck in a host callback, so the
//!   flush cannot succeed. The process must wait the (test-shortened) budget and
//!   no longer — proving the wait happens and is bounded; the 5 s watchdog must
//!   not be what ends it — and the crash is still reported, with the events that
//!   had already reached disk.
//! * `fault_on_the_worker` — the fault is on the capture worker itself (a host
//!   callback running there), with a burst still queued behind it. The worker
//!   cannot flush; the burst must still be in the recovered report.
//!
//! * `recorded_then_segv`, `recorded_behind_a_fault_on_the_worker` — the same
//!   as the first and the last for events recorded through the record queue.
//! * `recorded_behind_a_blocked_filter` — a host filter on the capture worker
//!   never returns when the crash comes; what was recorded after is reported.
//! * `fault_in_a_record` — the fault is inside a record call, while it copies:
//!   what was recorded before it is in the report.
//!
//! `harness = false` (see `Cargo.toml`): the child must fault from the real main
//! thread.

#![cfg(all(feature = "native", any(unix, windows)))]

use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bugsee::core::model::enums::{BreadcrumbLevel, LogSource};
use bugsee::core::{MockTransport, Record, RecordData, RecordOutcome};
use bugsee::{Bugsee, LaunchOptions, LogLevel};
use serde_json::{Map, Value};
use zip::ZipArchive;

const KIND_ENV: &str = "BUGSEE_INFLIGHT_KIND";
const DIR_ENV: &str = "BUGSEE_INFLIGHT_DIR";
/// Events in the burst. Sized so the producer (which only queues) finishes well
/// before the worker (which serializes and writes) has drained, yet the worker
/// can drain within the 50 ms handler budget.
const BURST: usize = 1000;
/// The burst for the real-budget case: drains inside 50 ms on a machine that is
/// not busy (see `SLOW_DRAIN` for one that is), yet is far more than the ~20-40
/// the no-flush baseline recovers.
const SMALL_BURST: usize = 250;
/// What a drain of [`SMALL_BURST`] events may take for the real-budget case to be a
/// fair test of the 50 ms handler budget: the budget is fixed, so a machine that
/// needs longer than this cannot meet it whatever the code does.
const SLOW_DRAIN: Duration = Duration::from_millis(40);
/// A drain more than this many times the plain work's time, in two rounds of
/// three, is the SDK being slow, not the machine. The plain work hands its events
/// to a writer thread as the SDK does, so load slows both alike: on a busy Windows
/// host the ratio of a round stayed between 0.5 and 2.5, while single rounds on an
/// idle Mac reached 6 and more when a busy moment hit only one of the two timings,
/// hence two rounds of three. A regression that slows the drain by less than this
/// factor, while a drain is over [`SLOW_DRAIN`], is read as the host (so is a
/// drain over [`SLOW_DRAIN`] beside plain work that itself takes more than
/// `SLOW_DRAIN / SDK_SLOWER_THAN_HOST`, 8 ms, which an unoptimised build on an
/// ordinary idle machine often does): the case is inconclusive after
/// [`REAL_BUDGET_ATTEMPTS`] such attempts, and says so. One round showing a slow
/// machine is enough to skip, two showing a slow SDK are needed to run.
const SDK_SLOWER_THAN_HOST: u32 = 5;
/// How many drains and reference runs the calibration child times.
const CALIBRATION_ROUNDS: usize = 3;
/// The verdicts of the calibration child.
const TOO_SLOW: &str = "TOO_SLOW";
const FAIR: &str = "FAIR";
/// How many times the real-budget case is tried on a machine that keeps being too slow.
const REAL_BUDGET_ATTEMPTS: usize = 8;
/// Budget used by the cases that prove the mechanism rather than the speed.
const LONG_BUDGET: Duration = Duration::from_secs(5);
/// Budget used by the wedged case: long enough to measure, short enough to run.
const WEDGE_BUDGET: Duration = Duration::from_millis(300);

/// Raised by the worker once it is inside `before_send`.
static WORKER_ENTERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Raised by the main thread once its burst is queued: the worker then faults.
static FAULT_NOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[inline(never)]
fn fault_null() {
    // SAFETY: deliberately faulting.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) }
}

/// [`SMALL_BURST`] events of the burst's shape, handed to a writer thread that
/// serialises each and writes it to a file, until the thread has drained: about
/// what the capture worker does, including the wake-ups between threads that a
/// busy machine delays, with none of the SDK's code in it. The timing covers the
/// thread start, the file creation and every hand-over, so it is not a drain
/// measured from the same instant: the SDK's drain is timed after its burst has
/// been queued, when its worker has often begun. The reference therefore reads a
/// little slower than the SDK, towards "slow machine" (a skip), by far less than
/// `SDK_SLOWER_THAN_HOST`. Returns how long it took.
fn reference_work(round: usize) -> Duration {
    let pad = "x".repeat(400);
    let path = std::env::temp_dir().join(format!(
        "bugsee-inflight-reference-{}-{round}.tmp",
        std::process::id()
    ));
    let started = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel::<(usize, String)>();
    let writer = {
        let path = path.clone();
        std::thread::spawn(move || {
            let mut file = std::fs::File::create(&path).expect("reference file");
            for (i, pad) in rx {
                let mut params = Map::new();
                params.insert("pad".into(), Value::String(pad));
                params.insert("name".into(), Value::String(format!("reference-{i}")));
                let mut line = serde_json::to_vec(&Value::Object(params)).expect("serialise");
                line.push(b'\n');
                file.write_all(&line).expect("write");
            }
        })
    };
    for i in 0..SMALL_BURST {
        tx.send((i, pad.clone())).expect("send");
    }
    drop(tx);
    writer.join().expect("writer");
    let took = started.elapsed();
    let _ = std::fs::remove_file(&path);
    took
}

fn emit_burst(prefix: &str, count: usize) {
    let pad = "x".repeat(400);
    for i in 0..count {
        let mut params = Map::new();
        params.insert("pad".into(), Value::String(pad.clone()));
        Bugsee::event_with(format!("{prefix}-{i}"), params);
    }
}

/// Keep Windows Error Reporting out of the child's death.
///
/// The crash hooks hand the fault on to the default action, which on Windows is
/// WER. On a slow host it takes the process over for about 5 s (measured: the
/// handler is done in 0.3 s, the process is gone 5.2 s later), which is the OS
/// tearing the process down, not the handler. This test bounds the handler, so the
/// child asks for no WER report (`SEM_NOGPFAULTERRORBOX`); the handler is unaffected
/// by it, and the bound below stays tight enough to catch the 5 s watchdog. (So this
/// case does not cover the time an app with WER enabled takes to die.)
#[cfg(windows)]
fn suppress_wer() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetErrorMode(mode: u32) -> u32;
    }
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    // SAFETY: a plain Win32 call with no pointers.
    unsafe { SetErrorMode(SEM_NOGPFAULTERRORBOX) };
}

/// [`emit_burst`] through the record queue.
fn record_burst(prefix: &str, count: usize) {
    let pad = "x".repeat(400);
    let params = format!("{{\"pad\":\"{pad}\"}}");
    for i in 0..count {
        let name = format!("{prefix}-{i}");
        let outcome = Bugsee::record(&Record::now(RecordData::Event {
            name: name.as_bytes(),
            params: Some(params.as_bytes()),
        }));
        assert_eq!(outcome, RecordOutcome::Queued);
    }
}

fn run_child(kind: &str, dir: &str) -> ! {
    #[cfg(windows)]
    suppress_wer();
    let wedge = kind == "wedged_worker_then_segv";
    let fault_worker =
        kind == "fault_on_the_worker" || kind == "recorded_behind_a_fault_on_the_worker";
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .crash_signals(bugsee::CrashSignals::DEFAULT)
            .record_queue(true)
            // Runs on the capture worker for a record that asks for it.
            .before_breadcrumb(|_| {
                WORKER_ENTERED.store(true, std::sync::atomic::Ordering::SeqCst);
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            })
            // Runs on the capture worker: wedging it stands in for a worker blocked
            // on a dead disk or a host callback that never returns.
            .before_send(move |_| {
                if wedge {
                    loop {
                        std::thread::sleep(Duration::from_secs(60));
                    }
                }
                if fault_worker {
                    WORKER_ENTERED.store(true, std::sync::atomic::Ordering::SeqCst);
                    // Wait for the main thread to queue its burst behind us.
                    while !FAULT_NOW.load(std::sync::atomic::Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    fault_null();
                }
                #[allow(unreachable_code)]
                true
            })
            .with_transport(Arc::new(MockTransport::default())),
    )
    .expect("launch");
    std::thread::sleep(Duration::from_millis(300));

    match kind {
        "burst_then_segv" => {
            bugsee_native::set_inflight_flush_budget_for_test(LONG_BUDGET);
            emit_burst("burst", BURST);
        }
        "small_burst_real_budget" => emit_burst("small", SMALL_BURST),
        "recorded_then_segv" => {
            bugsee_native::set_inflight_flush_budget_for_test(LONG_BUDGET);
            record_burst("recorded", BURST);
        }
        "recorded_behind_a_blocked_filter" => {
            bugsee_native::set_inflight_flush_budget_for_test(LONG_BUDGET);
            let mut crumb = Record::now(RecordData::Breadcrumb {
                level: BreadcrumbLevel::Info,
                message: Some(b"blocks"),
                category: None,
                crumb_type: None,
                data: None,
            });
            crumb.filter = true;
            let _ = Bugsee::record(&crumb);
            while !WORKER_ENTERED.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            record_burst("recorded", SMALL_BURST);
        }
        "fault_in_a_record" => {
            bugsee_native::set_inflight_flush_budget_for_test(LONG_BUDGET);
            record_burst("recorded", SMALL_BURST);
            println!("FAULTING");
            let _ = std::io::stdout().flush();
            // The copy itself faults: a host handed over a bad pointer.
            // SAFETY: none; the process is meant to die reading it.
            let bad = unsafe { std::slice::from_raw_parts(16 as *const u8, 64) };
            let _ = Bugsee::record(&Record::now(RecordData::Log {
                level: LogLevel::Info,
                source: LogSource::Custom,
                tag: None,
                message: std::hint::black_box(bad),
            }));
            std::process::exit(0);
        }
        "drain_calibration" => {
            // Three rounds, each timing plain work that does not touch the SDK (the
            // same events serialised and written to a file) and then the SDK's own
            // drain of a burst this size, so the two see the same stretch of the
            // machine's load. A slow drain beside slow plain work is a slow
            // machine. A slow drain far beyond the plain work is the SDK being
            // slow, which the real-budget case exists to catch; one round alone does
            // not say that, as a busy moment can hit just one of the two timings.
            // (The drain timed here is `Bugsee::flush`, which includes the upload
            // side, so it reads a little slower than the crash path's own flush.)
            // The verdict is "too slow" if some round shows a slow machine and
            // fewer than two show a slow SDK.
            let (mut slow_machine, mut slow_sdk_rounds) = (false, 0);
            let mut report = String::new();
            for round in 0..CALIBRATION_ROUNDS {
                let reference = reference_work(round);
                emit_burst(&format!("calibration{round}"), SMALL_BURST);
                let started = Instant::now();
                Bugsee::flush(Duration::from_secs(10));
                let drain = started.elapsed();
                report.push_str(&format!(" {}/{}", drain.as_micros(), reference.as_micros()));
                if drain > SLOW_DRAIN {
                    if drain < reference * SDK_SLOWER_THAN_HOST {
                        slow_machine = true;
                    } else {
                        slow_sdk_rounds += 1;
                    }
                }
            }
            println!("DRAIN_US/REFERENCE_US{report}");
            println!(
                "{}",
                if slow_machine && slow_sdk_rounds < 2 {
                    TOO_SLOW
                } else {
                    FAIR
                }
            );
            let _ = std::io::stdout().flush();
            std::process::exit(0);
        }
        "wedged_worker_then_segv" => {
            // These reach disk before the worker is wedged...
            for i in 0..20 {
                Bugsee::event(format!("early-{i}"));
            }
            Bugsee::flush(Duration::from_secs(2));
            // ...then a report wedges it in `before_send`, and everything after
            // is stuck in the queue.
            Bugsee::capture_message(LogLevel::Error, "wedge the worker");
            std::thread::sleep(Duration::from_millis(300));
            bugsee_native::set_inflight_flush_budget_for_test(WEDGE_BUDGET);
            emit_burst("stuck", 100);
        }
        "fault_on_the_worker" | "recorded_behind_a_fault_on_the_worker" => {
            bugsee_native::set_inflight_flush_budget_for_test(LONG_BUDGET);
            // The worker takes this report, runs `before_send`, and faults there;
            // the burst queues up behind it.
            Bugsee::capture_message(LogLevel::Error, "fault the worker");
            while !WORKER_ENTERED.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            if kind == "fault_on_the_worker" {
                emit_burst("queued", SMALL_BURST);
            } else {
                record_burst("queued", SMALL_BURST);
            }
            println!("FAULTING");
            let _ = std::io::stdout().flush();
            FAULT_NOW.store(true, std::sync::atomic::Ordering::SeqCst);
            // The worker's fault ends the process.
            std::thread::sleep(Duration::from_secs(30));
            std::process::exit(0);
        }
        other => panic!("unknown kind {other}"),
    }
    println!("FAULTING");
    let _ = std::io::stdout().flush();
    fault_null();
    std::process::exit(0);
}

fn event_names(bundle: &[u8]) -> Vec<String> {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("bundle is a zip");
    let mut names = Vec::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).expect("zip entry");
        if !entry.name().unwrap().contains("events.user") {
            continue;
        }
        let mut raw = Vec::new();
        entry.read_to_end(&mut raw).expect("read events");
        let v: Value = serde_json::from_slice(&raw).expect("events parse");
        for e in v["events"].as_array().cloned().unwrap_or_default() {
            if let Some(n) = e["name"].as_str() {
                names.push(n.to_string());
            }
        }
    }
    names
}

fn crash_json(bundle: &[u8]) -> Value {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("bundle is a zip");
    let mut entry = zip.by_name("crash.json").expect("crash.json");
    let mut raw = Vec::new();
    entry.read_to_end(&mut raw).unwrap();
    serde_json::from_slice(&raw).unwrap()
}

fn recover(dir: &std::path::Path) -> Vec<Vec<u8>> {
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .crash_signals(bugsee::CrashSignals::NONE)
            .with_transport(mock.clone()),
    )
    .expect("relaunch");
    std::thread::sleep(Duration::from_millis(1500));
    Bugsee::flush(Duration::from_secs(10));
    let bundles = mock.uploaded_bundles.lock().unwrap().clone();
    drop(guard);
    bundles
}

/// Run the child to its death; returns the time from its "about to fault" line to
/// its exit.
fn crash_child(kind: &str, dir: &std::path::Path) -> Result<Duration, String> {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .env(KIND_ENV, kind)
        .env(DIR_ENV, dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn: {e}"))?;
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let faulted = Instant::now();
    if line.trim() != "FAULTING" {
        let _ = child.kill();
        return Err(format!("child never reached the fault: {line:?}"));
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let took = faulted.elapsed();
    if status.success() {
        return Err("child should have died".into());
    }
    #[cfg(windows)]
    if status.code() == Some(bugsee_native::WATCHDOG_EXIT_CODE as i32) {
        return Err("the watchdog ended the child: the handler overran its budget".into());
    }
    Ok(took)
}

fn with_dir<T>(
    kind: &str,
    f: impl FnOnce(&std::path::Path) -> Result<T, String>,
) -> Result<T, String> {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-inflight-{kind}-{}",
        bugsee::core::util::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let r = f(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    r
}

fn burst_then_segv() -> Result<(), String> {
    with_dir("burst", |dir| {
        crash_child("burst_then_segv", dir)?;
        let bundles = recover(dir);
        if bundles.len() != 1 {
            return Err(format!("expected one report, got {}", bundles.len()));
        }
        let crash = crash_json(&bundles[0]);
        if crash["signal"]["name"] != "SIGSEGV" {
            return Err(format!("not a SIGSEGV report: {crash}"));
        }
        let names = event_names(&bundles[0]);
        let last = format!("burst-{}", BURST - 1);
        let have = names.iter().filter(|n| n.starts_with("burst-")).count();
        if !names.contains(&last) {
            return Err(format!(
                "the last event before the crash was lost ({have}/{BURST} recovered)"
            ));
        }
        if have != BURST {
            return Err(format!("only {have}/{BURST} events recovered"));
        }
        Ok(())
    })
}

/// Run the calibration child: is this machine fast enough just now for the
/// real-budget case to say anything about the code? Done in a process of its own,
/// so that the calibration's own events stay out of the case's data directory and
/// the case's child starts as cold as it always did.
fn machine_is_too_slow() -> Result<bool, String> {
    with_dir("calibration", |dir| {
        let out = Command::new(std::env::current_exe().unwrap())
            .env(KIND_ENV, "drain_calibration")
            .env(DIR_ENV, dir)
            .output()
            .map_err(|e| format!("spawn: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        eprintln!("{}", text.lines().next().unwrap_or(""));
        if text.lines().any(|l| l == TOO_SLOW) {
            Ok(true)
        } else if text.lines().any(|l| l == FAIR) {
            Ok(false)
        } else {
            Err(format!(
                "the calibration child gave no verdict: {text:?} {}",
                String::from_utf8_lossy(&out.stderr)
            ))
        }
    })
}

fn small_burst_real_budget() -> Result<(), String> {
    for attempt in 1..=REAL_BUDGET_ATTEMPTS {
        if machine_is_too_slow()? {
            eprintln!("attempt {attempt}: this machine is too slow just now, trying again");
            continue;
        }
        return small_burst_attempt();
    }
    // Every attempt found the machine too slow, and the SDK no slower than plain
    // work: the case cannot say anything about the code here. Pass, but loudly.
    eprintln!(
        "small_burst_real_budget: inconclusive, {REAL_BUDGET_ATTEMPTS} attempts found this \
         machine too slow to drain {SMALL_BURST} events in {SLOW_DRAIN:?}"
    );
    Ok(())
}

fn small_burst_attempt() -> Result<(), String> {
    with_dir("small", |dir| {
        crash_child("small_burst_real_budget", dir)?;
        let bundles = recover(dir);
        if bundles.len() != 1 {
            return Err(format!("expected one report, got {}", bundles.len()));
        }
        let names = event_names(&bundles[0]);
        let have = names.iter().filter(|n| n.starts_with("small-")).count();
        let last = format!("small-{}", SMALL_BURST - 1);
        if !names.contains(&last) || have != SMALL_BURST {
            return Err(format!(
                "events lost under the real budget ({have}/{SMALL_BURST}, last present: {})",
                names.contains(&last)
            ));
        }
        Ok(())
    })
}

/// The child dies of `kind`; all `count` events it recorded through the queue
/// are in the recovered report.
fn recorded_events_survive(kind: &str, count: usize) -> Result<(), String> {
    with_dir(kind, |dir| {
        crash_child(kind, dir)?;
        let bundles = recover(dir);
        if bundles.len() != 1 {
            return Err(format!("expected one report, got {}", bundles.len()));
        }
        let crash = crash_json(&bundles[0]);
        if crash["signal"]["name"] != "SIGSEGV" {
            return Err(format!("not a SIGSEGV report: {crash}"));
        }
        let names = event_names(&bundles[0]);
        let have = names.iter().filter(|n| n.starts_with("recorded-")).count();
        if have != count {
            return Err(format!("only {have}/{count} recorded events recovered"));
        }
        Ok(())
    })
}

fn recorded_then_segv() -> Result<(), String> {
    recorded_events_survive("recorded_then_segv", BURST)
}

fn recorded_behind_a_blocked_filter() -> Result<(), String> {
    recorded_events_survive("recorded_behind_a_blocked_filter", SMALL_BURST)
}

fn fault_in_a_record() -> Result<(), String> {
    recorded_events_survive("fault_in_a_record", SMALL_BURST)
}

fn recorded_behind_a_fault_on_the_worker() -> Result<(), String> {
    queued_behind_a_fault("recorded_behind_a_fault_on_the_worker")
}

fn wedged_worker_then_segv() -> Result<(), String> {
    with_dir("wedged", |dir| {
        let took = crash_child("wedged_worker_then_segv", dir)?;
        // Waited the budget (without the feature the process dies at once) and no
        // longer (the 5 s watchdog must not be what ended it).
        if took < WEDGE_BUDGET - Duration::from_millis(50) {
            return Err(format!("died in {took:?}: the flush did not wait"));
        }
        if took > Duration::from_secs(1) {
            return Err(format!("the dying process hung for {took:?}"));
        }
        let bundles = recover(dir);
        if bundles.len() != 1 {
            return Err(format!("expected one report, got {}", bundles.len()));
        }
        let crash = crash_json(&bundles[0]);
        let has_frames = crash["frames"].as_array().is_some_and(|f| !f.is_empty());
        if crash["signal"]["name"] != "SIGSEGV" || !has_frames {
            return Err(format!("crash report incomplete: {crash}"));
        }
        let names = event_names(&bundles[0]);
        if !names.contains(&"early-19".to_string()) {
            return Err(format!("events already on disk were lost: {names:?}"));
        }
        Ok(())
    })
}

fn fault_on_the_worker() -> Result<(), String> {
    queued_behind_a_fault("fault_on_the_worker")
}

fn queued_behind_a_fault(kind: &str) -> Result<(), String> {
    with_dir(kind, |dir| {
        crash_child(kind, dir)?;
        let bundles = recover(dir);
        if bundles.len() != 1 {
            return Err(format!("expected one report, got {}", bundles.len()));
        }
        let crash = crash_json(&bundles[0]);
        if crash["signal"]["name"] != "SIGSEGV" {
            return Err(format!("not a SIGSEGV report: {crash}"));
        }
        let names = event_names(&bundles[0]);
        let have = names.iter().filter(|n| n.starts_with("queued-")).count();
        if have != SMALL_BURST {
            return Err(format!(
                "only {have}/{SMALL_BURST} events queued behind the faulting worker recovered"
            ));
        }
        Ok(())
    })
}

type Case = fn() -> Result<(), String>;

fn main() {
    if let Ok(kind) = std::env::var(KIND_ENV) {
        run_child(&kind, &std::env::var(DIR_ENV).expect("dir"));
    }
    let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let cases: [(&str, Case); 8] = [
        ("burst_then_segv", burst_then_segv),
        ("small_burst_real_budget", small_burst_real_budget),
        ("wedged_worker_then_segv", wedged_worker_then_segv),
        ("fault_on_the_worker", fault_on_the_worker),
        ("recorded_then_segv", recorded_then_segv),
        ("fault_in_a_record", fault_in_a_record),
        (
            "recorded_behind_a_blocked_filter",
            recorded_behind_a_blocked_filter,
        ),
        (
            "recorded_behind_a_fault_on_the_worker",
            recorded_behind_a_fault_on_the_worker,
        ),
    ];
    let mut failed = Vec::new();
    for (name, case) in cases {
        if filter.as_deref().is_some_and(|f| !name.contains(f)) {
            continue;
        }
        match case() {
            Ok(()) => println!("test crash_inflight::{name} ... ok"),
            Err(e) => {
                println!("test crash_inflight::{name} ... FAILED\n    {e}");
                failed.push(name);
            }
        }
    }
    if !failed.is_empty() {
        std::process::exit(1);
    }
}
