//
//  release_health.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Issue #12 end to end: how a session ended, recorded locally and settled
//! exactly once, across real process deaths.
//!
//! A child process launches the SDK with release health on and ends in the
//! requested way; the parent inspects what is on disk, relaunches (which
//! recovers the dead session) and relaunches again (which must not count it a
//! second time).
//!
//! `harness = false`, like the crash matrix: the child dies from the real main
//! thread (an uncaught panic must unwind out of `main`; a panic on any other
//! thread is by definition an error, not a crash).

#![cfg(all(feature = "native", any(unix, windows)))]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::health::{SessionRecord, SessionStatus};
use bugsee::core::layout::GenerationId;
use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions};

const KIND_ENV: &str = "BUGSEE_HEALTH_E2E_KIND";
const DIR_ENV: &str = "BUGSEE_HEALTH_E2E_DIR";

#[derive(Debug)]
struct Boom;
impl std::fmt::Display for Boom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("boom")
    }
}
impl std::error::Error for Boom {}

fn launch(dir: &str, health: bool) -> bugsee::LaunchGuard {
    launch_with(dir, health, |o| o)
}

fn launch_with(
    dir: &str,
    health: bool,
    tweak: impl FnOnce(LaunchOptions) -> LaunchOptions,
) -> bugsee::LaunchGuard {
    Bugsee::launch_with(tweak(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .app_version("4.5.6")
            .app_build("789")
            .release_health(health)
            .with_transport(Arc::new(MockTransport::default())),
    ))
    .expect("launch")
}

// ---------------------------------------------------------------------------
// The child.
// ---------------------------------------------------------------------------

#[inline(never)]
fn fault_null() {
    // SAFETY: deliberately faulting.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) }
}

fn run_child(kind: &str, dir: &str) -> ! {
    // A parent that ignores SIGTERM (a supervisor, `trap "" TERM`) would be inherited
    // and make the hook stand down: start from the default action.
    #[cfg(unix)]
    if kind.starts_with("sigterm") {
        // SAFETY: restoring the default disposition before any thread exists.
        unsafe { libc::signal(libc::SIGTERM, libc::SIG_DFL) };
    }
    let guard = launch_with(dir, kind != "health_off", |o| {
        if kind == "exit_with_flush" {
            return o.flush_at_exit(Duration::from_secs(2));
        }
        o
    });
    #[cfg(unix)]
    if kind == "sigterm_with_flush" {
        Bugsee::install_termination_flush(Duration::from_secs(2)).expect("install");
    }
    std::thread::sleep(Duration::from_millis(300));
    match kind {
        "clean" | "health_off" => {}
        "errored" => {
            Bugsee::capture_error(&Boom);
            Bugsee::capture_error(&Boom);
        }
        // The process survives a panic on another thread: an error, not a crash.
        "thread_panic" => {
            let _ = std::thread::Builder::new()
                .name("worker".into())
                .spawn(|| panic!("worker-thread-panic"))
                .unwrap()
                .join();
            std::thread::sleep(Duration::from_millis(300));
        }
        // The panic's snapshot must not outlive it: the process is then killed,
        // which is an abnormal exit, not the panic's crash. The pause lets the
        // worker persist the error count before the kill.
        "thread_panic_then_exit" => {
            let _ = std::thread::Builder::new()
                .name("worker".into())
                .spawn(|| panic!("worker-thread-panic"))
                .unwrap()
                .join();
            // The app carries on past the panic's tail: an event well after it is
            // the evidence the session survived (the worker's own telemetry
            // sample is not).
            std::thread::sleep(Duration::from_millis(6200));
            Bugsee::event("after-the-panic");
            // Bounded; the result also reflects the upload drain, so it is not
            // asserted. What matters is that the event is on disk before the kill.
            Bugsee::flush(Duration::from_secs(10));
            std::process::exit(3);
        }
        "segv" => fault_null(),
        "unwinding_panic" => {
            let _keep = &guard;
            panic!("health-e2e-deliberate-panic");
        }
        // A destructor that takes longer than the app-capture tail of the panic
        // snapshot runs before the guard drops, with the app still capturing
        // (the event below lands past the tail), so only the unwinding mark the
        // recorder leaves settles this as the panic's crash.
        "slow_unwinding_panic" => {
            struct SlowDrop;
            impl Drop for SlowDrop {
                fn drop(&mut self) {
                    std::thread::sleep(Duration::from_millis(5500));
                    Bugsee::event("during-the-unwind");
                    Bugsee::flush(Duration::from_secs(10));
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            let _keep = &guard;
            let _slow = SlowDrop;
            panic!("health-e2e-slow-panic");
        }
        "exit_without_shutdown" => std::process::exit(3),
        // A deliberate exit that runs the SDK's exit hook ends the session
        // cleanly (DESIGN section 10, release health limits).
        "exit_with_flush" => {
            let _keep = &guard;
            std::process::exit(0);
        }
        // SIGTERM with and without the opt-in termination hook: the hook
        // finishes the session as a clean stop, then the signal still ends the
        // process; without it the session reads abnormal.
        #[cfg(unix)]
        "sigterm_with_flush" | "sigterm_unhooked" => {
            let _keep = &guard;
            // SAFETY: signalling ourselves.
            unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
            std::thread::sleep(Duration::from_secs(30));
            std::process::exit(9); // the signal should have ended us
        }
        other => panic!("unknown kind {other}"),
    }
    drop(guard);
    std::process::exit(0);
}

// ---------------------------------------------------------------------------
// The parent.
// ---------------------------------------------------------------------------

struct Case {
    kind: &'static str,
    /// Whether the child is expected to die rather than exit 0.
    dies: bool,
    status: SessionStatus,
    min_errors: u64,
}

/// The panic cases need the panic observer, so they run only with the `panic` feature.
fn cases() -> Vec<Case> {
    vec![
        Case {
            kind: "clean",
            dies: false,
            status: SessionStatus::Ok,
            min_errors: 0,
        },
        Case {
            kind: "errored",
            dies: false,
            status: SessionStatus::Errored,
            min_errors: 2,
        },
        #[cfg(feature = "panic")]
        Case {
            kind: "thread_panic",
            dies: false,
            status: SessionStatus::Errored,
            min_errors: 1,
        },
        #[cfg(feature = "panic")]
        Case {
            kind: "thread_panic_then_exit",
            dies: true,
            status: SessionStatus::Abnormal,
            min_errors: 1,
        },
        Case {
            kind: "segv",
            dies: true,
            status: SessionStatus::Crashed,
            min_errors: 0,
        },
        #[cfg(feature = "panic")]
        Case {
            kind: "unwinding_panic",
            dies: true,
            status: SessionStatus::Crashed,
            min_errors: 0,
        },
        #[cfg(feature = "panic")]
        Case {
            kind: "slow_unwinding_panic",
            dies: true,
            status: SessionStatus::Crashed,
            min_errors: 0,
        },
        Case {
            kind: "exit_without_shutdown",
            dies: true,
            status: SessionStatus::Abnormal,
            min_errors: 0,
        },
        Case {
            kind: "exit_with_flush",
            dies: false,
            status: SessionStatus::Ok,
            min_errors: 0,
        },
        #[cfg(unix)]
        Case {
            kind: "sigterm_with_flush",
            dies: true,
            status: SessionStatus::Ok,
            min_errors: 0,
        },
        #[cfg(unix)]
        Case {
            kind: "sigterm_unhooked",
            dies: true,
            status: SessionStatus::Abnormal,
            min_errors: 0,
        },
    ]
}

/// Relaunch over `dir` (recovering whatever died), and return every finished
/// session, then stop cleanly.
fn relaunch(dir: &Path) -> Vec<SessionRecord> {
    let guard = launch(dir.to_str().unwrap(), true);
    std::thread::sleep(Duration::from_millis(300));
    Bugsee::flush(Duration::from_secs(10));
    let all = Bugsee::__finished_sessions();
    drop(guard);
    all
}

/// The id of the only generation under `dir`: the child's, before any relaunch.
fn only_generation(dir: &Path) -> Result<GenerationId, String> {
    let ids: Vec<GenerationId> = std::fs::read_dir(bugsee::core::layout::generations_dir(dir))
        .map_err(|e| format!("no generations: {e}"))?
        .flatten()
        .filter_map(|e| GenerationId::parse(&e.file_name().to_string_lossy()))
        .collect();
    match ids.as_slice() {
        [one] => Ok(*one),
        other => Err(format!("want exactly one generation, got {other:?}")),
    }
}

fn spawn_child(kind: &str, dir: &Path) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().unwrap())
        .env(KIND_ENV, kind)
        .env(DIR_ENV, dir)
        .output()
        .expect("spawn child")
}

fn run_case(case: &Case) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-health-e2e-{}-{}",
        case.kind,
        bugsee::core::util::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let result = (|| {
        let out = spawn_child(case.kind, &dir);
        if out.status.success() == case.dies {
            return Err(format!(
                "child exit {:?} (wanted dies={}); stderr={}",
                out.status,
                case.dies,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        // The signal, not the fallback exit, must be what ended the child.
        #[cfg(unix)]
        if case.kind.starts_with("sigterm") {
            use std::os::unix::process::ExitStatusExt;
            if out.status.signal() != Some(libc::SIGTERM) {
                return Err(format!("child not ended by SIGTERM: {:?}", out.status));
            }
        }
        // Whatever happened, the child was the one generation on disk.
        let child = only_generation(&dir)?;
        let first = relaunch(&dir);
        let mine: Vec<_> = first.iter().filter(|r| r.generation == child).collect();
        if mine.len() != 1 {
            return Err(format!("want one record for the child, got {first:?}"));
        }
        let r = mine[0];
        if r.status != case.status {
            return Err(format!(
                "status {:?}, want {:?}: {r:?}",
                r.status, case.status
            ));
        }
        if r.errors < case.min_errors {
            return Err(format!(
                "errors {}, want >= {}: {r:?}",
                r.errors, case.min_errors
            ));
        }
        if r.app_version.as_deref() != Some("4.5.6") || r.app_build.as_deref() != Some("789") {
            return Err(format!("release lost: {r:?}"));
        }
        if r.duration_ms.is_none() || r.ended_at.is_none() {
            return Err(format!("no end or duration: {r:?}"));
        }

        // A later launch must not count the dead session again, nor change it.
        let second = relaunch(&dir);
        let again: Vec<_> = second.iter().filter(|x| x.generation == child).collect();
        if again.len() != 1 || *again[0] != *r {
            return Err(format!("session counted or changed twice: {second:?}"));
        }
        // The relaunches themselves ended cleanly.
        let others = second.iter().filter(|x| x.generation != child);
        for o in others {
            if o.status != SessionStatus::Ok {
                return Err(format!("a clean relaunch is not ok: {o:?}"));
            }
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// Off by default: a run without release health leaves no record, and a later
/// run that has it on does not invent one for it.
fn run_off() -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-health-e2e-off-{}",
        bugsee::core::util::random_hex(6)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let result = (|| {
        let out = spawn_child("health_off", &dir);
        if !out.status.success() {
            return Err(format!("child failed: {:?}", out.status));
        }
        if dir.join("health").exists() {
            return Err("release health off still wrote records".into());
        }
        let child = only_generation(&dir)?;
        let all = relaunch(&dir);
        if all.iter().any(|r| r.generation == child) {
            return Err(format!("a record appeared for the untracked run: {all:?}"));
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn main() {
    if let Ok(kind) = std::env::var(KIND_ENV) {
        let dir = std::env::var(DIR_ENV).expect("data dir");
        run_child(&kind, &dir);
    }
    let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let mut failed = Vec::new();
    let mut run = |name: &str, f: &dyn Fn() -> Result<(), String>| {
        if filter.as_deref().is_some_and(|x| !name.contains(x)) {
            return;
        }
        match f() {
            Ok(()) => println!("test release_health::{name} ... ok"),
            Err(e) => {
                println!("test release_health::{name} ... FAILED\n    {e}");
                failed.push(name.to_string());
            }
        }
    };
    for case in cases() {
        run(case.kind, &|| run_case(&case));
    }
    run("off_by_default", &run_off);
    if !failed.is_empty() {
        println!("\nrelease health failures: {failed:?}");
        std::process::exit(1);
    }
}
