//
//  host.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The host's handle on a real monitor process: start, talk, kill, restart within
//! the budget, say goodbye.

#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bugsee_monitor::{LaunchModel, LinkOptions, MonitorHost, SpawnOptions, Tick};
use bugsee_native_api::{
    CrashEvent, EventKind, EvidenceSink, FrameDemand, Origin, Outcome, Ticket,
};

const MONITOR_BIN: &str = env!("CARGO_BIN_EXE_bugsee-monitor");

/// The longest a test waits for a monitor to start, to answer or to finish. A hang
/// guard, not an expectation: every wait returns as soon as its condition holds,
/// so the value costs nothing unless something is broken. It is long because the
/// Windows spawn creates the monitor below normal priority, and on a busy host it
/// can wait tens of seconds behind other processes: a slow machine, not a defect.
const PATIENT: Duration = Duration::from_secs(120);

/// How long the link waits for the monitor to greet: the most it accepts.
const GREET: Duration = bugsee_monitor::link::MAX_CONNECT_TIMEOUT;

static SERIAL: Mutex<()> = Mutex::new(());

/// Held for the whole of a test: they start real monitors, and on a busy machine
/// monitors started at the same time slow each other down, so the tests take turns.
fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn event(seq: u64) -> CrashEvent {
    CrashEvent {
        kind: EventKind::Signal,
        origin: Origin::Fault,
        may_recover: false,
        frames: FrameDemand::Full,
        signo: 11,
        code: 1,
        native_code: 0,
        address: 0,
        pc: 0,
        fp: 0,
        sp: 0,
        tid: 1,
        fault_seq: seq,
        time_ms: 0,
        saved: std::ptr::null(),
        ctx: std::ptr::null(),
    }
}

fn crash_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bgs-host-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn start(tag: &str) -> (MonitorHost, PathBuf) {
    start_with(tag, LinkOptions::default())
}

fn start_with(tag: &str, mut opts: LinkOptions) -> (MonitorHost, PathBuf) {
    // The monitor greets from a process that may be starved of the processor, so
    // no test here sets a shorter connect time of its own.
    opts.connect_timeout = GREET;
    let dir = crash_dir(tag);
    let mut spawn = SpawnOptions::new(
        &dir,
        LaunchModel::SeparateBinary {
            helper: Some(MONITOR_BIN.into()),
        },
    );
    spawn.handshake_deadline = PATIENT;
    let host = MonitorHost::start(spawn, opts).expect("start");
    (host, dir)
}

/// `tick` after a kill: the kill takes a moment to be seen, and a tick that finds
/// the monitor still up is simply early.
fn tick_after_kill(host: &MonitorHost) -> Tick {
    let end = Instant::now() + PATIENT;
    loop {
        let t = host.tick();
        if t != Tick::Healthy || Instant::now() > end {
            return t;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn sink_commit(host: &MonitorHost, seq: u64) -> Outcome {
    host.sink().commit(&event(seq), Ticket::NONE)
}

fn endpoint(host: &MonitorHost) -> PathBuf {
    host.endpoint().unwrap()
}

#[test]
fn a_started_monitor_takes_heartbeats_and_the_fatal_record() {
    let _serial = serial();
    let (host, dir) = start("basic");
    assert!(host.monitor_pid().is_some());
    assert_eq!(host.tick(), Tick::Healthy);
    assert!(host.heartbeat(1234, 8, 1));
    // The monitor acknowledges the record (it has no engine yet, so no dump).
    assert_eq!(sink_commit(&host, 1), Outcome::Done);
    let _ = std::fs::remove_dir_all(dir);
}

/// A fault that was survived (a handler that returned) used the link's one record;
/// the host replaces the monitor so the next real crash can be sent, but not while
/// the record may still be in flight or the host dying.
#[test]
fn a_link_whose_record_was_used_is_replaced_only_after_the_grace() {
    let _serial = serial();
    let (host, dir) = start_with(
        "used",
        LinkOptions {
            survived_grace: Duration::from_millis(3000),
            ..LinkOptions::default()
        },
    );
    assert_eq!(sink_commit(&host, 1), Outcome::Done);
    assert_eq!(sink_commit(&host, 2), Outcome::Failed);
    // Right after the claim the monitor is left alone.
    assert_eq!(host.tick(), Tick::Healthy);
    std::thread::sleep(Duration::from_millis(3300));
    assert_eq!(host.tick(), Tick::Restarted);
    assert_eq!(sink_commit(&host, 3), Outcome::Done);
    let _ = std::fs::remove_dir_all(dir);
}

/// An absurd or too short grace is clamped: it neither panics nor lets `tick` kill
/// the monitor while the record is in flight.
#[test]
fn an_absurd_survived_grace_is_clamped() {
    let _serial = serial();
    for g in [Duration::ZERO, Duration::MAX] {
        let (host, dir) = start_with(
            "grace",
            LinkOptions {
                survived_grace: g,
                ..LinkOptions::default()
            },
        );
        assert_eq!(sink_commit(&host, 1), Outcome::Done);
        assert_eq!(host.tick(), Tick::Healthy);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn goodbye_ends_the_monitor_and_removes_its_endpoint() {
    let _serial = serial();
    let (host, dir) = start("goodbye");
    let path = endpoint(&host);
    assert!(bugsee_monitor::testing::endpoint_present(&path));
    let started = Instant::now();
    // The monitor ends by itself, not by being killed when the grace runs out.
    assert!(host.shutdown(PATIENT));
    assert!(started.elapsed() < PATIENT - Duration::from_secs(1));
    assert!(
        !bugsee_monitor::testing::endpoint_present(&path),
        "endpoint left behind: {path:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_killed_monitor_is_restarted_once_immediately_then_within_the_budget() {
    let _serial = serial();
    let (host, dir) = start("respawn");
    let first = host.monitor_pid().unwrap();
    let old_path = endpoint(&host);
    host.kill_monitor();
    // The sender fails fast while there is no monitor (the in-process evidence
    // stands) and never hangs the crash path.
    let t = Instant::now();
    assert_ne!(sink_commit(&host, 1), Outcome::Done);
    assert!(t.elapsed() < Duration::from_secs(4));
    assert_eq!(tick_after_kill(&host), Tick::Restarted);
    assert_ne!(host.monitor_pid().unwrap(), first);
    assert_eq!(host.tick(), Tick::Healthy);
    assert!(host.heartbeat(1, 1, 0));
    // The new monitor takes the fatal record.
    assert_eq!(sink_commit(&host, 2), Outcome::Done);
    assert!(!bugsee_monitor::testing::endpoint_present(&old_path));

    // Three more within the window, then no more for the rest of the run.
    for _ in 0..3 {
        host.kill_monitor();
        assert_eq!(tick_after_kill(&host), Tick::Restarted);
    }
    host.kill_monitor();
    assert_eq!(tick_after_kill(&host), Tick::Down);
    assert_eq!(host.tick(), Tick::Down);
    assert!(host.monitor_pid().is_none());
    assert!(!host.heartbeat(1, 1, 0));
    let t = Instant::now();
    assert_ne!(sink_commit(&host, 3), Outcome::Done);
    assert!(t.elapsed() < Duration::from_secs(4));
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_stale_socket_of_a_killed_monitor_is_swept_by_the_next_bind() {
    let _serial = serial();
    let (host, dir) = start("sweep");
    let stale = endpoint(&host);
    host.kill_monitor();
    assert!(stale.exists(), "a killed monitor cannot clean up");
    // A socket younger than a couple of seconds is never swept (another monitor
    // may be between its bind and its listen).
    std::thread::sleep(Duration::from_millis(2500));
    // Another host's monitor starts, and its bind sweeps the refused socket.
    let (other, dir2) = start("sweep-other");
    assert!(
        !stale.exists(),
        "the next monitor sweeps the refused socket"
    );
    assert_eq!(sink_commit(&other, 1), Outcome::Done);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(dir2);
}

#[test]
fn a_restart_removes_the_endpoint_of_the_monitor_it_replaced() {
    let _serial = serial();
    let (host, dir) = start("cleanup");
    let old = endpoint(&host);
    host.kill_monitor();
    assert_eq!(tick_after_kill(&host), Tick::Restarted);
    assert!(
        !bugsee_monitor::testing::endpoint_present(&old),
        "the killed monitor's endpoint was left behind"
    );
    assert_ne!(endpoint(&host), old);
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_fork_child_cannot_drive_the_monitor() {
    let _serial = serial();
    let (host, dir) = start("fork");
    // SAFETY: the child only calls methods that do nothing in a child, then `_exit`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = host.tick() == Tick::NotOwner && !host.heartbeat(1, 1, 0);
        if !ok {
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(9) };
        }
        // The application reuses every descriptor number for its own files, and
        // then the host value is dropped: none of them may be closed.
        // SAFETY: `open`, `dup2`, `close`, `fstat` on descriptors of this child.
        let code = unsafe {
            let zero = libc::open(c"/dev/zero".as_ptr(), libc::O_RDONLY);
            for fd in 3..256 {
                if fd != zero {
                    libc::dup2(zero, fd);
                }
            }
            drop(host);
            let mut bad = 0;
            for fd in 3..256 {
                let mut st: libc::stat = std::mem::zeroed();
                if libc::fstat(fd, &mut st) != 0 {
                    bad = 10;
                }
            }
            bad
        };
        // SAFETY: ends the child at once.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: waits for the child just created.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "child exit {}",
        libc::WEXITSTATUS(status)
    );
    // The parent's monitor is untouched.
    assert_eq!(host.tick(), Tick::Healthy);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn two_hosts_in_one_process_get_separate_endpoints() {
    let _serial = serial();
    let (a, da) = start("two-a");
    let (b, db) = start("two-b");
    assert_ne!(endpoint(&a), endpoint(&b));
    assert_eq!(sink_commit(&a, 1), Outcome::Done);
    assert_eq!(sink_commit(&b, 1), Outcome::Done);
    let _ = std::fs::remove_dir_all(da);
    let _ = std::fs::remove_dir_all(db);
}
