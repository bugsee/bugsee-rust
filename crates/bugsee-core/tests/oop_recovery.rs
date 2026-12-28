//
//  oop_recovery.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The recovery side of the out-of-process handshake (OOP-1): a writer other than
//! the dead process may still be at work in a generation's `crash/` directory, and
//! recovery waits for it, bounds the wait, reads what it left through the overlay,
//! and releases (never deletes) a session a writer may still hold.
//!
//! No monitor exists yet: fixtures write the files a monitor would, through
//! `bugsee_evidence::store`, and a real child process (this test binary re-executed
//! in a role) holds the OS locks a live monitor would hold.

use std::io::{BufRead, BufReader, Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod common;

use bugsee_core::capture::record;
use bugsee_core::layout;
use bugsee_core::recovery::{self, BuildOptions, DiscardMode, DumpLevel, WriterState};
use bugsee_core::transport::{Transport, TransportError};
use bugsee_core::{MockTransport, Recorder, RecorderConfig};
use bugsee_evidence::bootclock::Stamp;
use bugsee_evidence::format;
use bugsee_evidence::parse::{ExitClass, ExitRecord, MonitorStart, StallRecord};
use bugsee_evidence::store::{self, ClaimResult, CrashInfo};
use serde_json::Value;
use zip::ZipArchive;

const ROLE: &str = "BUGSEE_OOP_ROLE";
const CRASH: &str = "BUGSEE_OOP_CRASH";
const CLAIM: &str = "BUGSEE_OOP_CLAIM";
const NO_MONITOR_LOCK: &str = "BUGSEE_OOP_NO_MONITOR_LOCK";

/// Child entry point: hold the locks a live monitor holds, until stdin closes. A
/// no-op in a normal test run.
#[test]
fn child_entry() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    assert_eq!(role, "holder");
    let crash = PathBuf::from(std::env::var(CRASH).unwrap());
    let _monitor = std::env::var(NO_MONITOR_LOCK).is_err().then(|| {
        bugsee_core::claim::try_claim(&crash.join(layout::MONITOR_LOCK_NAME))
            .expect("the monitor lock is free")
    });
    let _dump = match std::env::var(CLAIM) {
        Ok(name) => match store::claim_dump(&crash, &name).unwrap() {
            ClaimResult::Won(c) => Some(c),
            other => panic!("claim: {other:?}"),
        },
        Err(_) => None,
    };
    println!("READY");
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
}

struct Holder(Child);

impl Holder {
    /// Start a process holding `monitor.bgslock`, and `dump_claim.bgsmeta` as
    /// `claimant` if given. Returns once the locks are held.
    fn start(crash: &Path, claimant: Option<&str>) -> Holder {
        Self::start_with(crash, true, claimant)
    }

    /// Like [`Holder::start`], optionally without the monitor lock (a helper that
    /// holds only its claim).
    fn start_with(crash: &Path, monitor_lock: bool, claimant: Option<&str>) -> Holder {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
            .env(ROLE, "holder")
            .env(CRASH, crash)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(c) = claimant {
            cmd.env(CLAIM, c);
        }
        if !monitor_lock {
            cmd.env(NO_MONITOR_LOCK, "1");
        }
        let mut child = cmd.spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            assert!(
                lines.read_line(&mut line).unwrap() > 0,
                "child exited early"
            );
            if line.contains("READY") {
                break;
            }
        }
        // Keep the pipe's read end alive without reading further.
        std::mem::forget(lines);
        Holder(child)
    }

    /// End the holder: its locks go with the process.
    fn end(mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let p =
            std::env::temp_dir().join(format!("bugsee-oop-{}", bugsee_core::util::random_hex(8)));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A crashed generation `n` with a capture window and a marker naming a dead owner.
fn seed_crashed(data: &Path, n: u64) {
    let part = common::part_dir(data, n, 0);
    std::fs::create_dir_all(&part).unwrap();
    let mut bytes = Vec::new();
    record::frame(
        100,
        br#"{"timestamp":100,"level":1,"source":2,"message":"before the end"}"#,
        &mut bytes,
    );
    std::fs::write(part.join("log.bgsfile"), &bytes).unwrap();
    common::seed_marker(data, n, "0");
}

fn pending(data: &Path, n: u64) -> recovery::PendingSession {
    recovery::find_pending(data, None)
        .into_iter()
        .find(|p| p.generation == common::gen_id(n))
        .expect("the fixture session is pending")
}

fn wait_for(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    done()
}

fn launch(
    data: &Path,
    transport: &Arc<MockTransport>,
    f: impl FnOnce(&mut RecorderConfig),
) -> Recorder {
    let mut config = RecorderConfig::new(data, "T");
    f(&mut config);
    Recorder::launch(config, transport.clone()).unwrap()
}

fn uploads(t: &MockTransport) -> usize {
    t.uploaded_bundles.lock().unwrap().len()
}

fn crash_json(bundle: &[u8]) -> Value {
    let mut zip = ZipArchive::new(Cursor::new(bundle.to_vec())).unwrap();
    let mut bytes = Vec::new();
    zip.by_name("crash.json")
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn bundle_types(bundle: &[u8]) -> Vec<String> {
    let mut zip = ZipArchive::new(Cursor::new(bundle.to_vec())).unwrap();
    let mut bytes = Vec::new();
    zip.by_name("manifest.json")
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    let man: Value = serde_json::from_slice(&bytes).unwrap();
    man["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["type"].as_str().unwrap().to_string())
        .collect()
}

/// Make the stall observation of the reader's own clock look `ago_ms` old.
fn age_observation(crash: &Path, ago_ms: u64) {
    let mut then = Stamp::now();
    // A clock that has not run `ago_ms` yet (a fresh boot) cannot express the age:
    // the observation is then as old as the clock allows, and the callers below
    // read the time on the same clock.
    then.ms = then.ms.saturating_sub(ago_ms);
    store::write_stall(
        crash,
        &StallRecord {
            first: then.clone(),
            progress: None,
            changed: then,
        },
    )
    .unwrap();
}

fn attempts_file(data: &Path, n: u64) -> PathBuf {
    common::crash_dir(data, n).join(layout::RECOVER_ATTEMPTS_NAME)
}

// ---------------------------------------------------------------------------

#[test]
fn a_young_reservation_defers_recovery_and_the_sweep_then_it_lapses() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    store::write_monitor_start(&crash).unwrap();
    let reserved = Instant::now();

    // The monitor may be about to take its lock: the session is not delivered,
    // and nothing is deleted.
    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |_| {});
    std::thread::sleep(Duration::from_millis(1200));
    let (age, delivered) = (reserved.elapsed(), uploads(&transport));
    // Only meaningful while the 3 s reservation is still young (a slow `launch`
    // on a loaded runner can outlast it).
    if age < Duration::from_millis(2500) {
        assert_eq!(delivered, 0, "a starting monitor is waited for");
        assert!(common::marker(&dir.0, 1).exists());
        assert!(
            !attempts_file(&dir.0, 1).exists(),
            "a deferral is not an attempt"
        );
        assert!(common::gen_dir(&dir.0, 1).exists());
    }

    // After the 3 s grace the reservation lapses: the monitor is not coming.
    assert!(
        wait_for(Duration::from_secs(15), || uploads(&transport) == 1),
        "the worker re-scans and delivers once the reservation is old"
    );
    drop(recorder);
    assert!(
        !common::gen_dir(&dir.0, 1).exists(),
        "no writer: deleted as before"
    );
}

#[test]
fn the_orphan_sweep_skips_a_young_reservation_and_cleans_an_old_one() {
    let dir = TempDir::new();
    // A generation with no marker: already recovered or cleanly ended.
    common::seed_marker(&dir.0, 1, "0");
    std::fs::remove_file(common::marker(&dir.0, 1)).unwrap();
    let crash = common::crash_dir(&dir.0, 1);
    store::write_monitor_start(&crash).unwrap();
    let reserved = Instant::now();
    common::age_generation(&dir.0, 1);
    recovery::gc_orphans(&dir.0, None);
    // Only meaningful while the 3 s reservation is young (a stalled runner can
    // outlast it).
    if reserved.elapsed() < Duration::from_millis(2000) {
        assert!(
            common::gen_dir(&dir.0, 1).exists(),
            "a young reservation is skipped"
        );
    }

    // The same reservation, long ago.
    let mut old = Stamp::now();
    old.ms = old.ms.saturating_sub(60_000);
    store::write_monitor_start_record(
        &crash,
        &MonitorStart {
            stamp: old,
            wall_ms: 0,
        },
    )
    .unwrap();
    common::age_generation(&dir.0, 1);
    recovery::gc_orphans(&dir.0, None);
    assert!(
        !common::gen_dir(&dir.0, 1).exists(),
        "an old one is treated as free"
    );
}

#[test]
fn a_held_monitor_lock_is_waited_for_and_the_session_delivered_once_it_ends() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start(&crash, None);

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |_| {});
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(uploads(&transport), 0, "a live monitor is waited for");
    assert!(common::marker(&dir.0, 1).exists());
    assert!(!attempts_file(&dir.0, 1).exists());
    assert_eq!(
        recovery::writer_state(&pending(&dir.0, 1)),
        WriterState::Active
    );
    // The first sighting is on disk, so the caps hold across processes.
    assert!(crash
        .join(layout::recover_stall_name(Stamp::now().kind.as_str()))
        .is_file());

    holder.end();
    assert!(wait_for(Duration::from_secs(15), || uploads(&transport) == 1));
    drop(recorder);
    // A writer was seen: the session is released, and the sweep takes the directory.
    assert!(!common::marker(&dir.0, 1).exists());
    assert!(wait_for(Duration::from_secs(10), || {
        common::age_generation(&dir.0, 1);
        recovery::gc_orphans(&dir.0, None);
        !common::gen_dir(&dir.0, 1).exists()
    }));
}

#[test]
fn a_writer_a_cap_gave_up_on_is_released_never_deleted() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    // A monitor that holds its lock, writes nothing, and was first seen long ago.
    let holder = Holder::start(&crash, None);
    age_observation(&crash, 31_000);
    store::write_crash_info(
        &crash,
        &CrashInfo {
            signo: 11,
            pc: 0x1000,
            ..Default::default()
        },
    )
    .unwrap();

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |_| {});
    assert!(wait_for(Duration::from_secs(10), || uploads(&transport) == 1));
    // Reported from the header evidence on disk.
    let report = crash_json(&transport.uploaded_bundles.lock().unwrap()[0]);
    assert_eq!(report["ndkCrash"], true);
    // Released: the marker and bookkeeping are gone so it is not delivered twice,
    // but the evidence directory stays under the live lock.
    assert!(!common::marker(&dir.0, 1).exists());
    assert!(!attempts_file(&dir.0, 1).exists());
    assert!(
        crash.join(layout::CRASH_INFO_NAME).exists(),
        "evidence kept"
    );
    assert!(crash
        .join(layout::recover_stall_name(Stamp::now().kind.as_str()))
        .exists());
    // The sweep leaves it alone while the lock is held.
    common::age_generation(&dir.0, 1);
    recovery::gc_orphans(&dir.0, None);
    assert!(common::gen_dir(&dir.0, 1).exists());
    // A later launch does not deliver it again.
    drop(recorder);
    let again = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &again, |_| {});
    assert!(recorder.flush(Duration::from_secs(5)));
    assert_eq!(uploads(&again), 0);
    drop(recorder);
    // Once the writer is gone the sweep collects the directory.
    holder.end();
    assert!(wait_for(Duration::from_secs(10), || {
        common::age_generation(&dir.0, 1);
        recovery::gc_orphans(&dir.0, None);
        !common::gen_dir(&dir.0, 1).exists()
    }));
}

#[test]
fn a_report_dropped_by_before_send_still_releases_under_a_stalled_writer() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start(&crash, None);
    age_observation(&crash, 31_000);

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |c| {
        c.before_send = Some(Box::new(|_| false));
    });
    assert!(wait_for(Duration::from_secs(10), || !common::marker(
        &dir.0, 1
    )
    .exists()));
    assert!(recorder.flush(Duration::from_secs(5)));
    assert_eq!(uploads(&transport), 0);
    assert!(
        common::gen_dir(&dir.0, 1).exists(),
        "release keeps the directory"
    );
    drop(recorder);
    holder.end();
}

#[test]
fn the_attempts_cap_releases_instead_of_deleting_under_a_live_writer() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start(&crash, None);
    age_observation(&crash, 31_000);
    std::fs::write(attempts_file(&dir.0, 1), "3").unwrap();

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |_| {});
    assert!(wait_for(Duration::from_secs(10), || !common::marker(
        &dir.0, 1
    )
    .exists()));
    assert!(recorder.flush(Duration::from_secs(5)));
    assert_eq!(uploads(&transport), 0, "a poison pill is abandoned");
    assert!(
        common::gen_dir(&dir.0, 1).exists(),
        "but a live writer keeps its evidence"
    );
    drop(recorder);
    holder.end();
}

#[test]
fn a_monitor_that_holds_both_locks_is_given_up_after_ten_quiet_seconds() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start(&crash, Some("monitor"));
    let p = pending(&dir.0, 1);
    // Read before the first observation, so the offsets below are never short.
    let now = Stamp::now();
    let at = |ms: u64| Stamp {
        ms: now.ms + ms,
        ..now.clone()
    };
    assert_eq!(recovery::writer_state_at(&p, &at(0)), WriterState::Active);
    // The claimant is read from past the locked byte while the lock is held.
    assert_eq!(
        recovery::writer_state_at(&p, &at(9_000)),
        WriterState::Active
    );
    assert_eq!(
        recovery::writer_state_at(&p, &at(10_500)),
        WriterState::Stalled
    );
    // Progress restarts the interval.
    store::write_monitor_progress(&crash, 1).unwrap();
    assert_eq!(
        recovery::writer_state_at(&p, &at(11_000)),
        WriterState::Active
    );
    holder.end();
    // A dead process's lock is released by the OS, on Windows not always at once.
    assert!(wait_for(Duration::from_secs(10), || {
        recovery::writer_state_at(&p, &at(11_100)) == WriterState::Gone
    }));
}

#[test]
fn a_helpers_claim_has_only_the_ceiling() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    // A helper holds the dump claim and nothing else: no monitor lock, and no
    // progress counter to watch.
    let holder = Holder::start_with(&crash, false, Some("wer"));
    let p = pending(&dir.0, 1);
    let now = Stamp::now();
    let at = |ms: u64| Stamp {
        ms: now.ms + ms,
        ..now.clone()
    };
    assert_eq!(recovery::writer_state_at(&p, &at(0)), WriterState::Active);
    // Well past the monitor's 10 s no-progress rule, still waited for.
    assert_eq!(
        recovery::writer_state_at(&p, &at(29_000)),
        WriterState::Active
    );
    assert_eq!(
        recovery::writer_state_at(&p, &at(30_000)),
        WriterState::Stalled
    );
    holder.end();
    assert!(wait_for(Duration::from_secs(10), || {
        recovery::writer_state_at(&p, &at(30_100)) == WriterState::Gone
    }));
}

#[test]
fn a_long_lived_monitor_with_an_old_lock_file_and_no_stamp_yet_is_still_waited_for() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start(&crash, None);
    // The lock file was created hours ago; no observation has been recorded.
    common::set_mtime(
        &crash.join(layout::MONITOR_LOCK_NAME),
        Duration::from_secs(6 * 3600),
    );
    let stall = crash.join(layout::recover_stall_name(Stamp::now().kind.as_str()));
    assert!(!stall.exists());
    assert_eq!(
        recovery::writer_state(&pending(&dir.0, 1)),
        WriterState::Active
    );
    holder.end();
}

#[test]
fn the_sweep_skips_a_generation_a_helper_holds_the_claim_of() {
    let dir = TempDir::new();
    common::seed_marker(&dir.0, 1, "0");
    std::fs::remove_file(common::marker(&dir.0, 1)).unwrap();
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start_with(&crash, false, Some("wer"));
    common::age_generation(&dir.0, 1);
    recovery::gc_orphans(&dir.0, None);
    assert!(
        common::gen_dir(&dir.0, 1).exists(),
        "a held claim is never swept"
    );
    holder.end();
    assert!(
        wait_for(Duration::from_secs(10), || {
            common::age_generation(&dir.0, 1);
            recovery::gc_orphans(&dir.0, None);
            !common::gen_dir(&dir.0, 1).exists()
        }),
        "once the helper is gone it is"
    );
}

#[test]
fn an_exit_record_classifies_the_abnormal_exit_report() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    store::write_crash_exit(
        &crash,
        &ExitRecord {
            exit_code: Some(0xC000_0409),
            time: 7,
            ..Default::default()
        },
    )
    .unwrap();
    store::write_monitor_done(&crash).unwrap();

    let built = recovery::build_report(&pending(&dir.0, 1), 9);
    let crash_doc: Value = serde_json::from_slice(&built.crash_json).unwrap();
    assert_eq!(crash_doc["exception"]["name"], "AppExit");
    assert_eq!(crash_doc["exception"]["domain"], "AppExit::FastFail");
    let resolved = recovery::resolve(&pending(&dir.0, 1));
    let record = bugsee_evidence::parse::read_exit(resolved.exit.as_deref().unwrap()).unwrap();
    assert_eq!(
        record.class(),
        ExitClass::FastFail,
        "the classification is kept"
    );
    assert_eq!(record.exit_code, Some(0xC000_0409));
    // The status rides as an UNSIGNED number, and there is no signal on Windows.
    assert_eq!(built.meta.attrs["bugsee.exit.code"], 3_221_226_505_u64);
    assert!(built.meta.attrs["bugsee.exit.code"].is_u64());
    assert!(!built.meta.attrs.contains_key("bugsee.exit.signal"));

    // Delivered like any abnormal exit.
    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |_| {});
    assert!(recorder.flush(Duration::from_secs(5)));
    assert_eq!(uploads(&transport), 1);
    let sent = crash_json(&transport.uploaded_bundles.lock().unwrap()[0]);
    assert_eq!(sent["exception"]["domain"], "AppExit::FastFail");
    drop(recorder);
}

#[test]
fn every_exit_class_has_a_pinned_report_domain_and_its_own_pinned_signature() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let plain = recovery::build_report(&pending(&dir.0, 1), 9);
    let mut sigs: Vec<(ExitClass, Vec<String>)> = Vec::new();
    for class in [
        ExitClass::LowMemory,
        ExitClass::MemoryLimit,
        ExitClass::NotResponding,
        ExitClass::UserRequested,
        ExitClass::Unknown,
        ExitClass::FastFail,
        ExitClass::Signaled,
        ExitClass::Terminated,
        ExitClass::ExitCode,
    ] {
        store::write_crash_exit(
            &crash,
            &ExitRecord {
                class: Some(class),
                ..Default::default()
            },
        )
        .unwrap();
        let built = recovery::build_report(&pending(&dir.0, 1), 9);
        let doc: Value = serde_json::from_slice(&built.crash_json).unwrap();
        // Pinned: every class is reported under its own name.
        let expected = format!("AppExit::{}", class.as_str());
        assert_eq!(doc["exception"]["domain"], expected);
        assert_eq!(class.domain(), expected);
        // Each reason has its own signature, pinned below.
        sigs.push((class, built.meta.signatures.clone()));
    }
    // Pinned. `Unknown` is the value of every abnormal exit before the reasons
    // were told apart (the one on main), so existing issues do not split; the
    // others are new issues, one per reason, all different.
    assert_eq!(
        plain.meta.signatures,
        vec!["8826990d9777559e5b098006599b44f715128d7d".to_string()]
    );
    let pinned = [
        (
            ExitClass::LowMemory,
            "c36e888b7063edd3304eec80962d1f8f1e143dcb",
        ),
        (
            ExitClass::MemoryLimit,
            "0d888a54ebfcbba5e073e61a22bc2a41ba1918cf",
        ),
        (
            ExitClass::NotResponding,
            "8755bad219affc49eed763f6da8295fd4b4bece7",
        ),
        (
            ExitClass::UserRequested,
            "bfd83e20732f0bc32379c23f7be2c6b207146ecf",
        ),
        (
            ExitClass::Unknown,
            "8826990d9777559e5b098006599b44f715128d7d",
        ),
        (
            ExitClass::FastFail,
            "7d786a1bc86107c6ef1535d67baac2032077cc5f",
        ),
        (
            ExitClass::Signaled,
            "18e26493dc25e7de157518419b6e71bec6706a27",
        ),
        (
            ExitClass::Terminated,
            "81820966cc3e3155d7d16dc39043ded5c9d45168",
        ),
        (
            ExitClass::ExitCode,
            "5e196488a622aef7729a16916d35104391feaf81",
        ),
    ];
    assert_eq!(sigs.len(), pinned.len());
    for ((class, got), (want_class, want)) in sigs.iter().zip(pinned) {
        assert_eq!(*class, want_class);
        assert_eq!(got, &vec![want.to_string()], "{class:?}");
    }
    let mut seen = std::collections::HashSet::new();
    for (class, got) in &sigs {
        assert_eq!(got.len(), 1);
        assert!(seen.insert(got[0].clone()), "{class:?} shares a signature");
    }
    // An exit record never changes which branch is built: with a native crash it
    // is ignored.
    store::write_crash_info(
        &crash,
        &CrashInfo {
            signo: 11,
            pc: 0x10,
            ..Default::default()
        },
    )
    .unwrap();
    let native = recovery::build_report(&pending(&dir.0, 1), 9);
    let doc: Value = serde_json::from_slice(&native.crash_json).unwrap();
    assert_eq!(doc["exception_type"], "native");
}

#[test]
fn an_unfinished_staging_directory_is_ignored_and_the_root_evidence_stays_in_use() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    store::write_crash_info(
        &crash,
        &CrashInfo {
            signo: 11,
            addr: 0x10,
            pc: 0x1000,
            ..Default::default()
        },
    )
    .unwrap();
    // A monitor that died mid-dump: staging, no rename.
    let tmp = layout::dump_tmp(&crash, "monitor");
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join(layout::CRASH_INFO_NAME), "signal=6\nframe=0x2\n").unwrap();
    std::fs::write(tmp.join(layout::MINIDUMP_NAME), b"MDMP-half").unwrap();

    let built = recovery::build_report(&pending(&dir.0, 1), 9);
    let doc: Value = serde_json::from_slice(&built.crash_json).unwrap();
    assert_eq!(
        doc["exception_type"], "native",
        "not turned into an abnormal exit"
    );
    assert_eq!(
        doc["signal"]["number"], 11,
        "the root header, not the staging one"
    );
    assert!(built.extra_files.is_empty());
}

/// A complete dump directory of `claimant`, written the way a monitor writes it.
fn seed_dump(crash: &Path, claimant: &str, level: DumpLevel, with_dump: bool) {
    let ClaimResult::Won(claim) = store::claim_dump(crash, claimant).unwrap() else {
        panic!("claim");
    };
    let staging = claim.stage().unwrap();
    store::write_crash_info(
        staging.path(),
        &CrashInfo {
            signo: 11,
            addr: 0x20,
            pc: 0x4000,
            frames: vec![0x5000],
            ..Default::default()
        },
    )
    .unwrap();
    if with_dump {
        std::fs::write(staging.path().join(layout::MINIDUMP_NAME), b"MDMP-stacks").unwrap();
    }
    claim.publish(staging, level).unwrap();
}

#[test]
fn a_dump_directory_alone_is_a_native_crash_and_the_level_gate_decides_the_bundle() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    seed_dump(&crash, "monitor", DumpLevel::Stacks, true);
    let p = pending(&dir.0, 1);

    let bundled = |options: &BuildOptions| {
        let built = recovery::build_report_with(&recovery::resolve(&p), 9, options);
        let doc: Value = serde_json::from_slice(&built.crash_json).unwrap();
        assert_eq!(
            doc["exception_type"], "native",
            "a directory-only dump is a crash"
        );
        assert_eq!(doc["signal"]["number"], 11);
        !built.extra_files.is_empty()
    };
    // Recorded Stacks and still Stacks: attached.
    assert!(bundled(
        &BuildOptions::default().with_dump_level(DumpLevel::Stacks)
    ));
    // The default level (Minimal) and Off attach nothing from memory.
    assert!(!bundled(&BuildOptions::default()));
    assert!(!bundled(
        &BuildOptions::default().with_dump_level(DumpLevel::Off)
    ));
    // The narrower of recorded and recovering applies: recorded Minimal never attaches.
    let dir2 = TempDir::new();
    seed_crashed(&dir2.0, 1);
    seed_dump(
        &common::crash_dir(&dir2.0, 1),
        "monitor",
        DumpLevel::Minimal,
        true,
    );
    let p2 = pending(&dir2.0, 1);
    let built = recovery::build_report_with(
        &recovery::resolve(&p2),
        9,
        &BuildOptions::default().with_dump_level(DumpLevel::Stacks),
    );
    assert!(built.extra_files.is_empty());
}

#[test]
fn the_recovering_levels_default_attaches_no_dump_and_stacks_attaches_it_end_to_end() {
    for (level, expect_dump) in [(None, false), (Some(DumpLevel::Stacks), true)] {
        let dir = TempDir::new();
        seed_crashed(&dir.0, 1);
        seed_dump(
            &common::crash_dir(&dir.0, 1),
            "monitor",
            DumpLevel::Stacks,
            true,
        );
        let transport = Arc::new(MockTransport::default());
        let recorder = launch(&dir.0, &transport, |c| {
            if let Some(l) = level {
                c.dump_level = l;
            }
        });
        assert!(recorder.flush(Duration::from_secs(5)));
        assert_eq!(uploads(&transport), 1);
        let types = bundle_types(&transport.uploaded_bundles.lock().unwrap()[0]);
        assert_eq!(
            types.iter().any(|t| t == "minidump"),
            expect_dump,
            "{types:?}"
        );
        drop(recorder);
        // Whatever was attached, the spent session is deleted: no writer holds it.
        assert!(!common::gen_dir(&dir.0, 1).exists());
    }
}

#[test]
fn a_root_dump_is_not_subject_to_the_level_gate() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    store::write_crash_info(
        &crash,
        &CrashInfo {
            signo: 11,
            pc: 0x10,
            ..Default::default()
        },
    )
    .unwrap();
    std::fs::write(crash.join(layout::MINIDUMP_NAME), b"MDMP-root").unwrap();
    let built = recovery::build_report(&pending(&dir.0, 1), 9);
    assert_eq!(built.extra_files.len(), 1, "today's behaviour is unchanged");
}

#[test]
fn a_complete_dump_with_a_live_monitor_defers_until_the_monitor_is_done() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    // The WER helper finished its header-only dump; the monitor still writes the
    // exit record.
    seed_dump(&crash, "wer", DumpLevel::Minimal, false);
    let holder = Holder::start(&crash, None);

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |_| {});
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(
        uploads(&transport),
        0,
        "recovery waits for the monitor's last write"
    );
    store::write_crash_exit(
        &crash,
        &ExitRecord {
            exit_code: Some(3),
            ..Default::default()
        },
    )
    .unwrap();
    store::write_monitor_done(&crash).unwrap();
    holder.end();
    assert!(wait_for(Duration::from_secs(15), || uploads(&transport) == 1));
    drop(recorder);
}

#[test]
fn the_launch_pass_waits_for_a_starting_monitor_inside_its_budget() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    store::write_monitor_start(&crash).unwrap();
    let reserved = Instant::now();

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |c| {
        c.launch_recovery_budget = Duration::from_secs(8);
    });
    let started = Instant::now();
    let launch_took = started.duration_since(reserved);
    recorder.recover_on_launch_path();
    // The pass held on for the 3 s reservation and queued the session before it
    // returned: nothing is left for the worker. (The lower bound only holds if
    // `launch` itself left most of the reservation unspent.)
    if launch_took < Duration::from_millis(1000) {
        assert!(
            started.elapsed() >= Duration::from_millis(1000),
            "{:?}",
            started.elapsed()
        );
    }
    assert!(started.elapsed() < Duration::from_secs(8));
    assert!(!common::gen_dir(&dir.0, 1).exists());
    assert!(recorder.flush(Duration::from_secs(5)));
    assert_eq!(uploads(&transport), 1);
    drop(recorder);
}

#[test]
fn the_launch_pass_defers_to_the_worker_when_its_budget_runs_out() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start(&crash, None);

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |c| {
        c.launch_recovery_budget = Duration::from_millis(400);
    });
    recorder.recover_on_launch_path();
    assert_eq!(uploads(&transport), 0);
    assert!(common::marker(&dir.0, 1).exists(), "left for a later pass");
    // The worker keeps looking while the writer holds its lock, and none of the
    // looks counts as an attempt (waiting spends none).
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(uploads(&transport), 0);
    assert!(common::gen_dir(&dir.0, 1).exists());
    assert!(
        !attempts_file(&dir.0, 1).exists(),
        "waiting spends no attempt"
    );
    holder.end();
    assert!(wait_for(Duration::from_secs(15), || uploads(&transport) == 1));
    drop(recorder);
}

#[test]
fn settle_uses_delete_without_a_writer_and_release_with_one() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    seed_crashed(&dir.0, 2);
    let crash2 = common::crash_dir(&dir.0, 2);
    let holder = Holder::start(&crash2, None);
    assert_eq!(
        recovery::discard_mode(&pending(&dir.0, 1)),
        DiscardMode::Delete
    );
    assert_eq!(
        recovery::discard_mode(&pending(&dir.0, 2)),
        DiscardMode::Release
    );
    recovery::settle(&dir.0, &pending(&dir.0, 1));
    recovery::settle(&dir.0, &pending(&dir.0, 2));
    assert!(!common::gen_dir(&dir.0, 1).exists());
    assert!(common::gen_dir(&dir.0, 2).exists());
    assert!(!common::marker(&dir.0, 2).exists());
    holder.end();
    let _ = format::DumpLevel::default();
}

/// A transport that holds every upload back until it is opened, so a queued report
/// stays queued while a test looks.
struct GatedTransport {
    inner: MockTransport,
    open: std::sync::atomic::AtomicBool,
}

impl Transport for GatedTransport {
    fn register_session(&self, a: &str, e: &[u8]) -> Result<String, TransportError> {
        self.inner.register_session(a, e)
    }
    fn create_issue(&self, a: &str, t: Option<&str>, r: &[u8]) -> Result<String, TransportError> {
        while !self.open.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.inner.create_issue(a, t, r)
    }
    fn upload_bundle(&self, e: &str, z: &[u8]) -> Result<(), TransportError> {
        self.inner.upload_bundle(e, z)
    }
}

#[test]
fn a_duplicate_of_a_queued_crash_is_released_not_deleted_under_a_stalled_writer() {
    let dir = TempDir::new();
    // The older session has a stalled writer; the newer one has none, and the launch
    // pass takes the newer one first: its report is queued, so the older one (the
    // same signature) is a duplicate.
    seed_crashed(&dir.0, 1);
    seed_crashed(&dir.0, 2);
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start(&crash, None);
    age_observation(&crash, 31_000);

    let transport = Arc::new(GatedTransport {
        inner: MockTransport::default(),
        open: false.into(),
    });
    let mut config = RecorderConfig::new(&dir.0, "T");
    config.launch_recovery_budget = Duration::from_secs(5);
    let recorder = Recorder::launch(config, transport.clone()).unwrap();
    recorder.recover_on_launch_path();
    assert!(
        !common::gen_dir(&dir.0, 2).exists(),
        "the newer one was queued and deleted"
    );
    assert!(
        !common::marker(&dir.0, 1).exists(),
        "the duplicate is settled"
    );
    assert!(
        common::gen_dir(&dir.0, 1).exists(),
        "but its live writer keeps the directory"
    );
    transport
        .open
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(wait_for(Duration::from_secs(10), || uploads(
        &transport.inner
    ) == 1));
    drop(recorder);
    holder.end();
}

#[test]
fn a_stamp_an_hour_ahead_is_given_up_within_the_ceiling_of_fixture_time() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let holder = Holder::start(&crash, None);
    let now = Stamp::now();
    let mut ahead = now.clone();
    ahead.ms += 3_600_000;
    store::write_stall(
        &crash,
        &StallRecord {
            first: ahead.clone(),
            progress: None,
            changed: ahead,
        },
    )
    .unwrap();
    let p = pending(&dir.0, 1);
    let at = |ms: u64| Stamp {
        ms: now.ms + ms,
        ..now.clone()
    };
    if now.kind == bugsee_evidence::bootclock::ClockKind::Tick {
        // A tick count cannot be in the future: a stored tick above the current one
        // is a reboot, and the wait ends at once.
        assert_eq!(recovery::writer_state_at(&p, &at(0)), WriterState::Stalled);
    } else {
        // The observation restarts from now, so the ceiling is one cap away, not an hour.
        assert_eq!(recovery::writer_state_at(&p, &at(0)), WriterState::Active);
        assert_eq!(
            recovery::writer_state_at(&p, &at(30_000)),
            WriterState::Stalled
        );
    }
    holder.end();
}

/// The worker's re-scan looks at the deferred sessions only: a session it could
/// not queue (here, a read-only queue directory) is held in memory once, not once
/// per re-scan while some other session waits on its writer.
#[cfg(unix)]
#[test]
fn a_rescan_for_a_deferred_session_does_not_redeliver_an_unqueueable_one() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    seed_crashed(&dir.0, 2);
    let queue = dir.0.join("queue");
    std::fs::create_dir_all(&queue).unwrap();
    std::fs::set_permissions(&queue, std::fs::Permissions::from_mode(0o555)).unwrap();
    let probe = queue.join(".w");
    if std::fs::write(&probe, b"").is_ok() {
        // Running as root: a read-only directory does not stop us; nothing to test.
        let _ = std::fs::remove_file(&probe);
        std::fs::set_permissions(&queue, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let crash2 = common::crash_dir(&dir.0, 2);
    let holder = Holder::start(&crash2, None);

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |c| {
        c.launch_recovery_budget = Duration::ZERO;
    });
    // Several re-scan intervals with session 2 still held.
    std::thread::sleep(Duration::from_millis(7000));
    let sent = uploads(&transport);
    holder.end();
    drop(recorder);
    std::fs::set_permissions(&queue, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(sent <= 1, "session 1 was reported {sent} times");
}

/// A deferred session whose recovery claim a peer held during a re-scan is looked
/// at again on a later one, not forgotten until the next launch.
#[test]
fn a_deferred_session_a_peer_held_during_a_rescan_is_revisited() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    seed_crashed(&dir.0, 2);
    let crash1 = common::crash_dir(&dir.0, 1);
    let crash2 = common::crash_dir(&dir.0, 2);
    let holder1 = Holder::start(&crash1, None);
    // Session 2's writer is a helper with a claim only: it has the 30 s ceiling and
    // no 10 s no-progress cap, so it outlasts this test.
    let holder2 = Holder::start_with(&crash2, false, Some("wer"));

    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, |c| {
        c.launch_recovery_budget = Duration::ZERO;
    });
    // Both are deferred; a peer takes session 1's recovery claim across a re-scan.
    std::thread::sleep(Duration::from_millis(800));
    let peer = bugsee_core::claim::try_claim(&crash1.join(layout::RECOVER_LOCK_NAME))
        .expect("the recovery claim is free while the session is deferred");
    std::thread::sleep(Duration::from_millis(4500));
    drop(peer);
    holder1.end();
    assert!(
        wait_for(Duration::from_secs(12), || uploads(&transport) >= 1),
        "session 1 was forgotten after the peer let go"
    );
    holder2.end();
    drop(recorder);
}

#[cfg(unix)]
#[test]
fn a_deferred_session_another_pass_recovered_but_could_not_queue_is_not_delivered_again() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1); // G: deferred on its writer
    seed_crashed(&dir.0, 2); // S: alive for the launch pass, dead for the worker
    let queue = dir.0.join("queue");
    std::fs::create_dir_all(&queue).unwrap();
    std::fs::set_permissions(&queue, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(queue.join(".w"), b"").is_ok() {
        // Running as root: a read-only directory does not stop us; nothing to test.
        let _ = std::fs::remove_file(queue.join(".w"));
        return;
    }
    let beat = common::crash_dir(&dir.0, 2).join(layout::ALIVE_BEAT_NAME);
    std::fs::write(&beat, b"").unwrap();
    common::set_mtime(&beat, Duration::from_secs(180) - Duration::from_millis(250));
    let crash1 = common::crash_dir(&dir.0, 1);
    let holder = Arc::new(Mutex::new(Some(Holder::start(&crash1, None))));
    let h2 = holder.clone();
    let transport = Arc::new(MockTransport::default());
    let recorder = launch(&dir.0, &transport, move |c| {
        c.launch_recovery_budget = Duration::from_millis(600);
        c.before_send = Some(Box::new(move |_m| {
            if let Some(h) = h2.lock().unwrap().take() {
                h.end();
            }
            true
        }));
    });
    recorder.recover_on_launch_path();
    std::thread::sleep(Duration::from_millis(6000));
    let sent = uploads(&transport);
    drop(recorder);
    std::fs::set_permissions(&queue, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(sent, 2, "S and G once each; got {sent}");
}

/// How the exit code and the signal ride: numbers, only when known, the code
/// unsigned.
#[test]
fn the_exit_code_and_signal_ride_as_numbers_only_when_known() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let cases: [(ExitRecord, Option<u64>, Option<i64>); 6] = [
        // Windows: a status with the high bit set is not negative.
        (
            ExitRecord {
                exit_code: Some(0xC000_0409),
                ..Default::default()
            },
            Some(3_221_226_505),
            None,
        ),
        // The largest value an exit code can have.
        (
            ExitRecord {
                exit_code: Some(u32::MAX),
                ..Default::default()
            },
            Some(4_294_967_295),
            None,
        ),
        // A clean code is still a known code.
        (
            ExitRecord {
                exit_code: Some(0),
                ..Default::default()
            },
            Some(0),
            None,
        ),
        // Unix: a signal, and no code.
        (
            ExitRecord {
                signal: Some(11),
                ..Default::default()
            },
            None,
            Some(11),
        ),
        // Not a signal number (the class ignores it too): no attribute.
        (
            ExitRecord {
                signal: Some(0),
                ..Default::default()
            },
            None,
            None,
        ),
        // Nothing known: no attribute.
        (ExitRecord::default(), None, None),
    ];
    for (record, code, signal) in cases {
        store::write_crash_exit(&crash, &record).unwrap();
        let built = recovery::build_report(&pending(&dir.0, 1), 9);
        let got_code = built.meta.attrs.get("bugsee.exit.code");
        let got_signal = built.meta.attrs.get("bugsee.exit.signal");
        assert_eq!(got_code.and_then(|v| v.as_u64()), code, "{record:?}");
        assert_eq!(got_signal.and_then(|v| v.as_i64()), signal, "{record:?}");
        // A number, never a string.
        assert!(got_code.is_none_or(|v| v.is_number()));
        assert!(got_signal.is_none_or(|v| v.is_number()));
    }
}

/// Grouping is by reason only: the exit code and the signal number never enter
/// the signature, so every code of one reason is one issue.
#[test]
fn the_exit_code_and_signal_do_not_enter_the_signature() {
    let dir = TempDir::new();
    seed_crashed(&dir.0, 1);
    let crash = common::crash_dir(&dir.0, 1);
    let mut seen: Vec<Vec<String>> = Vec::new();
    for record in [
        ExitRecord {
            class: Some(ExitClass::ExitCode),
            exit_code: Some(1),
            ..Default::default()
        },
        ExitRecord {
            class: Some(ExitClass::ExitCode),
            exit_code: Some(0xC000_0005),
            ..Default::default()
        },
        ExitRecord {
            class: Some(ExitClass::ExitCode),
            exit_code: Some(7),
            signal: Some(9),
            ..Default::default()
        },
    ] {
        store::write_crash_exit(&crash, &record).unwrap();
        seen.push(
            recovery::build_report(&pending(&dir.0, 1), 9)
                .meta
                .signatures,
        );
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
}
