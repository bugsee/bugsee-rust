//
//  storage_failures.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! An unusable data directory must degrade, never fail the host.
//!
//! Each test drives a real `Recorder` through one failure mode and asserts the
//! documented outcome: no panic, no hang, and the report still reaches the
//! transport (from memory where the disk refuses it).
//!
//! Failures are injected by making a path component unusable (a regular file
//! where a directory is needed, a read-only directory, a directory removed
//! mid-run). A true ENOSPC needs a size-capped filesystem and root to mount one;
//! writing under a path blocked by a regular file fails the same way at the
//! same call sites (`create_dir_all` / `write` returning an `io::Error`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

mod common;

use bugsee_core::layout;
use bugsee_core::model::entry::{CaptureEntry, EventEntry};
use bugsee_core::reporting::manual_upload_meta;
use bugsee_core::runtime::StorageMode;
use bugsee_core::util::epoch_ms;
use bugsee_core::{MockTransport, Recorder, RecorderConfig};
use serde_json::Map;

struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn new() -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "bugsee-storage-{}",
            bugsee_core::util::random_hex(8)
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        restore_permissions(&self.path);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Make `path` vanish the way a volume does: all at once. The SDK's worker may be
/// writing under it at any moment (rotation ticks, the launch-time lock probe);
/// `remove_dir_all` walks the tree entry by entry, so a file created after it
/// listed a directory leaves that directory non-empty (`ENOTEMPTY` on macOS).
/// One `rename` takes the whole tree out from under every path-based writer at
/// once, and the leftovers are deleted from the new, unreachable location.
#[cfg(unix)]
fn wipe(path: &Path) {
    let gone = path.with_file_name(format!(
        "{}.gone-{}",
        path.file_name().unwrap().to_string_lossy(),
        bugsee_core::util::random_hex(4)
    ));
    std::fs::rename(path, &gone).unwrap();
    std::fs::remove_dir_all(&gone).unwrap();
}

/// Directory renames fail on Windows while handles are open inside, so remove in
/// place there and retry: a writer that creates an entry mid-walk is exactly what
/// a vanishing volume looks like to a process, and the next pass clears it.
#[cfg(not(unix))]
fn wipe(path: &Path) {
    for _ in 0..20 {
        match std::fs::remove_dir_all(path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("wipe failed: {e}"),
        }
    }
    std::fs::remove_dir_all(path).unwrap();
}

#[cfg(unix)]
fn restore_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
}
#[cfg(not(unix))]
fn restore_permissions(_path: &Path) {}

fn event(name: &str) -> CaptureEntry {
    CaptureEntry::UserEvent(EventEntry {
        timestamp: epoch_ms(),
        name: Some(name.into()),
        params: Map::new(),
        custom: Map::new(),
    })
}

/// Report once and wait for delivery; returns how many bundles arrived.
fn report_and_flush(recorder: &Recorder, transport: &MockTransport) -> usize {
    recorder.capture(event("before"));
    recorder.report(manual_upload_meta(), None);
    assert!(
        recorder.flush(Duration::from_secs(10)),
        "flush must complete, not hang"
    );
    let n = transport.uploaded_bundles.lock().unwrap().len();
    n
}

/// A path that can never be created: a child of a regular file.
fn blocked_path(dir: &Path) -> PathBuf {
    let file = dir.join("not-a-dir");
    std::fs::write(&file, b"x").unwrap();
    file.join("data")
}

#[test]
fn missing_uncreatable_directory_runs_in_memory_and_still_reports() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());

    let recorder = Recorder::launch(
        RecorderConfig::new(blocked_path(&dir.path), "T"),
        transport.clone(),
    )
    .expect("an unusable directory must not fail launch");

    assert_eq!(recorder.storage_mode(), StorageMode::Memory);
    assert!(recorder.storage_reason().is_some());
    assert_eq!(report_and_flush(&recorder, &transport), 1);
}

#[test]
fn a_memory_fallback_is_what_the_environment_options_say() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    // Probing would pass (the facade resolved it), but the store cannot open.
    let mut config = RecorderConfig::new(blocked_path(&dir.path), "T");
    config
        .sdk_options
        .insert("data_dir_source".into(), "Explicit".into());
    let recorder = Recorder::launch(config, transport.clone()).expect("launch");
    assert_eq!(recorder.storage_mode(), StorageMode::Memory);
    assert_eq!(report_and_flush(&recorder, &transport), 1);

    let registered = transport.session_environments.lock().unwrap();
    let env: serde_json::Value =
        serde_json::from_slice(registered.first().expect("a session was registered")).unwrap();
    let options = &env["sdk"]["options"];
    assert_eq!(options["storage_mode"], "Memory", "{options}");
    assert_eq!(options["data_dir_source"], "None", "{options}");
}

#[test]
fn memory_only_config_skips_the_disk_entirely() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    let data_dir = dir.path.join("must-stay-absent");
    let mut config = RecorderConfig::new(&data_dir, "T");
    config.memory_only = Some("test".to_string());

    let recorder = Recorder::launch(config, transport.clone()).expect("launch");

    assert_eq!(recorder.storage_mode(), StorageMode::Memory);
    assert_eq!(report_and_flush(&recorder, &transport), 1);
    drop(recorder);
    assert!(!data_dir.exists(), "memory mode must not touch the disk");
}

#[cfg(unix)]
#[test]
fn read_only_directory_runs_in_memory_and_still_reports() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let ro = dir.path.join("ro");
    std::fs::create_dir(&ro).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    // root ignores permission bits, which would make this test vacuous.
    if std::fs::write(ro.join("probe"), b"x").is_ok() {
        eprintln!("skipped: permission bits are not enforced for this user");
        return;
    }
    let transport = Arc::new(MockTransport::default());

    let recorder = Recorder::launch(RecorderConfig::new(&ro, "T"), transport.clone())
        .expect("a read-only directory must not fail launch");

    assert_eq!(recorder.storage_mode(), StorageMode::Memory);
    assert_eq!(report_and_flush(&recorder, &transport), 1);
}

#[test]
fn directory_removed_mid_run_still_reports() {
    // The SDK recreates a vanished directory (`create_dir_all`) and open part
    // files keep accepting writes to their unlinked inodes, so this report takes
    // the disk queue again (the earlier capture window is gone with the files).
    let dir = TempDir::new();
    let data_dir = dir.path.join("data");
    let transport = Arc::new(MockTransport::default());
    let recorder =
        Recorder::launch(RecorderConfig::new(&data_dir, "T"), transport.clone()).expect("launch");
    assert_eq!(recorder.storage_mode(), StorageMode::Disk);
    recorder.capture(event("early"));
    assert!(recorder.flush(Duration::from_secs(10)));

    // The volume vanishes under a running process.
    wipe(&data_dir);

    assert_eq!(report_and_flush(&recorder, &transport), 1);
    // Capture and shutdown after the loss must not panic either.
    recorder.capture(event("late"));
    drop(recorder);
}

#[test]
fn directory_replaced_by_a_file_mid_run_falls_back_to_memory_delivery() {
    let dir = TempDir::new();
    let data_dir = dir.path.join("data");
    let transport = Arc::new(MockTransport::default());
    // No rotation tick between the wipe and the file: it would recreate the dir.
    let mut config = RecorderConfig::new(&data_dir, "T");
    config.rotate_interval = Duration::from_secs(3600);
    let recorder = Recorder::launch(config, transport.clone()).expect("launch");

    // Nothing under the data dir can be created any more: every disk write site
    // (parts, report snapshot, queue) fails.
    wipe(&data_dir);
    std::fs::write(&data_dir, b"a file now").unwrap();

    assert!(!recorder.is_degraded());
    assert_eq!(report_and_flush(&recorder, &transport), 1);
    assert!(
        recorder.is_degraded(),
        "mid-run degradation must be visible"
    );
    drop(recorder);
}

#[test]
fn queue_write_failure_holds_the_report_in_memory() {
    let dir = TempDir::new();
    let data_dir = dir.path.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    // The queue directory cannot be created: the enqueue step fails while the
    // capture parts and the liveness marker work. This is what a full disk or a
    // quota looks like at the queue.
    std::fs::write(data_dir.join("queue"), b"blocker").unwrap();
    let transport = Arc::new(MockTransport::default());

    let recorder =
        Recorder::launch(RecorderConfig::new(&data_dir, "T"), transport.clone()).expect("launch");
    assert_eq!(recorder.storage_mode(), StorageMode::Disk);

    assert_eq!(report_and_flush(&recorder, &transport), 1);
    assert!(recorder.is_degraded());
    drop(recorder);
    // The failed enqueue must not leak its hard-linked snapshot.
    let leftovers = std::fs::read_dir(data_dir.join("reports"))
        .map(|rd| rd.flatten().count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0, "reports/<id> snapshot dirs must be reclaimed");
}

/// A report an earlier build queued but never delivered, and a session of that
/// build (under the old on-disk layout: `sessions/`, `parts/<n>`, `gen`, number-named
/// health records) that died.
fn seed_old_build_leftovers(dir: &Path) {
    use bugsee_core::capture::record;
    use bugsee_core::model::report::TimeWindow;
    use bugsee_core::reporting::assemble_docs;

    let env = bugsee_core::model::environment::Environment::detect_with(
        "t",
        &Default::default(),
        &Default::default(),
    );
    let window = TimeWindow { start: 0, end: 1 };
    let stranded = assemble_docs(
        Vec::new(),
        window,
        &manual_upload_meta(),
        &env,
        None,
        &[],
        "T",
        1,
        None,
    )
    .unwrap();
    bugsee_core::queue::enqueue(dir, &stranded).unwrap();

    let part = dir.join("parts").join("1").join("0");
    std::fs::create_dir_all(&part).unwrap();
    let mut bytes = Vec::new();
    let payload = br#"{"timestamp":100,"level":1,"source":2,"message":"old crash line"}"#;
    record::frame(100, payload, &mut bytes);
    std::fs::write(part.join("log.part"), &bytes).unwrap();
    std::fs::write(
        dir.join("parts/1/crash.info"),
        "signal=11\ncode=1\naddress=0x0\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("sessions")).unwrap();
    std::fs::write(dir.join("sessions").join("1.alive"), "0").unwrap();
    std::fs::write(dir.join("gen"), "1").unwrap();
    std::fs::create_dir_all(dir.join("health")).unwrap();
    std::fs::write(dir.join("health/1.json"), "{}").unwrap();
}

fn assert_old_layout_gone(dir: &Path) {
    for gone in ["sessions", "parts", "gen", "health/1.json"] {
        assert!(!dir.join(gone).exists(), "{gone} must be removed");
    }
}

/// Nothing shipped with the old layout, so there is no migration: the queue is
/// still drained from the legacy default location, but a crashed session found
/// there is removed without a report.
#[test]
fn the_legacy_directory_queue_is_delivered_but_its_old_crash_entries_are_removed_unreported() {
    let dir = TempDir::new();
    let legacy = dir.path.join("legacy");
    let data_dir = dir.path.join("data");
    seed_old_build_leftovers(&legacy);

    let transport = Arc::new(MockTransport::default());
    let mut config = RecorderConfig::new(&data_dir, "T");
    config.legacy_data_dir = Some(legacy.clone());
    let recorder = Recorder::launch(config, transport.clone()).expect("launch");

    // Recovery runs on the worker before the flush is acknowledged, and a flush
    // drains the legacy queue too.
    assert!(recorder.flush(Duration::from_secs(10)));
    assert_eq!(
        transport.uploaded_bundles.lock().unwrap().len(),
        1,
        "the queued report only: the old crash is removed, not reported"
    );
    assert!(bugsee_core::queue::list_pending(&legacy).is_empty());
    assert_old_layout_gone(&legacy);

    // Nothing is delivered a second time, however long we wait.
    assert!(recorder.flush(Duration::from_secs(10)));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(transport.uploaded_bundles.lock().unwrap().len(), 1);
}

/// The primary data directory and a trusted recovery directory are cleared too.
#[test]
fn old_crash_entries_are_removed_from_the_data_and_the_extra_directories_unreported() {
    let dir = TempDir::new();
    let data = dir.path.join("data");
    let extra = dir.path.join("extra");
    seed_old_build_leftovers(&data);
    seed_old_build_leftovers(&extra);

    let transport = Arc::new(MockTransport::default());
    let mut config = RecorderConfig::new(&data, "T");
    config.extra_data_dirs = vec![extra.clone()];
    let recorder = Recorder::launch(config, transport.clone()).expect("launch");
    assert!(recorder.flush(Duration::from_secs(10)));
    assert_eq!(
        transport.uploaded_bundles.lock().unwrap().len(),
        2,
        "each directory's queued report, and no crash"
    );
    assert_old_layout_gone(&data);
    assert_old_layout_gone(&extra);
    // This run's own tree is intact.
    assert!(layout::generations_dir(&data).is_dir());
    drop(recorder);
}

/// Blocks every delivery until released, so the backlog cannot drain.
struct Gate {
    open: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
}
impl Gate {
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }
}
struct Gated(Arc<Gate>);
impl bugsee_core::Transport for Gated {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, bugsee_core::TransportError> {
        let mut open = self.0.open.lock().unwrap();
        while !*open {
            open = self.0.cv.wait(open).unwrap();
        }
        Err(bugsee_core::TransportError::Transient("offline".into()))
    }
    fn create_issue(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[u8],
    ) -> Result<String, bugsee_core::TransportError> {
        Err(bugsee_core::TransportError::Transient("offline".into()))
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), bugsee_core::TransportError> {
        Err(bugsee_core::TransportError::Transient("offline".into()))
    }
}

#[test]
fn memory_backlog_is_bounded_even_while_a_delivery_is_in_flight() {
    use bugsee_core::runtime::DropReason;
    use std::sync::Mutex;

    let dir = TempDir::new();
    let gate = Arc::new(Gate {
        open: Mutex::new(false),
        cv: std::sync::Condvar::new(),
    });
    let dropped = Arc::new(Mutex::new(Vec::new()));
    let sink = dropped.clone();
    let mut config = RecorderConfig::new(blocked_path(&dir.path), "T");
    config.on_report_dropped = Some(Box::new(move |r| sink.lock().unwrap().push(r)));
    let recorder = Recorder::launch(config, Arc::new(Gated(gate.clone()))).expect("launch");

    for _ in 0..40 {
        recorder.report(manual_upload_meta(), None);
    }
    // The worker has handled every report once a Flush message round-trips
    // (the flush itself cannot finish: the uploader is held in the gate).
    assert!(!recorder.flush(Duration::from_millis(500)));

    let seen = dropped.lock().unwrap().clone();
    gate.release();
    assert_eq!(
        seen.len(),
        40 - 16,
        "exactly the reports over the cap are dropped, got {seen:?}"
    );
    assert!(seen.iter().all(|r| *r == DropReason::StorageUnavailable));
}

#[test]
fn memory_flush_respects_its_deadline_with_a_full_backlog() {
    use std::time::Instant;

    // Every attempt costs 100 ms and fails transiently.
    struct Slow;
    impl bugsee_core::Transport for Slow {
        fn register_session(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            std::thread::sleep(Duration::from_millis(100));
            Err(bugsee_core::TransportError::Transient("slow".into()))
        }
        fn create_issue(
            &self,
            _: &str,
            _: Option<&str>,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            Err(bugsee_core::TransportError::Transient("slow".into()))
        }
        fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), bugsee_core::TransportError> {
            Err(bugsee_core::TransportError::Transient("slow".into()))
        }
    }

    let dir = TempDir::new();
    let recorder = Recorder::launch(
        RecorderConfig::new(blocked_path(&dir.path), "T"),
        Arc::new(Slow),
    )
    .expect("launch");
    for _ in 0..16 {
        recorder.report(manual_upload_meta(), None);
    }
    let start = Instant::now();
    assert!(!recorder.flush(Duration::from_millis(400)));
    // 16 attempts at 100 ms would be 1.6 s per pass if the deadline were ignored.
    assert!(
        start.elapsed() < Duration::from_millis(1200),
        "flush overran its deadline: {:?}",
        start.elapsed()
    );
}

#[test]
fn a_failed_put_retries_at_the_put_and_does_not_mint_a_duplicate_issue() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // The issue is created, then the first PUT fails transiently.
    #[derive(Default)]
    struct FlakyPut {
        issues: AtomicUsize,
        puts: AtomicUsize,
    }
    struct Handle(Arc<FlakyPut>);
    impl bugsee_core::Transport for Handle {
        fn register_session(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            Ok("token".into())
        }
        fn create_issue(
            &self,
            _: &str,
            _: Option<&str>,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            self.0.issues.fetch_add(1, Ordering::SeqCst);
            Ok("https://uploads.example/x".into())
        }
        fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), bugsee_core::TransportError> {
            if self.0.puts.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(bugsee_core::TransportError::Transient("reset".into()))
            } else {
                Ok(())
            }
        }
    }

    let dir = TempDir::new();
    let flaky = Arc::new(FlakyPut::default());
    let recorder = Recorder::launch(
        RecorderConfig::new(blocked_path(&dir.path), "T"),
        Arc::new(Handle(flaky.clone())),
    )
    .expect("launch");
    recorder.report(manual_upload_meta(), None);
    assert!(recorder.flush(Duration::from_secs(10)));
    assert_eq!(flaky.puts.load(Ordering::SeqCst), 2);
    assert_eq!(
        flaky.issues.load(Ordering::SeqCst),
        1,
        "the retry must resume at the PUT, not create the issue again"
    );
}

#[cfg(unix)]
/// Lay down what a previous run left behind: a queued report nobody delivered and
/// a session that died (marker left, owner gone).
fn seed_leftovers(dir: &Path) {
    use bugsee_core::capture::record;
    use bugsee_core::model::report::TimeWindow;
    use bugsee_core::reporting::assemble_docs;

    let env = bugsee_core::model::environment::Environment::detect_with(
        "t",
        &Default::default(),
        &Default::default(),
    );
    let window = TimeWindow { start: 0, end: 1 };
    let queued = assemble_docs(
        Vec::new(),
        window,
        &manual_upload_meta(),
        &env,
        None,
        &[],
        "T",
        1,
        None,
    )
    .unwrap();
    bugsee_core::queue::enqueue(dir, &queued).unwrap();

    common::seed_marker(dir, 1, "0");
    let part = common::part_dir(dir, 1, 0);
    std::fs::create_dir_all(&part).unwrap();
    let mut bytes = Vec::new();
    let payload = br#"{"timestamp":100,"level":1,"source":2,"message":"earlier crash"}"#;
    record::frame(100, payload, &mut bytes);
    std::fs::write(part.join("log.bgsfile"), &bytes).unwrap();
}

#[cfg(unix)]
fn wait_for_bundles(transport: &MockTransport, n: usize) -> usize {
    let start = std::time::Instant::now();
    while transport.uploaded_bundles.lock().unwrap().len() < n
        && start.elapsed() < Duration::from_secs(10)
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    // Settle: anything delivered again would show up now.
    std::thread::sleep(Duration::from_millis(400));
    let got = transport.uploaded_bundles.lock().unwrap().len();
    got
}

/// A directory that cannot take new files can still hold reports and crashes a
/// previous run persisted (that is what a full disk looks like). They must be
/// delivered, and not again on every drain.
#[cfg(unix)]
#[test]
fn leftovers_in_a_directory_that_cannot_take_new_files_are_still_delivered() {
    use std::os::unix::fs::PermissionsExt;
    for memory_only in [false, true] {
        let dir = TempDir::new();
        let data = dir.path.join("data");
        std::fs::create_dir_all(&data).unwrap();
        seed_leftovers(&data);
        for d in [
            data.join("queue"),
            layout::generations_dir(&data),
            data.clone(),
        ] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        // root ignores permission bits, which would make this test vacuous.
        if std::fs::write(data.join("probe"), b"x").is_ok() {
            eprintln!("skipped: permission bits are not enforced for this user");
            return;
        }

        let transport = Arc::new(MockTransport::default());
        let mut config = RecorderConfig::new(&data, "T");
        if memory_only {
            // What the facade does once its write probe has failed.
            config.memory_only = Some("write probe failed".into());
        }
        let recorder = Recorder::launch(config, transport.clone()).expect("launch");
        assert_eq!(recorder.storage_mode(), StorageMode::Memory);

        assert_eq!(
            wait_for_bundles(&transport, 2),
            2,
            "the queued report and the recovered crash, each delivered once \
             (memory_only={memory_only})"
        );
        drop(recorder);
        restore_permissions(&data);
        restore_permissions(&data.join("queue"));
        restore_permissions(&layout::generations_dir(&data));
    }
}

#[test]
fn a_too_similar_verdict_is_remembered_without_a_disk() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Refuse(Arc<AtomicUsize>);
    impl bugsee_core::Transport for Refuse {
        fn register_session(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            Ok("token".into())
        }
        fn create_issue(
            &self,
            _: &str,
            _: Option<&str>,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(bugsee_core::TransportError::TooManySimilar {
                signatures: vec!["sig-loop".into()],
            })
        }
        fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), bugsee_core::TransportError> {
            Ok(())
        }
    }

    let dir = TempDir::new();
    let issues = Arc::new(AtomicUsize::new(0));
    let recorder = Recorder::launch(
        RecorderConfig::new(blocked_path(&dir.path), "T"),
        Arc::new(Refuse(issues.clone())),
    )
    .expect("launch");
    for _ in 0..3 {
        let mut meta = manual_upload_meta();
        meta.signatures = vec!["sig-loop".into()];
        recorder.report(meta, None);
        assert!(recorder.flush(Duration::from_secs(10)));
    }
    assert_eq!(
        issues.load(Ordering::SeqCst),
        1,
        "after the first refusal the same fault must not be sent again"
    );
}

#[test]
fn a_clean_shutdown_gives_unsent_memory_reports_a_last_attempt() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // The first attempt fails, so the report is still unsent when we stop.
    struct FailOnce {
        attempts: AtomicUsize,
        delivered: AtomicUsize,
    }
    struct Handle(Arc<FailOnce>);
    impl bugsee_core::Transport for Handle {
        fn register_session(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            Ok("token".into())
        }
        fn create_issue(
            &self,
            _: &str,
            _: Option<&str>,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            if self.0.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                Err(bugsee_core::TransportError::Transient("blip".into()))
            } else {
                Ok("https://uploads.example/x".into())
            }
        }
        fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), bugsee_core::TransportError> {
            self.0.delivered.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let dir = TempDir::new();
    let state = Arc::new(FailOnce {
        attempts: AtomicUsize::new(0),
        delivered: AtomicUsize::new(0),
    });
    let recorder = Recorder::launch(
        RecorderConfig::new(blocked_path(&dir.path), "T"),
        Arc::new(Handle(state.clone())),
    )
    .expect("launch");
    recorder.report(manual_upload_meta(), None);
    // No flush: just drop, as a `LaunchGuard` does.
    drop(recorder);
    assert_eq!(state.delivered.load(Ordering::SeqCst), 1);
}

#[test]
fn a_directory_wiped_and_recreated_mid_run_gets_its_liveness_marker_back() {
    let dir = TempDir::new();
    let data = dir.path.join("data");
    let transport = Arc::new(MockTransport::default());
    let mut config = RecorderConfig::new(&data, "T");
    config.rotate_interval = Duration::from_millis(50);
    let recorder = Recorder::launch(config, transport).expect("launch");

    wipe(&data);
    // The rotation tick recreates the tree (`create_dir_all`) but the marker
    // only comes back if the SDK rewrites it.
    let start = std::time::Instant::now();
    let crash = layout::crash_dir(&common::generation_of(&recorder.crash_info_path()));
    let alive = || crash.join(layout::ALIVE_NAME).exists();
    while !alive() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(alive(), "a crash after the wipe must still be recoverable");
    // The lock file went with the tree, so peers (maybe in another pid namespace)
    // can only tell this session is live by its heartbeat.
    assert!(
        crash.join(layout::ALIVE_BEAT_NAME).exists(),
        "the heartbeat file must come back with the marker"
    );
    assert!(recorder.is_degraded(), "the lost window is a degradation");
}

/// A later default can win while an earlier, full one still holds leftovers.
#[cfg(unix)]
#[test]
fn extra_directories_are_recovered_alongside_a_working_data_dir() {
    let dir = TempDir::new();
    let data = dir.path.join("data");
    let full = dir.path.join("full-default");
    std::fs::create_dir_all(&full).unwrap();
    seed_leftovers(&full);

    let transport = Arc::new(MockTransport::default());
    let mut config = RecorderConfig::new(&data, "T");
    config.extra_data_dirs = vec![full.clone()];
    let recorder = Recorder::launch(config, transport.clone()).expect("launch");
    assert_eq!(recorder.storage_mode(), StorageMode::Disk);
    assert_eq!(wait_for_bundles(&transport, 2), 2);
    assert!(bugsee_core::queue::list_pending(&full).is_empty());
}

#[test]
fn signatures_blacklisted_on_disk_are_honoured_in_memory_mode() {
    let dir = TempDir::new();
    let data = dir.path.join("data");
    std::fs::create_dir_all(data.join("queue")).unwrap();
    std::fs::write(data.join("queue").join(".blacklist"), "sig-known\n").unwrap();

    let transport = Arc::new(MockTransport::default());
    let mut config = RecorderConfig::new(&data, "T");
    config.memory_only = Some("write probe failed".into());
    let recorder = Recorder::launch(config, transport.clone()).expect("launch");

    let mut known = manual_upload_meta();
    known.signatures = vec!["sig-known".into()];
    recorder.report(known, None);
    recorder.report(manual_upload_meta(), None);
    assert!(recorder.flush(Duration::from_secs(10)));
    assert_eq!(
        transport.created_requests.lock().unwrap().len(),
        1,
        "only the report without the blacklisted signature is sent"
    );
}

/// A terminal verdict on a queued report in a directory we cannot delete from
/// must not be re-sent on every drain (a flush retries every 20 ms, the uploader
/// polls every 5 s).
#[cfg(unix)]
#[test]
fn terminal_verdicts_on_an_undeletable_queue_are_not_resent() {
    use bugsee_core::model::report::TimeWindow;
    use bugsee_core::reporting::assemble_docs;
    use bugsee_core::TransportError;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Copy)]
    enum Verdict {
        TooManySimilar,
        Duplicate,
        Permanent,
    }
    struct Terminal(Verdict, Arc<AtomicUsize>);
    impl bugsee_core::Transport for Terminal {
        fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
            Ok("token".into())
        }
        fn create_issue(
            &self,
            _: &str,
            _: Option<&str>,
            _: &[u8],
        ) -> Result<String, TransportError> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Err(match self.0 {
                Verdict::TooManySimilar => TransportError::TooManySimilar {
                    signatures: vec!["sig".into()],
                },
                Verdict::Duplicate => TransportError::DuplicateDropped,
                Verdict::Permanent => TransportError::Permanent("rejected".into()),
            })
        }
        fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
            Ok(())
        }
    }

    for verdict in [
        Verdict::TooManySimilar,
        Verdict::Duplicate,
        Verdict::Permanent,
    ] {
        let dir = TempDir::new();
        let data = dir.path.join("data");
        let env = bugsee_core::model::environment::Environment::detect_with(
            "t",
            &Default::default(),
            &Default::default(),
        );
        let queued = assemble_docs(
            Vec::new(),
            TimeWindow { start: 0, end: 1 },
            &manual_upload_meta(),
            &env,
            None,
            &[],
            "T",
            1,
            None,
        )
        .unwrap();
        bugsee_core::queue::enqueue(&data, &queued).unwrap();
        for d in [data.join("queue"), data.clone()] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        if std::fs::write(data.join("probe"), b"x").is_ok() {
            eprintln!("skipped: permission bits are not enforced for this user");
            return;
        }

        let issues = Arc::new(AtomicUsize::new(0));
        let mut config = RecorderConfig::new(&data, "T");
        config.memory_only = Some("write probe failed".into());
        let recorder =
            Recorder::launch(config, Arc::new(Terminal(verdict, issues.clone()))).expect("launch");
        // A flush spins its drain loop until the deadline, the case that stormed.
        let _ = recorder.flush(Duration::from_millis(600));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            issues.load(Ordering::SeqCst),
            1,
            "the verdict is final; the undeletable bundle must not be re-sent"
        );
        drop(recorder);
        restore_permissions(&data);
        restore_permissions(&data.join("queue"));
    }
}

/// A stop that lands while a flush is in its memory pass must not be followed by
/// a (possibly hanging) disk upload: the uploader has to reach its stop arm and
/// give the in-memory backlog its last attempt.
#[test]
fn a_stop_during_a_flush_skips_disk_uploads_so_memory_gets_its_last_attempt() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};

    struct T {
        mem_calls: AtomicUsize,
        mem_in_flight: AtomicBool,
        disk_calls: AtomicUsize,
        delivered: AtomicUsize,
        gate: (Mutex<bool>, Condvar),
    }
    struct Handle(Arc<T>);
    impl bugsee_core::Transport for Handle {
        fn register_session(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            Ok("token".into())
        }
        fn create_issue(
            &self,
            _: &str,
            _: Option<&str>,
            request: &[u8],
        ) -> Result<String, bugsee_core::TransportError> {
            let transient = || bugsee_core::TransportError::Transient("offline".into());
            if String::from_utf8_lossy(request).contains("disk-report") {
                self.0.disk_calls.fetch_add(1, Ordering::SeqCst);
                return Err(transient());
            }
            match self.0.mem_calls.fetch_add(1, Ordering::SeqCst) {
                0 => Err(transient()),
                1 => {
                    // The flush's memory pass: held until the stop has begun.
                    self.0.mem_in_flight.store(true, Ordering::SeqCst);
                    let mut open = self.0.gate.0.lock().unwrap();
                    while !*open {
                        open = self.0.gate.1.wait(open).unwrap();
                    }
                    Err(transient())
                }
                _ => Ok("https://uploads.example/x".into()),
            }
        }
        fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), bugsee_core::TransportError> {
            self.0.delivered.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let start = std::time::Instant::now();
        while !f() {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "timed out: {what}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    let dir = TempDir::new();
    let data = dir.path.join("data");
    std::fs::create_dir_all(&data).unwrap();
    // A queued disk report that is backing off, so only a forced flush tries it.
    {
        use bugsee_core::model::report::TimeWindow;
        let env = bugsee_core::model::environment::Environment::detect_with(
            "t",
            &Default::default(),
            &Default::default(),
        );
        let mut meta = manual_upload_meta();
        meta.summary = Some("disk-report".into());
        let docs = bugsee_core::reporting::assemble_docs(
            Vec::new(),
            TimeWindow { start: 0, end: 1 },
            &meta,
            &env,
            None,
            &[],
            "T",
            1,
            None,
        )
        .unwrap();
        bugsee_core::queue::enqueue(&data, &docs).unwrap();
        for r in bugsee_core::queue::list_pending(&data) {
            bugsee_core::queue::set_meta(&r, 0, epoch_ms() + 3_600_000);
        }
    }

    let state = Arc::new(T {
        mem_calls: AtomicUsize::new(0),
        mem_in_flight: AtomicBool::new(false),
        disk_calls: AtomicUsize::new(0),
        delivered: AtomicUsize::new(0),
        gate: (Mutex::new(false), Condvar::new()),
    });
    let mut config = RecorderConfig::new(&data, "T");
    config.memory_only = Some("test".into());
    let recorder = Recorder::launch(config, Arc::new(Handle(state.clone()))).expect("launch");
    let handle = recorder.handle();

    let mut meta = manual_upload_meta();
    meta.summary = Some("mem-report".into());
    recorder.report(meta, None);
    wait_until("first memory attempt", || {
        state.mem_calls.load(Ordering::SeqCst) >= 1
    });

    // Let the startup/scheduled passes settle; only what follows is the flush's.
    std::thread::sleep(Duration::from_millis(500));
    let disk_before = state.disk_calls.load(Ordering::SeqCst);
    let flusher = std::thread::spawn(move || handle.flush(Duration::from_secs(10)));
    wait_until("flush in its memory pass", || {
        state.mem_in_flight.load(Ordering::SeqCst)
    });
    let stopper = std::thread::spawn(move || drop(recorder));
    // `stopping` is set well within this.
    std::thread::sleep(Duration::from_millis(300));
    *state.gate.0.lock().unwrap() = true;
    state.gate.1.notify_all();
    stopper.join().unwrap();
    assert!(!flusher.join().unwrap());

    assert_eq!(
        state.disk_calls.load(Ordering::SeqCst),
        disk_before,
        "a disk upload was started after the stop"
    );
    assert_eq!(
        state.delivered.load(Ordering::SeqCst),
        1,
        "the stop-time drain must give the memory backlog its last attempt"
    );
}
