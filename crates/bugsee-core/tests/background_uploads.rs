//
//  background_uploads.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A transport whose uploads go on without the process. The report is sent once
//! whatever happens to the process meanwhile, and again when the upload failed or got
//! lost. "Relaunch" is a new recorder on the same directory.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bugsee_core::queue::{self, QueuedReport};
use bugsee_core::reporting::manual_upload_meta;
use bugsee_core::transport::{CreatedIssue, Upload};
use bugsee_core::{uploads, Recorder, RecorderConfig, Transport, TransportError};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = format!("bugsee-background-{}", bugsee_core::util::random_hex(8));
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    /// The one queued report.
    fn queued(&self) -> QueuedReport {
        let mut all = queue::list_pending(&self.0);
        assert_eq!(all.len(), 1);
        all.remove(0)
    }

    fn is_empty(&self) -> bool {
        queue::list_pending(&self.0).is_empty()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The system's transfer service and the server, which both outlive a process.
#[derive(Default)]
struct System {
    /// What was asked of them, in order.
    calls: Mutex<Vec<String>>,
    /// The answer to [`Transport::uploads_in_progress`].
    in_progress: Mutex<Option<Vec<String>>>,
    /// Posted while that is being asked, as a system does on the first contact.
    posted_when_asked: Mutex<Option<(String, Result<(), TransportError>)>>,
    issue_gone: bool,
}

impl System {
    fn call(&self, call: String) {
        self.calls.lock().unwrap().push(call);
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn wait_for(&self, calls: &[&str]) {
        wait(|| self.calls() == calls, || format!("{:?}", self.calls()));
        // And nothing after them.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(self.calls(), calls);
    }
}

impl Transport for System {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Ok("token".into())
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        unreachable!("create_issue_with_id is the one that is called")
    }
    fn create_issue_with_id(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[u8],
    ) -> Result<CreatedIssue, TransportError> {
        self.call("create".into());
        Ok(CreatedIssue {
            endpoint: "first".into(),
            id: Some("issue".into()),
            recording_id: Some("recording".into()),
        })
    }
    fn renew_link(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[u8],
        issue_id: &str,
        recording_id: &str,
    ) -> Result<CreatedIssue, TransportError> {
        self.call(format!("renew {issue_id} {recording_id}"));
        if self.issue_gone {
            return Err(TransportError::IssueGone);
        }
        Ok(CreatedIssue {
            endpoint: "second".into(),
            ..Default::default()
        })
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
        unreachable!("the bundle is on the disk")
    }
    fn upload_file(&self, endpoint: &str, bundle: &Path) -> Result<Upload, TransportError> {
        assert!(bundle.exists());
        self.call(format!("put {endpoint}"));
        Ok(Upload::Started)
    }
    fn uploads_in_progress(&self) -> Option<Vec<String>> {
        self.call("ask".into());
        if let Some((name, outcome)) = self.posted_when_asked.lock().unwrap().take() {
            uploads::finished(&name, outcome);
        }
        self.in_progress.lock().unwrap().clone()
    }
}

fn wait(done: impl Fn() -> bool, state: impl Fn() -> String) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(10), "{}", state());
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn launch(dir: &TempDir, system: &Arc<System>) -> Recorder {
    let mut config = RecorderConfig::new(&dir.0, "TOKEN");
    config.upload_backoff_base = Duration::ZERO;
    Recorder::launch(config, system.clone()).unwrap()
}

/// Launch, report, and let the system have the bundle.
fn report(dir: &TempDir, system: &Arc<System>) -> Recorder {
    let recorder = launch(dir, system);
    recorder.report(manual_upload_meta(), None);
    system.wait_for(&["create", "put first"]);
    recorder
}

fn finish(recorder: &Recorder, name: &str, outcome: Result<(), TransportError>) {
    uploads::finished(name, outcome);
    let_it_run(recorder);
}

/// Several passes of the uploader, forced and not.
fn let_it_run(recorder: &Recorder) {
    recorder.handle().wake_uploader();
    recorder.flush(Duration::from_millis(200));
}

#[test]
fn a_report_waits_for_its_upload_and_is_settled_by_it() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let recorder = report(&dir, &system);
    let queued = dir.queued();
    assert!(queue::is_uploading(&queued));
    let_it_run(&recorder);
    system.wait_for(&["create", "put first"]);

    finish(&recorder, &queue::bundle_name(&queued), Ok(()));
    assert!(recorder.flush(Duration::from_secs(5)));
    assert!(dir.is_empty());
    assert!(
        std::fs::read_dir(queue::queue_dir(&dir.0)).unwrap().count() == 0,
        "no file of it is left"
    );
}

#[test]
fn a_failed_upload_is_started_again_for_the_same_issue() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let recorder = report(&dir, &system);
    let name = queue::bundle_name(&dir.queued());

    // The link still works.
    finish(
        &recorder,
        &name,
        Err(TransportError::Transient("reset".into())),
    );
    system.wait_for(&["create", "put first", "put first"]);
    assert_eq!(queue::retry_count(&dir.queued()), 1, "it was an attempt");

    // The link has expired.
    finish(&recorder, &name, Err(TransportError::LinkExpired));
    let renewed = [
        "create",
        "put first",
        "put first",
        "renew issue recording",
        "put second",
    ];
    system.wait_for(&renewed);

    // It expires again: a renewal does not have to repeat the ids.
    finish(&recorder, &name, Err(TransportError::LinkExpired));
    system.wait_for(&[&renewed[..], &renewed[3..]].concat());
    finish(&recorder, &name, Ok(()));
    assert!(recorder.flush(Duration::from_secs(5)));
}

#[test]
fn an_issue_that_is_gone_is_made_again() {
    let system = System {
        issue_gone: true,
        ..Default::default()
    };
    let (dir, system) = (TempDir::new(), Arc::new(system));
    let recorder = report(&dir, &system);
    let name = queue::bundle_name(&dir.queued());
    finish(&recorder, &name, Err(TransportError::LinkExpired));
    system.wait_for(&[
        "create",
        "put first",
        "renew issue recording",
        "create",
        "put first",
    ]);
}

#[test]
fn a_relaunch_leaves_an_upload_in_progress_alone() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let recorder = report(&dir, &system);
    drop(recorder);

    let name = queue::bundle_name(&dir.queued());
    *system.in_progress.lock().unwrap() = Some(vec!["other".into(), name.clone()]);
    let recorder = launch(&dir, &system);
    let_it_run(&recorder);
    system.wait_for(&["create", "put first", "ask"]);
    finish(&recorder, &name, Ok(()));
    assert!(recorder.flush(Duration::from_secs(5)));
    assert!(dir.is_empty());
    assert_eq!(system.calls().len(), 3);
}

#[test]
fn an_upload_that_ended_between_two_launches_is_settled() {
    for posted_when_asked in [false, true] {
        let (dir, system) = (TempDir::new(), Arc::new(System::default()));
        drop(report(&dir, &system));
        let name = queue::bundle_name(&dir.queued());
        // The system does not list it any more, so without the outcome it looks lost.
        *system.in_progress.lock().unwrap() = Some(Vec::new());
        let mut calls = vec!["create", "put first"];
        if posted_when_asked {
            calls.push("ask");
            *system.posted_when_asked.lock().unwrap() = Some((name, Ok(())));
        } else {
            uploads::finished(&name, Ok(()));
        }
        let recorder = launch(&dir, &system);
        assert!(recorder.flush(Duration::from_secs(5)));
        assert!(dir.is_empty());
        system.wait_for(&calls);
    }
}

#[test]
fn a_lost_upload_is_started_again_and_an_unknown_one_is_not() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    drop(report(&dir, &system));

    let recorder = launch(&dir, &system);
    let_it_run(&recorder);
    system.wait_for(&["create", "put first", "ask"]);
    drop(recorder);

    *system.in_progress.lock().unwrap() = Some(Vec::new());
    let _recorder = launch(&dir, &system);
    system.wait_for(&["create", "put first", "ask", "ask", "put first"]);
}

#[test]
fn another_process_leaves_it_alone() {
    // Two recorders stand in for two processes: claims tell them apart as well.
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let first = report(&dir, &system);
    *system.in_progress.lock().unwrap() = Some(Vec::new());
    let second = launch(&dir, &system);
    let_it_run(&second);
    system.wait_for(&["create", "put first"]);
    finish(&first, &queue::bundle_name(&dir.queued()), Ok(()));
    assert!(first.flush(Duration::from_secs(5)));
    assert!(dir.is_empty());
}

/// A transport that waits for its uploads, as the built-in one does.
#[derive(Default)]
struct Waits {
    calls: Mutex<Vec<String>>,
    /// The outcomes of the uploads to come.
    outcomes: Mutex<Vec<Result<(), TransportError>>>,
}

impl Transport for Waits {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Ok("token".into())
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        unreachable!("create_issue_with_id is the one that is called")
    }
    fn create_issue_with_id(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[u8],
    ) -> Result<CreatedIssue, TransportError> {
        self.calls.lock().unwrap().push("create".into());
        Ok(CreatedIssue {
            endpoint: "first".into(),
            id: Some("issue".into()),
            recording_id: Some("recording".into()),
        })
    }
    fn renew_link(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[u8],
        issue_id: &str,
        recording_id: &str,
    ) -> Result<CreatedIssue, TransportError> {
        let call = format!("renew {issue_id} {recording_id}");
        self.calls.lock().unwrap().push(call);
        Ok(CreatedIssue {
            endpoint: "second".into(),
            ..Default::default()
        })
    }
    fn upload_bundle(&self, endpoint: &str, _: &[u8]) -> Result<(), TransportError> {
        self.calls.lock().unwrap().push(format!("put {endpoint}"));
        self.outcomes.lock().unwrap().remove(0)
    }
}

#[test]
fn an_expired_link_does_not_make_a_second_issue() {
    let dir = TempDir::new();
    let transport = Arc::new(Waits::default());
    *transport.outcomes.lock().unwrap() = vec![
        Err(TransportError::Transient("reset".into())),
        Err(TransportError::LinkExpired),
        Ok(()),
    ];
    let mut config = RecorderConfig::new(&dir.0, "TOKEN");
    config.upload_backoff_base = Duration::ZERO;
    let recorder = Recorder::launch(config, transport.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    assert!(recorder.flush(Duration::from_secs(10)));
    assert!(dir.is_empty());
    assert_eq!(
        *transport.calls.lock().unwrap(),
        [
            "create",
            "put first",
            "put first",
            "renew issue recording",
            "put second"
        ]
    );
}

/// Which way an upload goes wrong, or on.
enum Way {
    /// The host waits for it and says that there was no answer.
    Offline,
    /// The storage is busy, and the host waits for its answer.
    Busy,
    /// The storage refuses every link. The server gives no ids.
    Refused,
    /// The same, but the host takes the bundle and tells it afterwards.
    RefusedLater,
    /// The storage says 400 to every upload.
    Doubtful,
    /// The same, but the host takes the bundle and tells it afterwards.
    DoubtfulLater,
    /// The host takes it, and at that moment another process has the other report taken.
    WithPeer,
}

struct Odd {
    way: Mutex<Way>,
    ids: bool,
    calls: Mutex<Vec<String>>,
    listed: Mutex<Vec<String>>,
}

impl Odd {
    fn new(way: Way, ids: bool) -> Arc<Self> {
        Arc::new(Odd {
            way: Mutex::new(way),
            ids,
            calls: Mutex::default(),
            listed: Mutex::default(),
        })
    }

    fn count(&self, call: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| *c == call)
            .count()
    }
}

impl Transport for Odd {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Ok("token".into())
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        unreachable!("create_issue_with_id is the one that is called")
    }
    fn create_issue_with_id(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[u8],
    ) -> Result<CreatedIssue, TransportError> {
        self.calls.lock().unwrap().push("create".into());
        Ok(CreatedIssue {
            endpoint: "link".into(),
            id: self.ids.then(|| "issue".into()),
            recording_id: self.ids.then(|| "recording".into()),
        })
    }
    fn renew_link(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[u8],
        _: &str,
        _: &str,
    ) -> Result<CreatedIssue, TransportError> {
        self.calls.lock().unwrap().push("renew".into());
        Ok(CreatedIssue {
            endpoint: "link".into(),
            ..Default::default()
        })
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
        self.calls.lock().unwrap().push("put".into());
        Err(match *self.way.lock().unwrap() {
            Way::Doubtful => TransportError::LinkDoubtful("http 400".into()),
            _ => TransportError::Transient("http 503".into()),
        })
    }
    fn upload_file(&self, _: &str, bundle: &Path) -> Result<Upload, TransportError> {
        self.calls.lock().unwrap().push("put".into());
        let name = |path: &Path| path.file_name().unwrap().to_str().unwrap().to_string();
        match *self.way.lock().unwrap() {
            Way::Offline => {
                let offline = TransportError::Transient("offline".into());
                uploads::finished(&name(bundle), Err(offline));
                Ok(Upload::Started)
            }
            Way::Busy => Err(TransportError::Transient("http 503".into())),
            Way::Refused => Err(TransportError::LinkExpired),
            Way::RefusedLater => {
                uploads::finished(&name(bundle), Err(TransportError::LinkExpired));
                Ok(Upload::Started)
            }
            Way::Doubtful => Err(TransportError::LinkDoubtful("http 400".into())),
            Way::DoubtfulLater => {
                let doubtful = TransportError::LinkDoubtful("http 400".into());
                uploads::finished(&name(bundle), Err(doubtful));
                Ok(Upload::Started)
            }
            Way::WithPeer => {
                let data_dir = bundle.parent().unwrap().parent().unwrap();
                for other in queue::list_pending(data_dir) {
                    if other.bundle != bundle {
                        self.listed.lock().unwrap().push(name(&other.bundle));
                    }
                }
                Ok(Upload::Started)
            }
        }
    }
    fn uploads_in_progress(&self) -> Option<Vec<String>> {
        Some(self.listed.lock().unwrap().clone())
    }
}

#[test]
fn an_offline_flush_does_not_use_up_the_attempts() {
    let (dir, host) = (TempDir::new(), Odd::new(Way::Offline, true));
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    for _ in 0..3 {
        assert!(!recorder.flush(Duration::from_millis(400)));
    }
    assert!(dir.queued().bundle.exists());
    assert!(queue::retry_count(&dir.queued()) <= 1);
    // At most one per flush, and one of the pass that the report woke.
    assert!(host.count("put") <= 4, "{}", host.count("put"));
}

#[test]
fn a_refused_new_link_is_not_asked_for_again_and_again() {
    for way in [Way::Refused, Way::RefusedLater] {
        let (dir, host) = (TempDir::new(), Odd::new(way, true));
        let recorder =
            Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host.clone()).unwrap();
        recorder.report(manual_upload_meta(), None);
        // Longer than the pause between two attempts of a flush.
        assert!(!recorder.flush(Duration::from_millis(2500)));
        assert_eq!(host.count("create"), 1);
        assert_eq!(host.count("renew"), 1, "the next one waits for the backoff");
        assert_eq!(host.count("put"), 2);
        assert!(dir.queued().bundle.exists(), "kept for later");
    }

    // Without ids each attempt would be a new issue.
    let (dir, host) = (TempDir::new(), Odd::new(Way::Refused, false));
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    recorder.flush(Duration::from_millis(400));
    assert_eq!(host.count("create"), 1);
    assert!(dir.is_empty());
}

#[test]
fn a_storage_that_always_says_400_gets_one_other_link_in_a_flush() {
    for (way, in_memory) in [
        (Way::Doubtful, false),
        (Way::Doubtful, true),
        (Way::DoubtfulLater, false),
    ] {
        let (dir, host) = (TempDir::new(), Odd::new(way, true));
        let mut config = RecorderConfig::new(&dir.0, "TOKEN");
        config.memory_only = in_memory.then(|| "test".into());
        let recorder = Recorder::launch(config, host.clone()).unwrap();
        recorder.report(manual_upload_meta(), None);
        assert!(!recorder.flush(Duration::from_millis(4500)));
        assert_eq!(host.count("create"), 1);
        // The first link is tried again after a moment, since it may have been the
        // connection.
        let (renewals, puts) = (host.count("renew"), host.count("put"));
        assert!(renewals <= 1, "{renewals}");
        assert!((2..=4).contains(&puts), "{puts}");
    }
}

/// Refuses every upload, after a time that is longer than the backoff.
#[derive(Default)]
struct SlowRefusal(Mutex<Vec<(Instant, Instant)>>);

impl Transport for SlowRefusal {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Ok("token".into())
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        unreachable!("create_issue_with_id is the one that is called")
    }
    fn create_issue_with_id(
        &self,
        _: &str,
        _: Option<&str>,
        _: &[u8],
    ) -> Result<CreatedIssue, TransportError> {
        Ok(CreatedIssue {
            endpoint: "link".into(),
            id: Some("issue".into()),
            recording_id: Some("recording".into()),
        })
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
        let begin = Instant::now();
        std::thread::sleep(Duration::from_millis(1200));
        self.0.lock().unwrap().push((begin, Instant::now()));
        Err(TransportError::LinkExpired)
    }
}

#[test]
fn the_pause_after_a_slow_refusal_begins_at_its_end_in_memory_too() {
    let (dir, slow) = (TempDir::new(), Arc::new(SlowRefusal::default()));
    let mut config = RecorderConfig::new(&dir.0, "TOKEN");
    config.memory_only = Some("test".into());
    config.upload_backoff_base = Duration::from_secs(1);
    let recorder = Recorder::launch(config, slow.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    wait(|| slow.0.lock().unwrap().len() == 1, || "no upload".into());
    recorder.flush(Duration::from_millis(4500));
    let uploads = slow.0.lock().unwrap();
    assert!(uploads.len() >= 2, "{}", uploads.len());
    for pair in uploads.windows(2) {
        let pause = pair[1].0 - pair[0].1;
        assert!(pause >= Duration::from_millis(900), "{pause:?}");
    }
}

/// Panics before any upload, and when it is asked.
#[derive(Default)]
struct Panics(Mutex<usize>);

impl Transport for Panics {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        *self.0.lock().unwrap() += 1;
        panic!("register_session")
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        unreachable!("there is no session")
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
        panic!("upload_bundle")
    }
    fn uploads_in_progress(&self) -> Option<Vec<String>> {
        panic!("uploads_in_progress")
    }
}

#[test]
fn a_flush_pauses_after_a_transport_that_panics() {
    for in_memory in [false, true] {
        let (dir, panics) = (TempDir::new(), Arc::new(Panics::default()));
        let mut config = RecorderConfig::new(&dir.0, "TOKEN");
        config.memory_only = in_memory.then(|| "test".into());
        let recorder = Recorder::launch(config, panics.clone()).unwrap();
        recorder.report(manual_upload_meta(), None);
        assert!(!recorder.flush(Duration::from_millis(2500)));
        let calls = *panics.0.lock().unwrap();
        assert!((2..=5).contains(&calls), "{calls}");
    }
}

#[test]
fn a_transport_that_panics_when_asked_does_not_hold_up_the_other_reports() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    drop(report(&dir, &system));
    let marked = dir.queued();
    drop(report_one_more(&dir));
    let other = queue::list_pending(&dir.0)
        .into_iter()
        .find(|r| r.bundle != marked.bundle)
        .unwrap();
    // The launch in between has settled it.
    queue::set_uploading(&marked, false, true);
    let count = |r: &QueuedReport| queue::retry_count(r);
    let before = (count(&marked), count(&other));
    let _recorder = Recorder::launch(
        RecorderConfig::new(&dir.0, "TOKEN"),
        Arc::new(Panics::default()),
    )
    .unwrap();
    wait(
        || count(&other) > before.1,
        || "the other report had no attempt".into(),
    );
    assert!(queue::is_uploading(&marked), "nobody knows yet");
    assert_eq!(count(&marked), before.0);
}

#[test]
fn a_flush_renews_a_kept_link_that_is_refused_later() {
    let (dir, host) = (TempDir::new(), Odd::new(Way::Busy, true));
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    assert!(!recorder.flush(Duration::from_millis(400)));
    let puts = host.count("put");

    *host.way.lock().unwrap() = Way::RefusedLater;
    assert!(!recorder.flush(Duration::from_millis(3500)));
    assert_eq!(host.count("create"), 1);
    assert_eq!(host.count("renew"), 1, "at once for the old link only");
    assert_eq!(host.count("put"), puts + 2);
}

#[test]
fn an_upload_that_a_peer_started_during_the_pass_is_not_lost() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let recorder = launch(&dir, &system);
    recorder.report(manual_upload_meta(), None);
    recorder.report(manual_upload_meta(), None);
    assert!(recorder.flush(Duration::from_secs(5)));
    drop(recorder);

    let host = Odd::new(Way::WithPeer, true);
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host.clone()).unwrap();
    assert!(recorder.flush(Duration::from_secs(5)));
    assert_eq!(host.count("put"), 1, "the other one is in progress");
}

#[test]
fn the_kept_link_is_readable_for_older_versions() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    drop(report(&dir, &system));
    let queued = dir.queued();
    let sidecar = |kind: &str| {
        let mut path = queued.bundle.clone().into_os_string();
        path.push(format!(".{kind}"));
        std::fs::read_to_string(path)
    };
    assert_eq!(sidecar("endpoint").unwrap(), "first", "the bare URL");
    assert_eq!(sidecar("issue").unwrap(), "issue\nrecording");
    let mut link = queue::link(&queued);
    assert_eq!(link.issue_id.as_deref(), Some("issue"));
    link.endpoint = None;
    queue::set_link(&queued, &link);
    assert!(sidecar("endpoint").is_err(), "no URL, no file");
    assert_eq!(queue::link(&queued), link);
}

#[test]
fn short_flushes_do_not_use_up_the_attempts_of_uploads_that_fail_later() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    // The usual backoff.
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), system.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    // More than the cap of 60: each flush starts the upload, which fails after it.
    for _ in 0..70 {
        assert!(recorder.flush(Duration::from_secs(5)));
        let name = queue::bundle_name(&dir.queued());
        uploads::finished(&name, Err(TransportError::Transient("offline".into())));
        recorder.handle().wake_uploader();
        wait(
            || !queue::is_uploading(&dir.queued()),
            || "the failure is not settled".into(),
        );
    }
    let puts = system.calls().iter().filter(|c| *c == "put first").count();
    assert!(puts >= 70, "{puts}");
    assert_eq!(queue::retry_count(&dir.queued()), 1);
}

#[test]
fn a_flush_tries_again_after_a_moment() {
    for way in [Way::Offline, Way::Busy] {
        let (dir, host) = (TempDir::new(), Odd::new(way, true));
        let recorder =
            Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host.clone()).unwrap();
        recorder.report(manual_upload_meta(), None);
        assert!(!recorder.flush(Duration::from_millis(2500)));
        let puts = host.count("put");
        assert!((2..=5).contains(&puts), "{puts}");
        assert_eq!(host.count("create"), 1);
    }
}

#[test]
fn a_flush_without_a_disk_tries_again_after_a_moment_too() {
    let (dir, host) = (TempDir::new(), Odd::new(Way::Busy, true));
    let mut config = RecorderConfig::new(&dir.0, "TOKEN");
    config.memory_only = Some("test".into());
    let recorder = Recorder::launch(config, host.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    assert!(!recorder.flush(Duration::from_millis(2500)));
    let puts = host.count("put");
    assert!((2..=5).contains(&puts), "{puts}");
    assert_eq!(host.count("create"), 1);
}

#[test]
fn uploads_that_get_lost_every_time_use_up_the_attempts() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    *system.in_progress.lock().unwrap() = Some(Vec::new());
    drop(report(&dir, &system));
    let mut launches = 0;
    while !dir.is_empty() {
        launches += 1;
        assert!(launches <= 60, "{}", queue::retry_count(&dir.queued()));
        let config = RecorderConfig::new(&dir.0, "TOKEN");
        let recorder = Recorder::launch(config, system.clone()).unwrap();
        assert!(recorder.flush(Duration::from_secs(5)));
    }
    let puts = system.calls().iter().filter(|c| *c == "put first").count();
    assert_eq!(puts, 60);
}

#[test]
fn a_flush_does_not_wait_for_an_upload_of_another_process() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let _first = report(&dir, &system);
    let second = launch(&dir, &system);
    let start = Instant::now();
    assert!(second.flush(Duration::from_secs(5)));
    assert!(start.elapsed() < Duration::from_secs(3));
    system.wait_for(&["create", "put first"]);
}

#[test]
fn a_new_link_is_asked_for_after_two_doubtful_answers() {
    let doubtful = || Err(TransportError::LinkDoubtful("http 400".into()));
    let expected = [
        "create",
        "put first",
        "put first",
        "renew issue recording",
        "put second",
    ];

    let (dir, transport) = (TempDir::new(), Arc::new(Waits::default()));
    *transport.outcomes.lock().unwrap() = vec![doubtful(), doubtful(), Ok(())];
    let mut config = RecorderConfig::new(&dir.0, "TOKEN");
    config.upload_backoff_base = Duration::ZERO;
    let recorder = Recorder::launch(config, transport.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    assert!(recorder.flush(Duration::from_secs(10)));
    assert_eq!(*transport.calls.lock().unwrap(), expected);

    // The same when the outcomes come later, and one of another kind in between starts
    // the count again.
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let recorder = report(&dir, &system);
    let name = queue::bundle_name(&dir.queued());
    finish(&recorder, &name, doubtful());
    system.wait_for(&expected[..3]);
    let reset = Err(TransportError::Transient("reset".into()));
    finish(&recorder, &name, reset);
    let mut calls = expected[..3].to_vec();
    calls.push("put first");
    system.wait_for(&calls);
    finish(&recorder, &name, doubtful());
    calls.push("put first");
    system.wait_for(&calls);
    finish(&recorder, &name, doubtful());
    calls.extend(&expected[3..]);
    system.wait_for(&calls);
}

#[test]
fn an_old_link_is_renewed_without_the_backoff_and_a_new_one_is_not() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    drop(report(&dir, &system));
    let name = queue::bundle_name(&dir.queued());

    // The upload of the first launch had a new link; that of the second has the kept one.
    let launch = || {
        let config = RecorderConfig::new(&dir.0, "TOKEN");
        Recorder::launch(config, system.clone()).unwrap()
    };
    uploads::finished(&name, Err(TransportError::Transient("reset".into())));
    let recorder = launch();
    system.wait_for(&["create", "put first", "put first"]);

    // No flush here: that would not wait for the backoff in any case.
    let refuse = || {
        uploads::finished(&name, Err(TransportError::LinkExpired));
        recorder.handle().wake_uploader();
    };
    refuse();
    let renewed = [
        "create",
        "put first",
        "put first",
        "renew issue recording",
        "put second",
    ];
    system.wait_for(&renewed);
    refuse();
    wait(
        || !queue::is_uploading(&dir.queued()),
        || "the refusal is not settled".into(),
    );
    system.wait_for(&renewed);
}

/// Takes its time to say that there is no network.
#[derive(Default)]
struct Slow(Mutex<usize>);

impl Transport for Slow {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Ok("token".into())
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        Ok("link".into())
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
        *self.0.lock().unwrap() += 1;
        std::thread::sleep(Duration::from_millis(2500));
        Err(TransportError::Transient("offline".into()))
    }
}

#[test]
fn a_pass_does_not_go_on_after_a_stop() {
    let dir = TempDir::new();
    for _ in 0..3 {
        drop(report_one_more(&dir));
    }
    let slow = Arc::new(Slow::default());
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), slow.clone()).unwrap();
    wait(|| *slow.0.lock().unwrap() == 1, || "no attempt".into());
    // It gives up waiting for the call.
    drop(recorder);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(*slow.0.lock().unwrap(), 1);
    assert_eq!(queue::list_pending(&dir.0).len(), 3);
}

/// A launch that leaves one more report in the queue.
fn report_one_more(dir: &TempDir) -> Recorder {
    let before = queue::list_pending(&dir.0).len();
    let host = Odd::new(Way::Busy, true);
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host).unwrap();
    recorder.report(manual_upload_meta(), None);
    wait(
        || queue::list_pending(&dir.0).len() > before,
        || "no report".into(),
    );
    recorder
}

#[test]
fn a_report_in_memory_gets_a_last_attempt_at_stop() {
    let (dir, host) = (TempDir::new(), Odd::new(Way::Busy, true));
    let mut config = RecorderConfig::new(&dir.0, "TOKEN");
    config.memory_only = Some("test".into());
    let recorder = Recorder::launch(config, host.clone()).unwrap();
    recorder.report(manual_upload_meta(), None);
    wait(|| host.count("put") == 1, || "no attempt".into());
    drop(recorder);
    assert_eq!(host.count("put"), 2);
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_upload_url() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let _recorder = report(&dir, &system);
    let mut path = dir.queued().bundle.into_os_string();
    path.push(".endpoint");
    let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(), 0o600);
    // One that an older version has left.
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
    queue::set_link(&dir.queued(), &queue::link(&dir.queued()));
    assert_eq!(mode(), 0o600);
    assert_eq!(
        queue::link(&dir.queued()).endpoint.as_deref(),
        Some("first")
    );
}

#[test]
fn a_stop_right_after_a_report_still_sends_it() {
    let (dir, transport) = (TempDir::new(), Arc::new(Waits::default()));
    *transport.outcomes.lock().unwrap() = vec![Ok(()), Ok(()), Ok(())];
    let config = RecorderConfig::new(&dir.0, "TOKEN");
    let recorder = Recorder::launch(config, transport.clone()).unwrap();
    for _ in 0..3 {
        recorder.report(manual_upload_meta(), None);
    }
    drop(recorder);
    assert!(dir.is_empty());
}

#[test]
fn deaths_in_the_middle_of_a_put_do_not_use_up_the_attempts() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    *system.in_progress.lock().unwrap() = Some(Vec::new());
    drop(report(&dir, &system));
    for launches in 1..=70 {
        // What a process leaves that is killed while it sends the bundle itself.
        queue::set_uploading(&dir.queued(), false, false);
        let config = RecorderConfig::new(&dir.0, "TOKEN");
        let recorder = Recorder::launch(config, system.clone()).unwrap();
        assert!(recorder.flush(Duration::from_secs(5)));
        let puts = system.calls().iter().filter(|c| *c == "put first").count();
        assert_eq!(puts, 1 + launches);
    }
    assert_eq!(queue::retry_count(&dir.queued()), 0);
}

#[test]
fn a_launch_costs_one_attempt_at_most() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    drop(report(&dir, &system));
    // It got lost, and sending it again fails, too.
    let host = Odd::new(Way::Busy, true);
    let _recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host.clone()).unwrap();
    wait(|| host.count("put") == 1, || "no attempt".into());
    wait(
        || !queue::is_uploading(&dir.queued()),
        || "not settled".into(),
    );
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(queue::retry_count(&dir.queued()), 1);
}

#[test]
fn a_new_link_that_is_refused_in_the_same_pass_waits_for_the_backoff() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    drop(report(&dir, &system));
    queue::set_uploading(&dir.queued(), false, true);
    let name = queue::bundle_name(&dir.queued());
    uploads::finished(&name, Err(TransportError::LinkExpired));
    let host = Odd::new(Way::Refused, true);
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "TOKEN"), host.clone()).unwrap();
    for _ in 0..3 {
        recorder.handle().wake_uploader();
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(host.count("renew"), 1);
    assert_eq!(host.count("put"), 1);
    assert_eq!(queue::retry_count(&dir.queued()), 1);
}

#[test]
fn an_old_link_that_does_not_exist_any_more_is_renewed_too() {
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    let recorder = report(&dir, &system);
    let name = queue::bundle_name(&dir.queued());
    let reset = Err(TransportError::Transient("reset".into()));
    finish(&recorder, &name, reset);
    let gone = || Err(TransportError::Permanent("http 404".into()));
    finish(&recorder, &name, gone());
    system.wait_for(&[
        "create",
        "put first",
        "put first",
        "renew issue recording",
        "put second",
    ]);
    // A new one that is refused like that ends the report.
    finish(&recorder, &name, gone());
    assert!(recorder.flush(Duration::from_secs(5)));
    assert!(dir.is_empty());
}

#[cfg(unix)]
#[test]
fn a_mark_that_cannot_be_removed_does_not_hold_the_report_back() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, system) = (TempDir::new(), Arc::new(System::default()));
    drop(report(&dir, &system));
    let queue_dir = queue::queue_dir(&dir.0);
    let mode =
        |mode| std::fs::set_permissions(&queue_dir, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o555);
    if std::fs::write(queue_dir.join("probe"), "").is_ok() {
        mode(0o755);
        return; // root: the mode does not count
    }
    let transport = Arc::new(Waits::default());
    *transport.outcomes.lock().unwrap() = vec![Ok(())];
    let config = RecorderConfig::new(&dir.0, "TOKEN");
    let recorder = Recorder::launch(config, transport.clone()).unwrap();
    recorder.flush(Duration::from_secs(5));
    drop(recorder);
    mode(0o755);
    assert_eq!(*transport.calls.lock().unwrap(), ["put first"]);
}
