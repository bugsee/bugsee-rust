//
//  record_queue.rs
//  bugsee
//
//  Copyright © 2027 Bugsee. All rights reserved.
//

//! Records made through the queue, followed into the delivered report.

use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bugsee::core::model::enums::{BreadcrumbLevel, LogSource};
use bugsee::core::{MockTransport, Record, RecordData, RecordOutcome};
use bugsee::{Bugsee, LaunchOptions, LogLevel};
use serde_json::Value;
use zip::ZipArchive;

/// The SDK is a process-wide singleton, so these tests cannot overlap.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        Dir(std::env::temp_dir().join(format!(
            "bugsee-record-{}",
            bugsee::core::util::random_hex(8)
        )))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn options(dir: &Dir, mock: &Arc<MockTransport>) -> LaunchOptions {
    LaunchOptions::new("APP_TOKEN")
        .data_dir(&dir.0)
        .system_telemetry(false)
        .with_transport(mock.clone())
}

fn log(message: &str) -> RecordOutcome {
    Bugsee::record(&Record::now(RecordData::Log {
        level: LogLevel::Info,
        source: LogSource::Custom,
        tag: None,
        message: message.as_bytes(),
    }))
}

fn crumb(message: &str, filter: bool) -> RecordOutcome {
    let mut record = Record::now(RecordData::Breadcrumb {
        level: BreadcrumbLevel::Info,
        message: Some(message.as_bytes()),
        category: None,
        crumb_type: None,
        data: None,
    });
    record.filter = filter;
    Bugsee::record(&record)
}

/// The events of one channel of the bundle, and its raw text.
fn channel(bundle: &[u8], name: &str) -> (Vec<Value>, String) {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("zip");
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).expect("entry");
        if !entry.name().unwrap().ends_with(&format!(".{name}.json")) {
            continue;
        }
        let mut raw = String::new();
        entry.read_to_string(&mut raw).expect("read");
        let v: Value = serde_json::from_str(&raw).expect("json");
        let events = v["events"]
            .as_array()
            .or_else(|| v["transactions"].as_array())
            .cloned()
            .unwrap_or_default();
        return (events, raw);
    }
    (Vec::new(), String::new())
}

fn report(mock: &Arc<MockTransport>) -> Vec<u8> {
    let before = mock.uploaded_bundles.lock().unwrap().len();
    Bugsee::upload();
    assert!(Bugsee::flush(Duration::from_secs(10)), "flush");
    let bundles = mock.uploaded_bundles.lock().unwrap();
    assert_eq!(bundles.len(), before + 1);
    bundles[before].clone()
}

#[test]
fn records_of_every_kind_reach_the_report_and_are_scrubbed() {
    let _serial = serial();
    let dir = Dir::new();
    let mock = Arc::new(MockTransport::default());
    assert_eq!(log("too early"), RecordOutcome::Closed);
    assert!(!Bugsee::is_recording());
    let guard = Bugsee::launch_with(options(&dir, &mock).record_queue(true)).expect("launch");
    assert!(Bugsee::is_recording());

    assert_eq!(log("raw line"), RecordOutcome::Queued);
    Bugsee::log(LogLevel::Info, "rust line");
    for data in [
        RecordData::Event {
            name: b"raw_event",
            params: Some(br#"{"n":1}"#),
        },
        RecordData::Trace {
            name: b"raw_trace",
            value: b"7",
            json: true,
        },
        RecordData::Network {
            event: br#"{"id":"9","stage":"before","method":"POST",
                "url":"https://user:hunter2@example.test/x?token=sekrit-token-1",
                "headers":{"Authorization":"Bearer sekrit-token-2",
                           "content-type":"application/json"}}"#,
            body: Some(br#"{"password":"sekrit-password-3","q":"visible"}"#),
        },
        RecordData::Network {
            event: br#"{"id":"10","stage":"before","url":"https://example.test/y"}"#,
            body: Some(b"login=a&password=sekrit-password-4"),
        },
    ] {
        assert_eq!(Bugsee::record(&Record::now(data)), RecordOutcome::Queued);
    }
    assert_eq!(crumb("raw_crumb", false), RecordOutcome::Queued);

    let bundle = report(&mock);
    let (logs, _) = channel(&bundle, "log");
    let messages: Vec<_> = logs.iter().filter_map(|l| l["message"].as_str()).collect();
    assert!(messages.contains(&"raw line"), "{messages:?}");
    assert!(messages.contains(&"rust line"), "{messages:?}");
    let (events, _) = channel(&bundle, "events.user");
    assert_eq!(events[0]["name"], "raw_event");
    assert_eq!(events[0]["params"]["n"], 1);
    let (traces, _) = channel(&bundle, "traces.user");
    assert_eq!(traces[0]["value"], 7);
    let (crumbs, _) = channel(&bundle, "breadcrumbs");
    assert_eq!(crumbs[0]["message"], "raw_crumb");
    let (network, raw) = channel(&bundle, "network");
    assert_eq!(network.len(), 2, "{raw}");
    assert!(raw.contains("visible"), "{raw}");
    assert!(!raw.contains("sekrit") && !raw.contains("hunter2"), "{raw}");
    drop(guard);
    assert_eq!(log("after stop"), RecordOutcome::Closed);
}

#[test]
fn without_the_option_there_is_no_queue_and_rust_capture_is_as_before() {
    let _serial = serial();
    let dir = Dir::new();
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(options(&dir, &mock)).expect("launch");
    assert_eq!(log("no queue"), RecordOutcome::Closed);
    assert!(!Bugsee::is_recording());
    Bugsee::event("rust_event");
    let bundle = report(&mock);
    assert_eq!(channel(&bundle, "events.user").0[0]["name"], "rust_event");
    assert!(channel(&bundle, "log").0.is_empty());
    drop(guard);
}

#[test]
fn pause_stop_and_relaunch() {
    let _serial = serial();
    let dir = Dir::new();
    let mock = Arc::new(MockTransport::default());
    for round in 0..5 {
        let guard = Bugsee::launch_with(options(&dir, &mock).record_queue(true)).expect("launch");
        Bugsee::pause();
        assert!(!Bugsee::is_recording());
        assert_eq!(log("paused"), RecordOutcome::Paused);
        Bugsee::resume();
        assert_eq!(log(&format!("round {round}")), RecordOutcome::Queued);
        let (logs, _) = channel(&report(&mock), "log");
        let messages: Vec<_> = logs.iter().filter_map(|l| l["message"].as_str()).collect();
        assert_eq!(messages, [format!("round {round}")]);
        match round % 2 {
            0 => drop(guard),
            _ => {
                Bugsee::shutdown(Duration::from_secs(5));
                drop(guard);
            }
        }
        assert_eq!(log("down"), RecordOutcome::Closed);
        // Each round gets a fresh window.
        let _ = std::fs::remove_dir_all(&dir.0);
    }
}

#[test]
fn the_filter_runs_on_the_worker_and_only_when_asked() {
    let _serial = serial();
    let dir = Dir::new();
    let mock = Arc::new(MockTransport::default());
    let caller = std::thread::current().id();
    let on_caller = Arc::new(AtomicBool::new(false));
    let flag = on_caller.clone();
    let guard = Bugsee::launch_with(options(&dir, &mock).record_queue(true).before_breadcrumb(
        move |mut c| {
            if std::thread::current().id() == caller {
                flag.store(true, Ordering::SeqCst);
            }
            match c.message.as_deref() {
                Some("drop me") => None,
                Some("panic") => panic!("filter"),
                _ => {
                    c.category = Some("filtered".into());
                    Some(c)
                }
            }
        },
    ))
    .expect("launch");
    crumb("as it is", false);
    crumb("drop me", true);
    crumb("panic", true);
    crumb("pass me", true);
    let (crumbs, _) = channel(&report(&mock), "breadcrumbs");
    let seen: Vec<_> = crumbs
        .iter()
        .map(|c| (c["message"].as_str(), c["category"].as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            (Some("as it is"), None),
            (Some("pass me"), Some("filtered"))
        ]
    );
    assert!(!on_caller.load(Ordering::SeqCst));
    drop(guard);
}

/// A report made right after a record call returned holds the record, whatever
/// other threads are doing.
#[test]
fn a_report_holds_every_record_that_had_returned() {
    let _serial = serial();
    let dir = Dir::new();
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(options(&dir, &mock).record_queue(true)).expect("launch");
    let stop = Arc::new(AtomicBool::new(false));
    let noise: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    log("noise");
                    std::thread::sleep(Duration::from_micros(200));
                }
            })
        })
        .collect();
    for i in 0..20 {
        let mark = format!("mark {i}");
        // Idle in between, so some records find the worker parked.
        std::thread::sleep(Duration::from_millis(i % 5));
        assert_eq!(log(&mark), RecordOutcome::Queued);
        let (logs, _) = channel(&report(&mock), "log");
        assert!(logs.iter().any(|l| l["message"] == mark.as_str()), "{mark}");
    }
    stop.store(true, Ordering::Relaxed);
    noise.into_iter().for_each(|t| t.join().unwrap());
    drop(guard);
}

/// A record made while the worker is idle is written at once, not at the
/// worker's next tick.
#[test]
fn a_record_wakes_the_idle_worker() {
    let _serial = serial();
    let dir = Dir::new();
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(options(&dir, &mock).record_queue(true).before_breadcrumb(
        move |c| {
            if c.message.as_deref() == Some("ring") {
                RANG.store(true, Ordering::SeqCst);
            }
            Some(c)
        },
    ))
    .expect("launch");
    let mut slow = 0;
    for _ in 0..10 {
        // Past the launch and any earlier record: the worker is parked.
        std::thread::sleep(Duration::from_millis(50));
        RANG.store(false, Ordering::SeqCst);
        let at = std::time::Instant::now();
        crumb("ring", true);
        while !RANG.load(Ordering::SeqCst) && at.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(1));
        }
        // The worker's ticks are a second apart: without the wake, half of the
        // records would wait over 500 ms.
        slow += usize::from(at.elapsed() > Duration::from_millis(250));
    }
    assert!(slow <= 2, "{slow} of 10 records waited for a tick");
    drop(guard);
}

static RANG: AtomicBool = AtomicBool::new(false);
