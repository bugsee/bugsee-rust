//
//  scrub_ratelimit_e2e.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! End-to-end for the default PII scrubber and report rate limiting: seeded
//! secrets in every report section must not reach the transport, and an error
//! storm is bounded while crashes still get through.

mod common;

use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bugsee_core::model::entry::{Breadcrumb, CaptureEntry, EventEntry, LogEntry, TraceEntry};
use bugsee_core::model::enums::{BreadcrumbLevel, IssueType, LogLevel, LogSource};
use bugsee_core::ratelimit::{Rate, RateLimitConfig};
use bugsee_core::reporting::manual_upload_meta;
use bugsee_core::runtime::DropReason;
use bugsee_core::scrub::ScrubConfig;
use bugsee_core::util::epoch_ms;
use bugsee_core::{MockTransport, Recorder, RecorderConfig, ReportMeta};
use serde_json::{json, Map, Value};
use zip::ZipArchive;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!("bugsee-scrub-{}", bugsee_core::util::random_hex(8)));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Secret-shaped values are assembled from halves so no whole literal sits in the
// source (GitHub push protection rejects those).
const GH: &str = concat!("gh", "p_abcdefghijklmnopqrstuvwxyz0123456789");
const SK: &str = concat!("sk_", "live_4eC39HqLyjWDarjtT1zdp7dc");
const AWS: &str = concat!("AKI", "AIOSFODNN7EXAMPLE");
const JWT: &str = concat!(
    "ey",
    "JhbGciOiJIUzI1NiJ9.",
    "ey",
    "JzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
);

fn secrets() -> Vec<String> {
    [
        "alice.smith@corp-example.com",
        SK,
        GH,
        AWS,
        "4111 1111 1111 1111",
        "hunter2-super-pw",
        "/Users/jdoe/",
        "/home/jdoe/",
        JWT,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// One string packed with every kind of secret.
fn dirty() -> String {
    format!(
        "mail alice.smith@corp-example.com key {SK} gh {GH} aws {AWS} \
         card 4111 1111 1111 1111 password=hunter2-super-pw at /Users/jdoe/proj/a.rs \
         and /home/jdoe/b.rs jwt {JWT}"
    )
}

fn unzip_all(zip: &[u8]) -> Vec<(String, String)> {
    let mut z = ZipArchive::new(Cursor::new(zip.to_vec())).unwrap();
    (0..z.len())
        .map(|i| {
            let mut f = z.by_index(i).unwrap();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            (
                f.name().unwrap().to_string(),
                String::from_utf8_lossy(&buf).into_owned(),
            )
        })
        .collect()
}

fn config(dir: &TempDir) -> RecorderConfig {
    RecorderConfig::new(&dir.0, "TOKEN")
}

fn capture_all_kinds(r: &Recorder) {
    let now = epoch_ms();
    r.capture(CaptureEntry::Log(LogEntry {
        timestamp: now,
        level: LogLevel::Info,
        source: LogSource::StdOut,
        tag: Some("t".into()),
        message: Some(dirty()),
        custom: Map::new(),
    }));
    let mut params = Map::new();
    params.insert("note".into(), Value::from(dirty()));
    params.insert("api_key".into(), Value::from("hunter2-super-pw"));
    r.capture(CaptureEntry::UserEvent(EventEntry {
        timestamp: now,
        name: Some("evt".into()),
        params,
        custom: Map::new(),
    }));
    let mut data = Map::new();
    data.insert("path".into(), Value::from(dirty()));
    r.capture(CaptureEntry::Breadcrumb(Breadcrumb {
        timestamp: now,
        crumb_type: Some("nav".into()),
        category: Some("c".into()),
        level: BreadcrumbLevel::Info,
        message: Some(dirty()),
        data: Some(data),
    }));
    r.capture(CaptureEntry::UserTrace(TraceEntry {
        timestamp: now,
        display_id: None,
        name: Some("t".into()),
        value: json!(dirty()),
        custom: Map::new(),
    }));
}

fn dirty_meta(kind: IssueType) -> ReportMeta {
    let mut m = manual_upload_meta();
    m.issue_type = kind;
    m.summary = Some(dirty());
    m.description = Some(dirty());
    m.labels = vec!["alice.smith@corp-example.com".into()];
    m.signatures = vec!["a".repeat(40)];
    m.attrs.insert("note".into(), Value::from(dirty()));
    m.attrs
        .insert("password".into(), Value::from("hunter2-super-pw"));
    m
}

#[test]
fn seeded_secrets_in_every_report_section_do_not_survive_by_default() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    let r = Recorder::launch(config(&dir), transport.clone()).unwrap();
    r.with_scope(|s| s.set_attribute("scope_attr", Value::from(dirty())));
    capture_all_kinds(&r);
    let crash = json!({"message": dirty(), "frames": [{"file": "/Users/jdoe/src/main.rs"}]});
    r.report(
        dirty_meta(IssueType::Crash),
        Some(serde_json::to_vec(&crash).unwrap()),
    );
    r.report(dirty_meta(IssueType::Bug), None);
    assert!(r.flush(Duration::from_secs(10)));

    let bundles = transport.uploaded_bundles.lock().unwrap();
    assert_eq!(bundles.len(), 2);
    for bundle in bundles.iter() {
        let files = unzip_all(bundle);
        let names: Vec<&str> = files.iter().map(|f| f.0.as_str()).collect();
        for want in [
            ".log.json",
            ".events.user.json",
            ".breadcrumbs.json",
            ".traces.user.json",
        ] {
            assert!(
                names.iter().any(|n| n.ends_with(want)),
                "{want} in {names:?}"
            );
        }
        for (name, body) in &files {
            if name == ".apptoken" {
                continue;
            }
            for (i, secret) in secrets().iter().enumerate() {
                assert!(!body.contains(secret), "secrets()[{i}] survived in {name}");
            }
        }
        // Markers are present and the document still parses.
        let log = files.iter().find(|f| f.0.ends_with(".log.json")).unwrap();
        assert!(log.1.contains("[email]") && log.1.contains("[token]") && log.1.contains("[card]"));
        serde_json::from_str::<Value>(&log.1).unwrap();
    }
    // Upload order is the queue directory's listing order (bundle names are
    // random), so which bundle is the crash is not fixed: look for it by content.
    let with_crash = bundles
        .iter()
        .filter(|b| unzip_all(b).iter().any(|f| f.0 == "crash.json"))
        .count();
    assert_eq!(with_crash, 1, "crash.json scrubbed, not dropped");
}

#[test]
fn scrubbing_can_be_switched_off() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    let mut cfg = config(&dir);
    cfg.scrub = ScrubConfig::disabled();
    let r = Recorder::launch(cfg, transport.clone()).unwrap();
    r.report(dirty_meta(IssueType::Bug), None);
    assert!(r.flush(Duration::from_secs(10)));
    let body = String::from_utf8_lossy(&transport.created_requests.lock().unwrap()[0]).into_owned();
    assert!(
        body.contains("alice.smith@corp-example.com"),
        "the seeded email should be kept with scrubbing off"
    );
}

#[test]
fn reporter_email_identity_is_kept() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    let r = Recorder::launch(config(&dir), transport.clone()).unwrap();
    let mut m = manual_upload_meta();
    m.email = Some("reporter@example.com".into());
    r.report(m, None);
    assert!(r.flush(Duration::from_secs(10)));
    let req: Value =
        serde_json::from_slice(&transport.created_requests.lock().unwrap()[0]).unwrap();
    assert_eq!(req["email"], "reporter@example.com");
}

#[test]
fn error_storm_is_bounded_crashes_survive_and_drops_are_summarised() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    let dropped = Arc::new(AtomicUsize::new(0));
    let d2 = dropped.clone();
    let mut cfg = config(&dir);
    cfg.rate_limit = RateLimitConfig::default()
        .per_signature(Rate::new(3, Duration::from_millis(300)))
        .global(Rate::new(1000, Duration::from_secs(1)));
    cfg.on_report_dropped = Some(Box::new(move |reason| {
        if reason == DropReason::RateLimited {
            d2.fetch_add(1, Ordering::SeqCst);
        }
    }));
    let r = Recorder::launch(cfg, transport.clone()).unwrap();

    let error = |sig: &str| {
        let mut m = manual_upload_meta();
        m.issue_type = IssueType::Error;
        m.signatures = vec![sig.into()];
        m
    };
    let started = Instant::now();
    for _ in 0..200 {
        r.report(error("hot"), None);
    }
    // A different signature and a crash are unaffected by the hot loop.
    r.report(error("other"), None);
    let mut crash = manual_upload_meta();
    crash.issue_type = IssueType::Crash;
    crash.signatures = vec!["hot".into()];
    r.report(crash, Some(b"{}".to_vec()));
    assert!(r.flush(Duration::from_secs(20)));

    let storm = started.elapsed();
    let created = transport.created_requests.lock().unwrap().len();
    let n_dropped = dropped.load(Ordering::SeqCst);
    // Every hot error was either admitted or dropped, however slowly the storm
    // was processed; "other" and the crash must each have arrived exactly once.
    let (mut hot_admitted, mut other, mut crashes) = (0, 0, 0);
    for req in transport.created_requests.lock().unwrap().iter() {
        let req: Value = serde_json::from_slice(req).unwrap();
        match (req["type"].as_str(), req["signatures"][0].as_str()) {
            (Some("error"), Some("hot")) => hot_admitted += 1,
            (Some("error"), Some("other")) => other += 1,
            (Some("crash"), _) => crashes += 1,
            (kind, sig) => panic!("unexpected report: type {kind:?}, signature {sig:?}"),
        }
    }
    // (Fewer than 256 reports are in flight, so nothing is dropped unreported.)
    let detail = format!("hot {hot_admitted} dropped {n_dropped} in {storm:?}");
    assert_eq!((other, crashes), (1, 1), "{detail}");
    assert_eq!(hot_admitted + n_dropped, 200, "{detail}");
    // The bucket starts with 3 tokens and gains one per 300 ms the storm took, so
    // the bound follows the measured time: a loaded CI host that needs longer than
    // a refill period gets a legitimately larger allowance, never a fixed guess.
    let refills = storm.as_millis() as usize / 300;
    assert!(
        (3..=3 + refills).contains(&hot_admitted),
        "hot admitted {hot_admitted} in {storm:?}"
    );
    // After the bucket refills a hot error is admitted again.
    std::thread::sleep(Duration::from_millis(400));
    r.report(error("hot"), None);
    assert!(r.flush(Duration::from_secs(10)));

    // The suppressed count rides on the next admitted non-crash report and is then
    // reset. A refill during a slow storm can admit a hot error part-way through,
    // splitting the count across reports, so assert that nothing is lost or
    // repeated rather than which report carried it.
    let bundles = transport.uploaded_bundles.lock().unwrap();
    assert_eq!(bundles.len(), created + 1);
    let counts: Vec<u64> = bundles
        .iter()
        .filter_map(|b| {
            let files = unzip_all(b);
            let m: Value =
                serde_json::from_str(&files.iter().find(|f| f.0 == "manifest.json")?.1).ok()?;
            m["attrs"]["bugsee.reports_suppressed"].as_u64()
        })
        .collect();
    assert_eq!(counts.iter().sum::<u64>(), n_dropped as u64, "{counts:?}");
}

#[test]
fn rate_limiting_can_be_switched_off() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    let mut cfg = config(&dir);
    cfg.rate_limit = RateLimitConfig::disabled();
    let r = Recorder::launch(cfg, transport.clone()).unwrap();
    for _ in 0..30 {
        let mut m = manual_upload_meta();
        m.issue_type = IssueType::Error;
        m.signatures = vec!["x".into()];
        r.report(m, None);
    }
    assert!(r.flush(Duration::from_secs(30)));
    assert_eq!(transport.created_requests.lock().unwrap().len(), 30);
}

#[test]
fn in_memory_mode_reports_are_scrubbed_too() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    let mut cfg = RecorderConfig::new(dir.0.join("must-stay-absent"), "T");
    cfg.memory_only = Some("test".to_string());
    let r = Recorder::launch(cfg, transport.clone()).unwrap();
    let crash = json!({"message": dirty(), "frames": [{"file": "/Users/jdoe/src/main.rs"}]});
    r.report(
        dirty_meta(IssueType::Crash),
        Some(serde_json::to_vec(&crash).unwrap()),
    );
    r.report(dirty_meta(IssueType::Error), None);
    assert!(r.flush(Duration::from_secs(10)));
    let bundles = transport.uploaded_bundles.lock().unwrap();
    assert_eq!(bundles.len(), 2);
    for b in bundles.iter() {
        for (name, body) in unzip_all(b) {
            if name == ".apptoken" {
                continue;
            }
            for (i, secret) in secrets().iter().enumerate() {
                assert!(!body.contains(secret), "secrets()[{i}] survived in {name}");
            }
        }
    }
    for req in transport.created_requests.lock().unwrap().iter() {
        let body = String::from_utf8_lossy(req);
        for (i, secret) in secrets().iter().enumerate() {
            assert!(!body.contains(secret), "secrets()[{i}] in request.json");
        }
    }
}

#[test]
fn structural_report_fields_survive_scrubbing_unchanged() {
    let dir = TempDir::new();
    let scrubbed = Arc::new(MockTransport::default());
    let plain = Arc::new(MockTransport::default());
    let crash = json!({
        "exception": {"name": "cancellation_token::CancellationToken", "message": "boom"},
        "signatures": ["0123456789abcdef0123456789abcdef01234567"],
        "threads": [{"frames": [{"trace": "my_app::auth::login::verify (src/auth.rs:42)"}]}],
        "modules": [{"filename": "/usr/lib/libsystem_kernel.dylib",
                      "code_id": "A1B2C3D4-1234-4567-89AB-0123456789AB",
                      "debug_id": "41111111-1111-1111-1111-111111111111"}]
    });
    for (transport, scrub) in [(&scrubbed, true), (&plain, false)] {
        let mut cfg = config(&dir);
        if !scrub {
            cfg.scrub = ScrubConfig::disabled();
        }
        let r = Recorder::launch(cfg, transport.clone()).unwrap();
        let mut m = manual_upload_meta();
        m.issue_type = IssueType::Crash;
        m.signatures = vec!["0123456789abcdef0123456789abcdef01234567".into()];
        m.summary = Some("my_app::auth::login::verify panicked".into());
        r.report(m, Some(serde_json::to_vec(&crash).unwrap()));
        assert!(r.flush(Duration::from_secs(10)));
        drop(r);
    }
    let get = |t: &MockTransport, name: &str| -> Value {
        let b = t.uploaded_bundles.lock().unwrap();
        let f = unzip_all(&b[0]);
        serde_json::from_str(&f.iter().find(|f| f.0 == name).unwrap().1).unwrap()
    };
    assert_eq!(get(&scrubbed, "crash.json"), get(&plain, "crash.json"));
    let strip = |mut v: Value| {
        for k in ["created_on", "environment"] {
            v.as_object_mut().unwrap().remove(k);
        }
        v
    };
    let req = |t: &MockTransport| -> Value {
        strip(serde_json::from_slice(&t.created_requests.lock().unwrap()[0]).unwrap())
    };
    assert_eq!(req(&scrubbed), req(&plain));
}

#[test]
fn recovered_crash_from_a_dead_session_is_scrubbed() {
    use bugsee_core::capture::record;
    let dir = TempDir::new();
    // A session that died (marker left behind, owner gone) with a dirty log line.
    common::seed_marker(&dir.0, 1, "0");
    let part = common::part_dir(&dir.0, 1, 0);
    std::fs::create_dir_all(&part).unwrap();
    let payload = serde_json::to_vec(&json!({
        "timestamp": 100, "level": 1, "source": 2, "message": dirty()
    }))
    .unwrap();
    let mut bytes = Vec::new();
    record::frame(100, &payload, &mut bytes);
    std::fs::write(part.join("log.bgsfile"), &bytes).unwrap();

    let transport = Arc::new(MockTransport::default());
    let r = Recorder::launch(config(&dir), transport.clone()).unwrap();
    assert!(r.flush(Duration::from_secs(10)));
    let bundles = transport.uploaded_bundles.lock().unwrap();
    assert_eq!(bundles.len(), 1, "the recovered crash");
    let files = unzip_all(&bundles[0]);
    let log = files.iter().find(|f| f.0.ends_with(".log.json")).unwrap();
    assert!(
        log.1.contains("[email]"),
        "recovered log lost its [email] marker"
    );
    for (name, body) in files.iter().filter(|f| f.0 != ".apptoken") {
        for (i, secret) in secrets().iter().enumerate() {
            assert!(!body.contains(secret), "secrets()[{i}] survived in {name}");
        }
    }
}
