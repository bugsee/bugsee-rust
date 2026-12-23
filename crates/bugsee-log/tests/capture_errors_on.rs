//
//  capture_errors_on.rs
//  bugsee-log
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! `capture_errors(true)`: error records raise reports (own process: the global logger is installed once).

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::ratelimit::{Rate, RateLimitConfig};
use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions};

struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn new() -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!("bugsee-log-{}", bugsee::core::util::random_hex(8)));
        std::fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn error_records_raise_reports_with_limiting_and_no_recursion() {
    let dir = TempDir::new();
    let mock = Arc::new(MockTransport::default());
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook = hook_calls.clone();
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("T")
            .data_dir(&dir.path)
            .with_transport(mock.clone())
            // No refill during the test, so the burst assertions are exact.
            .rate_limit(
                RateLimitConfig::default()
                    .global(Rate::new(1000, Duration::from_secs(1)))
                    .per_signature(Rate::new(5, Duration::from_secs(3600))),
            )
            // Logs an error on the SDK's own worker thread: must not raise
            // another report, or each delivery would spawn the next.
            .before_send(move |_| {
                hook.fetch_add(1, Ordering::SeqCst);
                log::error!("from before_send");
                true
            }),
    )
    .unwrap();
    bugsee_log::init_with(bugsee_log::BugseeLogger::new().capture_errors(true)).unwrap();

    // Warnings and infos never raise a report.
    log::warn!("just a warning");
    log::info!("just info");
    log::error!("single failure");
    assert!(Bugsee::flush(Duration::from_secs(10)));
    assert_eq!(hook_calls.load(Ordering::SeqCst), 1, "exactly one report");
    assert_eq!(mock.uploaded_bundles.lock().unwrap().len(), 1);

    // A hot loop at one call site is cut by the per-signature limiter.
    for _ in 0..30 {
        log::error!("storm");
    }
    assert!(Bugsee::flush(Duration::from_secs(10)));
    // `before_send` runs ahead of the limiter: one call per raised report, so
    // the hook's own error records raised nothing (else this would exceed 31).
    assert_eq!(hook_calls.load(Ordering::SeqCst), 31);
    let delivered = mock.uploaded_bundles.lock().unwrap().len() - 1;
    assert_eq!(delivered, 5, "per-signature burst bounds the storm");
    assert!(Bugsee::suppressed_reports() >= 25);
}
