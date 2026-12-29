//
//  client_panics.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! An HTTP client of the host that panics on every call, with the SDK's own panic hook
//! installed: each of these panics becomes a report, for the same client to send.

#![cfg(feature = "panic")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bugsee::core::{queue, util};
use bugsee::transport::{FileUpload, HttpClient, HttpRequest, HttpResponse, UploadRequest};
use bugsee::{Bugsee, LaunchOptions, LogLevel};

#[derive(Default)]
struct Panics(AtomicUsize);

impl HttpClient for Panics {
    fn send(&self, _: HttpRequest) -> Result<HttpResponse, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        panic!("send")
    }
    fn upload_file(&self, _: UploadRequest) -> Result<FileUpload, String> {
        unreachable!("there is no session")
    }
}

#[test]
fn a_client_that_panics_costs_attempts_and_is_not_called_without_a_pause() {
    let dir = std::env::temp_dir().join(format!("bugsee-{}", util::random_hex(8)));
    let client = Arc::new(Panics::default());
    let options = LaunchOptions::new("TOKEN")
        .data_dir(&dir)
        .with_http_client(client.clone());
    let guard = Bugsee::launch_with(options).unwrap();
    for text in ["one", "two"] {
        Bugsee::capture_message(LogLevel::Error, text);
    }
    // Every report has its attempt, also those behind the first one.
    let start = Instant::now();
    let attempts = || -> Vec<u32> {
        let pending = queue::list_pending(&dir);
        pending.iter().map(queue::retry_count).collect()
    };
    while attempts().len() < 2 || attempts().contains(&0) {
        assert!(start.elapsed().as_secs() < 30, "{:?}", attempts());
        std::thread::sleep(Duration::from_millis(20));
    }

    let before = client.0.load(Ordering::SeqCst);
    assert!(!Bugsee::flush(Duration::from_secs(3)));
    let calls = client.0.load(Ordering::SeqCst) - before;
    let reports = attempts().len();
    eprintln!("{calls} calls, {reports} reports");
    // One at once and one after each second.
    assert!(
        calls >= 2 && calls <= 4 * reports,
        "{calls} calls, {reports} reports"
    );
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}
