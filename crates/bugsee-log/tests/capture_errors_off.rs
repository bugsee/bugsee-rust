//
//  capture_errors_off.rs
//  bugsee-log
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Default logger: error records raise no report.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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
fn error_records_raise_no_report_by_default() {
    let dir = TempDir::new();
    let mock = Arc::new(MockTransport::default());
    let _guard = Bugsee::launch_with(
        LaunchOptions::new("T")
            .data_dir(&dir.path)
            .with_transport(mock.clone()),
    )
    .unwrap();
    bugsee_log::init().unwrap();

    log::error!("not a report");
    assert!(Bugsee::flush(Duration::from_secs(10)));
    assert!(mock.uploaded_bundles.lock().unwrap().is_empty());
}
