//
//  sdk_threads.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Every thread the SDK starts runs the registered prepare hook (the one that
//! gives it an alternate signal stack) before anything else.
//!
//! A stack overflow cannot be told apart from one on a Rust-made thread here
//! (Rust's own threads already have such a stack in a Rust executable), so this
//! asserts the hook ran on each SDK-owned thread instead; the effect of the real
//! hook is covered by the native crash matrix and the C ABI tests.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bugsee_core::transport::{Transport, TransportError};
use bugsee_core::{Recorder, RecorderConfig};

static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn record_thread() -> bool {
    let name = std::thread::current().name().unwrap_or("").to_string();
    SEEN.lock().unwrap().push(name);
    true
}

struct Offline;
impl Transport for Offline {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Err(TransportError::Transient("offline".into()))
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        Err(TransportError::Transient("offline".into()))
    }
    fn upload_bundle(&self, _: &str, _: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::Transient("offline".into()))
    }
}

fn wait_for(name: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if SEEN.lock().unwrap().iter().any(|n| n == name) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

#[test]
fn sdk_owned_threads_run_the_prepare_hook() {
    assert!(!bugsee_core::thread::has_prepare_hook());
    // Without a hook nothing is recorded and spawning still works.
    bugsee_core::thread::spawn_sdk_thread("bugsee-plain", || ())
        .unwrap()
        .join()
        .unwrap();
    assert!(SEEN.lock().unwrap().is_empty());

    bugsee_core::thread::set_prepare_hook(Some(record_thread));
    assert!(bugsee_core::thread::has_prepare_hook());

    let dir = std::env::temp_dir().join(format!("bugsee-sdk-threads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut config = RecorderConfig::new(&dir, "tok");
    config.launch_recovery_budget = Duration::from_secs(5);
    let rec = Recorder::launch(config, Arc::new(Offline)).unwrap();
    rec.recover_on_launch_path();

    for name in [
        "bugsee-capture",
        "bugsee-uploader",
        "bugsee-crash-flush",
        "bugsee-launch-recovery",
    ] {
        assert!(
            wait_for(name),
            "no prepare on {name}: {:?}",
            SEEN.lock().unwrap()
        );
    }
    // A thread the helper starts for the host gets the same treatment.
    bugsee_core::thread::spawn_sdk_thread("bugsee-helper", || ())
        .unwrap()
        .join()
        .unwrap();
    assert!(wait_for("bugsee-helper"));

    drop(rec);
    bugsee_core::thread::set_prepare_hook(None);
    assert!(!bugsee_core::thread::has_prepare_hook());
    let _ = std::fs::remove_dir_all(&dir);
}
