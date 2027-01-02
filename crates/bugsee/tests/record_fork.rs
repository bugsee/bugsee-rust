//
//  record_fork.rs
//  bugsee
//
//  Copyright © 2027 Bugsee. All rights reserved.
//

//! The record queue in a `fork()` child. One test, so that no other thread of
//! the harness is doing anything at the fork.

#![cfg(unix)]

use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bugsee::core::model::enums::LogSource;
use bugsee::core::transport::{Transport, TransportError};
use bugsee::core::{Record, RecordData, RecordOutcome};
use bugsee::{Bugsee, LaunchOptions, LogLevel};
use zip::ZipArchive;

/// Writes every bundle to a file, so the parent sees the child's.
struct Files {
    dir: std::path::PathBuf,
    n: AtomicUsize,
}

impl Transport for Files {
    fn register_session(&self, _: &str, _: &[u8]) -> Result<String, TransportError> {
        Ok("token".into())
    }
    fn create_issue(&self, _: &str, _: Option<&str>, _: &[u8]) -> Result<String, TransportError> {
        Ok("https://uploads.example/x".into())
    }
    fn upload_bundle(&self, _: &str, zip: &[u8]) -> Result<(), TransportError> {
        let n = self.n.fetch_add(1, Ordering::SeqCst);
        std::fs::write(
            self.dir.join(format!("{n}-{}.zip", std::process::id())),
            zip,
        )
        .map_err(|e| TransportError::Transient(e.to_string()))
    }
}

fn log(message: &str) -> RecordOutcome {
    Bugsee::record(&Record::now(RecordData::Log {
        level: LogLevel::Info,
        source: LogSource::Custom,
        tag: None,
        message: message.as_bytes(),
    }))
}

/// The log text of every bundle made by process `pid`.
fn logs_of(dir: &Path, pid: u32) -> String {
    let mut all = String::new();
    for file in std::fs::read_dir(dir).unwrap().flatten() {
        if !file
            .file_name()
            .to_string_lossy()
            .ends_with(&format!("-{pid}.zip"))
        {
            continue;
        }
        let mut zip = ZipArchive::new(Cursor::new(std::fs::read(file.path()).unwrap())).unwrap();
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i).unwrap();
            if entry.name().unwrap().ends_with(".log.json") {
                entry.read_to_string(&mut all).unwrap();
            }
        }
    }
    all
}

#[test]
fn a_fork_child_records_into_its_own_session_and_the_parent_is_unaffected() {
    let dir = std::env::temp_dir().join(format!(
        "bugsee-record-fork-{}",
        bugsee::core::util::random_hex(8)
    ));
    let sent = dir.join("sent");
    std::fs::create_dir_all(&sent).unwrap();
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir.join("data"))
            .system_telemetry(false)
            .record_queue(true)
            .with_transport(Arc::new(Files {
                dir: sent.clone(),
                n: AtomicUsize::new(0),
            })),
    )
    .expect("launch");

    // Other threads record through the fork, so some claim is likely cut off in
    // the child's copy.
    let stop = Arc::new(AtomicBool::new(false));
    let noise: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    log("parent noise");
                }
            })
        })
        .collect();

    for round in 0..10 {
        assert_ne!(
            log(&format!("parent before {round}")),
            RecordOutcome::Closed
        );
        // SAFETY: the child uses the SDK and `_exit`s, never returning to the
        // harness.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // The first record revives the SDK in the child.
            let ok = log("child line") == RecordOutcome::Queued;
            Bugsee::upload();
            let flushed = Bugsee::flush(Duration::from_secs(10));
            let text = logs_of(&sent, std::process::id());
            let own = text.contains("child line") && !text.contains("parent");
            let code = match (ok, flushed, own) {
                (true, true, true) => 0,
                (false, ..) => 1,
                (_, false, _) => 2,
                _ => 3,
            };
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(code) };
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut status = 0;
        // SAFETY: waiting for the child just forked.
        while unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == 0 {
            if Instant::now() > deadline {
                // SAFETY: our own child.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                panic!("the child of round {round} hung");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "round {round}: status {status}"
        );
    }
    stop.store(true, Ordering::Relaxed);
    noise.into_iter().for_each(|t| t.join().unwrap());

    assert!(Bugsee::flush(Duration::from_secs(10)));
    assert_eq!(log("parent after"), RecordOutcome::Queued);
    Bugsee::upload();
    assert!(Bugsee::flush(Duration::from_secs(10)));
    let text = logs_of(&sent, std::process::id());
    assert!(text.contains("parent after"), "the parent keeps recording");
    assert!(!text.contains("child line"));
    drop(guard);
    let _ = std::fs::remove_dir_all(dir);
}
