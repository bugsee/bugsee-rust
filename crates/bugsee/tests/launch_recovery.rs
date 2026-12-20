//
//  launch_recovery.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Issue #10 through the facade: the previous run's crash is on disk in the queue
//! by the time `launch_with` returns, even if the transport never delivers.

use std::path::PathBuf;
use std::sync::Arc;

use bugsee::core::transport::{Transport, TransportError};
use bugsee::{Bugsee, LaunchOptions};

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

#[test]
fn launch_with_queues_the_previous_crash_before_returning() {
    let dir: PathBuf =
        std::env::temp_dir().join(format!("bugsee-fl-{}", bugsee::core::util::random_hex(8)));
    // A crashed earlier session: marker naming no live owner, and its parts.
    let earlier = bugsee::core::layout::GenerationId::new(1_000, 4242);
    let generation = bugsee::core::layout::generation_dir(&dir, earlier);
    let crash = bugsee::core::layout::crash_dir(&generation);
    std::fs::create_dir_all(&crash).unwrap();
    std::fs::create_dir_all(bugsee::core::layout::parts_dir(&generation)).unwrap();
    std::fs::write(crash.join(bugsee::core::layout::ALIVE_NAME), "0").unwrap();

    let guard = Bugsee::launch_with(
        LaunchOptions::new("T")
            .data_dir(&dir)
            .with_transport(Arc::new(Offline)),
    )
    .unwrap();
    let queued = std::fs::read_dir(dir.join("queue"))
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().to_string_lossy().ends_with(".bundle.zip"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(queued, 1, "no flush, no waiting");
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The recovery-local dump level, through the facade: a complete dump directory a
/// helper wrote at the `Stacks` level is attached only when this launch asks for
/// `Stacks` too (the default, `Minimal`, leaves it out).
#[test]
fn the_launch_options_dump_level_gates_a_helpers_dump_end_to_end() {
    use bugsee_evidence::format::DumpLevel as RecordedLevel;
    use bugsee_evidence::store::{self, ClaimResult, CrashInfo};
    use std::io::Read;

    for (level, expect_dump) in [(None, false), (Some(bugsee::DumpLevel::Stacks), true)] {
        let dir: PathBuf =
            std::env::temp_dir().join(format!("bugsee-dl-{}", bugsee::core::util::random_hex(8)));
        let earlier = bugsee::core::layout::GenerationId::new(1_000, 4242);
        let generation = bugsee::core::layout::generation_dir(&dir, earlier);
        let crash = bugsee::core::layout::crash_dir(&generation);
        std::fs::create_dir_all(&crash).unwrap();
        std::fs::create_dir_all(bugsee::core::layout::parts_dir(&generation)).unwrap();
        std::fs::write(crash.join(bugsee::core::layout::ALIVE_NAME), "0").unwrap();
        let ClaimResult::Won(claim) = store::claim_dump(&crash, "monitor").unwrap() else {
            panic!("claim");
        };
        let staging = claim.stage().unwrap();
        store::write_crash_info(
            staging.path(),
            &CrashInfo {
                signo: 11,
                pc: 0x4000,
                frames: vec![0x5000],
                ..Default::default()
            },
        )
        .unwrap();
        std::fs::write(
            staging.path().join(bugsee::core::layout::MINIDUMP_NAME),
            b"MDMP-stacks",
        )
        .unwrap();
        claim.publish(staging, RecordedLevel::Stacks).unwrap();
        // The helper is done: its claim is let go.
        drop(claim);

        let mut options = LaunchOptions::new("T")
            .data_dir(&dir)
            .with_transport(Arc::new(Offline));
        if let Some(l) = level {
            options = options.dump_level(l);
        }
        let guard = Bugsee::launch_with(options).unwrap();
        let bundle = std::fs::read_dir(dir.join("queue"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().ends_with(".bundle.zip"))
            .expect("the crash is queued");
        let mut zip = zip::ZipArchive::new(std::fs::File::open(bundle).unwrap()).unwrap();
        let mut manifest = String::new();
        zip.by_name("manifest.json")
            .unwrap()
            .read_to_string(&mut manifest)
            .unwrap();
        assert_eq!(
            manifest.contains("\"minidump\""),
            expect_dump,
            "level {level:?}: {manifest}"
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
