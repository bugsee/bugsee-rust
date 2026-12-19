//
//  layout_e2e.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The on-disk layout (`capture/generations/<id>/{parts,crash}`) end to end: what
//! a recovered session's capture window reads, where the panic mark goes, and
//! when a cleanly ended generation is collected.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bugsee_core::capture::{export, record};
use bugsee_core::layout::{self, GenerationId};
use bugsee_core::{recovery, MockTransport, Recorder, RecorderConfig};

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "bugsee-layout-{}",
            bugsee_core::util::random_hex(8)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_channel(part: &std::path::Path, channel: &str, stamps: &[i64]) {
    std::fs::create_dir_all(part).unwrap();
    let mut bytes = Vec::new();
    for ts in stamps {
        let payload = format!(r#"{{"timestamp":{ts},"level":1,"source":2,"message":"m{ts}"}}"#);
        record::frame(*ts, payload.as_bytes(), &mut bytes);
    }
    std::fs::write(part.join(format!("{channel}.bgsfile")), &bytes).unwrap();
}

/// The capture readers get `parts/`, never the generation directory: per-channel
/// counts and the span are those of the part folders, and `crash/` and the scope
/// files beside them are not mistaken for parts.
#[test]
fn a_recovered_sessions_capture_window_is_read_from_its_parts_directory() {
    let dir = TempDir::new();
    common::seed_marker(&dir.0, 1, "0");
    write_channel(&common::part_dir(&dir.0, 1, 0), "log", &[100, 200]);
    write_channel(&common::part_dir(&dir.0, 1, 1), "log", &[300]);
    write_channel(&common::part_dir(&dir.0, 1, 1), "events.user", &[250, 400]);
    // Files that are not parts, beside and under `parts/`'s siblings.
    std::fs::write(
        common::crash_dir(&dir.0, 1).join("crash_info.bgsfile"),
        b"x",
    )
    .unwrap();
    std::fs::write(common::gen_dir(&dir.0, 1).join(layout::SCOPE_NAME), b"x").unwrap();

    let pending = recovery::find_pending(&dir.0, None);
    assert_eq!(pending.len(), 1);
    let p = &pending[0];
    assert_eq!(p.generation, common::gen_id(1));
    assert_eq!(p.parts_dir(), common::parts_dir(&dir.0, 1));
    assert_eq!(p.crash_dir(), common::crash_dir(&dir.0, 1));

    let counts = export::channel_counts(&p.parts_dir());
    assert_eq!(
        counts,
        vec![("events.user".to_string(), 2), ("log".to_string(), 3)]
    );
    assert_eq!(
        export::report_span(&p.parts_dir()).unwrap(),
        Some((100, 400))
    );
    // Pointed at the generation directory instead, nothing would be found: the
    // part folders are one level further down.
    assert!(export::channel_counts(&p.generation_dir).is_empty());
}

/// A recorder that is dropped while a panic unwinds says so in its `crash/`
/// directory, which is where recovery looks for the mark.
#[test]
fn the_panic_unwinding_mark_is_written_where_recovery_reads_it() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    let recorder = Recorder::launch(RecorderConfig::new(&dir.0, "T"), transport).unwrap();
    let generation = common::generation_of(&recorder.crash_info_path());
    let crash = layout::crash_dir(&generation);
    assert_eq!(recorder.panic_info_path().parent().unwrap(), crash);

    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = recorder;
        panic!("unwinding with the recorder alive");
    }));
    assert!(r.is_err());
    assert!(
        crash.join(layout::PANIC_UNWINDING_NAME).exists(),
        "the mark lies in crash/"
    );
    assert!(
        !generation.join(layout::PANIC_UNWINDING_NAME).exists(),
        "and not beside the parts"
    );
    // The marker stays, so the session is still pending for the next launch.
    assert!(crash.join(layout::ALIVE_NAME).exists());
}

/// A generation that ended cleanly leaves its directory for the next launch's
/// sweep, which collects it once it has been idle long enough; the new run's own
/// generation is untouched.
#[test]
fn a_cleanly_ended_generation_is_collected_by_the_next_launch() {
    let dir = TempDir::new();
    let transport = Arc::new(MockTransport::default());
    {
        let r = Recorder::launch(RecorderConfig::new(&dir.0, "T"), transport.clone()).unwrap();
        assert!(r.flush(Duration::from_secs(5)));
    }
    let ids = |data: &std::path::Path| -> Vec<GenerationId> {
        std::fs::read_dir(layout::generations_dir(data))
            .unwrap()
            .flatten()
            .filter_map(|e| GenerationId::parse(&e.file_name().to_string_lossy()))
            .collect()
    };
    let first = ids(&dir.0);
    assert_eq!(first.len(), 1, "the ended run's generation is still there");
    let old = layout::generation_dir(&dir.0, first[0]);
    assert!(!layout::crash_dir(&old).join(layout::ALIVE_NAME).exists());
    for p in [
        layout::crash_dir(&old),
        layout::parts_dir(&old),
        old.clone(),
    ] {
        common::set_mtime(&p, Duration::from_secs(3600));
    }

    let r2 = Recorder::launch(RecorderConfig::new(&dir.0, "T"), transport.clone()).unwrap();
    assert!(r2.flush(Duration::from_secs(5)));
    let after = ids(&dir.0);
    assert_eq!(
        after.len(),
        1,
        "only the new run's generation remains: {after:?}"
    );
    assert_ne!(after[0], first[0]);
    assert!(!old.exists());
    assert_eq!(transport.uploaded_bundles.lock().unwrap().len(), 0);
}
