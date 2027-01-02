//
//  stored.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The reader of stored fatal evidence, run off the dying thread: by the
//! process that stored it if it lived on, else by a later launch.

use bugsee_evidence::bootclock::Stamp;
use bugsee_evidence::fatal::{self, Invalid};

use super::{read, ReadContext, ReadStatus, Reading};

/// A stored fatal report, read.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct StoredFatal {
    pub reading: Reading,
    /// The document's time, else the time of the call.
    pub timestamp_ms: i64,
    /// `false` when the write did not finish. Whether such a file counts is the
    /// caller's decision: one that was never published is a partial write, not a
    /// report.
    pub complete: bool,
    pub pid: u32,
    /// The thread that made the call.
    pub thread_id: u64,
    pub wall_ms: i64,
    /// The time of the call on the clock windows are measured with.
    pub clock: Stamp,
    /// In a fork child: the parent's pid and the wall-clock time of the fork.
    pub fork: Option<(u32, i64)>,
}

/// Read one evidence file. The caller reads at most
/// [`fatal::MAX_FILE`] bytes of it. `language` is the host's, for a document
/// that names none.
pub fn read_stored(file: &[u8], language: Option<&str>) -> Result<StoredFatal, Invalid> {
    let record = fatal::parse(file)?;
    let mut reading = if record.cut {
        read::oversize(record.payload, language)
    } else {
        let context = ReadContext::new(language, Some(record.stamp.thread_id));
        read::read_fatal(record.payload, context)
    };
    if !record.complete {
        if reading.status == ReadStatus::Fallback {
            // The text ends wherever the write did.
            reading = read::fallback(record.payload, true, language);
        }
        reading.status = reading.status.max(ReadStatus::Degraded);
        reading.note = Some("the stored report was cut off");
    }
    let stamp = record.stamp;
    Ok(StoredFatal {
        timestamp_ms: reading.handoff.timestamp_ms.unwrap_or(stamp.wall_ms),
        reading,
        complete: record.complete,
        pid: stamp.pid,
        thread_id: stamp.thread_id,
        wall_ms: stamp.wall_ms,
        clock: Stamp {
            kind: stamp.clock,
            boot_id: String::from_utf8_lossy(stamp.boot_id).into_owned(),
            ms: stamp.clock_ms,
        },
        fork: stamp.fork,
    })
}
