//
//  claim_dying.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A process a fatal-crash handler has declared dying starts no claim and does
//! not sweep leftover lock files either. One test, so the process-wide flag is
//! this process's own.

use bugsee_core::claim::{try_claim, try_claim_lenient};

#[test]
fn a_dying_process_neither_claims_nor_sweeps_lock_files() {
    let dir = std::env::temp_dir().join(format!("bugsee-dying-{}", std::process::id()));
    let sessions = dir.join("sessions");
    std::fs::create_dir_all(&sessions).unwrap();
    let lock = sessions.join("1.lock");
    std::fs::write(&lock, "").unwrap();

    bugsee_core::crash_flush::flush_for_crash(std::time::Duration::from_millis(10));
    assert!(bugsee_core::crash_flush::is_dying());
    assert!(try_claim(&lock).is_none());
    assert!(try_claim_lenient(&lock).is_none());
    // The orphan sweep removes a free leftover lock file through a claim: while
    // dying it must leave it alone.
    bugsee_core::recovery::gc_orphans(&dir, 2);
    assert!(lock.exists(), "a dying process removes nothing");

    bugsee_core::crash_flush::reset_dying_for_test();
    bugsee_core::recovery::gc_orphans(&dir, 2);
    assert!(!lock.exists(), "the same sweep removes it once not dying");
    let _ = std::fs::remove_dir_all(&dir);
}
