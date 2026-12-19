//
//  claim_dying.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A process a fatal-crash handler has declared dying starts no claim and does
//! not sweep leftover lock files either. One test, so the process-wide flag is
//! this process's own.

mod common;

use bugsee_core::claim::{try_claim, try_claim_lenient};
use bugsee_core::layout;

#[test]
fn a_dying_process_neither_claims_nor_sweeps_lock_files() {
    let dir = std::env::temp_dir().join(format!("bugsee-dying-{}", std::process::id()));
    // A generation that ended cleanly long ago (no marker), its lock file free.
    std::fs::create_dir_all(common::crash_dir(&dir, 1)).unwrap();
    let lock = common::crash_dir(&dir, 1).join(layout::ALIVE_LOCK_NAME);
    std::fs::write(&lock, "").unwrap();
    common::age_generation(&dir, 1);

    bugsee_core::crash_flush::flush_for_crash(std::time::Duration::from_millis(10));
    assert!(bugsee_core::crash_flush::is_dying());
    assert!(try_claim(&lock).is_none());
    assert!(try_claim_lenient(&lock).is_none());
    // The orphan sweep takes the generation's lock before it removes anything:
    // while dying it must leave it alone.
    bugsee_core::recovery::gc_orphans(&dir, None);
    assert!(lock.exists(), "a dying process removes nothing");

    bugsee_core::crash_flush::reset_dying_for_test();
    bugsee_core::recovery::gc_orphans(&dir, None);
    assert!(
        !common::gen_dir(&dir, 1).exists(),
        "the same sweep removes it once not dying"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
