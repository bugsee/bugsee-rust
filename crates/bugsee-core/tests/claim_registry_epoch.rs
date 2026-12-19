//
//  claim_registry_epoch.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The claim registry is reset once per fork epoch, not on every revival.
//!
//! A retried revival must not wipe the registry under threads an earlier attempt
//! already started. One test, in its own process, because it resets the
//! process-wide registry.

#![cfg(unix)]

use bugsee_core::claim::try_claim;
use bugsee_core::runtime::reset_claim_registry_once_per_epoch;

#[test]
fn a_second_revival_in_one_fork_epoch_keeps_claims_and_a_new_epoch_resets() {
    let dir = std::env::temp_dir().join(format!("bugsee-epoch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("x.lock");

    // SAFETY: this test is the only code using the registry in this process, and
    // the test harness runs no other test thread in this file.
    unsafe {
        // The original process (epoch 0) never resets.
        assert!(!reset_claim_registry_once_per_epoch(0));
        // First revival of fork epoch 1 resets.
        assert!(reset_claim_registry_once_per_epoch(1));
        let held = try_claim(&path).expect("claim after the first revival");
        // A retried revival in the same epoch resets nothing: the claim survives.
        assert!(!reset_claim_registry_once_per_epoch(1));
        assert!(try_claim(&path).is_none(), "the claim must still exclude");
        // A new fork epoch (a grandchild) resets: the registry forgets the claim,
        // so the process-scoped OS lock no longer finds it registered.
        assert!(reset_claim_registry_once_per_epoch(2));
        let again = try_claim(&path);
        assert!(again.is_some(), "the registry was reset for the new epoch");
        std::mem::forget(again);
        std::mem::forget(held);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
