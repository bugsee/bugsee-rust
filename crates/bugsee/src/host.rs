//
//  host.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! What the C interface needs of the facade beyond the public API: not part of the
//! API, and free to change with the C interface.
//!
//! In a forked child that has not made a recording or lifecycle call, nothing
//! here that only reads or changes the host's scope revives the SDK.

use std::time::Duration;

use bugsee_core::RecorderHandle;
use serde_json::Value;

use crate::api::{self, Bugsee, StopOutcome};
use crate::hostscope;
use crate::lifecycle::{self, LifecycleState};

pub use crate::hostscope::{enable, stored_len, OverLimit, MAX_TOTAL, MAX_VALUE};

/// Whether this process is a forked child that has not touched the SDK since.
pub fn unrevived_child() -> bool {
    api::unrevived_child()
}

/// The lifecycle state, without reviving a forked child: there, what was being
/// launched or stopped at the fork is reported as stopped.
pub fn state() -> LifecycleState {
    api::register_locks();
    match lifecycle::state() {
        LifecycleState::Launching | LifecycleState::Stopping if unrevived_child() => {
            LifecycleState::Stopped
        }
        state => state,
    }
}

/// [`Bugsee::stop`], with what it did.
pub fn stop() -> StopOutcome {
    api::stop_of(None)
}

/// Pause or resume a launched SDK: `Some(true)` if that changed anything, `None`
/// if the SDK is not launched.
pub fn set_paused(paused: bool) -> Option<bool> {
    api::set_paused(paused)
}

/// [`Bugsee::flush`] of a launched SDK, `None` if it is not launched.
pub fn flush(timeout: Duration) -> Option<bool> {
    if state() != LifecycleState::Launched {
        return None;
    }
    let delivered = Bugsee::flush(timeout);
    if !delivered && state() != LifecycleState::Launched {
        return None;
    }
    Some(delivered)
}

/// Where an armed store keeps its state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Storage {
    /// The data directory; `None` in memory mode.
    pub data_dir: Option<std::path::PathBuf>,
    /// A disk write has failed.
    pub degraded: bool,
    /// The directory is the temporary-directory fallback.
    pub may_be_ephemeral: bool,
}

/// The store that is armed now: a launched SDK's, an early start's, or the one a
/// shutdown left. `None` when stopped.
pub fn storage() -> Option<Storage> {
    api::register_locks();
    api::storage()
}

/// Reports the rate limiter has suppressed in this process.
pub fn suppressed_reports() -> u64 {
    api::suppressed_total()
}

/// Reports that wait to be delivered by a running SDK; 0 without a session.
pub fn queued_reports() -> usize {
    api::register_locks();
    // Counted off the recorder's lock: it lists a directory.
    api::with_live_recorder(|r| r.handle()).map_or(0, |h| h.queued_reports())
}

pub(crate) fn recorder() -> Option<RecorderHandle> {
    api::register_locks();
    hostscope::register();
    api::with_live_recorder(|r| r.handle())
}

/// Set or clear the user identifier.
pub fn set_user_identifier(user: Option<String>) {
    enable();
    hostscope::set_user(user);
}

/// The user identifier in effect.
pub fn user_identifier() -> Option<String> {
    enable();
    hostscope::user()
}

/// Set an attribute sent with every report.
pub fn set_attribute(key: &str, value: Value) -> Result<(), OverLimit> {
    enable();
    hostscope::set_attribute(key, value)
}

/// Remove an attribute: `true` where a store is armed and there was no such key.
pub fn clear_attribute(key: &str) -> bool {
    enable();
    let missing = hostscope::clear_attribute(key);
    // In `LAUNCHING` and `STOPPING` the removal is only recorded, whatever the
    // store that is going or coming holds.
    missing
        && matches!(
            state(),
            LifecycleState::Launched | LifecycleState::Early | LifecycleState::Ended
        )
}

/// Remove every attribute, saved ones included.
pub fn clear_attributes() {
    enable();
    hostscope::clear_attributes();
}
