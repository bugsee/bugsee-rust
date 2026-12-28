//
//  observer.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The exit-status observer (Windows tier 1 of the design).
//!
//! The monitor holds a handle on the host process. When the host is gone without
//! having said goodbye, the monitor reads the host's exit status and records it in
//! `crash_exit.bgsfile` (the evidence of a death that left no crash, section 5.4 of
//! the design), under the session lock and before the done marker. A fast fail
//! (Rust's `std::process::abort`, `__fastfail`, a `/GS` overrun;
//! the C runtime's `abort()` raises `SIGABRT` first, which the in-process hook sees)
//! never reaches an in-process hook, and its exit status is all there is to tell it
//! from a plain exit; this is what upgrades it from an unexplained abnormal exit.
//!
//! The observer composes with the in-process handler and replaces nothing: it
//! writes one file that recovery uses to enrich the abnormal-exit report and never
//! lets it change which report is built. It writes no dump and no `crash_info`,
//! and it never uploads.
//!
//! What the status cannot say: `abort()` and `__fastfail` end with the same
//! status, and nothing says why.
//!
//! Only Windows has the observer. Elsewhere [`observe`] records nothing: the Unix
//! monitor's exit evidence is a later step of the design.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bugsee_evidence::parse::{ExitClass, ExitRecord, STATUS_CONTROL_C_EXIT};

use crate::handshake::Session;
use crate::role::RoleEnv;
use crate::server::Observed;
use crate::sys;

/// How often the host's memory use is sampled while it runs. A sample is one
/// cheap call; the last one before the death goes into the record.
const SAMPLE_EVERY: Duration = Duration::from_secs(1);

/// How long, once the host looks gone (its lifeline broke), the observer waits for
/// the process itself to be reported ended before it concludes that the host was
/// not the one that died (a host that dropped its monitor). The kernel closes a
/// dying process's handles a moment before it signals the process (and the status
/// is set before either, which is what the wait falls back on). Shorter than
/// the host's stop grace (one second, `STOP_GRACE` in the facade), so a monitor
/// whose host dropped it without a goodbye normally finishes before it is ended (the
/// connection threads need up to a quarter of a second to see the stop, so on a
/// loaded machine it can still be ended first; a clean stop sends the goodbye and
/// is not affected).
pub(crate) const SETTLE: Duration = Duration::from_millis(250);

/// Samples the host's resident memory about once a second.
pub(crate) struct HostSampler {
    last_at: Option<Instant>,
    rss_kb: Option<u64>,
}

impl HostSampler {
    pub(crate) fn new() -> HostSampler {
        HostSampler {
            last_at: None,
            rss_kb: None,
        }
    }

    /// Take a sample if one is due.
    pub(crate) fn sample(&mut self, env: &RoleEnv) {
        let now = Instant::now();
        if self.last_at.is_some_and(|t| now - t < SAMPLE_EVERY) {
            return;
        }
        self.last_at = Some(now);
        // A zero is no sample (a process that just ended reads as zero): it never
        // replaces a good one.
        if let Some(kb) = sys::host_rss_kb(env).filter(|kb| *kb > 0) {
            self.rss_kb = Some(kb);
        }
    }

    pub(crate) fn last_rss_kb(&self) -> Option<u64> {
        self.rss_kb
    }
}

/// The record for a host that ended with `code`.
///
/// The class is left to the reader (`ExitRecord::class`), which derives it from the
/// status, with one exception that is decided here because only the monitor knows
/// the host's options: when the host ends its session cleanly at exit
/// (`deliberate_ctrl_c`), an unserved console Ctrl+C is a deliberate exit and is
/// recorded as [`ExitClass::UserRequested`].
pub(crate) fn exit_record(
    code: u32,
    rss_kb: Option<u64>,
    deliberate_ctrl_c: bool,
    now_ms: i64,
) -> ExitRecord {
    ExitRecord {
        class: (deliberate_ctrl_c && code == STATUS_CONTROL_C_EXIT)
            .then_some(ExitClass::UserRequested),
        exit_code: Some(code),
        rss_kb: rss_kb.filter(|kb| *kb > 0),
        monitor_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        time: now_ms,
        ..ExitRecord::default()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// Record how the host ended, if it ended without a goodbye.
///
/// A goodbye means the host stopped itself and says so: nothing to record. A host
/// that is still running when its lifeline broke was not the one that died (it
/// dropped its monitor): nothing either. A write that fails (the session was
/// collected, the disk is full) is dropped; the in-process evidence stands.
pub(crate) fn observe(
    session: &Session,
    env: &RoleEnv,
    observed: &Observed,
    rss_kb: Option<u64>,
    deliberate_ctrl_c: bool,
) {
    if observed.goodbye {
        return;
    }
    let Some(code) = sys::host_exit_code(env, SETTLE) else {
        return;
    };
    // The monitor's own heartbeat view is the second source of memory use: the
    // host's last report, when no sample was ever taken.
    let rss = rss_kb.or_else(|| {
        observed
            .last_heartbeat
            .as_ref()
            .map(|h| h.rss_kb)
            .filter(|kb| *kb > 0)
    });
    let record = exit_record(code, rss, deliberate_ctrl_c, now_ms());
    let _ = session.write_exit(&record);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_carries_the_status_and_leaves_the_class_to_the_reader() {
        let r = exit_record(0xC000_0409, Some(2048), false, 77);
        assert_eq!(r.exit_code, Some(0xC000_0409));
        assert_eq!(r.class, None);
        assert_eq!(r.class_for(true), ExitClass::FastFail);
        assert_eq!(r.rss_kb, Some(2048));
        assert_eq!(r.time, 77);
        assert!(r.monitor_version.is_some());
        assert_eq!(r.signal, None);
    }

    #[test]
    fn a_zero_sample_is_no_sample() {
        assert_eq!(exit_record(1, Some(0), false, 1).rss_kb, None);
        assert_eq!(exit_record(1, None, false, 1).rss_kb, None);
    }

    #[test]
    fn ctrl_c_is_deliberate_only_when_the_host_exits_cleanly_at_exit() {
        let kill = exit_record(STATUS_CONTROL_C_EXIT, None, false, 1);
        assert_eq!(kill.class_for(true), ExitClass::Terminated);
        let deliberate = exit_record(STATUS_CONTROL_C_EXIT, None, true, 1);
        assert_eq!(deliberate.class_for(true), ExitClass::UserRequested);
        // Any other status is unaffected by the option.
        assert_eq!(
            exit_record(0xC000_0409, None, true, 1).class_for(true),
            ExitClass::FastFail
        );
    }
}
