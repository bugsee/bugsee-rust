//
//  lib.rs
//  bugsee-log
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! `log` crate integration.
//!
//! [`BugseeLogger`] forwards `log` records to Bugsee as log entries (level
//! mapped, `target` as the tag). Install it as the global logger with [`init`].
//!
//! ```no_run
//! bugsee_log::init().unwrap();
//! log::info!("hello from log");
//! ```
//!
//! Optionally, `error!` records are also raised as non-fatal error reports
//! ([`BugseeLogger::capture_errors`], off by default). Reports go through the
//! same pipeline as [`Bugsee::capture_message`], so the SDK's per-signature and
//! global rate limiting and de-duplication apply. A record logged on one of the
//! SDK's own threads (where `before_send` hooks and transports run) or while
//! this adapter is already raising a report on the same thread never raises
//! another one (SDK threads are recognised by their `bugsee-` name prefix). A
//! hook or transport that hands its logging to a thread of its own is not
//! covered, and the rate limiters do not stop such a loop (`before_send` runs
//! ahead of them), so keep logging out of threads spawned from those callbacks.
//! Each reported record also pays
//! for a stack capture on the logging thread, so keep `error!` out of hot loops.
//!
//! ```no_run
//! bugsee_log::init_with(bugsee_log::BugseeLogger::new().capture_errors(true)).unwrap();
//! log::error!("payment failed");
//! ```

use std::cell::Cell;

use bugsee::core::model::entry::LogEntry;
use bugsee::core::model::enums::{LogLevel, LogSource};
use bugsee::core::util::epoch_ms;
use bugsee::Bugsee;
use log::{Level, Log, Metadata, Record};

/// A `log::Log` implementation that forwards records to Bugsee.
pub struct BugseeLogger {
    level: Level,
    capture_errors: bool,
}

impl BugseeLogger {
    /// A logger capturing `Info` and more-severe records.
    pub fn new() -> Self {
        BugseeLogger {
            level: Level::Info,
            capture_errors: false,
        }
    }

    /// A logger capturing `level` and more-severe records.
    pub fn with_level(level: Level) -> Self {
        BugseeLogger {
            level,
            capture_errors: false,
        }
    }

    /// Also raise a non-fatal error report for each `error!` record (off by
    /// default).
    pub fn capture_errors(mut self, enabled: bool) -> Self {
        self.capture_errors = enabled;
        self
    }
}

impl Default for BugseeLogger {
    fn default() -> Self {
        Self::new()
    }
}

impl Log for BugseeLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.level
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let message = record.args().to_string();
        // Clone only when a report will also need the text.
        let (message, report) = if self.capture_errors && record.level() == Level::Error {
            (message.clone(), Some(message))
        } else {
            (message, None)
        };
        Bugsee::capture_log(LogEntry {
            timestamp: epoch_ms(),
            level: map_level(record.level()),
            source: LogSource::Custom,
            tag: Some(record.target().to_string()),
            message: Some(message),
            custom: Default::default(),
        });

        if let Some(message) = report {
            report_error(message);
        }
    }

    fn flush(&self) {}
}

thread_local! {
    /// Set while this thread is raising a report from an `error!` record.
    static REPORTING: Cell<bool> = const { Cell::new(false) };
}

/// Clears [`REPORTING`] when dropped, also on unwind.
struct ReportingGuard;

impl Drop for ReportingGuard {
    fn drop(&mut self) {
        REPORTING.with(|r| r.set(false));
    }
}

/// Whether the current thread is one of the SDK's own (`bugsee-capture`,
/// `bugsee-uploader`, ...), which run host callbacks and transports.
fn on_sdk_thread() -> bool {
    std::thread::current()
        .name()
        .is_some_and(|n| n.starts_with("bugsee-"))
}

/// Raise the report for an `error!` record, unless that would recurse.
/// The thread-local flag is defensive: nothing on the caller's thread runs host
/// code while the report is built today.
fn report_error(message: String) {
    if on_sdk_thread() || REPORTING.with(|r| r.replace(true)) {
        return;
    }
    let _guard = ReportingGuard;
    Bugsee::capture_message_from_adapter(LogLevel::Error, message, file!());
}

fn map_level(level: Level) -> LogLevel {
    match level {
        Level::Error => LogLevel::Error,
        Level::Warn => LogLevel::Warning,
        Level::Info => LogLevel::Info,
        Level::Debug => LogLevel::Debug,
        Level::Trace => LogLevel::Verbose,
    }
}

/// Install a [`BugseeLogger`] as the global logger at `Info` level.
pub fn init() -> Result<(), log::SetLoggerError> {
    init_with_level(Level::Info)
}

/// Install a [`BugseeLogger`] as the global logger at `level`.
pub fn init_with_level(level: Level) -> Result<(), log::SetLoggerError> {
    init_with(BugseeLogger::with_level(level))
}

/// Install a configured [`BugseeLogger`] as the global logger, with the max
/// level set to the logger's own.
pub fn init_with(logger: BugseeLogger) -> Result<(), log::SetLoggerError> {
    let level = logger.level;
    log::set_boxed_logger(Box::new(logger))?;
    log::set_max_level(level.to_level_filter());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_blocks_nested_and_resets() {
        assert!(!REPORTING.with(|r| r.get()));
        {
            REPORTING.with(|r| r.set(true));
            let _g = ReportingGuard;
            // Nested call returns without touching anything.
            report_error("nested".into());
            assert!(REPORTING.with(|r| r.get()));
        }
        assert!(!REPORTING.with(|r| r.get()));
    }

    #[test]
    fn sdk_threads_are_detected() {
        assert!(!on_sdk_thread());
        let sdk = std::thread::Builder::new()
            .name("bugsee-uploader".into())
            .spawn(on_sdk_thread)
            .unwrap();
        assert!(sdk.join().unwrap());
    }
}
