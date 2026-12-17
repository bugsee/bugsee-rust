//
//  sdk.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The SDK side of the sample: one-time global setup, launch / relaunch, and the
//! small wrappers the UI buttons call. Every wrapper writes a line to the console
//! so you can see what the sample did.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use bugsee::LaunchGuard;

use crate::config::LaunchConfig;
use crate::console;

/// How long `flush` and the Shutdown button wait.
pub const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Set once the app is quitting, so a launch queued behind the final shutdown does
/// not bring the SDK back up in a process that is about to exit.
static QUITTING: AtomicBool = AtomicBool::new(false);

/// Serialises launch, stop and shutdown. Each can take seconds (a flush, the SDK's
/// own stop bounds), and the SDK is a process-wide singleton: without this a
/// relaunch clicked while a shutdown is still running would be torn down by it.
static LIFECYCLE: Mutex<()> = Mutex::new(());

fn lifecycle() -> std::sync::MutexGuard<'static, ()> {
    LIFECYCLE.lock().unwrap_or_else(|e| e.into_inner())
}

/// How long quitting waits for the final flush.
pub const QUIT_TIMEOUT: Duration = Duration::from_secs(1);

/// Holds the guard while the SDK is running. Dropping it stops the SDK.
static GUARD: Mutex<Option<LaunchGuard>> = Mutex::new(None);

fn guard() -> std::sync::MutexGuard<'static, Option<LaunchGuard>> {
    GUARD.lock().unwrap_or_else(|e| e.into_inner())
}

/// Install the `log` and `tracing` adapters once, at startup. They forward to the
/// SDK only while it is launched, so they are safe to install first.
pub fn install_logging() {
    if let Err(e) = bugsee_log::init_with_level(log::Level::Info) {
        console::warn(format!("could not install the log adapter: {e}"));
    }
    use tracing_subscriber::prelude::*;
    let layer = bugsee_tracing::BugseeLayer::new()
        .with_min_level(tracing::Level::INFO)
        .capture_errors(true);
    if let Err(e) = tracing_subscriber::registry().with(layer).try_init() {
        console::warn(format!("could not install the tracing layer: {e}"));
    }
}

/// Launch (or relaunch) the SDK with `config`. Blocks while an old instance stops,
/// so call it off the UI thread.
pub fn launch(config: &LaunchConfig) -> Result<(), String> {
    if !config.is_launchable() {
        return Err(format!(
            "no app token: set {} or type one in the launch form",
            crate::config::TOKEN_ENV
        ));
    }
    let _lifecycle = lifecycle();
    if QUITTING.load(Ordering::SeqCst) {
        return Err("the app is quitting".to_string());
    }
    // Stop a running instance first: only one SDK can be launched per process.
    drop(guard().take());
    let options = config
        .to_options()
        .before_send(|meta| {
            console::sdk(format!(
                "report queued: {:?} (severity {:?}, {} attachment(s))",
                meta.summary.as_deref().unwrap_or("(no summary)"),
                meta.severity,
                meta.attachments.len()
            ));
            true
        })
        .on_report_dropped(|reason| console::warn(format!("report dropped: {reason:?}")));
    match bugsee::Bugsee::launch_with(options) {
        Ok(handle) => {
            *guard() = Some(handle);
            console::sdk("SDK launched");
            Ok(())
        }
        Err(e) => Err(format!("launch failed: {e}")),
    }
}

/// The app is quitting: flush for up to `timeout`, stop, and refuse further launches.
pub fn shutdown_for_quit(timeout: Duration) {
    QUITTING.store(true, Ordering::SeqCst);
    shutdown(timeout);
}

/// Flush for up to `timeout`, then stop: what a host calls before a deliberate exit.
pub fn shutdown(timeout: Duration) {
    let _lifecycle = lifecycle();
    let flushed = bugsee::Bugsee::shutdown(timeout);
    // The guard is now redundant; dropping it is idempotent.
    drop(guard().take());
    console::sdk(format!(
        "shutdown complete (queue drained: {flushed}); relaunch to continue"
    ));
}

pub fn flush() {
    let drained = bugsee::Bugsee::flush(FLUSH_TIMEOUT);
    console::sdk(format!("flush finished (queue drained: {drained})"));
}

/// The SDK's state as lines for the status panel.
pub fn status_lines() -> Vec<(&'static str, String)> {
    use bugsee::Bugsee;
    let mut rows = vec![
        ("launched", Bugsee::is_launched().to_string()),
        ("capturing", Bugsee::is_active().to_string()),
        (
            "suppressed reports",
            Bugsee::suppressed_reports().to_string(),
        ),
    ];
    match Bugsee::storage_status() {
        Some(s) => {
            rows.push(("storage mode", format!("{:?}", s.mode)));
            rows.push((
                "data dir",
                s.data_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(none, in memory)".into()),
            ));
            rows.push(("dir source", format!("{:?}", s.source)));
            rows.push((
                "crash recovery",
                if s.crash_recovery_available() {
                    if s.may_be_ephemeral() {
                        "available, but the temp dir may be wiped".to_string()
                    } else {
                        "available".to_string()
                    }
                } else {
                    "not available".to_string()
                },
            ));
            if s.degraded {
                rows.push(("degraded", "a disk write has failed".into()));
            }
            if let Some(why) = s.explicit_rejected {
                rows.push(("dir rejected", why));
            }
            if let Some(why) = s.reason {
                rows.push(("reason", why));
            }
            for skipped in s.skipped {
                rows.push(("skipped dir", skipped));
            }
        }
        None => rows.push(("storage", "not launched".into())),
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launching_without_a_token_is_refused_with_a_hint() {
        let err = launch(&LaunchConfig::default()).unwrap_err();
        assert!(err.contains(crate::config::TOKEN_ENV), "{err}");
    }

    #[test]
    fn no_launch_is_accepted_once_the_app_is_quitting() {
        // Sets a process-wide flag; the other test only needs the token check,
        // which comes first.
        QUITTING.store(true, Ordering::SeqCst);
        let config = LaunchConfig {
            token: "t".into(),
            ..LaunchConfig::default()
        };
        assert!(launch(&config).unwrap_err().contains("quitting"));
    }
}
