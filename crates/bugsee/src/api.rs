//
//  api.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The global `Bugsee` facade — the public entry point. A process-wide
//! singleton recorder is installed by `launch` and torn down by `stop` (or the
//! returned guard's `Drop`). All capture methods are safe no-ops before launch
//! and after stop.

use std::io;
#[cfg(unix)]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bugsee_core::errors::{self, Cause};
use bugsee_core::fork::ForkMutex;

use crate::hostscope;
use crate::lifecycle::{self, LifecycleError, LifecycleState};
use crate::oop::{CrashBackend, CrashBackendStatus};
use bugsee_core::model::entry::{CaptureEntry, EventEntry, LogEntry, TraceEntry};
use bugsee_core::model::enums::{LogLevel, LogSource, Severity};
use bugsee_core::reporting::{manual_upload_meta, ReportMeta};
use bugsee_core::util::epoch_ms;
use bugsee_core::{Recorder, RecorderConfig};
use serde_json::{Map, Value};

use crate::options::{DataDirResolution, DataDirSource, LaunchOptions, StorageStatus};
use crate::report::Report;
use bugsee_core::runtime::StorageMode;

// A `Mutex` (not `RwLock`) because `mpsc::Sender` inside `Recorder` is `Send`
// but not `Sync`; the lock is held only long enough to enqueue.
//
// `ForkMutex` rather than `Mutex` so a `fork()` child can abandon a lock a
// vanished thread held (see `bugsee_core::fork`).
// Fork lock order of the facade's nested globals: `REVIVING` is held across
// `RECORDER`, which is held across `RESOLUTION` and every call into the
// recorder (whose own locks rank after all of these). The fork `prepare` step
// takes locks in this order, so it can never invert a caller.
const RANK_REVIVING: u16 = 10;
// The early-start slot sits between them: the fork revival (REVIVING) looks at
// it, and it is held across a look at the recorder slot.
const RANK_EARLY: u16 = 12;
const RANK_RECORDER: u16 = 20;
const RANK_RESOLUTION: u16 = 30;

/// The state of the optional early start (see [`Bugsee::start_early`]).
enum EarlySlot {
    /// Nothing is started early.
    Idle,
    /// Crash capture is armed ahead of `launch`, writing into this session.
    Armed(bugsee_core::early::EarlySession),
    /// This many launches have taken the early session over (or found none) and
    /// have not finished. Holds off an early start until the last has published
    /// its recorder.
    Launching(u32),
}
static EARLY: ForkMutex<EarlySlot> = ForkMutex::ranked(|| EarlySlot::Idle, RANK_EARLY);

static RECORDER: ForkMutex<Option<Recorder>> = ForkMutex::ranked(|| None, RANK_RECORDER);
static PAUSED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "native")]
static NATIVE: ForkMutex<Option<NativeArmed>> = ForkMutex::new(|| None);

/// The installed native handler and, when one runs, its monitor. Dropped in field
/// order: the handler comes out first, then the monitor says goodbye, so a fault
/// during the stop never reaches a monitor that is going away.
#[cfg(feature = "native")]
struct NativeArmed {
    #[allow(dead_code)] // held for its Drop: it uninstalls the handler
    handler: bugsee_native::NativeHandler,
    monitor: Option<crate::oop::MonitorGuard>,
    /// Why no monitor runs (see [`CrashBackendStatus`]).
    reason: Option<String>,
    /// Names the launch that is to start a monitor into this value (see
    /// [`finish_monitor`]); 0 for one that is not.
    token: u64,
}

/// A monitor a launch has prepared and not yet started, and whom to give it to.
#[cfg(feature = "native")]
struct PendingMonitor {
    token: u64,
    pending: crate::oop::Pending,
}

/// Start the monitor `install_native` prepared and give it to the `NativeArmed`
/// of this launch, if that is still the installed one: a `stop` or a later launch
/// that came meanwhile has dealt with its own, and this one then ends at once.
/// Called by `launch` once the recorder and the panic hook are in, because starting
/// can take seconds and none of that is to wait for it.
#[cfg(feature = "native")]
fn finish_monitor(p: PendingMonitor) {
    // A `stop` or a newer launch that came since has replaced this launch's handler:
    // there is nobody to give a monitor to, so none is started.
    if NATIVE.lock().as_ref().map(|a| a.token) != Some(p.token) {
        return;
    }
    let (guard, reason) = crate::oop::start(Some(p.pending));
    let mut unused = guard;
    {
        let mut native = NATIVE.lock();
        if let Some(armed) = native.as_mut().filter(|a| a.token == p.token) {
            armed.monitor = unused.take();
            // On success there is nothing to say any more.
            armed.reason = reason;
        }
    }
    // Not taken: ended here, outside the lock.
    #[allow(clippy::drop_non_drop)]
    drop(unused);
}

/// What reviving the recorder in a fork child needs beyond the recorder itself.
#[derive(Clone, Copy)]
struct ReviveInfo {
    /// Whether to restart the telemetry sampler (it dies with the worker thread).
    system_telemetry: bool,
    /// The crash kinds this launch asked the native handler to intercept. The
    /// set is fixed while the SDK runs, so a fork child arms exactly this one.
    #[cfg(feature = "native")]
    crash_signals: crate::CrashSignals,
}
static REVIVE_INFO: ForkMutex<Option<ReviveInfo>> = ForkMutex::new(|| None);

/// Install the native crash handler for a session, intercepting `crash_signals`.
/// Shared by launch and the fork-child revive so both arm the same set.
///
/// With a `monitor` request the out-of-process monitor's sink is part of the handler
/// from the install, and the monitor itself is started afterwards by the caller
/// (see [`finish_monitor`]). The in-process handler is installed in every case: a
/// monitor that cannot start, or that dies later, costs nothing but itself.
#[cfg(feature = "native")]
fn install_native(
    crash_info_path: std::path::PathBuf,
    crash_signals: crate::CrashSignals,
    monitor: Option<&crate::oop::MonitorRequest>,
    before_install: impl FnOnce() -> Option<crate::oop::MonitorGuard>,
) -> std::io::Result<(NativeArmed, Option<PendingMonitor>)> {
    let config =
        bugsee_native::BackendConfig::new(crash_info_path).with_crash_signals(crash_signals);
    // The monitor is prepared first and started after the handler is in: starting
    // it can take seconds, and the process is not to be without a handler for
    // that long (nor, where the previous handler had to be taken out first, for
    // longer than the install itself). Its sink is in the handler from the
    // install and answers "failed" until the monitor is connected.
    let armed = crate::oop::arm(monitor, config);
    // The handler it takes out is gone; the monitor it hands back (an earlier
    // launch's) ends after the install, so the process has no handler only for the
    // install itself.
    let old_monitor = before_install();
    let installed = bugsee_native::install_with(&*bugsee_native::default_backend(), armed.config);
    // Without the feature there is nothing in it to end.
    #[allow(clippy::drop_non_drop)]
    drop(old_monitor);
    let handler = installed?;
    // The monitor is started by the caller, once it has done the rest of its
    // launch (see `finish_monitor`).
    static TOKENS: AtomicU64 = AtomicU64::new(1);
    let (token, pending) = match armed.pending {
        Some(pending) => {
            let token = TOKENS.fetch_add(1, Ordering::Relaxed);
            (token, Some(PendingMonitor { token, pending }))
        }
        None => (0, None),
    };
    Ok((
        NativeArmed {
            handler,
            monitor: None,
            // Until the monitor is started (or fails to be) it is on its way.
            reason: if token != 0 {
                Some("the out-of-process monitor is starting".to_string())
            } else {
                armed.reason
            },
            token,
        },
        pending,
    ))
}

/// How the current launch resolved its data directory, for `storage_status`.
struct Resolved {
    dir: Option<std::path::PathBuf>,
    source: DataDirSource,
    skipped: Vec<String>,
    explicit_rejected: Option<String>,
}
static RESOLUTION: ForkMutex<Option<Resolved>> = ForkMutex::ranked(|| None, RANK_RESOLUTION);

/// The fork epoch this process last reconciled with.
static SEEN_FORK_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The Bugsee SDK facade.
pub struct Bugsee;

/// What [`Bugsee::shutdown`] did: not part of the API.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// The session was ended and everything was delivered.
    Delivered,
    /// The session was ended; some reports wait in the durable queue.
    Undelivered,
    /// An early start that no launch took over was ended.
    EarlyEnded,
    /// Nothing was launched (or a stop got there first): nothing was ended.
    NothingToEnd,
    /// A launch or stop on another thread did not finish in time: nothing was changed.
    Busy,
}

/// What [`Bugsee::stop`] did: not part of the API.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopOutcome {
    /// Something was disarmed, or a shutdown in progress was made a stop.
    Stopped,
    /// A launch in progress was told to stop when it gets there.
    Noted,
    /// Stopped already, or by a stop that was running.
    Nothing,
    /// The stop or shutdown in progress did not finish in time.
    TimedOut,
}

/// Returned by `launch`; tears the SDK down when dropped, if the session it was
/// returned for is still the current one.
pub struct LaunchGuard {
    /// The launch this guard was returned for.
    seq: u64,
}

impl Drop for LaunchGuard {
    /// Stops the SDK, if the session this guard was returned for is still the
    /// current one (running, or ended by `shutdown`): a guard of an earlier session
    /// does not end a later one.
    fn drop(&mut self) {
        register_locks();
        check_fork();
        // Decided with the claim, under one lock: a stop and relaunch by another
        // thread in between leave the new session alone.
        stop_of(Some(self.seq));
    }
}

/// The outcome of [`Bugsee::prepare_current_thread`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThreadStack {
    /// The thread has an alternate signal stack now (made by this call or kept
    /// from before; a stack the thread already had may be too small to unwind on).
    Ready,
    /// Nothing to set up on this target: Windows, iOS, or a build without native
    /// capture.
    Unsupported,
    /// The target supports it but the stack could not be set up (out of memory or
    /// address space, or the kernel refused it).
    Failed,
}

impl Bugsee {
    /// Launch with default options for `app_token`; see [`Bugsee::launch_with`]
    /// for where to call it.
    pub fn launch(app_token: &str) -> io::Result<LaunchGuard> {
        Self::launch_with(LaunchOptions::new(app_token))
    }

    /// Launch with explicit [`LaunchOptions`].
    ///
    /// Launching while the SDK is launched is refused: the call returns an error
    /// that holds [`LifecycleError::AlreadyLaunched`] (see [`LifecycleError::of`]),
    /// changes nothing and does not apply its options. Whoever's launch succeeded
    /// owns the end of the session. A stopped SDK, an early start
    /// ([`Bugsee::start_early`]) and an ended one (after [`Bugsee::shutdown`]) can
    /// be launched. A launch that finds another launch in progress waits for it (up to
    /// about 10 seconds) and then goes by what it left; one that finds a stop in
    /// progress, or that waited and found the other launch failed or stopped, fails
    /// with [`LifecycleError::InvalidState`], having changed nothing. A [`Bugsee::stop`]
    /// that arrives while the launch is under way is acted on by the launch: the SDK
    /// is stopped and the launch fails with `InvalidState`.
    ///
    /// No crash handler is installed before this runs (unless
    /// [`Bugsee::start_early`] armed them), so a crash earlier in the process is
    /// not reported: call it as early as the host allows, ideally the
    /// first statement of `main`. Anything that runs before `main` is not
    /// covered.
    pub fn launch_with(options: LaunchOptions) -> io::Result<LaunchGuard> {
        bugsee_core::fork::install_fork_hook();
        register_locks();
        check_fork();
        let mut ticket = lifecycle::begin_launch().map_err(LifecycleError::into_io)?;
        let result = Self::launch_run(options, &mut ticket);
        let seq = ticket.seq();
        settle_launch(ticket, result).map(|()| LaunchGuard { seq })
    }

    /// The launch itself, once it holds the transition out of `STOPPED`, `EARLY` or
    /// `ENDED`. Reaches `LAUNCHED` through the ticket as soon as the recorder is
    /// published, before it runs any callback.
    fn launch_run(mut options: LaunchOptions, ticket: &mut lifecycle::Ticket) -> io::Result<()> {
        #[cfg(feature = "native")]
        HANDLER_SWAPPED.store(false, Ordering::SeqCst);
        // Threads the SDK starts below (and later, and in a fork child) prepare
        // themselves for stack-overflow capture; see `Bugsee::prepare_current_thread`.
        // (Settled below, once the launch knows whether a handler is installed; a
        // launch that fails clears it again unless a handler remains.)
        #[cfg(feature = "native")]
        if options.crash_signals.resolve() != crate::CrashSignals::NONE {
            bugsee_core::thread::set_prepare_hook(Some(bugsee_native::prepare_current_thread));
        }
        let mut env_spelled = false;
        // An armed early start whose data directory was spelled the same way: the
        // launch means that directory even if the working directory changed since
        // (a relative path would otherwise resolve, and be created, elsewhere).
        if let EarlySlot::Armed(early) = &*EARLY.lock() {
            let spelled = options.data_dir.clone().or_else(|| {
                std::env::var_os(crate::options::DATA_DIR_ENV)
                    .filter(|v| !v.is_empty())
                    .map(std::path::PathBuf::from)
            });
            if spelled.as_deref() == Some(early.requested_dir()) {
                env_spelled = options.data_dir.is_none();
                options.data_dir = Some(early.data_dir().to_path_buf());
            }
        }
        // No writable directory is not an error: the recorder runs in memory so
        // handled errors still go out (see `DataDirSource`).
        let DataDirResolution {
            dir,
            mut source,
            skipped,
            explicit_rejected,
            recovery_dirs,
            legacy_dir,
        } = options.resolve_data_dir();
        // The directory came from the environment variable, whatever was substituted
        // for it above.
        if env_spelled && source == DataDirSource::Explicit {
            source = DataDirSource::Environment;
        }
        let memory_only = dir.is_none().then(|| {
            explicit_rejected
                .clone()
                .or_else(|| (!skipped.is_empty()).then(|| skipped.join("; ")))
                .unwrap_or_else(|| "no usable data directory".to_string())
        });
        // In memory mode no new file is written there, but an existing directory
        // is still drained and recovered from; with none, an empty path.
        let data_dir = dir.unwrap_or_default();
        if memory_only.is_none() && !skipped.is_empty() {
            static WARNED: AtomicBool = AtomicBool::new(false);
            bugsee_core::util::warn_once(
                &WARNED,
                &format!(
                    "default data directory unusable ({}); using {}",
                    skipped.join("; "),
                    data_dir.display()
                ),
            );
        }

        let transport = match options.transport.clone() {
            Some(t) => t,
            None => {
                #[cfg(feature = "net")]
                {
                    std::sync::Arc::new(crate::transport::HttpTransport::new(
                        options.endpoint.clone(),
                    ))
                }
                #[cfg(not(feature = "net"))]
                {
                    #[cfg(feature = "native")]
                    clear_prepare_hook_if_unhandled();
                    return Err(io::Error::other(
                        "no transport: enable the `net` feature or inject one via LaunchOptions::with_transport",
                    ));
                }
            }
        };

        // Before the callbacks are moved out of `options` below.
        let sdk_options = options.effective_options(source);
        #[cfg(feature = "native")]
        let monitor_request = crate::oop::MonitorRequest::from_options(&options);
        let mut config = RecorderConfig::new(data_dir, options.app_token.clone());
        config.memory_only = memory_only;
        config.legacy_data_dir = legacy_dir;
        config.extra_data_dirs = recovery_dirs;
        config.caps = options.caps();
        config.rotate_interval = options.rotate_interval;
        config.before_send = options.before_send;
        config.on_report_dropped = options.on_report_dropped;
        config.before_breadcrumb = options.before_breadcrumb;
        config.sample_rate = options.sample_rate;
        config.scrub = options.scrub.clone();
        config.rate_limit = options.rate_limit.clone();
        config.launch_recovery_budget = options.launch_recovery_budget;
        config.release_health = options.release_health;
        config.dump_level = match options.dump_level {
            crate::DumpLevel::Off => bugsee_core::recovery::DumpLevel::Off,
            crate::DumpLevel::Minimal => bugsee_core::recovery::DumpLevel::Minimal,
            crate::DumpLevel::Stacks => bugsee_core::recovery::DumpLevel::Stacks,
        };
        config.app_identity = bugsee_core::model::environment::AppIdentity {
            package_id: options.app_package_id.clone(),
            version: options.app_version.clone(),
            build: options.app_build.clone(),
            debug: options.app_debug,
        };
        config.sdk_options = sdk_options;
        config.skip_abnormal_exits = !options.report_abnormal_exits;
        config.sdk_wrapper = options.sdk_wrapper.clone();
        config.initial_scope = hostscope::preview(
            Some(config.data_dir.as_path()).filter(|d| !d.as_os_str().is_empty()),
        );

        // Environment facts are gathered regardless of `system_telemetry`: that
        // flag governs periodic SAMPLING (traces.system), whereas these are
        // one-shot identity fields every report needs. Opting out of ongoing
        // telemetry should not cost you the OS version on your crash.
        #[cfg(feature = "telemetry")]
        {
            config.host_facts = crate::telemetry::host_facts(&config.data_dir);
            config.host_facts.device_id = crate::telemetry::installation_id(
                config
                    .memory_only
                    .is_none()
                    .then_some(config.data_dir.as_path()),
            );
            // Free memory, battery, locale and the like are re-read for every
            // report, as the mobile SDKs do; the values above are the launch's.
            config.volatile_facts = Some(std::sync::Arc::new(
                crate::telemetry::HostVolatileFacts::new(
                    config.data_dir.clone(),
                    config.host_facts.volatile.clone(),
                ),
            ));
        }

        #[cfg(feature = "telemetry")]
        if options.system_telemetry {
            config.sampler = Some(Box::new(crate::telemetry::SysinfoSampler::new()));
        }

        // Take over crash capture armed ahead of this launch, if any. Until this
        // function returns, the slot says a launch is in progress, whatever way
        // it ends; a failed launch also disarms what was armed early, since its
        // session is gone.
        let mut launching = LaunchingGuard::take(&mut config);
        let recorder = match Recorder::launch_adopting(config, transport) {
            Ok(recorder) => recorder,
            Err(failure) => {
                // An early start this launch took over is given back, so a failed
                // launch leaves it as it was; otherwise its session is gone and the
                // handlers that wrote into it go too.
                if let Some(session) = failure.session {
                    if !launching.give_back(session) {
                        launching.disarm_early();
                    }
                } else {
                    launching.disarm_early();
                }
                // The hook set on entry means nothing without a handler.
                clear_prepare_hook_if_unhandled();
                return Err(failure.error);
            }
        };
        // Nothing can be recovered without a disk, so crash markers and panic
        // snapshots have nowhere to go.
        let persistent = recorder.storage_mode() == StorageMode::Disk;
        let resolved = Resolved {
            dir: persistent.then(|| recorder.data_dir().to_path_buf()),
            source: if persistent {
                source
            } else {
                DataDirSource::None
            },
            skipped,
            explicit_rejected,
        };

        #[cfg(feature = "panic")]
        let panic_info_path = recorder.panic_info_path();
        let recovery_handle = recorder.handle();
        // A monitor to start once the rest of the launch is in place.
        #[cfg(feature = "native")]
        let mut monitor_to_start: Option<PendingMonitor> = None;

        // Install the native crash handler pointing at this generation's marker.
        // Replace under a brief lock, then drop the OLD handler outside it.
        #[cfg(feature = "native")]
        {
            // What is left of the selection on this target: a value naming only
            // kinds that mean nothing here (`SYS` alone on Windows, `QUIT` alone on
            // Android) installs nothing, the same as `NONE`.
            let none = bugsee_native::effective_signals(options.crash_signals.resolve())
                == crate::CrashSignals::NONE;
            if none {
                static WARNED: AtomicBool = AtomicBool::new(false);
                bugsee_core::util::warn_once(
                    &WARNED,
                    "crash signals are NONE, or name only kinds that do not apply on this \
                     platform; native crashes will not be reported",
                );
            }
            if !none && persistent {
                // Windows keeps one set of hooks per process, so a second install
                // fails while another is in place: the early handler, or a previous
                // launch's (with its monitor, which then ends before its session
                // does), is taken out just before the install, and its monitor ends
                // after it, so the process has no handler only for the install
                // itself.
                let take_out_old = || -> Option<crate::oop::MonitorGuard> {
                    #[cfg(windows)]
                    {
                        let old = NATIVE.lock().take();
                        HANDLER_SWAPPED.store(old.is_some(), Ordering::SeqCst);
                        // The handler goes now; its monitor is handed back.
                        old.and_then(
                            |NativeArmed {
                                 handler, monitor, ..
                             }| {
                                drop(handler);
                                monitor
                            },
                        )
                    }
                    #[cfg(not(windows))]
                    None
                };
                match install_native(
                    recorder.crash_info_path(),
                    options.crash_signals,
                    Some(&monitor_request),
                    take_out_old,
                ) {
                    Ok((handler, pending)) => {
                        monitor_to_start = pending;
                        // The old handler (and its monitor, which says goodbye as
                        // it goes) is dropped before the old recorder is, below.
                        let old = NATIVE.lock().replace(handler);
                        HANDLER_SWAPPED.store(true, Ordering::SeqCst);
                        drop(old);
                        lifecycle::testing::maybe_panic_after_swap();
                        // A stop meanwhile may have cleared what was set on entry.
                        bugsee_core::thread::set_prepare_hook(Some(
                            bugsee_native::prepare_current_thread,
                        ));
                    }
                    Err(e) => {
                        // What stays installed (Unix) names the session of the
                        // early start this launch is about to retire.
                        launching.handlers_stale = true;
                        // An earlier launch's monitor must end before the session
                        // this launch replaces does. Its handler stays where the
                        // install keeps the running one on failure (Unix): it still
                        // covers the process, and writes to this launch's marker.
                        let old_monitor = NATIVE.lock().as_mut().and_then(|a| {
                            // Its status now says why this launch has no monitor.
                            a.token = 0;
                            a.reason =
                                Some(format!("native crash handler could not be installed: {e}"));
                            a.monitor.take()
                        });
                        #[allow(clippy::drop_non_drop)]
                        drop(old_monitor);
                        if NATIVE.lock().is_none() {
                            // No handler to reach: SDK threads need no alternate
                            // stack.
                            bugsee_core::thread::set_prepare_hook(None);
                        }
                        // Said once; the launch goes on. Where the platform allows
                        // only one handler (Windows), an earlier one was taken out
                        // first, so this process may have no native capture.
                        static WARNED: AtomicBool = AtomicBool::new(false);
                        bugsee_core::util::warn_once(
                            &WARNED,
                            &format!("native crash handler could not be installed: {e}"),
                        );
                    }
                }
            } else {
                bugsee_core::thread::set_prepare_hook(None);
                // Native capture is off on this (re)launch (no crash kinds, or no
                // data directory to write a marker to): uninstall any handler a
                // prior launch installed, so it stops intercepting fatal signals
                // (it would otherwise also point at a stale generation's marker
                // path and conflict with a host-owned crash handler). Take under
                // the lock, drop outside it - mirrors `stop()`.
                let old = NATIVE.lock().take();
                drop(old);
            }
        }

        // Install the new recorder and drop any previous one OUTSIDE the lock:
        // `Recorder::drop` joins the worker/uploader threads (blocking up to a few
        // seconds), and doing that under the global lock would stall every
        // concurrent capture call — the same hazard `stop()` guards against.
        // The resolution and revive info are published under the same lock as the
        // recorder, so `storage_status` and a fork child never pair one launch's
        // recorder with another's.
        // Under the early lock (it ranks first), so a `stop` sees this launch either
        // still in progress with no recorder yet, or finished with the recorder
        // and the panic path in place.
        let old = {
            let mut early_slot = EARLY.lock();
            let mut slot = RECORDER.lock();
            *RESOLUTION.lock() = Some(resolved);
            // The revive info goes in under the same lock too, so a fork never
            // pairs this recorder with an earlier launch's info (a stale crash
            // signal set would arm the wrong kinds in the child).
            *REVIVE_INFO.lock() = Some(ReviveInfo {
                system_telemetry: options.system_telemetry,
                #[cfg(feature = "native")]
                crash_signals: options.crash_signals,
            });
            let old = slot.replace(recorder);
            // Persist panic snapshots so an aborting panic correlates with its
            // SIGABRT on the next launch — and so an uncaught UNWINDING panic is
            // recovered as a fatal panic (the marker is kept because
            // `Recorder::drop` sees `thread::panicking()`).
            #[cfg(feature = "panic")]
            if persistent && options.observe_panics {
                bugsee_panic::set_snapshot_path(panic_info_path);
            } else {
                bugsee_panic::clear_snapshot_path();
            }
            launching.finish(&mut early_slot);
            old
        };
        drop(old);
        // The new recorder and handlers are in: an early session this launch did
        // not adopt (another directory) is retired only now, so that nothing had to
        // go before the launch could no longer fail.
        PARENT_RECORDER.store(false, Ordering::SeqCst);
        launching.retire_old_early();
        PAUSED.store(false, Ordering::SeqCst);
        // Before `LAUNCHED` and before the recovery pass: a crash from here on
        // carries the host's identity and attributes.
        // Bound first: no lock is held while the directory is read and written.
        let armed_dir = RESOLUTION.lock().as_ref().and_then(|r| r.dir.clone());
        hostscope::arm(armed_dir.as_deref(), None, Some(&recovery_handle));
        hostscope::retry();
        // `LAUNCHING` to `LAUNCHED`, before the first callback of the launch. A stop
        // noted meanwhile is acted on by the caller (`settle_launch`).
        // What the launch sets for the whole process goes in before the transition,
        // so a stop and a new launch on another thread cannot be overtaken by it.
        #[cfg(feature = "panic")]
        {
            OBSERVE_PANICS.store(options.observe_panics, Ordering::SeqCst);
            if options.observe_panics {
                bugsee_panic::install(std::sync::Arc::new(PanicSink));
            }
            // Opt-in: report immediately from the hook instead of via recovery.
            bugsee_panic::set_report_from_hook(
                options.observe_panics && options.report_panics_from_hook,
            );
        }
        register_exit_flush(options.flush_at_exit);
        if !ticket.reach() {
            return Err(LifecycleError::InvalidState.into_io());
        }
        // Last, once the native handler and the panic hook are in place: a fault
        // inside the recovery pass is then recorded, with a stack, against THIS
        // session (the previous crash's evidence stays on disk and is retried,
        // attempt-counted). Run outside every lock: it can call the host's
        // `before_send` on a helper thread, and waits at most the launch budget.
        recovery_handle.recover_on_launch_path();
        // The monitor, now that the handler, the recorder, the panic hook and the
        // queuing of the last crash are in place: starting it can take seconds, and
        // none of that is to delay them (a host that crashes again at once still
        // gets the previous crash queued, and the handler covers the rest).
        #[cfg(feature = "native")]
        if let Some(p) = monitor_to_start {
            finish_monitor(p);
        }

        Ok(())
    }

    /// Arm crash capture before [`Bugsee::launch`]: an opt-in early start.
    ///
    /// Call it first thing in the process, ahead of the work that can crash
    /// before the host is ready to launch. It arms only what writes local
    /// evidence, nothing that talks to the network:
    ///
    /// - the native crash handlers ([`LaunchOptions::crash_signals`]), and
    /// - the panic observer, so an uncaught panic is remembered.
    ///
    /// It starts a session in the data directory, with the application identity
    /// from `options` ([`LaunchOptions::app_version`] and friends), and the
    /// handlers write into it. If the process dies before `launch`, the next
    /// launch recovers that session like any other and reports the crash. Nothing
    /// else starts: no capture, no uploader, no recovery of earlier crashes, and
    /// there is no buffer of what happens before `launch` (handled errors,
    /// events and breadcrumbs reported before it are dropped).
    ///
    /// `options` is the same value you will pass to [`Bugsee::launch_with`]; only
    /// the data directory, the app token (which names the default directory),
    /// the application identity and `crash_signals` are read. The upload
    /// settings, callbacks and every other option take effect at `launch`, which
    /// recovers and uploads a crash from the early window with them. Launch with
    /// the same data directory: `launch` takes the early session over, so the
    /// crash handlers stay armed across the handover. A different directory ends
    /// the early session, once the launch's own session and handlers are in, and the
    /// early directory is not recovered from.
    ///
    /// Needs a writable data directory (without one there is nowhere to record
    /// the evidence, and this returns an error). Calling it again, after
    /// `launch`, or after [`Bugsee::shutdown`] (which leaves the handlers installed but
    /// records nothing; [`Bugsee::stop`] takes them out first), is a
    /// no-op that returns `Ok`; only the first call's guard ends the early start
    /// ([`EarlyGuard::owns_early_start`] tells them apart). A call that finds a
    /// launch or another early start under way on another thread waits for it (up to
    /// about 10 seconds) and goes by what it left; one that finds a stop in
    /// progress, a launch it waited for that was stopped, a wait that ran out, or a
    /// stop that arrived during the call itself, returns an error that holds
    /// [`LifecycleError::InvalidState`], having armed nothing.
    ///
    /// If `launch` never comes, drop the guard (or call [`Bugsee::stop_early`] or
    /// [`Bugsee::stop`]) on every clean exit path, including an early return or
    /// an error exit; `flush_at_exit` does not apply to an early start. Or opt in
    /// to [`LaunchOptions::end_early_at_exit`], which ends the early session when
    /// the process exits, without the host covering every exit path. A process
    /// that ends without any of them leaves the session behind, and the next launch reports one abnormal exit,
    /// as it does for a launched SDK that was not stopped. A forked child does
    /// not inherit the early start: it runs uncovered until it starts one itself.
    pub fn start_early(options: &LaunchOptions) -> io::Result<EarlyGuard> {
        bugsee_core::fork::install_fork_hook();
        register_locks();
        check_fork();
        let Some(mut ticket) = lifecycle::begin_early().map_err(LifecycleError::into_io)? else {
            return Ok(EarlyGuard { session: None });
        };
        let result = Self::start_early_run(options, &mut ticket);
        // The early lock is free now: what the host set is saved.
        hostscope::retry();
        settle_early(ticket, result)
    }

    /// The early start itself, once it holds the transition out of `STOPPED`.
    fn start_early_run(
        options: &LaunchOptions,
        ticket: &mut lifecycle::Ticket,
    ) -> io::Result<EarlyGuard> {
        bugsee_core::fork::install_fork_hook();
        register_locks();
        // The native install registers a `pthread_atfork` hook on its first use,
        // which takes the C library's fork lock: not while `EARLY` is held, or a
        // fork on another thread (its prepare step wants `EARLY`) and this call
        // would wait for each other.
        #[cfg(feature = "native")]
        bugsee_native::prepare_fork_hook();
        check_fork();
        // Registered ahead of the early lock, like the fork hook above: the
        // exit-handler tables, the module pin and the loader take C-library locks.
        // A registration for a start that turns out to be a no-op is harmless
        // (the hook reads the flag, set under the lock below).
        if options.end_early_at_exit {
            register_early_exit_hook();
        }

        let mut slot = EARLY.lock();
        if !matches!(*slot, EarlySlot::Idle) || RECORDER.lock().is_some() {
            return Ok(EarlyGuard { session: None });
        }
        let DataDirResolution { dir, source, .. } = options.resolve_data_dir();
        let Some(dir) = dir else {
            return Err(io::Error::other(
                "no usable data directory: crash capture before launch needs somewhere to \
                 write its evidence",
            ));
        };
        // The identity a launch would report, platform fallbacks included (the
        // executable name as package id, the bundle's version on Apple), so the
        // crash is reported for the release that crashed in full.
        let identity = bugsee_core::model::environment::AppIdentity {
            package_id: options.app_package_id.clone(),
            version: options.app_version.clone(),
            build: options.app_build.clone(),
            debug: options.app_debug,
        };
        // Only the platform's identity facts, not every host fact a launch
        // gathers: this runs first thing in the process, and a forked child may
        // run it again.
        #[cfg(feature = "telemetry")]
        let facts = {
            let platform = crate::hostinfo::platform_app();
            bugsee_core::model::environment::HostFacts {
                platform_app: bugsee_core::model::environment::AppIdentity {
                    package_id: platform.package_id,
                    version: platform.version,
                    build: platform.build,
                    debug: None,
                },
                app_extension: platform.extension,
                dt_xcode: platform.dt_xcode,
                dt_sdk_name: platform.dt_sdk_name,
                ..Default::default()
            }
        };
        #[cfg(not(feature = "telemetry"))]
        let facts = bugsee_core::model::environment::HostFacts::default();
        let app = bugsee_core::model::environment::Environment::detect_with(
            env!("CARGO_PKG_VERSION"),
            &facts,
            &identity,
        )
        .app;
        // Absolute, so a later `chdir` cannot move where the session lives; the
        // spelling given is kept to recognise the same options at launch.
        let requested = dir.clone();
        let dir = std::path::absolute(&dir).unwrap_or(dir);
        let early = bugsee_core::early::EarlySession::begin(&dir, &requested, app)?;

        #[cfg(feature = "native")]
        {
            // What is left of the selection on this target, as in `launch_with`.
            let none = bugsee_native::effective_signals(options.crash_signals.resolve())
                == crate::CrashSignals::NONE;
            if none {
                static WARNED: AtomicBool = AtomicBool::new(false);
                bugsee_core::util::warn_once(
                    &WARNED,
                    "crash signals are NONE, or name only kinds that do not apply on this \
                     platform; native crashes will not be reported",
                );
            } else {
                // No monitor before launch: the early window is covered by the
                // in-process handler alone, and `launch` starts the monitor.
                match install_native(early.crash_info_path(), options.crash_signals, None, || {
                    None
                }) {
                    Ok((handler, _)) => {
                        let old = NATIVE.lock().replace(handler);
                        drop(old);
                        // Threads the SDK starts from now on prepare themselves.
                        bugsee_core::thread::set_prepare_hook(Some(
                            bugsee_native::prepare_current_thread,
                        ));
                    }
                    Err(e) => {
                        early.end();
                        return Err(e);
                    }
                }
            }
        }
        #[cfg(feature = "panic")]
        {
            OBSERVE_PANICS.store(options.observe_panics, Ordering::SeqCst);
            if options.observe_panics {
                bugsee_panic::install(std::sync::Arc::new(PanicSink));
                bugsee_panic::set_snapshot_path(early.panic_info_path());
            } else {
                bugsee_panic::clear_snapshot_path();
            }
        }
        *RESOLUTION.lock() = Some(Resolved {
            dir: Some(early.data_dir().to_path_buf()),
            source,
            skipped: Vec::new(),
            explicit_rejected: None,
        });
        hostscope::arm(Some(early.data_dir()), Some(early.generation()), None);
        let session = (early.data_dir().to_path_buf(), early.generation());
        // Decided for this session (a stale value from an earlier one never
        // applies), under the early lock the exit hook reads the slot under.
        EARLY_EXIT_HOOK.store(options.end_early_at_exit, Ordering::SeqCst);
        // `LAUNCHING` to `EARLY`, unless a stop was noted meanwhile: then what this
        // call armed is taken out again and the call is refused.
        if !ticket.reach() {
            disarm_early_handlers();
            clear_prepare_hook_if_unhandled();
            early.end();
            return Err(LifecycleError::InvalidState.into_io());
        }
        *slot = EarlySlot::Armed(early);
        Ok(EarlyGuard {
            session: Some(session),
        })
    }

    /// Disarm what [`Bugsee::start_early`] armed and end its session cleanly.
    /// A no-op when nothing was started early, and after `launch` has taken the
    /// early start over (use [`Bugsee::stop`] to stop a launched SDK). Idempotent.
    pub fn stop_early() {
        stop_early_matching(None);
    }

    /// Where the SDK is keeping its state, or `None` before `launch`.
    ///
    /// Use it to confirm a deployment is set up for crash recovery: it needs
    /// [`StorageStatus::crash_recovery_available`], and on a container a data
    /// directory on a volume rather than ephemeral storage
    /// ([`StorageStatus::may_be_ephemeral`]).
    pub fn storage_status() -> Option<StorageStatus> {
        check_fork();
        // Both locks, always in this order (as in `launch_with`), so the pair is
        // one launch's.
        let recorder = RECORDER.lock();
        let recorder = recorder.as_ref()?;
        let resolved = RESOLUTION.lock();
        let resolved = resolved.as_ref()?;
        Some(StorageStatus {
            mode: recorder.storage_mode(),
            data_dir: resolved.dir.clone(),
            source: resolved.source,
            skipped: resolved.skipped.clone(),
            explicit_rejected: resolved.explicit_rejected.clone(),
            reason: recorder.storage_reason().map(String::from),
            degraded: recorder.is_degraded(),
        })
    }

    /// Which crash handler the current launch runs, or `None` while none is armed and
    /// the SDK is not launched (before `launch`, after [`Bugsee::stop`]).
    ///
    /// Where native capture is on, the in-process handler is installed in every
    /// mode; this says whether a monitor process runs beside it and, when none does,
    /// why (see [`MonitorMode`](crate::MonitorMode)).
    /// [`CrashBackend::NotInstalled`] means there is no native handler at all (native
    /// capture is off for this launch, or could not be installed). In a `fork`
    /// child it describes the child: the in-process handler only, or none where the
    /// child runs in memory.
    pub fn crash_backend() -> Option<CrashBackendStatus> {
        check_fork();
        // The handler outlives the session it was installed for after
        // [`Bugsee::shutdown`] (and an early start has one before any session is
        // running), so a handler in place is described whatever the state.
        let launched = RECORDER.lock().is_some();
        #[cfg(feature = "native")]
        {
            let native = NATIVE.lock();
            if let Some(armed) = native.as_ref() {
                let monitor = armed.monitor.as_ref().filter(|m| m.is_owner());
                let pid = monitor.and_then(|m| m.pid());
                return Some(CrashBackendStatus {
                    backend: if monitor.is_some() {
                        CrashBackend::OutOfProcess
                    } else {
                        CrashBackend::InProcess
                    },
                    monitor_pid: pid,
                    // A copy of the parent's guard in a fork child is not the
                    // child's monitor: say what the child has instead.
                    fallback_reason: if armed.monitor.is_some() && monitor.is_none() {
                        Some("a forked child uses the in-process handler only".to_string())
                    } else {
                        armed.reason.clone()
                    },
                });
            }
        }
        if !launched {
            return None;
        }
        Some(CrashBackendStatus {
            backend: CrashBackend::NotInstalled,
            monitor_pid: None,
            fallback_reason: Some("native crash capture is not installed".to_string()),
        })
    }

    // Release-health diagnostics (#12). Unstable and hidden: there is no backend
    // contract for session health, so no stable API is promised for it. They
    // clone a handle out first, so no file I/O runs under the global lock.

    #[doc(hidden)]
    pub fn __session_health() -> Option<bugsee_core::health::SessionRecord> {
        Self::handle()?.session_health()
    }

    #[doc(hidden)]
    pub fn __finished_sessions() -> Vec<bugsee_core::health::SessionRecord> {
        Self::handle()
            .map(|h| h.finished_sessions())
            .unwrap_or_default()
    }

    #[doc(hidden)]
    pub fn __acknowledge_session(generation: bugsee_core::layout::GenerationId) {
        if let Some(h) = Self::handle() {
            h.acknowledge_session(generation);
        }
    }

    /// Stop the SDK: persist everything captured so far, then end the session
    /// cleanly **and disarm crash capture**: this is the call that takes the native
    /// handlers out and keeps the panic observer from writing into the ended session
    /// (the state is [`LifecycleState::Stopped`]
    /// afterwards). [`Bugsee::shutdown`] ends the session too but leaves them armed.
    /// Idempotent, and a no-op when nothing is running. Also ends an early start
    /// ([`Bugsee::start_early`]) that no launch took over, and disarms an ended
    /// session's handlers. Never uploads.
    ///
    /// A stop that arrives while a launch is under way on another thread is noted and
    /// acted on by that launch, which then fails with
    /// [`LifecycleError::InvalidState`] (the stop itself returns at once, before the
    /// launch has taken anything down: a host that is about to unload the library
    /// waits for its launch call to return first); a stop that finds another stop or
    /// a shutdown in progress waits for it (up to about 30 seconds, then gives up
    /// without stopping; a shutdown is turned into a stop), then
    /// returns.
    ///
    /// # The shutdown contract
    ///
    /// | Exit path | Captured data and queued reports | Next launch |
    /// |---|---|---|
    /// | `stop`/`shutdown`, or the launch guard dropped (return from `main`) | Everything captured is persisted; a report not yet uploaded stays in the durable queue | No abnormal-exit report; queued reports are delivered once |
    /// | `exit()` / `process::exit` | As above only with [`LaunchOptions::flush_at_exit`] (on Windows `process::exit` writes the unwritten entries and ends the session without a flush; a report still in flight leaves an abnormal exit: see the option); otherwise whatever the worker had already written | With the option: as above. Without: one abnormal-exit report |
    /// | `SIGTERM`/`SIGINT` with [`Bugsee::install_termination_flush`] | Flushed (bounded), then the session ends cleanly (the crash handlers stay installed until the process is gone) if the signal would have terminated the process | As the first row. The host's own handler is still called |
    /// | `SIGTERM`/`SIGINT` without the hook, `SIGKILL`, OOM kill, power loss | Records are appended as the worker drains them, so completed records and queued reports survive; the last few in flight may not | One abnormal-exit report, carrying the recovered window |
    /// | Fatal signal, aborting panic, unwinding panic out of `main` | See the crash capture docs | One crash report |
    ///
    /// A stopped session's marker is gone and a recovered one is consumed when
    /// its report is queued, so a graceful stop followed by a restart reports
    /// nothing twice. Delivery itself is **at-least-once**: a process killed
    /// while a report's upload was in flight may send it again next launch. In
    /// memory mode (see [`StorageMode`]) nothing survives the process: `flush`
    /// before exiting is the real guarantee, and `stop` only gives the
    /// in-memory backlog one last attempt of at most 1.5 s.
    ///
    /// Bounds: `stop` waits at most 2 s each for the capture worker and the
    /// uploader to acknowledge. If the worker does not (a host callback
    /// wedged), the marker is deliberately left, so the session is recovered
    /// rather than lost. The uploader does not gate the marker: an upload in
    /// flight (an HTTP call can outlast the 2 s) is abandoned and its report
    /// re-sent next launch. With an out-of-process monitor running, `stop` also
    /// says goodbye to it and waits for it to end: normally well under a
    /// quarter of a second, at most about 5 s more.
    /// It is not async-signal-safe and must not be called from a signal
    /// handler (use [`Bugsee::install_termination_flush`]). In a `fork` child
    /// it acts on that child's own recorder.
    pub fn stop() {
        stop_of(None);
    }

    /// Everything a stop takes down: an early start, the handlers, the recorder.
    fn teardown() {
        // Everything is decided and taken under the early lock, which a launch
        // also holds while it publishes its recorder, and which a concurrent
        // `start_early` holds while it arms.
        // The recorder is taken out and the locks RELEASED before it is dropped:
        // its Drop joins the worker/uploader threads and must never run while a
        // global lock is held (that would deadlock every concurrent capture call
        // if a thread were wedged).
        let (early_session, recorder) = {
            let mut early = EARLY.lock();
            let session = match std::mem::replace(&mut *early, EarlySlot::Idle) {
                EarlySlot::Armed(session) => Some(session),
                other => {
                    *early = other;
                    None
                }
            };
            // The early start's handlers go with its session; otherwise the
            // handlers are taken unless a launch is in progress.
            if session.is_some() {
                disarm_early_handlers();
            }
            #[cfg(feature = "native")]
            let handler = if matches!(*early, EarlySlot::Launching(_)) {
                None
            } else {
                // No handler to reach any more (a launch in progress keeps the
                // hook it set, and decides it itself).
                bugsee_core::thread::set_prepare_hook(None);
                NATIVE.lock().take()
            };
            let recorder = RECORDER.lock().take();
            #[cfg(feature = "native")]
            let recorder = (handler, recorder);
            (session, recorder)
        };
        #[cfg(feature = "native")]
        let (handler, recorder) = recorder;
        hostscope::retry();
        hostscope::disarm();
        if let Some(recorder) = &recorder {
            SUPPRESSED_BEFORE.fetch_add(recorder.suppressed_reports(), Ordering::SeqCst);
        }
        ENDED_DEGRADED.store(false, Ordering::SeqCst);
        if let Some(session) = early_session {
            session.end();
        }
        #[cfg(feature = "native")]
        drop(handler);
        // The panic observer's snapshot belongs to the session that ended.
        #[cfg(feature = "panic")]
        bugsee_panic::clear_snapshot_path();
        drop(recorder);
    }

    /// Flush, then end the session: the one call to make before a deliberate exit.
    ///
    /// Waits up to `timeout` for captured work to be persisted and the upload
    /// queue to drain ([`Bugsee::flush`]), then ends the session cleanly whatever
    /// the flush returned: the state is [`LifecycleState::Ended`]. The native
    /// handlers and the panic observer stay installed until the process is gone or
    /// [`Bugsee::stop`] takes them out, because the process is not over when this
    /// returns (exit handlers and destructors still run). A fault in that time
    /// reaches the SDK's handler, which passes it on to the host's handler or the
    /// default action; it is not reported as a crash of the ended session. The SDK's own exit
    /// hooks ([`LaunchOptions::flush_at_exit`], [`LaunchOptions::end_early_at_exit`],
    /// [`Bugsee::install_termination_flush`]) end the session the same way. A host
    /// that wants its signal handlers back (before it unloads the library, say)
    /// calls [`Bugsee::stop`] after this, which is the call that disarms; the launch
    /// guard's `Drop` does so.
    ///
    /// For an early start ([`Bugsee::start_early`]) that no launch took over this ends
    /// its session cleanly and returns `true`. Returns the flush result: `true` if
    /// every report was delivered. `false` is not a loss — undelivered reports
    /// stay in the durable queue for the next launch (in disk mode) — and also covers
    /// "not launched" (stopped, or already ended: nothing changes then). Idempotent.
    /// A launch or a stop on another thread is waited for first (up to about 10 s; if it has
    /// not finished by then nothing is changed and this returns `false`).
    /// Worst-case time is `timeout` plus about 4 s (the two 2 s acknowledgement bounds on `stop`; about
    /// 6 s on Windows, where each thread's exit is then waited for, 1 s at most), and
    /// up to about 5 s more while an out-of-process monitor is ended.
    pub fn shutdown(timeout: Duration) -> bool {
        matches!(
            Self::shutdown_outcome(timeout),
            ShutdownOutcome::Delivered | ShutdownOutcome::EarlyEnded
        )
    }

    /// [`Bugsee::shutdown`] with what happened told apart, for the C interface: not
    /// part of the API.
    #[doc(hidden)]
    pub fn shutdown_outcome(timeout: Duration) -> ShutdownOutcome {
        register_locks();
        check_fork();
        // A launch or a stop on another thread is waited for (bounded), then the
        // call goes by the state it left.
        let (flushed, saw_early) = match lifecycle::settle_for_end() {
            Ok(LifecycleState::Launched) => (Self::flush(timeout), false),
            Ok(LifecycleState::Early) => (true, true),
            Ok(_) => return ShutdownOutcome::NothingToEnd,
            Err(_) => return ShutdownOutcome::Busy,
        };
        let Some(from) = lifecycle::begin_end() else {
            // A stop or a launch got in first: nothing was ended here.
            return ShutdownOutcome::NothingToEnd;
        };
        // What was ended is what the claim found: a launch that took an early start
        // over meanwhile ended a session that was not flushed.
        let early = from == LifecycleState::Early;
        let flushed = flushed && saw_early == early;
        {
            // However it ends, the state leaves `STOPPING`.
            struct Settle;
            impl Drop for Settle {
                fn drop(&mut self) {
                    lifecycle::finish_end(disarm_native);
                }
            }
            let _settle = Settle;
            end_session(from);
        }
        match (early, flushed) {
            (true, _) => ShutdownOutcome::EarlyEnded,
            (false, true) => ShutdownOutcome::Delivered,
            (false, false) => ShutdownOutcome::Undelivered,
        }
    }

    /// The state of the SDK: see [`LifecycleState`].
    ///
    /// Another thread may change it the moment this returns, so it describes the past
    /// unless the caller is the only one that uses the SDK.
    pub fn state() -> LifecycleState {
        register_locks();
        check_fork();
        lifecycle::state()
    }

    /// Opt in to flushing on `SIGTERM`/`SIGINT` (unix) or console control
    /// events (Windows: Ctrl+C, Ctrl+Break, close, logoff, shutdown).
    ///
    /// Containers and process managers stop a service with `SIGTERM` and kill it
    /// after a grace period; without this the process dies with the signal's
    /// default action and the next launch reports an abnormal termination. It is
    /// never installed by default and it never takes the signal from you:
    ///
    /// - **Unix.** The handler only writes to a self-pipe, then calls whatever
    ///   handler was installed before it. A thread does the flush. If the
    ///   previous disposition was the default (terminate), it runs
    ///   [`Bugsee::shutdown`] with `timeout`, restores the default and re-raises
    ///   the signal, so the exit status is unchanged and only delayed; a second
    ///   signal meanwhile terminates at once. If the host had its own handler (or
    ///   ignores the signal) the SDK only flushes, and the host decides when to
    ///   exit and ends the session by dropping the guard / calling `stop`. Call
    ///   this **after** installing your own handler, or make yours chain: a
    ///   handler installed later that does not chain replaces this one.
    ///   Signals covered: `SIGTERM`, `SIGINT`. A `fork` child inherits the
    ///   handler but not its thread; it terminates by default as usual, and
    ///   calling this again in the child re-arms it there.
    /// - **Windows.** A console control handler that runs [`Bugsee::shutdown`]
    ///   (flush, then end the session cleanly) for Ctrl+C, Ctrl+Break, close, logoff and
    ///   shutdown, then returns `FALSE` so the next handler still runs. Windows
    ///   cannot tell it whether that next handler will end the process, so a
    ///   host that handles Ctrl+C itself and keeps running must register its
    ///   handler **after** this call (handlers run last-registered first, so
    ///   its swallowing the event means ours never runs). Windows gives
    ///   close/logoff/shutdown handlers only a few seconds: use a short
    ///   `timeout`. A service-control stop is not a console event and is not
    ///   covered; call [`Bugsee::shutdown`] from your stop handler.
    ///
    ///
    /// If the signal is ignored (`SIG_IGN`) when this is called, it is left
    /// alone. If the host installs its own handler **after** this call, the SDK
    /// notices (it asks the kernel what is in force) and only flushes, never
    /// terminating the process; a host handler that itself calls `exit` while
    /// [`LaunchOptions::flush_at_exit`] is on would run `shutdown` in signal
    /// context and can deadlock, so end the process from a normal thread.
    ///
    /// Idempotent; a second call only updates `timeout`. Works before `launch`
    /// (it flushes nothing until there is something to flush). Choose `timeout`
    /// below your orchestrator's grace period (Kubernetes defaults to 30 s) by
    /// at least the ~4 s stop bounds (about 9 s with an out-of-process monitor).
    pub fn install_termination_flush(timeout: Duration) -> io::Result<()> {
        crate::termination::install(timeout)
    }

    /// Give the calling thread an alternate signal stack, so a stack overflow on
    /// it still reaches the native crash handler. See [`ThreadStack`] for the
    /// outcomes.
    ///
    /// Threads the SDK starts itself are prepared automatically while native crash
    /// capture is enabled (the one helper thread that lives for the whole process
    /// is prepared only if the first launch had capture on). Call this from a
    /// thread created by anything else (C or C++ code, an interpreter or another
    /// runtime embedding the SDK) early in that thread's life: without it, a
    /// stack overflow there kills the process and leaves only an abnormal exit
    /// for the next launch.
    ///
    /// * Valid before [`Bugsee::launch`], after it, and after [`Bugsee::stop`]; it
    ///   does not depend on the crash handler being installed.
    /// * Idempotent and cheap on repeat calls. A stack the thread already has
    ///   (its own, the runtime's, or an earlier call's) is never replaced.
    /// * Thread-safe; it acts only on the calling thread, so it must be called
    ///   on each thread that needs it.
    /// * The 128 KiB stack is released automatically when the thread exits.
    ///   There is no release call.
    /// * Allocates: not async-signal-safe.
    /// * A stack the thread already had is kept even if it is too small to unwind on
    ///   (Linux and Android work around a small one at crash time; macOS does not).
    /// * Windows, and targets without native capture (iOS), are no-ops returning
    ///   [`ThreadStack::Unsupported`]. So does a build without the `native` feature.
    pub fn prepare_current_thread() -> ThreadStack {
        #[cfg(feature = "native")]
        {
            if !bugsee_native::THREAD_PREPARE_SUPPORTED {
                ThreadStack::Unsupported
            } else if bugsee_native::prepare_current_thread() {
                ThreadStack::Ready
            } else {
                ThreadStack::Failed
            }
        }
        #[cfg(not(feature = "native"))]
        {
            ThreadStack::Unsupported
        }
    }

    /// Bring the module list the native crash handler records up to date now.
    ///
    /// The handler writes the list of loaded libraries with every native report,
    /// and it keeps that list current by itself: Apple and Windows are told of each
    /// load and unload, and Linux and Android are checked twice a second. A host
    /// that loads a library and could fault inside it within that half second (an
    /// interpreter importing an extension module, a plugin host) calls this right
    /// after the load, on the loading thread. Does nothing where the platform
    /// reports loads itself, without the `native` feature, and while no native
    /// handler is installed. Cheap when nothing has loaded since the last call.
    /// Not async-signal-safe.
    pub fn refresh_native_modules() {
        check_fork();
        #[cfg(feature = "native")]
        bugsee_native::refresh_modules();
    }

    /// Whether the SDK is launched and not paused.
    pub fn is_active() -> bool {
        check_fork();
        RECORDER.lock().is_some() && !PAUSED.load(Ordering::SeqCst)
    }

    /// Whether the SDK is launched, regardless of pause state. Lets callers (e.g.
    /// the FFI `bugsee_flush`) distinguish "not launched" from "launched but the
    /// flush timed out".
    pub fn is_launched() -> bool {
        check_fork();
        RECORDER.lock().is_some()
    }

    /// Pause capture (events are dropped until [`Bugsee::resume`]). Also gates
    /// the recorder's telemetry sampler so nothing is written while paused.
    pub fn pause() {
        PAUSED.store(true, Ordering::SeqCst);
        Self::with_recorder(|r| r.set_paused(true));
    }

    /// Resume capture.
    pub fn resume() {
        PAUSED.store(false, Ordering::SeqCst);
        Self::with_recorder(|r| r.set_paused(false));
    }

    /// Capture a log line.
    pub fn log(level: LogLevel, message: impl Into<String>) {
        Self::capture(CaptureEntry::Log(LogEntry {
            timestamp: epoch_ms(),
            level,
            source: LogSource::Custom,
            tag: None,
            message: Some(message.into()),
            custom: Map::new(),
        }));
    }

    /// Record a developer event.
    pub fn event(name: impl Into<String>) {
        Self::event_with(name, Map::new());
    }

    /// Record a developer event with parameters.
    pub fn event_with(name: impl Into<String>, params: Map<String, Value>) {
        Self::capture(CaptureEntry::UserEvent(EventEntry {
            timestamp: epoch_ms(),
            name: Some(name.into()),
            params,
            custom: Map::new(),
        }));
    }

    /// Record a captured network entry (used by the network-capture integration).
    pub fn capture_network(entry: bugsee_core::model::entry::NetworkEntry) {
        Self::capture(CaptureEntry::Network(Box::new(entry)));
    }

    /// Record a captured log entry (used by the tracing/log integrations).
    pub fn capture_log(entry: bugsee_core::model::entry::LogEntry) {
        Self::capture(CaptureEntry::Log(entry));
    }

    /// Record a captured breadcrumb (used by integrations). Runs the configured
    /// `before_breadcrumb` hook first: a `None` return drops the breadcrumb, and
    /// any mutation the hook applies is what gets captured.
    pub fn capture_breadcrumb(entry: bugsee_core::model::entry::Breadcrumb) {
        if PAUSED.load(Ordering::SeqCst) {
            return;
        }
        // Run the host `before_breadcrumb` hook OFF the global lock (the hook may
        // call back into Bugsee — under the lock that would self-deadlock).
        // `None` handle = not launched (no-op); inner `None` = hook dropped it.
        if let Some(h) = Self::handle() {
            if let Some(crumb) = h.before_breadcrumb(entry) {
                h.capture(CaptureEntry::Breadcrumb(crumb));
            }
        }
    }

    /// Record a named value trace.
    pub fn trace(name: impl Into<String>, value: impl Into<Value>) {
        Self::capture(CaptureEntry::UserTrace(TraceEntry {
            timestamp: epoch_ms(),
            display_id: None,
            name: Some(name.into()),
            value: value.into(),
            custom: Map::new(),
        }));
    }

    /// Set the user identifier (`request.json.email`).
    pub fn set_email(email: impl Into<String>) {
        let email = email.into();
        // Via a handle: persisting the scope does file I/O, never under `RECORDER`.
        if let Some(h) = Self::handle() {
            h.with_scope(|s| s.set_email(Some(email)));
        }
    }

    /// Set a report-level attribute (`manifest.attrs`).
    pub fn set_attribute(key: impl Into<String>, value: impl Into<Value>) {
        let key = key.into();
        let value = value.into();
        if let Some(h) = Self::handle() {
            h.with_scope(|s| s.set_attribute(key, value));
        }
    }

    /// Clear one report-level attribute.
    pub fn clear_attribute(key: &str) {
        if let Some(h) = Self::handle() {
            h.with_scope(|s| s.clear_attribute(key));
        }
    }

    /// Clear all report-level attributes.
    pub fn clear_all_attributes() {
        if let Some(h) = Self::handle() {
            h.with_scope(|s| s.clear_all_attributes());
        }
    }

    /// Trigger an immediate `code_upload` report.
    pub fn upload() {
        if !Self::is_launched() {
            return;
        }
        // Built BEFORE taking the global lock: capturing the origin walks and
        // symbolizes the stack, milliseconds that must not stall other threads.
        let meta = manual_upload_meta();
        Self::with_recorder(|r| r.report(meta, None));
    }

    /// Trigger an immediate report with explicit metadata.
    pub fn upload_with(meta: ReportMeta) {
        Self::with_recorder(|r| r.report(meta, None));
    }

    /// Report a handled error as a non-fatal `error` issue, walking its
    /// `source()` chain and capturing a backtrace.
    pub fn capture_error<E: std::error::Error + ?Sized>(err: &E) {
        let name = short_type_name(std::any::type_name::<E>());
        let reason = err.to_string();
        // Cap the source() walk: a cyclic chain (constructible with Arc/Rc-based
        // error types) would otherwise loop forever, and a pathologically deep
        // chain would overflow the stack when serde serializes the recursively
        // nested `cause` boxes in crash.json. 32 links is far beyond any real
        // error chain and keeps the SDK from crashing the app it observes (F5).
        const MAX_CAUSES: usize = 32;
        let mut causes = Vec::new();
        let mut source = err.source();
        while let Some(s) = source {
            if causes.len() >= MAX_CAUSES {
                break;
            }
            causes.push(Cause {
                name: "Error".to_string(),
                reason: s.to_string(),
            });
            source = s.source();
        }
        let frames = crate::frames::capture();
        let built = errors::build_handled_error(&name, &reason, &causes, frames, epoch_ms());
        Self::with_recorder(|r| r.report(built.meta, Some(built.crash_json)));
    }

    /// Report a handled error captured by a host language (a binding), with the
    /// **host's** frames instead of a Rust backtrace.
    ///
    /// `frames` are outermost-last as the host reported them (innermost call
    /// first); `causes` is the cause chain, outermost-first. The report goes
    /// through the same bundle writer, signature and dedupe as
    /// [`Bugsee::capture_error`]. A no-op before `launch`.
    pub fn capture_host_error(
        name: &str,
        reason: &str,
        causes: &[Cause],
        frames: Vec<bugsee_core::model::crash::Frame>,
    ) {
        let built = errors::build_handled_error(name, reason, causes, frames, epoch_ms());
        Self::with_recorder(|r| r.report(built.meta, Some(built.crash_json)));
    }

    /// Report a message as a non-fatal `error` issue with a backtrace.
    pub fn capture_message(level: LogLevel, message: impl Into<String>) {
        let frames = crate::frames::capture();
        let mut built = errors::build_message(&message.into(), frames, epoch_ms());
        built.meta.severity = match level {
            LogLevel::Error => Severity::High,
            LogLevel::Warning => Severity::Medium,
            _ => Severity::VeryLow,
        };
        Self::with_recorder(|r| r.report(built.meta, Some(built.crash_json)));
    }

    /// Begin a deferred report, snapshotting the window **now** (hard-linked on
    /// disk) so later eviction cannot erode it while the report is held open.
    pub fn create_report() -> Report {
        let now = epoch_ms();
        // Off-lock: create_snapshot blocks on the worker; must not hold the mutex.
        let snapshot = Self::handle().and_then(|h| h.create_snapshot(now));
        Report::new(snapshot, now)
    }

    /// Start an APM transaction. Open child spans on it and `finish()` to record.
    pub fn start_transaction(
        name: impl Into<String>,
        operation: impl Into<String>,
    ) -> crate::perf::Transaction {
        crate::perf::Transaction::start(name.into(), operation.into())
    }

    /// Reports the rate limiter has suppressed since launch (`0` before launch).
    pub fn suppressed_reports() -> u64 {
        Self::with_recorder(|r| r.suppressed_reports()).unwrap_or(0)
    }

    /// Block until pending work drains, or `timeout` elapses.
    ///
    /// Persists everything captured before the call and tries to upload every
    /// queued report; returns `true` only if the outbound queue is then empty
    /// (`false` on timeout, a failing transport, or when not launched).
    /// Idempotent, callable from any thread, and it leaves the SDK running. A
    /// `false` loses nothing in disk mode: the reports stay queued. Not
    /// async-signal-safe. See [`Bugsee::stop`] for the per-exit-path contract.
    pub fn flush(timeout: Duration) -> bool {
        // Off-lock: flush blocks; must not hold the mutex across the wait.
        Self::handle().map(|h| h.flush(timeout)).unwrap_or(false)
    }

    fn capture(entry: CaptureEntry) {
        if PAUSED.load(Ordering::SeqCst) {
            return;
        }
        Self::with_recorder(|r| r.capture(entry));
    }

    fn with_recorder<R>(f: impl FnOnce(&Recorder) -> R) -> Option<R> {
        check_fork();
        RECORDER.lock().as_ref().map(f)
    }

    /// Clone a cheap [`bugsee_core::RecorderHandle`] out from under the global
    /// lock, so blocking or host-callback work runs WITHOUT holding the mutex
    /// (avoids the capture-wide stall and the re-entrant-callback deadlock).
    fn handle() -> Option<bugsee_core::RecorderHandle> {
        check_fork();
        RECORDER.lock().as_ref().map(|r| r.handle())
    }
}

/// [`Bugsee::stop`], limited to the session numbered `only` when given.
pub(crate) fn stop_of(only: Option<u64>) -> StopOutcome {
    register_locks();
    check_fork();
    match lifecycle::begin_stop_of(only) {
        lifecycle::StopStart::Teardown => {}
        lifecycle::StopStart::Done => return StopOutcome::Nothing,
        lifecycle::StopStart::Noted => return StopOutcome::Noted,
        lifecycle::StopStart::Converted => return StopOutcome::Stopped,
        lifecycle::StopStart::TimedOut => return StopOutcome::TimedOut,
    }
    // However the teardown ends, the state leaves `STOPPING`.
    struct Settle;
    impl Drop for Settle {
        fn drop(&mut self) {
            lifecycle::finish_stop();
        }
    }
    let _settle = Settle;
    Bugsee::teardown();
    StopOutcome::Stopped
}

/// See [`crate::__host`].
pub(crate) fn unrevived_child() -> bool {
    bugsee_core::fork::fork_epoch() != SEEN_FORK_EPOCH.load(Ordering::SeqCst)
}

/// The recorder, unless this is a forked child that has not revived it: what is
/// in the slot there is the parent's.
pub(crate) fn with_live_recorder<R>(f: impl FnOnce(&Recorder) -> R) -> Option<R> {
    if unrevived_child() || PARENT_RECORDER.load(Ordering::SeqCst) {
        return None;
    }
    RECORDER.lock().as_ref().map(f)
}

pub(crate) fn set_paused(paused: bool) -> Option<bool> {
    register_locks();
    check_fork();
    let recorder = RECORDER.lock();
    let recorder = recorder.as_ref()?;
    if lifecycle::state() != LifecycleState::Launched {
        return None;
    }
    let changed = PAUSED.swap(paused, Ordering::SeqCst) != paused;
    recorder.set_paused(paused);
    Some(changed)
}

/// A child that could not revive the recorder still holds its parent's.
static PARENT_RECORDER: AtomicBool = AtomicBool::new(false);

/// Suppressed reports of the recorders that are gone.
static SUPPRESSED_BEFORE: AtomicU64 = AtomicU64::new(0);

pub(crate) fn suppressed_total() -> u64 {
    register_locks();
    let current = with_live_recorder(|r| r.suppressed_reports()).unwrap_or(0);
    SUPPRESSED_BEFORE.load(Ordering::SeqCst) + current
}

pub(crate) fn storage() -> Option<crate::__host::Storage> {
    if !matches!(
        lifecycle::state(),
        LifecycleState::Launched | LifecycleState::Early | LifecycleState::Ended
    ) {
        return None;
    }
    let degraded = with_live_recorder(|r| r.is_degraded());
    let resolved = RESOLUTION.lock();
    let resolved = resolved.as_ref()?;
    Some(crate::__host::Storage {
        data_dir: resolved.dir.clone(),
        degraded: degraded.unwrap_or_else(|| ENDED_DEGRADED.load(Ordering::SeqCst)),
        may_be_ephemeral: resolved.source == DataDirSource::TempFallback,
    })
}

/// Whether the session that was last ended had a failed disk write.
static ENDED_DEGRADED: AtomicBool = AtomicBool::new(false);
/// Whether the current launch or early start observes panics at all.
#[cfg(feature = "panic")]
static OBSERVE_PANICS: AtomicBool = AtomicBool::new(true);

/// Exit-time flush timeout in milliseconds, `0` when not requested.
#[cfg(any(unix, windows))]
static EXIT_FLUSH_MS: AtomicU64 = AtomicU64::new(0);
/// The process that registered the `atexit` handler. A `fork` child inherits
/// the registration, and running `shutdown` there would revive the SDK in a
/// process that may be mid-`fork`-and-`exec`; the child must do its own stop.
#[cfg(unix)]
static EXIT_FLUSH_PID: AtomicU32 = AtomicU32::new(0);

/// Whether the early start now armed asked for [`LaunchOptions::end_early_at_exit`].
static EARLY_EXIT_HOOK: AtomicBool = AtomicBool::new(false);
/// The process that armed that early start (a `fork` child inherits the exit
/// registration but must never end its parent's session).
#[cfg(unix)]
static EARLY_EXIT_PID: AtomicU32 = AtomicU32::new(0);

#[cfg(unix)]
extern "C" {
    fn atexit(callback: extern "C" fn()) -> std::os::raw::c_int;
}

#[cfg(unix)]
extern "C" fn flush_at_exit() {
    let ms = EXIT_FLUSH_MS.load(Ordering::SeqCst);
    if ms > 0 && EXIT_FLUSH_PID.load(Ordering::SeqCst) == std::process::id() {
        let _ = std::panic::catch_unwind(|| Bugsee::shutdown(Duration::from_millis(ms)));
    }
}

/// The early start's exit hook (see [`LaunchOptions::end_early_at_exit`]): end
/// the early session if it is still armed. Does nothing if a launch took the
/// session over or a stop ended it (the session is taken out of its slot, so it
/// ends once, whoever gets there first), if a fault left evidence, or on a
/// panicking thread. Never waits: the slot is `try_lock`ed, and a held lock
/// leaves the exit abnormal. Handlers are left installed (taking them out waits
/// on their lock); the process is going away.
#[cfg(any(unix, windows))]
fn run_early_exit_hook() {
    if !EARLY_EXIT_HOOK.load(Ordering::SeqCst) || bugsee_core::crash_flush::is_dying() {
        return;
    }
    // A fork child that has not touched the SDK since still holds its parent's
    // slot: not its session to end (the pid check on Unix cannot tell a child
    // forked into a new pid namespace that got the same pid).
    if bugsee_core::fork::fork_epoch() != SEEN_FORK_EPOCH.load(Ordering::SeqCst) {
        return;
    }
    // The lock is released before the session ends, as `stop` does.
    let session = match EARLY.try_lock() {
        // The flag is read again under the lock: the early start that set it
        // may have ended and another, without the opt-in, armed since the
        // unlocked read above.
        Some(mut slot) if EARLY_EXIT_HOOK.load(Ordering::SeqCst) => {
            match std::mem::replace(&mut *slot, EarlySlot::Idle) {
                EarlySlot::Armed(session) => Some(session),
                other => {
                    *slot = other;
                    None
                }
            }
        }
        _ => None,
    };
    if let Some(session) = session {
        session.end_at_exit();
        lifecycle::try_mark_ended();
    }
}

#[cfg(unix)]
extern "C" fn early_end_at_exit() {
    if EARLY_EXIT_PID.load(Ordering::SeqCst) == std::process::id() {
        let _ = std::panic::catch_unwind(run_early_exit_hook);
    }
}

/// Register the early start's exit handler, once per process (libc cannot
/// unregister it; it consults [`EARLY_EXIT_HOOK`]).
#[cfg(unix)]
fn register_early_exit_hook() {
    // An atomic, not a `Once`: a `fork` taken while another thread is inside the
    // registration would leave a child waiting forever on a thread that does not
    // exist there. A start racing the first one may return before the handler is
    // installed; an exit in that gap reads as abnormal, the safe side.
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    EARLY_EXIT_PID.store(std::process::id(), Ordering::SeqCst);
    if !REGISTERED.swap(true, Ordering::SeqCst) {
        // SAFETY: registering a plain `extern "C"` function.
        unsafe {
            atexit(early_end_at_exit);
        }
    }
}

#[cfg(windows)]
fn register_early_exit_hook() {
    windows_exit::register_early();
}

#[cfg(not(any(unix, windows)))]
fn register_early_exit_hook() {}

/// Arm (or, with `None`, disarm) the `atexit` handler. libc cannot unregister
/// it, so it is registered once per process and consults the timeout.
#[cfg(unix)]
fn register_exit_flush(timeout: Option<Duration>) {
    static REGISTERED: AtomicBool = AtomicBool::new(false);
    let ms = timeout.map_or(0, |t| t.as_millis().clamp(1, u64::MAX as u128) as u64);
    EXIT_FLUSH_MS.store(ms, Ordering::SeqCst);
    EXIT_FLUSH_PID.store(std::process::id(), Ordering::SeqCst);
    if ms > 0 && !REGISTERED.swap(true, Ordering::SeqCst) {
        // SAFETY: registering a plain `extern "C"` function.
        unsafe {
            atexit(flush_at_exit);
        }
    }
}

/// Windows: see [`windows_exit`].
#[cfg(windows)]
fn register_exit_flush(timeout: Option<Duration>) {
    let ms = timeout.map_or(0, |t| t.as_millis().clamp(1, u64::MAX as u128) as u64);
    EXIT_FLUSH_MS.store(ms, Ordering::SeqCst);
    if ms > 0 {
        windows_exit::register();
    }
}

#[cfg(not(any(unix, windows)))]
fn register_exit_flush(_timeout: Option<Duration>) {}

/// `LaunchOptions::flush_at_exit` on Windows, which has two ways a process ends
/// and so two hooks. Neither waits for, joins or spawns a thread, so neither
/// can block on one that is gone.
///
/// * **`exit()` / return from `main`** (the CRT runs its `atexit` handlers on
///   the exiting thread, every thread still alive, no loader lock): a full,
///   bounded [`Bugsee::shutdown`], as on unix. The handler is registered in the
///   process-wide table (`_crt_atexit`), not the module-local one a plain
///   `atexit` call from a DLL would fill, which only runs when the DLL is
///   detached, after the threads are gone. The module is pinned so the table
///   never holds a pointer into an unloaded DLL.
/// * **`ExitProcess`, which is what `std::process::exit` calls** (no CRT
///   handler runs): the kernel terminates every other thread, then notifies
///   each module with `DLL_PROCESS_DETACH` under the loader lock, and the TLS
///   callback below is the only code of ours that runs. The capture worker is
///   already dead, so nothing can be joined or spawned: it writes the capture
///   entries the worker had not written (they wait in a queue it can reach),
///   then ends the session (health record, liveness marker), all with
///   `try_lock`s, and does nothing if a lock was held by a thread that died.
///   A report still in flight cannot be built there, so that session stays an
///   abnormal exit and the next launch reports it with the window written
///   above; completed records and queued reports are on disk as ever.
///
/// The second path still allocates and does file I/O on the dying thread, so a
/// thread killed inside the allocator could in principle leave its lock held;
/// on the default process heap a held lock makes Windows end the process at
/// once (an abnormal exit, the safe side), and a custom allocator with a
/// user-mode lock of its own is the one case that could hang. Neither hook runs
/// after a fatal crash was recorded (`is_dying`), or once the native handler
/// has left evidence of a fault for the session (a host's own handler may end
/// the process after that): both stay a crash.
/// `RtlDllShutdownInProgress` tells the two situations apart even when a
/// handler is run late by a module-local table.
///
/// [`LaunchOptions::end_early_at_exit`] has its own `exit()` registration (made by
/// the early start, so the flush above keeps the place in the exit order that
/// registering at launch gives it) and shares the `ExitProcess` TLS callback: both
/// end an early start nothing launched (`run_early_exit_hook`), which is a few file
/// removals under a `try_lock`, with the same limits as above.
#[cfg(windows)]
mod windows_exit {
    use super::*;
    use std::ffi::c_void;

    const DLL_PROCESS_DETACH: u32 = 0;
    const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x1;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleExW(flags: u32, address: *const u16, module: *mut *mut c_void) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        /// Nonzero once `ExitProcess` has begun tearing the process down.
        fn RtlDllShutdownInProgress() -> u8;
    }
    extern "C" {
        /// The image's TLS directory, defined by the C runtime's startup code.
        #[cfg(target_env = "msvc")]
        static _tls_used: u8;
        #[cfg(target_env = "msvc")]
        fn _crt_atexit(callback: extern "C" fn()) -> std::os::raw::c_int;
        #[cfg(not(target_env = "msvc"))]
        fn atexit(callback: extern "C" fn()) -> std::os::raw::c_int;
    }

    fn armed() -> Option<u64> {
        let ms = EXIT_FLUSH_MS.load(Ordering::SeqCst);
        (ms > 0 && !bugsee_core::crash_flush::is_dying()).then_some(ms)
    }

    /// The process is being torn down: no other thread is alive.
    fn tearing_down() -> bool {
        // SAFETY: a plain query with no arguments.
        unsafe { RtlDllShutdownInProgress() != 0 }
    }

    /// A fault was recorded for this session (see
    /// [`Recorder::has_crash_evidence`]): its exit stays a crash, whatever ends it.
    ///
    /// Waits for the lock: only called with every thread alive and no loader
    /// lock held, where its owners are brief.
    fn crash_recorded() -> bool {
        RECORDER
            .lock()
            .as_ref()
            .is_some_and(Recorder::has_crash_evidence)
    }

    /// Terminated threads, loader lock: end the session without waiting.
    fn end_session_only() {
        // Dying of a panic (a host panic hook that ends the process): the
        // marker stays so recovery reports it, as `Recorder::drop` does.
        if std::thread::panicking() {
            return;
        }
        // The lock is released before anything else runs, so a panic below
        // (whose hook takes it) cannot spin on it under the loader lock.
        let recorder = match RECORDER.try_lock() {
            Some(mut slot) => slot.take(),
            None => None,
        };
        if let Some(recorder) = recorder {
            // Never dropped: its `Drop` waits on the terminated worker.
            let recorder = std::mem::ManuallyDrop::new(recorder);
            if !recorder.has_crash_evidence() {
                recorder.end_after_threads_terminated();
            }
            lifecycle::try_mark_ended();
        }
    }

    extern "C" fn at_exit() {
        let Some(ms) = armed() else {
            return;
        };
        let _ = std::panic::catch_unwind(|| {
            if tearing_down() {
                end_session_only();
            } else if !crash_recorded() {
                Bugsee::shutdown(Duration::from_millis(ms));
            }
        });
    }

    /// The early start's `exit()` hook: its own registration, made by the early
    /// start, so the launched SDK's flush above keeps the place in the exit order
    /// it gets from being registered at launch. An early start nothing launched
    /// (a no-op once a launch took it over), with a `try_lock` and no waiting.
    extern "C" fn early_at_exit() {
        let _ = std::panic::catch_unwind(run_early_exit_hook);
    }

    unsafe extern "system" fn on_tls_event(_module: *mut c_void, reason: u32, _: *mut c_void) {
        if reason == DLL_PROCESS_DETACH && tearing_down() {
            let _ = std::panic::catch_unwind(|| {
                if armed().is_some() {
                    end_session_only();
                }
                run_early_exit_hook();
            });
        }
    }

    /// The loader finds TLS callbacks through this section (the image needs a
    /// TLS directory, which the C runtime's startup object provides).
    #[link_section = ".CRT$XLB"]
    #[used]
    static TLS_CALLBACK: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = on_tls_event;

    /// Register the launched SDK's `exit()` hook, once per process.
    pub(super) fn register() {
        static REGISTERED: std::sync::Once = std::sync::Once::new();
        REGISTERED.call_once(|| register_callback(at_exit));
    }

    /// Register the early start's `exit()` hook, once per process.
    pub(super) fn register_early() {
        static REGISTERED: std::sync::Once = std::sync::Once::new();
        REGISTERED.call_once(|| register_callback(early_at_exit));
    }

    /// Link in the TLS callback, pin this module and add `callback` to the
    /// process-wide exit table.
    fn register_callback(callback: extern "C" fn()) {
        // Referenced from code that runs, so the object holding the callback is
        // always linked in; so is the image's TLS directory, which the loader
        // reads the callbacks from.
        // SAFETY: reading statics.
        unsafe {
            let _ = std::ptr::read_volatile(&TLS_CALLBACK);
            #[cfg(target_env = "msvc")]
            let _ = std::ptr::read_volatile(std::ptr::addr_of!(_tls_used));
        }
        // SAFETY: pinning the module that holds `callback`, then registering it.
        // A failed pin leaves a (rare) unload-before-exit window, no worse than
        // any `atexit` from a DLL.
        unsafe {
            let mut module = std::ptr::null_mut();
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                callback as *const () as *const u16,
                &mut module,
            );
            #[cfg(target_env = "msvc")]
            _crt_atexit(callback);
            #[cfg(not(target_env = "msvc"))]
            atexit(callback);
        }
    }
}

/// The end of a launch, whatever way it went: leaves `LAUNCHING` for the state the
/// outcome calls for and tells the caller what to return.
///
/// A stop noted while the launch ran is acted on here whether the launch succeeded or
/// not: everything is taken down, the SDK is `STOPPED` and the answer is `InvalidState`
/// (a stop that returned is never undone by a launch that overlapped it).
fn settle_launch(mut ticket: lifecycle::Ticket, result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => {
            // Stopped meanwhile (by a callback the launch ran, or another thread):
            // the SDK is not launched, and the caller does not own a session.
            if lifecycle::owns(ticket.seq()) {
                Ok(())
            } else {
                Err(LifecycleError::InvalidState.into_io())
            }
        }
        Err(e) => {
            // A stop that was noted during the launch is what the caller is told; a
            // guard dropped meanwhile only makes the launch end `Stopped`, and the
            // launch's own error is what a host needs to see.
            if finish_failed(&mut ticket) && ticket.noted_stop() {
                Err(LifecycleError::InvalidState.into_io())
            } else {
                Err(e)
            }
        }
    }
}

/// End a launch or early start that did not reach its target: the state goes back
/// to what it found. Returns `true` when a stop had been noted meanwhile, which is
/// acted on instead (everything is taken down, the state is `STOPPED`): a stop that
/// returned is never undone, whatever else the call was doing.
pub(crate) fn finish_failed(ticket: &mut lifecycle::Ticket) -> bool {
    // Whether the launch replaced the installed handler with one for its own
    // session (read once, and cleared, whatever happens below).
    #[cfg(feature = "native")]
    let swapped = HANDLER_SWAPPED.swap(false, Ordering::SeqCst);
    #[cfg(not(feature = "native"))]
    let swapped = false;
    // A recorder already published (a panic after that point) is this launch's: it
    // is taken down, not left behind a restored state.
    let published = RECORDER.lock().is_some();
    if !published {
        // Under the early lock, which `stop_early_matching` also holds: an owner that
        // lets go of the early start puts it back to `Early` first (and then stops
        // it in the ordinary way), or is seen here.
        let mut slot = EARLY.lock();
        let released = match &*slot {
            EarlySlot::Armed(cur) => early_released(cur.data_dir(), cur.generation()),
            _ => false,
        };
        if released {
            // Its owner let go of it while the launch ran: it ends here, not back
            // into a slot nobody owns.
            if let EarlySlot::Armed(early) = std::mem::replace(&mut *slot, EarlySlot::Idle) {
                disarm_early_handlers();
                clear_prepare_hook_if_unhandled();
                early.end();
            }
        }
        // The launch replaced the early start's handler with one for its own session
        // and did not get to the end: the early session no longer has one that
        // names it, so it ends with the launch instead of going back.
        if swapped {
            if let EarlySlot::Armed(early) = std::mem::replace(&mut *slot, EarlySlot::Idle) {
                disarm_early_handlers();
                clear_prepare_hook_if_unhandled();
                early.end();
            }
        }
        let armed = matches!(*slot, EarlySlot::Armed(_));
        let state = ticket.restored(armed, swapped);
        if state == LifecycleState::Stopped {
            // Nothing is left armed behind a `Stopped` (a panic mid-launch can leave
            // the handler it had set up): `stop` would not look any more.
            disarm_native();
        }
        if ticket.finish_unless_noted(state, false) {
            return false;
        }
    }
    loop {
        Bugsee::teardown();
        if ticket.finish_unless_noted(LifecycleState::Stopped, true) {
            return true;
        }
    }
}

/// [`settle_launch`] for an early start.
fn settle_early(
    mut ticket: lifecycle::Ticket,
    result: io::Result<EarlyGuard>,
) -> io::Result<EarlyGuard> {
    match result {
        // Reached `EARLY` (or found the early start in place already).
        Ok(guard) => Ok(guard),
        Err(e) => {
            // Refused by the transition (a stop was noted), or failed: a stop that
            // returned `OK` is followed by `STOPPED`.
            if finish_failed(&mut ticket) {
                Err(LifecycleError::InvalidState.into_io())
            } else {
                Err(e)
            }
        }
    }
}

/// What a shutdown takes down: the session (an early one or the recorder), and the
/// monitor, which says goodbye with it. The crash handlers stay.
fn end_session(_from: LifecycleState) {
    // Before anything is locked: a change that could not be written yet.
    hostscope::retry();
    let (early_session, recorder) = {
        let mut early = EARLY.lock();
        let session = match std::mem::replace(&mut *early, EarlySlot::Idle) {
            EarlySlot::Armed(session) => Some(session),
            other => {
                *early = other;
                None
            }
        };
        let recorder = RECORDER.lock().take();
        (session, recorder)
    };
    // The monitor of the session that ended goes with it, before the recorder: it is
    // told the session is over. A monitor still starting is not wanted any more.
    #[cfg(feature = "native")]
    {
        let monitor = NATIVE.lock().as_mut().and_then(|armed| {
            armed.token = 0;
            armed.reason = Some("the session has ended".to_string());
            armed.monitor.take()
        });
        #[allow(clippy::drop_non_drop)]
        drop(monitor);
    }
    if let Some(recorder) = &recorder {
        SUPPRESSED_BEFORE.fetch_add(recorder.suppressed_reports(), Ordering::SeqCst);
        ENDED_DEGRADED.store(recorder.is_degraded(), Ordering::SeqCst);
    }
    if let Some(session) = early_session {
        session.end();
        // Its scope file goes with the session; changes are saved only.
        hostscope::end_early_session();
    }
    drop(recorder);
}

/// Take the native handler out and the hook that prepares SDK threads for it.
fn disarm_native() {
    hostscope::disarm();
    #[cfg(feature = "panic")]
    bugsee_panic::clear_snapshot_path();
    #[cfg(feature = "native")]
    {
        bugsee_core::thread::set_prepare_hook(None);
        let handler = NATIVE.lock().take();
        drop(handler);
    }
}

/// [`Bugsee::stop_early`], limited to the early session `only` when given: a
/// guard ends the start it was returned for, not a later one.
fn stop_early_matching(only: Option<(&std::path::Path, bugsee_core::layout::GenerationId)>) {
    register_locks();
    check_fork();
    let mut slot = EARLY.lock();
    if matches!(*slot, EarlySlot::Launching(_)) {
        // A launch holds the session: if it is this one, the owner lets go of it
        // and the launch ends it should it fail.
        let held = LAUNCH_EARLY.lock().clone();
        if let Some((dir, g)) = held {
            if only.is_none_or(|(d, og)| dir == d && g == og) {
                *EARLY_RELEASED.lock() = Some((dir, g));
            }
        }
        return;
    }
    let EarlySlot::Armed(current) = &*slot else {
        return;
    };
    if only.is_some_and(|(dir, g)| g != current.generation() || dir != current.data_dir()) {
        return;
    }
    // `EARLY` is still `EARLY`: a stop that came first has taken the session, and a
    // launch that came first has changed the state.
    if !lifecycle::begin_stop_early() {
        // A launch has claimed it but not yet taken it: same as above.
        *EARLY_RELEASED.lock() = Some((current.data_dir().to_path_buf(), current.generation()));
        return;
    }
    // However this ends (a panic included), the state leaves `STOPPING`.
    struct Settle;
    impl Drop for Settle {
        fn drop(&mut self) {
            lifecycle::finish_stop();
        }
    }
    let _settle = Settle;
    let EarlySlot::Armed(early) = std::mem::replace(&mut *slot, EarlySlot::Idle) else {
        return;
    };
    // Still under the early lock: a launch that wants the session waits for it,
    // and finds nothing to take over.
    hostscope::disarm();
    disarm_early_handlers();
    clear_prepare_hook_if_unhandled();
    early.end();
}

/// Register every global lock of the facade with the fork protocol now, not on
/// first use under another lock: a registration waits on the registry lock a
/// forking thread holds while it waits for the very lock we would be holding.
/// Every entry point that nests these locks calls it first.
pub(crate) fn register_locks() {
    RECORDER.ensure_registered();
    RESOLUTION.ensure_registered();
    // Locked under RECORDER at publication and under REVIVING at revival.
    REVIVE_INFO.ensure_registered();
    EARLY.ensure_registered();
    LAUNCH_EARLY.ensure_registered();
    EARLY_RELEASED.ensure_registered();
    hostscope::register();
    lifecycle::register();
    // Locked by `revive_after_fork` under REVIVING, and under `EARLY`.
    #[cfg(feature = "panic")]
    bugsee_panic::ensure_registered();
    #[cfg(feature = "native")]
    NATIVE.ensure_registered();
}

/// Stop SDK threads preparing themselves once no native handler is installed
/// (the hook is set whenever one is armed, see `launch_with` and `start_early`).
/// Not called where a launch decides the hook itself.
fn clear_prepare_hook_if_unhandled() {
    #[cfg(feature = "native")]
    if NATIVE.lock().is_none() {
        bugsee_core::thread::set_prepare_hook(None);
    }
}

/// Remove the handlers an early start armed.
fn disarm_early_handlers() {
    #[cfg(feature = "native")]
    {
        let handler = NATIVE.lock().take();
        drop(handler);
    }
    #[cfg(feature = "panic")]
    bugsee_panic::clear_snapshot_path();
}

/// Set by a launch that replaced the installed native handler with its own; the
/// launch in progress is the only one (the state is `Launching`). Meaningful only
/// while a launch is in progress: reset at the start of each launch and read once by
/// `finish_failed`.
#[cfg(feature = "native")]
static HANDLER_SWAPPED: AtomicBool = AtomicBool::new(false);

/// The early session a launch in progress has taken (or left alone), and whether its
/// owner let go of it (a guard dropped, `stop_early`) while the launch ran: a launch
/// that fails then ends that session instead of putting it back with no owner.
static LAUNCH_EARLY: ForkMutex<Option<(std::path::PathBuf, bugsee_core::layout::GenerationId)>> =
    ForkMutex::new(|| None);
static EARLY_RELEASED: ForkMutex<Option<(std::path::PathBuf, bugsee_core::layout::GenerationId)>> =
    ForkMutex::new(|| None);

/// Whether the owner of this early session let go of it during a launch.
fn early_released(dir: &std::path::Path, generation: bugsee_core::layout::GenerationId) -> bool {
    matches!(&*EARLY_RELEASED.lock(), Some((d, g)) if d == dir && *g == generation)
}

/// Marks a launch in progress in [`EARLY`] and carries the early session in.
struct LaunchingGuard {
    /// Whether this launch has already left the slot's `Launching` count.
    finished: bool,
    /// The early session this launch took over (same directory): its generation and
    /// the spelling of its directory, to give it back if the launch fails.
    adopted: Option<(bugsee_core::layout::GenerationId, std::path::PathBuf)>,
    /// An early session this launch cannot adopt (another directory, or no
    /// directory). It stays armed, with its handlers, until the launch can no longer
    /// fail ([`LaunchingGuard::retire_old_early`]); a launch that fails puts it back.
    old_early: Option<bugsee_core::early::EarlySession>,
    /// The new handlers could not be installed, so the ones still in place name the
    /// session that is being retired.
    #[cfg(feature = "native")]
    handlers_stale: bool,
    /// An early start was armed when the launch began: its handlers are the
    /// launch's to take out if the launch fails without giving the session back.
    had_early: bool,
}

impl LaunchingGuard {
    /// Move an armed early session into `config` for the recorder to adopt, and
    /// mark the launch as running.
    fn take(config: &mut RecorderConfig) -> LaunchingGuard {
        let mut slot = EARLY.lock();
        let mut adopted = None;
        let mut old_early = None;
        let mut had_early = false;
        let next = match std::mem::replace(&mut *slot, EarlySlot::Idle) {
            EarlySlot::Armed(early) => {
                had_early = true;
                *LAUNCH_EARLY.lock() = Some((early.data_dir().to_path_buf(), early.generation()));
                let key =
                    |p: &std::path::Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
                // The same directory: by the spelling given (surviving a `chdir`)
                // or by where both resolve now.
                let same = config.memory_only.is_none()
                    && (early.requested_dir() == config.data_dir.as_path()
                        || key(early.data_dir()) == key(&config.data_dir));
                if same {
                    // The session lives at the absolute path.
                    config.data_dir = early.data_dir().to_path_buf();
                    adopted = Some((early.generation(), early.requested_dir().to_path_buf()));
                    config.adopt_session = Some(early.into_session());
                } else {
                    // Not adoptable (another directory, or memory only): it and its
                    // handlers stay until the new session and handlers are in.
                    old_early = Some(early);
                }
                1
            }
            EarlySlot::Launching(n) => n.saturating_add(1),
            EarlySlot::Idle => 1,
        };
        *slot = EarlySlot::Launching(next);
        LaunchingGuard {
            finished: false,
            adopted,
            old_early,
            #[cfg(feature = "native")]
            handlers_stale: false,
            had_early,
        }
    }

    /// The launch failed after taking the early session it adopted, and the recorder
    /// handed it back: the early start is as it was, handlers and all. `false` if
    /// the session is not the one adopted, or its slot was taken meanwhile: it is
    /// ended then.
    fn give_back(&mut self, session: bugsee_core::session::Session) -> bool {
        let Some((generation, requested)) = self.adopted.take() else {
            session.end();
            return false;
        };
        if session.generation() != generation {
            session.end();
            return false;
        }
        let mut slot = EARLY.lock();
        self.finished = true;
        Self::leave(&mut slot);
        if matches!(*slot, EarlySlot::Idle) {
            *slot = EarlySlot::Armed(bugsee_core::early::EarlySession::from_session(
                session, requested,
            ));
            true
        } else {
            session.end();
            false
        }
    }

    /// The launch published its recorder and its handlers: end the early session it
    /// did not adopt. Every handler that names it is gone by now, except where the
    /// new ones could not be installed.
    fn retire_old_early(&mut self) {
        let Some(old) = self.old_early.take() else {
            return;
        };
        #[cfg(feature = "native")]
        if self.handlers_stale {
            let handler = NATIVE.lock().take();
            drop(handler);
            clear_prepare_hook_if_unhandled();
        }
        old.end_and_remove();
    }

    /// Leave the `Launching` count, with the slot's lock already held by the
    /// caller (the launch published its recorder under it).
    fn finish(&mut self, slot: &mut EarlySlot) {
        if !self.finished {
            self.finished = true;
            Self::leave(slot);
        }
    }

    fn leave(slot: &mut EarlySlot) {
        if let EarlySlot::Launching(n) = slot {
            *n -= 1;
            if *n == 0 {
                *slot = EarlySlot::Idle;
            }
        }
    }

    /// The launch failed after taking the early session: it is gone, so the
    /// handlers that wrote into it must go too.
    fn disarm_early(&self) {
        // An early session left alone keeps its handlers (it is put back), and
        // handlers that were not an early start's are not this launch's to take out
        // (an ended session's stay armed).
        if self.old_early.is_some() || !self.had_early {
            return;
        }
        // Only when this is the one launch in progress, decided and done under
        // the early lock (a launch starting meanwhile waits for it): another
        // launch may already have installed handlers of its own. Handlers are
        // left armed only while a recorder is running to own them: a recorder
        // another launch published meanwhile owns them, and a `stop` that took it
        // leaves nothing to write their evidence for.
        let slot = EARLY.lock();
        if matches!(*slot, EarlySlot::Launching(1)) && RECORDER.lock().is_none() {
            disarm_early_handlers();
            clear_prepare_hook_if_unhandled();
        }
    }
}

impl Drop for LaunchingGuard {
    fn drop(&mut self) {
        if !self.finished {
            let mut slot = EARLY.lock();
            LaunchingGuard::leave(&mut slot);
            // A launch that ended before it could retire the early session it left
            // alone puts it back: the early start is as it was.
            if let Some(old) = self.old_early.take() {
                if matches!(*slot, EarlySlot::Idle) {
                    *slot = EarlySlot::Armed(old);
                } else {
                    old.end();
                }
            }
        }
    }
}

/// Returned by [`Bugsee::start_early`]. Dropping it ends an early start that no
/// `launch` has taken over; after the launch it does nothing.
#[must_use = "dropping the guard disarms the early start; keep it until launch"]
pub struct EarlyGuard {
    /// The early session this guard was returned for (its data directory and
    /// generation); `None` for a no-op call.
    session: Option<(std::path::PathBuf, bugsee_core::layout::GenerationId)>,
}

impl EarlyGuard {
    /// Whether this call made the early start (and so owns its end), as opposed to
    /// finding the SDK armed or launched already.
    pub fn owns_early_start(&self) -> bool {
        self.session.is_some()
    }

    /// Let go of the guard and leave the early start in place: for the C
    /// interface, where `bugsee_stop` ends it. Not part of the API.
    #[doc(hidden)]
    pub fn __release(mut self) {
        self.session = None;
    }
}

impl Drop for EarlyGuard {
    fn drop(&mut self) {
        if let Some((dir, generation)) = &self.session {
            stop_early_matching(Some((dir, *generation)));
        }
    }
}

/// If this process was `fork()`ed since the SDK last looked, rebuild what the
/// fork did not carry over. Cheap on the hot path: one atomic load.
///
/// Called from every facade entry point rather than from the `pthread_atfork`
/// hook itself, because between `fork` and `exec` a multithreaded process's
/// child may only do async-signal-safe things — and rebuilding a recorder is
/// the opposite of that. The hook just bumps a counter; this notices it.
#[inline]
fn check_fork() {
    let epoch = bugsee_core::fork::fork_epoch();
    if epoch == SEEN_FORK_EPOCH.load(Ordering::Relaxed) {
        return;
    }
    revive_after_fork(epoch);
}

/// The child has settled what it inherited: its lifecycle state is `LAUNCHED` if it
/// holds a recorder and `STOPPED` otherwise, and the fork is handled.
fn mark_fork_handled(epoch: u64, launched: bool) {
    lifecycle::settle_after_fork(launched);
    SEEN_FORK_EPOCH.store(epoch, Ordering::SeqCst);
}

/// Failed revival attempts allowed before the child gives up and runs without the
/// SDK, rather than retrying (and paying for) every call forever.
const MAX_REVIVE_ATTEMPTS: u32 = 3;

/// Runs in a fork child, on its first SDK call. See
/// [`bugsee_core::Recorder::revive_after_fork`] for what the child gets.
///
/// Every global lock is free here: the fork lock protocol took them all in the
/// forking thread before the fork and released them in the child, so none is
/// held by a thread that no longer exists.
fn revive_after_fork(epoch: u64) {
    // The locks nested below, registered before the first of them is held (the
    // child runs single-threaded here, so this cannot wait on a forking thread).
    register_locks();
    // Serialise revival: a second thread calling in meanwhile waits for it rather
    // than carrying on against a half-built SDK. The value counts failed attempts.
    static REVIVING: ForkMutex<u32> = ForkMutex::ranked(|| 0, RANK_REVIVING);
    let mut failures = REVIVING.lock();
    if SEEN_FORK_EPOCH.load(Ordering::SeqCst) == epoch {
        return; // another thread finished it while we waited
    }

    let recorder = RECORDER.lock().take();
    #[cfg(feature = "native")]
    let old_native = NATIVE.lock().take();
    let info = *REVIVE_INFO.lock();

    // Never launched (or stopped): nothing to revive. Mark the fork handled.
    let (mut recorder, info) = match (recorder, info) {
        (Some(recorder), Some(info)) => (recorder, info),
        (recorder, _) => {
            // A recorder without its info cannot be revived, and dropping it would
            // try to join threads that do not exist: leak it.
            std::mem::forget(recorder);
            // An early start belongs to the parent: its session, its lock and the
            // handlers wired to it. The child lets go of all three without ending
            // anything, and runs uncovered until it starts one of its own.
            {
                let mut early = EARLY.lock();
                // `Launching` is the same case: the launch that took the session
                // does not exist in this child, and the handlers are still wired
                // to the parent's session.
                // An ended session is the same case: what it left armed is the
                // parent's, wired to a session the child does not own.
                let had_early = match std::mem::replace(&mut *early, EarlySlot::Idle) {
                    EarlySlot::Armed(session) => {
                        session.forget();
                        true
                    }
                    EarlySlot::Launching(_) => true,
                    EarlySlot::Idle => matches!(
                        lifecycle::state(),
                        LifecycleState::Ended | LifecycleState::Stopping
                    ),
                };
                if had_early {
                    // SAFETY: a fork child's first SDK call, every lock free, as in
                    // the recorder's own revival.
                    unsafe { bugsee_core::runtime::reset_claim_registry_once_per_epoch(epoch) };
                    #[cfg(feature = "native")]
                    {
                        drop(old_native);
                        // The parent's handler is not the child's.
                        bugsee_core::thread::set_prepare_hook(None);
                    }
                    #[cfg(feature = "panic")]
                    bugsee_panic::clear_snapshot_path();
                    hostscope::disarm();
                    mark_fork_handled(epoch, false);
                    return;
                }
            }
            #[cfg(feature = "native")]
            {
                // No recorder here: whatever handler the parent had is wired to its
                // session, and nothing in the child can take it out later.
                drop(old_native);
                clear_prepare_hook_if_unhandled();
            }
            // The armed store was the parent's: what the child's host changes
            // is not written into it.
            hostscope::disarm();
            mark_fork_handled(epoch, false);
            return;
        }
    };

    // Not on Apple platforms: `sysinfo` reaches into CoreFoundation/IOKit, which
    // abort a process that has forked ("you MUST exec()") — taking the whole child
    // down on the first sample. A forked child there reports without ongoing
    // system telemetry.
    #[cfg(all(feature = "telemetry", not(target_vendor = "apple")))]
    let sampler: Option<Box<dyn bugsee_core::runtime::TelemetrySampler>> = if info.system_telemetry
    {
        Some(Box::new(crate::telemetry::SysinfoSampler::new()))
    } else {
        None
    };
    #[cfg(not(all(feature = "telemetry", not(target_vendor = "apple"))))]
    let sampler: Option<Box<dyn bugsee_core::runtime::TelemetrySampler>> = {
        let _ = info.system_telemetry;
        None
    };

    if recorder.revive_after_fork(sampler).is_err() {
        // Nothing was swapped in, so the recorder is intact and a later call can
        // try again; after a few failures stop trying for this child.
        *failures += 1;
        if *failures >= MAX_REVIVE_ATTEMPTS {
            // The recorder that stays is the parent's: the host's changes do not
            // go into its session.
            hostscope::disarm();
            PARENT_RECORDER.store(true, Ordering::SeqCst);
            mark_fork_handled(epoch, true);
            *failures = 0;
            // The parent's early-start state is not this child's: leave the slot
            // idle, so an early start here arms instead of reading `Launching`.
            // Every state goes back to `Idle` (the `replace`); only a session
            // needs letting go of.
            let previous = std::mem::replace(&mut *EARLY.lock(), EarlySlot::Idle);
            if let EarlySlot::Armed(session) = previous {
                session.forget();
            }
        }
        #[cfg(feature = "native")]
        {
            *NATIVE.lock() = old_native;
        }
        *RECORDER.lock() = Some(recorder);
        // What the parent was doing on other threads does not exist here: the child
        // holds a recorder, so it is launched.
        lifecycle::settle_after_fork(true);
        return;
    }

    // Whatever early-start state the parent had is the parent's: forget its
    // session (never end it) and mark the slot idle.
    {
        // Every state goes back to `Idle` (the `replace`), `Launching(_)` included:
        // the launch that counted it is not in this child. Only a session needs
        // letting go of.
        let previous = std::mem::replace(&mut *EARLY.lock(), EarlySlot::Idle);
        if let EarlySlot::Armed(session) = previous {
            session.forget();
        }
    }

    // The crash handler is process-global and was inherited wired to the PARENT's
    // session (and, on macOS, to threads and ports that exist only there).
    // Native capture is reinstalled from scratch for the child. Dropping the
    // inherited guard detaches it (best-effort: its parent-side resources are
    // unreachable from here, which `detach` tolerates).
    #[cfg(feature = "native")]
    if old_native.is_some() {
        drop(old_native);
        // A child that fell back to memory has nowhere to keep a crash marker.
        // (A launch whose set resolved to NONE never installed a handler, so
        // `old_native` is `None` and nothing is installed here either.)
        if recorder.storage_mode() == StorageMode::Disk {
            // The child gets the in-process handler only: its parent's monitor
            // belongs to the parent, and a monitor of its own per child would put
            // a process behind every worker a pre-forking server starts.
            if let Ok((mut handler, _)) =
                install_native(recorder.crash_info_path(), info.crash_signals, None, || {
                    None
                })
            {
                handler.reason =
                    Some("a forked child uses the in-process handler only".to_string());
                *NATIVE.lock() = Some(handler);
                bugsee_core::thread::set_prepare_hook(Some(bugsee_native::prepare_current_thread));
            }
        }
        // The inherited hook only makes sense while a handler is installed.
        if NATIVE.lock().is_none() {
            bugsee_core::thread::set_prepare_hook(None);
        }
    } else {
        // No handler was inherited: nothing for the inherited hook to reach.
        clear_prepare_hook_if_unhandled();
    }
    #[cfg(feature = "panic")]
    if recorder.storage_mode() == StorageMode::Disk && OBSERVE_PANICS.load(Ordering::SeqCst) {
        bugsee_panic::set_snapshot_path(recorder.panic_info_path());
    } else {
        // The inherited path points into the PARENT's live session; a panic here
        // must not write its snapshot there.
        bugsee_panic::clear_snapshot_path();
    }

    // Lock order RECORDER -> RESOLUTION, as in `launch_with`/`storage_status`.
    {
        let mut slot = RECORDER.lock();
        if recorder.storage_mode() == StorageMode::Memory {
            if let Some(resolved) = RESOLUTION.lock().as_mut() {
                resolved.dir = None;
                resolved.source = DataDirSource::None;
            }
        }
        *slot = Some(recorder);
    }
    *failures = 0;
    mark_fork_handled(epoch, true);
    // The child's own session carries the host's scope, its own changes included.
    let dir = RESOLUTION.lock().as_ref().and_then(|r| r.dir.clone());
    let handle = RECORDER.lock().as_ref().map(|r| r.handle());
    PARENT_RECORDER.store(false, Ordering::SeqCst);
    hostscope::revived(dir.as_deref(), handle.as_ref());
}

/// Submit a populated deferred report (called by `Report::upload`).
pub(crate) fn submit_report(meta: ReportMeta, window_end: i64) {
    Bugsee::with_recorder(|r| r.report_at(meta, window_end, None));
}

/// Submit a report from a pre-taken snapshot (deferred `create_report` path).
pub(crate) fn submit_snapshot(handle: bugsee_core::SnapshotHandle, meta: ReportMeta) {
    // Take an off-lock handle; if the recorder is gone, the snapshot handle's
    // Drop reclaims its dir (no leak, no TOCTOU).
    match Bugsee::handle() {
        Some(h) => h.upload_snapshot(handle, meta),
        None => bugsee_core::Recorder::discard_snapshot(handle),
    }
}

/// Discard a snapshot handle (called by `Report::discard`/drop).
pub(crate) fn discard_snapshot(handle: bugsee_core::SnapshotHandle) {
    bugsee_core::Recorder::discard_snapshot(handle);
}

/// Capture a completed APM transaction (called by `perf::Transaction::finish`).
pub(crate) fn submit_transaction(transaction: bugsee_core::model::perf::Transaction) {
    if PAUSED.load(Ordering::SeqCst) {
        return;
    }
    Bugsee::with_recorder(|r| r.capture(CaptureEntry::Performance(Box::new(transaction))));
}

/// Bridges the panic observer to the recorder: a caught panic becomes a
/// handled `error` report, an escaped panic a `crash` report, and an uncaught
/// panic that killed only a **worker thread** becomes a non-fatal `error`
/// annotated with the thread name (the process survived it, so counting it as a
/// crash would corrupt crash-free-session rates).
#[cfg(feature = "panic")]
struct PanicSink;

#[cfg(feature = "panic")]
impl bugsee_panic::PanicReporter for PanicSink {
    fn report_panic(&self, report: bugsee_panic::PanicReport) {
        if !OBSERVE_PANICS.load(Ordering::SeqCst) {
            return;
        }
        let mut reason = match &report.file {
            Some(file) => format!(
                "{} ({}:{}:{})",
                report.reason, file, report.line, report.column
            ),
            None => report.reason.clone(),
        };
        // Keep an uncaught worker-thread panic distinguishable from one the app
        // deliberately caught — both are non-fatal, but only one is a bug the
        // developer did not handle at all.
        if let Some(thread) = &report.thread {
            reason = format!("{reason} [uncaught on thread '{thread}']");
        }
        let built = errors::build_panic(&reason, report.frames, report.handled, epoch_ms());
        Bugsee::with_recorder(|r| r.report(built.meta, Some(built.crash_json)));
    }
}

/// Shorten a fully-qualified type path (`a::b::MyError` → `MyError`) while
/// keeping any generic parameters.
fn short_type_name(full: &str) -> String {
    let (base, generics) = match full.split_once('<') {
        Some((b, g)) => (b, Some(g)),
        None => (full, None),
    };
    let short = base.rsplit("::").next().unwrap_or(base);
    match generics {
        Some(g) => format!("{short}<{g}"),
        None => short.to_string(),
    }
}

/// `Result` ergonomics: report the error (if any) and pass the result through,
/// so a fallible expression can be instrumented inline with `.capture()?`.
pub trait ResultExt<T, E> {
    /// Report `Err` to Bugsee, then return `self` unchanged.
    fn capture(self) -> Result<T, E>;
}

impl<T, E: std::error::Error> ResultExt<T, E> for Result<T, E> {
    fn capture(self) -> Result<T, E> {
        if let Err(ref e) = self {
            Bugsee::capture_error(e);
        }
        self
    }
}
