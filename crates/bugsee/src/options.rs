//
//  options.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Typed launch configuration. Mirrors the mobile SDK option surface, adapted
//! to a builder rather than a string-keyed registry.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bugsee_core::capture::WindowCaps;
use bugsee_core::model::entry::Breadcrumb;
use bugsee_core::reporting::ReportMeta;
use bugsee_core::runtime::{BeforeBreadcrumb, BeforeSend};
use bugsee_core::transport::Transport;

use crate::{CrashSignals, DumpLevel};

/// Which crash handler the SDK runs, chosen with [`LaunchOptions::monitor_mode`].
///
/// The in-process handler (the SDK's own signal handlers and Windows exception
/// hooks) is always installed and is the safety net: a monitor adds to it, never
/// replaces it. The monitor is a small companion process that outlives the host,
/// so a crash that leaves the host unable to write anything can still be recorded.
/// It exists only in a build with the cargo feature `out-of-process`, and runs only
/// on Linux, macOS and Windows; everywhere else, and in a build without the
/// feature, every mode behaves as [`InProcess`](Self::InProcess).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum MonitorMode {
    /// Use the monitor where it is supported and worthwhile, and fall back to the
    /// in-process handler without a word where it is not: the target cannot run
    /// it, the monitor executable is not found, or there is nothing yet for it to
    /// do (see [`LaunchOptions::monitor_mode`]). Never re-executes the host.
    #[default]
    Auto,
    /// Never start a monitor: the in-process handler alone, as a build without the
    /// feature behaves.
    InProcess,
    /// Start the separate `bugsee-monitor` executable. If it cannot be found or
    /// started the SDK logs that once and runs in-process; the launch never
    /// fails. The only monitor an FFI host can use.
    SeparateBinary,
    /// Start the host's own executable again as the monitor. **Rust hosts only,
    /// and only when the host's `main` calls `bugsee::monitor::run_if_monitor()`
    /// before anything else**: a host whose `main` does not would start a second
    /// copy of the application. [`Auto`](Self::Auto) never chooses this.
    ReExec,
}

/// Configuration passed to [`crate::Bugsee::launch_with`].
pub struct LaunchOptions {
    pub(crate) app_token: String,
    pub(crate) on_report_dropped: Option<bugsee_core::runtime::OnReportDropped>,
    pub(crate) app_version: Option<String>,
    pub(crate) app_build: Option<String>,
    pub(crate) app_package_id: Option<String>,
    pub(crate) app_debug: Option<bool>,
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) max_window: Duration,
    pub(crate) max_bytes: u64,
    pub(crate) max_events: u64,
    pub(crate) rotate_interval: Duration,
    pub(crate) endpoint: Option<String>,
    pub(crate) transport: Option<Arc<dyn Transport>>,
    pub(crate) crash_signals: crate::CrashSignals,
    pub(crate) report_panics_from_hook: bool,
    pub(crate) system_telemetry: bool,
    pub(crate) before_send: Option<BeforeSend>,
    pub(crate) before_breadcrumb: Option<BeforeBreadcrumb>,
    pub(crate) sample_rate: f64,
    pub(crate) scrub: bugsee_core::scrub::ScrubConfig,
    pub(crate) rate_limit: bugsee_core::ratelimit::RateLimitConfig,
    pub(crate) flush_at_exit: Option<Duration>,
    pub(crate) end_early_at_exit: bool,
    pub(crate) launch_recovery_budget: Duration,
    pub(crate) release_health: bool,
    pub(crate) report_abnormal_exits: bool,
    pub(crate) observe_panics: bool,
    pub(crate) sdk_wrapper: Option<serde_json::Value>,
    pub(crate) dump_level: crate::DumpLevel,
    pub(crate) monitor_mode: MonitorMode,
    pub(crate) monitor_path: Option<PathBuf>,
    pub(crate) monitor_dir: Option<PathBuf>,
    pub(crate) dump_size_cap: Option<u64>,
    /// Tests only: let `Auto` use a monitor that has no real dump engine.
    pub(crate) monitor_auto_without_engine: bool,
}

impl LaunchOptions {
    /// Options for `app_token` with sensible defaults.
    pub fn new(app_token: impl Into<String>) -> Self {
        LaunchOptions {
            app_token: app_token.into(),
            on_report_dropped: None,
            app_version: None,
            app_build: None,
            app_package_id: None,
            app_debug: None,
            data_dir: None,
            max_window: Duration::from_secs(60),
            max_bytes: 8 << 20,
            max_events: 100_000,
            rotate_interval: Duration::from_secs(1),
            endpoint: None,
            transport: None,
            crash_signals: crate::CrashSignals::DEFAULT,
            report_panics_from_hook: false,
            system_telemetry: true,
            before_send: None,
            before_breadcrumb: None,
            sample_rate: 1.0,
            scrub: Default::default(),
            rate_limit: Default::default(),
            flush_at_exit: None,
            end_early_at_exit: false,
            launch_recovery_budget: bugsee_core::runtime::DEFAULT_LAUNCH_RECOVERY_BUDGET,
            release_health: false,
            report_abnormal_exits: true,
            observe_panics: true,
            sdk_wrapper: None,
            dump_level: crate::DumpLevel::default(),
            monitor_mode: MonitorMode::default(),
            monitor_path: None,
            monitor_dir: None,
            dump_size_cap: None,
            monitor_auto_without_engine: false,
        }
    }

    /// Configure the PII / secret scrubber that runs over every report (capture
    /// channels, crash data, summary/description/attributes, environment) just
    /// before it is queued, after `before_send`. **On by default**: emails,
    /// well-known token shapes, `password=`-style values, card-like numbers and
    /// home-directory user names are replaced with markers such as `[email]`.
    /// Use the config's `allow` / `deny` / `sensitive_keys` to tune it.
    /// Attachments and native minidumps are opaque and not scrubbed.
    pub fn scrub(mut self, config: bugsee_core::scrub::ScrubConfig) -> Self {
        self.scrub = config;
        self
    }

    /// Turn the PII scrubber off entirely. Reports then carry exactly what was
    /// captured; make sure your own `before_send` redacts what must not leave.
    pub fn disable_scrubbing(mut self) -> Self {
        self.scrub = bugsee_core::scrub::ScrubConfig::disabled();
        self
    }

    /// Configure report rate limiting (token buckets applied before the durable
    /// queue). **On by default**: non-fatal errors are limited per signature
    /// (burst 5, +1/10 s) and globally (burst 60, +1/s); crashes are never
    /// limited by those and draw from a small crash floor (burst 20); manual
    /// bug reports are exempt. Suppressed reports surface via
    /// `on_report_dropped(DropReason::RateLimited)` and are counted in the
    /// `bugsee.reports_suppressed` attribute of the next report sent.
    pub fn rate_limit(mut self, config: bugsee_core::ratelimit::RateLimitConfig) -> Self {
        self.rate_limit = config;
        self
    }

    /// Turn report rate limiting off entirely.
    pub fn disable_rate_limiting(mut self) -> Self {
        self.rate_limit = bugsee_core::ratelimit::RateLimitConfig::disabled();
        self
    }

    /// Fraction of non-fatal (`error`) reports to keep, in `[0.0, 1.0]`. Crashes
    /// are never sampled out. Default `1.0` (keep everything).
    pub fn sample_rate(mut self, rate: f64) -> Self {
        self.sample_rate = rate.clamp(0.0, 1.0);
        self
    }

    /// Register a callback run on every report before delivery. Mutate the
    /// metadata (summary/severity/labels/attributes/…) in place; return `false`
    /// to drop the report.
    ///
    /// Threading: the callback runs on an SDK thread (the capture worker, or the
    /// launch-recovery helper thread for a crash recovered during `launch`), and
    /// that can be before `launch` has returned. Do not assume it runs on the
    /// thread that launched, and do not make `launch` wait on a lock the callback
    /// needs: `launch` itself never waits for the callback longer than
    /// [`launch_recovery_budget`](Self::launch_recovery_budget), but a callback
    /// that blocks forever stalls report processing. A recovered crash carries no
    /// scope (email, labels, attributes) from the new process.
    pub fn before_send(
        mut self,
        f: impl Fn(&mut ReportMeta) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.before_send = Some(Box::new(f));
        self
    }

    /// Choose which native crash kinds the SDK intercepts (default
    /// [`CrashSignals::DEFAULT`]: the six fault kinds, `ABRT` to `TRAP`, and
    /// `SYS` on Unix).
    ///
    /// Leave out the kinds a host runtime uses itself, for example `SEGV` and
    /// `BUS` for a managed runtime that turns them into null-reference
    /// exceptions: the SDK then never touches those signals (Unix) or passes
    /// those exceptions on unrecorded (Windows). [`CrashSignals::NONE`] turns
    /// native crash capture off, for a host that owns it; the SDK logs a warning.
    ///
    /// `DEFAULT` counts only when it is the sole bit set, bits for kinds the SDK
    /// does not support yet are dropped (so `ALL` means every default kind supported
    /// today, and more as they are added; it leaves out the opt-in `QUIT` and
    /// `PIPE`), and a non-zero value with no supported bit means every default
    /// kind. A value that names only kinds with no meaning on the platform (`SYS`
    /// alone on Windows) selects nothing there, like `NONE`. See
    /// [`CrashSignals::resolve`]. The set is fixed once the handler is installed
    /// and it cannot be changed while the SDK is running; a new set takes effect
    /// only on a launch after the SDK was stopped.
    ///
    /// On Apple platforms memory-protection faults (a stack overflow, a write to
    /// read-only memory) arrive as `SIGBUS`: select `SEGV | BUS` together there.
    ///
    /// `SYS` (`SIGSYS`, Unix only) is in the default set. It is raised for a system
    /// call a `seccomp` filter traps (and, on Apple, a call that does not exist); the
    /// SDK does not install over another handler for it, which means a sandbox owns
    /// the signal (on Android it chains to the platform's crash dumper instead). `SECCOMP_RET_KILL_PROCESS` ends the
    /// process, and `SECCOMP_RET_KILL_THREAD` the calling thread, with `SIGSYS`
    /// before any handler runs, so no in-process code can record those; they are
    /// visible only as an exit status to a parent.
    ///
    /// `QUIT` (`SIGQUIT`) and `PIPE` (`SIGPIPE`) are opt-in (`CrashSignals::ALL |
    /// CrashSignals::PIPE`, say): they are not in `DEFAULT` or `ALL`. A runtime often
    /// owns `SIGQUIT` for thread dumps (the JVM, Mono, Go; `QUIT` is ignored on
    /// Android, where ART owns it), and Rust's standard library sets `SIGPIPE` to
    /// `SIG_IGN` before `main`, so `PIPE` only takes effect in a host that keeps or
    /// restores the default action (a C or C++ program, or an interpreter embedding
    /// the SDK through the C ABI). For all three, a signal whose disposition is
    /// `SIG_IGN` when the SDK installs is left ignored, and a handler already
    /// installed for `QUIT` or `PIPE` is chained to: that costs a small crash-marker
    /// write and delete for every such signal, so an opt-in `PIPE` in a server that
    /// takes many broken-pipe signals pays it each time.
    /// A host handler that ends the process from inside itself (`_exit`, `exit`) leaves the crash marker the SDK wrote before calling it, so the next launch reports a crash: a host that uses QUIT or PIPE for a graceful shutdown by exiting in its handler should not select them. The three have no effect
    /// on Windows. There is no `SIGHUP` kind.
    ///
    /// Leaving out `ABRT` also means the `abort()` that ends a stack overflow
    /// handled by Rust's own handler is not seen. On Unix that overflow report can
    /// then lack frames: it keeps them only when the SDK completes it before
    /// chaining to that handler, which it does when the alternate stack has at
    /// least 8 KiB left.
    pub fn crash_signals(mut self, signals: CrashSignals) -> Self {
        self.crash_signals = signals;
        self
    }

    /// Report panics **immediately from the panic hook** instead of the default
    /// mark-and-recover behaviour (default `false`).
    ///
    /// By default a main-thread panic is only captured: one caught at an SDK
    /// boundary is reported there as `handled`, and an uncaught one that
    /// terminates the process is reported on the **next launch** by recovery.
    /// The hook itself always allocates and captures a backtrace, and writes a
    /// snapshot file when crash recovery is available; what the default avoids is
    /// the report's own allocation, disk and network work on the panicking thread.
    /// A panic on a non-main thread that no SDK guard covers is reported from the
    /// hook in this mode as well, as a non-fatal error naming the thread: the process
    /// normally survives it, so there is nothing for recovery to observe.
    ///
    /// Enable this to deliver a main-thread panic's report during the panic,
    /// without waiting for a next launch. The reason to want it is **immediacy**,
    /// which matters for short-lived processes that may never restart.
    ///
    /// The cost is that reporting runs on the panicking thread. Pair it with a
    /// `flush` in your own hook/shutdown path if you need delivery guaranteed
    /// before the process dies.
    pub fn report_panics_from_hook(mut self, enabled: bool) -> Self {
        self.report_panics_from_hook = enabled;
        self
    }

    /// Enable/disable periodic system/process telemetry sampling (default `true`).
    pub fn system_telemetry(mut self, enabled: bool) -> Self {
        self.system_telemetry = enabled;
        self
    }

    /// Treat `std::process::exit` (and any other libc `exit`) as a deliberate
    /// stop: at exit, flush for up to `timeout` and end the session cleanly
    /// (default: off).
    ///
    /// Without it, a process that calls `exit` while the SDK is still launched
    /// leaves its liveness marker behind and is reported on the next launch as
    /// an abnormal termination, because nothing in the process can tell that
    /// `exit` from a death. Enable this when your application ends through
    /// `exit` on purpose. Returning from `main` needs no option: dropping the
    /// launch guard already stops cleanly.
    ///
    /// It registers a libc `atexit` handler, so it does not run on `abort`, a
    /// fatal signal or (on unix) `_exit` — those stay abnormal terminations,
    /// as they should — nor in a `fork` child (which must stop for itself).
    ///
    /// **Windows.** `exit()` and a return from `main` run the CRT handlers,
    /// so the flush is the same bounded one as on unix (a DLL built with the
    /// static CRT, or for the GNU target, and a host whose C runtime is not
    /// the shared UCRT, only get the `ExitProcess` behaviour below).
    /// `process::exit` calls
    /// `ExitProcess`, which runs no handler: the kernel has already terminated
    /// every other thread when the SDK is notified (under the loader lock), so
    /// nothing can be flushed or joined. The SDK then only ends the session
    /// cleanly, without waiting for anything, and gives up (leaving an abnormal
    /// exit) if a lock was held by a thread that died, for instance one that
    /// was reporting at that very moment. `_exit` and a host's own `ExitProcess`
    /// cannot be told apart from it, so they end cleanly too. Capture entries
    /// (logs, breadcrumbs, events, traces) the worker had not written yet are
    /// written straight to disk, best effort and bounded; a report still queued
    /// for the worker cannot be built from there, so the session is then left
    /// as an abnormal exit and the next launch reports it with that window.
    /// Call [`crate::Bugsee::flush`] first when a report must go out as itself.
    /// That final step
    /// allocates and does file I/O on the exiting thread, so a host with a
    /// custom `#[global_allocator]` whose locks are user-mode spin locks could
    /// hang the exit if a thread was killed inside it (the default process
    /// heap makes Windows end the process instead). Such a host should call
    /// [`crate::Bugsee::shutdown`] before `process::exit` rather than rely on
    /// the option for that path; the `exit()` path is bounded and unaffected. A recorded fatal
    /// crash is never turned into a clean exit. Launching with the option
    /// pins the module that contains the SDK (the C API library, for C hosts)
    /// so it is never unloaded. Anything else that ends in `ExitProcess`
    /// counts as a deliberate exit too, including the default Ctrl+C and
    /// close-window handling of a console process. With the out-of-process
    /// monitor on Windows the same rule applies to the monitor's exit record: an
    /// unserved console Ctrl+C is recorded as a deliberate exit (without the
    /// option it is recorded as terminated). Caveat: a panic that unwinds out of `main` while the launch
    /// guard has been leaked (`mem::forget`, a `static`) would be treated as a
    /// deliberate exit; keep the guard as a local in `main`.
    ///
    /// See [`crate::Bugsee::stop`] for exactly what is guaranteed.
    pub fn flush_at_exit(mut self, timeout: Duration) -> Self {
        self.flush_at_exit = Some(timeout);
        self
    }

    /// Opt in to ending an early start ([`crate::Bugsee::start_early`]) cleanly
    /// when the process exits, so a clean exit that no `launch` followed does not
    /// leave one abnormal exit for the next launch to report. Default off. Read
    /// by `start_early` only; a launch ignores it (use
    /// [`LaunchOptions::flush_at_exit`] for the launched SDK).
    ///
    /// The hook covers a Unix process exit (`exit`, return from `main`; not
    /// `_exit`, `exec` or a signal) and, on Windows, both `exit()` and
    /// `ExitProcess` (what `std::process::exit` calls), and does one thing: end
    /// the early session. It never waits, joins or spawns a thread and takes
    /// the SDK's lock with `try_lock` only, giving up (the exit then stays
    /// abnormal, the safe side) if it is held. It does nothing:
    ///
    /// - once a `launch` has taken the early start over (the launched SDK ends
    ///   its own session, with `flush_at_exit`, or not), or after `stop`,
    ///   `stop_early` or the guard ended it: it runs at most once, whatever
    ///   order the host's own exit handlers run in;
    /// - if a fault left crash evidence for the session, or the exiting thread
    ///   is panicking: that exit stays a crash;
    /// - in a `fork` child, which does not own the parent's session.
    ///
    /// The native handlers stay installed until the process is gone (removing
    /// them waits on their lock), so a fault after the hook ran (in an exit
    /// handler that runs later, such as a C++ static destructor or an
    /// interpreter finalizer, or on a thread still running, or one that is still inside the native handler
    /// on another thread when the hook runs) is not recovered. Nor is a fault that never reaches the SDK's handlers: a host
    /// handler installed after the early start that ends the process with
    /// `exit`, or a panic unwinding out of `main` while the guard was leaked
    /// (the runtime then calls `exit`; without the option the next launch
    /// recovers it), looks like a clean exit. A host must still `stop` before it
    /// unloads the library (`dlclose`). Under `ExitProcess` the step allocates
    /// and removes files on the dying thread, so a host with a custom
    /// `#[global_allocator]` that spins in user mode could hang there if a
    /// thread was killed inside the allocator (the default process heap makes
    /// Windows end the process instead); such a host disarms before exiting. On
    /// Windows, an early start with it on pins the module that contains the SDK (the C API
    /// library, for C hosts) so it is never unloaded. As with
    /// `flush_at_exit`, anything that ends in `ExitProcess` counts as a
    /// deliberate exit, the default Ctrl+C, close and logoff handling of a console
    /// process included. If a host signal handler calls
    /// `exit` (a common SIGTERM pattern), the hook runs inside it, and it
    /// allocates: as with `flush_at_exit`, do not call `exit` from a signal
    /// handler with the option on. On Unix other than macOS a host
    /// that leaves through a raw exit system call (`exit_group` on Linux, as
    /// Go's `os.Exit` makes) skips the hook, like a Unix `_exit`.
    pub fn end_early_at_exit(mut self, enabled: bool) -> Self {
        self.end_early_at_exit = enabled;
        self
    }

    /// Set the on-disk data directory, taking precedence over everything else.
    ///
    /// The directory holds the capture window, the liveness marker and the retry
    /// queue, and crash recovery works only if it OUTLIVES the process: on a
    /// container, point it at a volume. Several processes on one host may share
    /// it (a crashed session is then recovered, and a queued report delivered, by
    /// one of them, provided all run the same SDK version), but not over a network
    /// share or a desktop-VM bind mount (Docker Desktop, WSL2), where file locks may
    /// not exclude across hosts: use one SDK host per directory there. See
    /// [`DataDirSource`] for the full resolution order and what happens when it is
    /// not writable.
    pub fn data_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(dir.into());
        self
    }

    /// Maximum wall-time span of captured context retained.
    pub fn max_window(mut self, window: Duration) -> Self {
        self.max_window = window;
        self
    }

    /// Maximum on-disk bytes retained across the capture window.
    pub fn max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = bytes;
        self
    }

    /// Maximum total entry count retained across the capture window.
    pub fn max_events(mut self, events: u64) -> Self {
        self.max_events = events;
        self
    }

    /// Register a callback run on every breadcrumb before it is captured. Return
    /// the (possibly-mutated) breadcrumb to keep it, or `None` to drop it.
    pub fn before_breadcrumb(
        mut self,
        f: impl Fn(Breadcrumb) -> Option<Breadcrumb> + Send + Sync + 'static,
    ) -> Self {
        self.before_breadcrumb = Some(Box::new(f));
        self
    }

    /// Override the API base URL (defaults to `https://api.bugsee.com/v2`).
    /// Called when a report is abandoned instead of delivered.
    ///
    /// Delivery is otherwise SILENT. The durable queue is drained on success
    /// and on permanent failure alike, so [`crate::Bugsee::flush`] returning
    /// `true` means "the queue is empty", NOT "the server got it" — and this
    /// SDK does no logging. Without this hook a host cannot tell that every one
    /// of its crash reports is being rejected.
    ///
    /// Runs on the uploader thread; keep it short and non-blocking.
    ///
    /// ```no_run
    /// use bugsee::{Bugsee, LaunchOptions};
    /// let _guard = Bugsee::launch_with(
    ///     LaunchOptions::new("APP_TOKEN")
    ///         .on_report_dropped(|reason| eprintln!("bugsee dropped a report: {reason:?}")),
    /// );
    /// ```
    pub fn on_report_dropped(
        mut self,
        hook: impl Fn(bugsee_core::runtime::DropReason) + Send + Sync + 'static,
    ) -> Self {
        self.on_report_dropped = Some(Box::new(hook));
        self
    }

    /// The application's version, e.g. `"1.4.2"`.
    ///
    /// Without it an issue carries no version at all: it cannot be filtered by
    /// release, and regressions cannot be tracked across builds. The SDK cannot
    /// infer it — `env!("CARGO_PKG_VERSION")` inside this crate is the SDK's own
    /// version — so pass [`crate::app_version!`], which expands in YOUR crate.
    pub fn app_version(mut self, version: impl Into<String>) -> Self {
        self.app_version = Some(version.into());
        self
    }

    /// The application's build number, if it has one distinct from the version.
    pub fn app_build(mut self, build: impl Into<String>) -> Self {
        self.app_build = Some(build.into());
        self
    }

    /// Overrides the application identifier, which otherwise defaults to the
    /// executable's file name. Use a bundle-id-style string
    /// (`"com.example.app"`) to match how the mobile SDKs report it.
    pub fn app_package_id(mut self, package_id: impl Into<String>) -> Self {
        self.app_package_id = Some(package_id.into());
        self
    }

    /// Whether this is a debug build of the application (`app.debug`). The SDK
    /// cannot tell — its own `debug_assertions` describe how the SDK was
    /// compiled, not your crate — so pass `cfg!(debug_assertions)` from your
    /// code, where it describes your build. Unset, the field is omitted.
    pub fn app_debug(mut self, debug: bool) -> Self {
        self.app_debug = Some(debug);
        self
    }

    /// The effective configuration, for `environment.sdk.options`: what the
    /// mobile SDKs report there, so a report says how the SDK that produced it
    /// was set up. Values only, never callbacks or secrets: a callback is
    /// reported as present or not, and the endpoint and data directory not at
    /// all (they can name internal hosts and user paths).
    pub(crate) fn effective_options(
        &self,
        data_dir_source: DataDirSource,
    ) -> serde_json::Map<String, serde_json::Value> {
        use serde_json::json;
        let ms = |d: Duration| json!(d.as_millis() as u64);
        let mut m = serde_json::Map::new();
        let mut put = |k: &str, v: serde_json::Value| {
            m.insert(k.to_string(), v);
        };
        put("max_window_ms", ms(self.max_window));
        put("max_bytes", json!(self.max_bytes));
        put("max_events", json!(self.max_events));
        put("rotate_interval_ms", ms(self.rotate_interval));
        put("crash_signals", json!(self.crash_signals.resolve().bits()));
        put(
            "report_panics_from_hook",
            json!(self.report_panics_from_hook),
        );
        put("system_telemetry", json!(self.system_telemetry));
        put("sample_rate", json!(self.sample_rate));
        put("scrubbing", json!(self.scrub.enabled));
        put("rate_limiting", json!(self.rate_limit.enabled));
        put("release_health", json!(self.release_health));
        put("launch_recovery_budget_ms", ms(self.launch_recovery_budget));
        if let Some(t) = self.flush_at_exit {
            put("flush_at_exit_ms", ms(t));
        }
        put("custom_endpoint", json!(self.endpoint.is_some()));
        put("custom_transport", json!(self.transport.is_some()));
        put("before_send", json!(self.before_send.is_some()));
        put("before_breadcrumb", json!(self.before_breadcrumb.is_some()));
        put("on_report_dropped", json!(self.on_report_dropped.is_some()));
        put("data_dir_source", json!(format!("{data_dir_source:?}")));
        m
    }

    /// How long `launch` waits for the previous run's crash reports to be
    /// queued. Default 500 ms
    /// ([`DEFAULT_LAUNCH_RECOVERY_BUDGET`](bugsee_core::runtime::DEFAULT_LAUNCH_RECOVERY_BUDGET)).
    ///
    /// A host that crashes again right after launch (a crash loop under a
    /// supervisor) still gets the previous crash reported, because it is put in
    /// the on-disk queue on this path (it survives process death, not power
    /// loss); only the upload is asynchronous. The work runs on a helper thread
    /// and `launch` waits at most this long, so this is a hard upper bound on
    /// what recovery adds to `launch`, whatever a `before_send` callback does; if
    /// it runs out the pass finishes in the background. The newest crashed
    /// session is attempted first, at most
    /// [`DEFAULT_LAUNCH_RECOVERY_SESSIONS`](bugsee_core::runtime::DEFAULT_LAUNCH_RECOVERY_SESSIONS)
    /// are taken, newest first, and no further session starts once the budget has
    /// elapsed (the background worker recovers the rest, so nothing is lost). A
    /// session's cost grows with its capture window (`max_window`/`max_bytes`).
    /// Repeated identical crashes are queued once while the first is undelivered,
    /// and at
    /// [`MAX_QUEUED_REPORTS`](bugsee_core::queue::MAX_QUEUED_REPORTS) reports or
    /// [`MAX_QUEUED_BYTES`](bugsee_core::queue::MAX_QUEUED_BYTES) bytes queued
    /// the launch pass stops adding more (a crash it leaves is kept on disk and
    /// recovered in the background).
    /// `Duration::ZERO` disables the pass: everything is recovered in the
    /// background. Recovered crashes are queued newest first, so they may upload
    /// in that order.
    pub fn launch_recovery_budget(mut self, budget: Duration) -> Self {
        self.launch_recovery_budget = budget;
        self
    }

    /// Which crash handler runs (default [`MonitorMode::Auto`]). See
    /// [`MonitorMode`] for the choices; [`Bugsee::crash_backend`](crate::Bugsee::crash_backend)
    /// says which one a launch ended up with.
    ///
    /// In a build with the cargo feature `out-of-process`, `Auto` starts the
    /// separate `bugsee-monitor` executable when all of these hold: the target
    /// can run it, the executable is found (see
    /// [`monitor_path`](Self::monitor_path)), the dump level is not
    /// [`DumpLevel::Off`], and the monitor has a dump engine that writes real
    /// dumps. **That last condition is false in this release**: the monitor
    /// only has a no-op engine, which would add a process to the host and
    /// nothing to a crash report, so `Auto` stays in-process until an engine
    /// ships. Ask for [`MonitorMode::SeparateBinary`] to run the monitor now.
    ///
    /// Whatever the mode, the in-process handler stays installed and writes the
    /// crash evidence exactly as it does without a monitor. Without the feature
    /// every mode behaves as [`MonitorMode::InProcess`].
    ///
    /// A monitor costs one extra process per launch (a short-lived host, such as a
    /// command-line tool or a request-per-process script, pays that every time),
    /// started during `launch` and ended by `stop`. `launch` waits for it to be
    /// up: normally a few tens of milliseconds, and at worst about seven seconds
    /// (the lock, handshake and connect bounds; nine if a monitor that fails
    /// resists being ended) before it gives up and runs in-process. The crash
    /// handler, the panic hook and the recorder are all in place before that wait.
    /// A launch after a [`shutdown`](crate::Bugsee::shutdown) finds the previous
    /// session's monitor already ended with it.
    pub fn monitor_mode(mut self, mode: MonitorMode) -> Self {
        self.monitor_mode = mode;
        self
    }

    /// The path of the monitor executable, for [`MonitorMode::SeparateBinary`]
    /// and [`MonitorMode::Auto`]. When set it is the only place looked at: a wrong
    /// path means no monitor (the SDK runs in-process), never a search elsewhere.
    ///
    /// Without it the executable is looked for, in this order, in the directory
    /// set by [`monitor_dir`](Self::monitor_dir), next to the host's own
    /// executable, and at the path in the `BUGSEE_MONITOR` environment variable.
    /// Never on `PATH`, and never in the current directory unless a relative path
    /// you give is read against it. It must be the
    /// executable of the same SDK version as the library: another version refuses
    /// to start and the SDK runs in-process. It is run before it can say which
    /// version it is, with the host's permissions: put it where only your
    /// installer can write, as for the library itself.
    pub fn monitor_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.monitor_path = Some(path.into());
        self
    }

    /// An absolute directory to look for the monitor executable in, before the
    /// directory of the host's own executable. A host that embeds the SDK as a
    /// shared library (an interpreter) ships `bugsee-monitor` next to the library
    /// and names that directory here; the C API fills it in with the library's
    /// own directory when the host sets no [`monitor_path`](Self::monitor_path) (not
    /// when the library was loaded by a relative path, whose directory the loader
    /// does not report as an absolute one). A relative path is ignored.
    pub fn monitor_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.monitor_dir = Some(dir.into());
        self
    }

    /// The largest size of one crash dump the monitor writes, in bytes (default
    /// 2 MiB, which is also what [`DumpLevel::Stacks`] is specified at). A dump
    /// over the cap is dropped and the rest of the crash evidence is kept. Read
    /// only when a monitor runs.
    pub fn dump_size_cap(mut self, bytes: u64) -> Self {
        self.dump_size_cap = Some(bytes);
        self
    }

    /// What the monitor will be started with, for the C API's tests: the mode, the
    /// explicit path, the dump level and the cap.
    #[doc(hidden)]
    pub fn __monitor_dir(&self) -> Option<&std::path::Path> {
        self.monitor_dir.as_deref()
    }

    /// See [`__monitor_dir`](Self::__monitor_dir).
    #[doc(hidden)]
    pub fn __monitor_settings(
        &self,
    ) -> (
        MonitorMode,
        Option<&std::path::Path>,
        DumpLevel,
        Option<u64>,
    ) {
        (
            self.monitor_mode,
            self.monitor_path.as_deref(),
            self.dump_level,
            self.dump_size_cap,
        )
    }

    /// Whether a run that ended without a clean stop and without other evidence
    /// is reported as an abnormal exit. For the C interface: not part of the API.
    #[doc(hidden)]
    pub fn __report_abnormal_exits(mut self, enabled: bool) -> Self {
        self.report_abnormal_exits = enabled;
        self
    }

    /// Whether panics are observed at all. For the C interface: not part of the API.
    #[doc(hidden)]
    pub fn __observe_panics(mut self, enabled: bool) -> Self {
        self.observe_panics = enabled;
        self
    }

    /// The integration layered on the SDK, as reports name it. For the C
    /// interface: not part of the API.
    #[doc(hidden)]
    pub fn __sdk_wrapper(mut self, name: &str, version: Option<&str>) -> Self {
        let mut wrapper = serde_json::Map::new();
        wrapper.insert("type".into(), name.into());
        if let Some(version) = version {
            wrapper.insert("version".into(), version.into());
        }
        self.sdk_wrapper = Some(wrapper.into());
        self
    }

    /// What was set, field by field, for the C API's tests of its option keys.
    #[doc(hidden)]
    pub fn __describe(&self) -> serde_json::Value {
        serde_json::json!({
            "app_token": self.app_token,
            "endpoint": self.endpoint,
            "data_dir": self.data_dir.as_deref().map(|d| d.as_os_str().as_encoded_bytes()),
            "app_version": self.app_version,
            "app_build": self.app_build,
            "app_package_id": self.app_package_id,
            "app_debug": self.app_debug,
            "max_window_ms": self.max_window.as_millis() as u64,
            "max_bytes": self.max_bytes,
            "max_events": self.max_events,
            "crash_signals": self.crash_signals.bits(),
            "dump_level": format!("{:?}", self.dump_level),
            "report_panics_from_hook": self.report_panics_from_hook,
            "system_telemetry": self.system_telemetry,
            "sample_rate": self.sample_rate,
            "scrubbing": self.scrub.enabled,
            "rate_limiting": self.rate_limit.enabled,
            "release_health": self.release_health,
            "flush_at_exit_ms": self.flush_at_exit.map(|d| d.as_millis() as u64),
            "launch_recovery_budget_ms": self.launch_recovery_budget.as_millis() as u64,
            "report_abnormal_exits": self.report_abnormal_exits,
            "observe_panics": self.observe_panics,
            "sdk_wrapper": self.sdk_wrapper,
        })
    }

    #[doc(hidden)]
    pub fn __monitor_auto_without_engine(mut self, enabled: bool) -> Self {
        self.monitor_auto_without_engine = enabled;
        self
    }

    /// The crash dump level (default [`DumpLevel::Minimal`]).
    ///
    /// * `Off`: today's evidence only.
    /// * `Minimal`: every thread's frames as addresses, thread names, the
    ///   exception record, the module list and the crashed thread's registers.
    ///   Nothing from memory is uploaded.
    /// * `Stacks`: the small minidump with stack memory and all registers, capped
    ///   at 2 MB, no heap. It is uploaded and cannot be redacted. A full-memory dump
    ///   is never offered.
    ///
    /// For now this decides one thing, on the recovering side: a dump that a
    /// separate crash-writer process left for a crashed session is attached to its
    /// report only if that writer recorded `Stacks` **and** this process is also at
    /// `Stacks` (the narrower of the two applies). A minidump found in the
    /// session's own `crash/` directory is attached as before, whatever the
    /// level; the in-process handler writes none (it writes a marker), and the
    /// out-of-process monitor has only a no-op dump engine so far. The level is
    /// also handed to the monitor when one runs, which writes nothing at `Off`.
    pub fn dump_level(mut self, level: DumpLevel) -> Self {
        self.dump_level = level;
        self
    }

    /// **Experimental.** Release health: register this launch
    /// as a session immediately (rather than with the first report), so a run
    /// that never uploads anything still registers its session, and keep a local
    /// record of how the session ended (clean, errored, crashed, abnormal exit)
    /// in the data directory. Off by default.
    ///
    /// There is no endpoint for session end/status yet, so the record is
    /// local only and not exposed as stable API; the registration is best
    /// effort and never delays or fails launch. In memory mode no record is
    /// kept (a crash there could never be seen). The behaviour may change when
    /// a contract exists. See DESIGN.md, release health.
    pub fn release_health(mut self, enabled: bool) -> Self {
        self.release_health = enabled;
        self
    }

    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Inject a custom transport (e.g. for tests), bypassing the default HTTP one.
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = Some(transport);
        self
    }

    pub(crate) fn caps(&self) -> WindowCaps {
        WindowCaps {
            max_window_ms: self.max_window.as_millis() as i64,
            max_bytes: self.max_bytes,
            max_events: self.max_events,
        }
    }

    /// Pick the data directory; see [`DataDirSource`] for the order and what an
    /// unusable choice means.
    pub(crate) fn resolve_data_dir(&self) -> DataDirResolution {
        resolve_data_dir(
            self.data_dir.as_deref(),
            &self.app_token,
            &|name| std::env::var_os(name),
            &std::env::temp_dir,
        )
    }
}

/// Environment variable naming the data directory when
/// [`LaunchOptions::data_dir`] is not set.
pub const DATA_DIR_ENV: &str = "BUGSEE_DATA_DIR";

/// Which step of the resolution order produced the data directory.
///
/// 1. [`Explicit`](DataDirSource::Explicit): [`LaunchOptions::data_dir`].
/// 2. [`Environment`](DataDirSource::Environment): `BUGSEE_DATA_DIR`.
/// 3. [`PlatformDefault`](DataDirSource::PlatformDefault): `bugsee/<token>` under
///    `$XDG_DATA_HOME` (else `~/.local/share`) on Linux, `~/Library/Application
///    Support` on macOS, `%LOCALAPPDATA%` on Windows. Skipped when the base is
///    unset, as in a container with no home directory.
/// 4. [`TempFallback`](DataDirSource::TempFallback): `bugsee-<uid>/<token>` under
///    the system temp directory (`bugsee/<token>` on Windows), created private
///    (`0700`) and refused if it is a symlink or owned by another user. Often
///    wiped on restart, so crash recovery may not survive it;
///    [`StorageStatus::may_be_ephemeral`](crate::StorageStatus::may_be_ephemeral)
///    reports it.
///
/// **A directory you asked for is final.** If 1 or 2 is set and not writable the
/// SDK does NOT quietly use another location on disk (that would scatter
/// reports somewhere the operator never chose); it runs in memory and reports
/// why in [`StorageStatus::explicit_rejected`](crate::StorageStatus::explicit_rejected).
/// Only the defaults (3, then 4) fall through to each other.
///
/// With no usable directory the SDK runs
/// [in memory](bugsee_core::runtime::StorageMode::Memory): handled errors and
/// manual reports are still sent, but there is no capture window and no crash
/// recovery. It logs one line to stderr when it degrades.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataDirSource {
    Explicit,
    Environment,
    PlatformDefault,
    TempFallback,
    /// No directory is in use (memory mode).
    None,
}

/// The outcome of [`resolve_data_dir`].
pub(crate) struct DataDirResolution {
    /// The chosen directory, or `None` if no candidate was writable.
    pub dir: Option<PathBuf>,
    pub source: DataDirSource,
    /// Default candidates tried and rejected before the winner, with the reason.
    pub skipped: Vec<String>,
    /// Why an explicit / environment directory was rejected (it is final).
    pub explicit_rejected: Option<String>,
    /// Rejected candidates that nevertheless EXIST as directories we may trust
    /// (full or read-only). They may hold reports and crashes a previous run
    /// persisted, so each is still drained and recovered from, whether or not a
    /// later candidate won; no new files are written to them.
    pub recovery_dirs: Vec<PathBuf>,
    /// The location earlier SDK versions used by default
    /// (`<temp>/bugsee/<token>`), if it exists, is trustworthy and is not `dir`.
    /// Its leftovers are recovered once at launch.
    pub legacy_dir: Option<PathBuf>,
}

/// Pure resolution core: `env` and `temp` are injected so tests need not touch
/// the process environment.
pub(crate) fn resolve_data_dir(
    explicit: Option<&Path>,
    app_token: &str,
    env: &dyn Fn(&str) -> Option<OsString>,
    temp: &dyn Fn() -> PathBuf,
) -> DataDirResolution {
    let token = short_token(app_token);

    let chosen = explicit
        .map(|d| (DataDirSource::Explicit, d.to_path_buf()))
        .or_else(|| {
            env(DATA_DIR_ENV)
                .filter(|v| !v.is_empty())
                .map(|v| (DataDirSource::Environment, PathBuf::from(v)))
        });
    if let Some((source, dir)) = chosen {
        return match prepare_dir(&dir, false) {
            Ok(()) => DataDirResolution {
                dir: Some(dir),
                source,
                skipped: Vec::new(),
                explicit_rejected: None,
                recovery_dirs: Vec::new(),
                legacy_dir: None,
            },
            Err(e) => DataDirResolution {
                explicit_rejected: Some(format!("{}: {e}", dir.display())),
                recovery_dirs: if dir.is_dir() { vec![dir] } else { Vec::new() },
                dir: None,
                source: DataDirSource::None,
                skipped: Vec::new(),
                legacy_dir: None,
            },
        };
    }

    // Only now: an explicit directory never needs the temp location.
    let temp = temp();
    let mut candidates: Vec<(DataDirSource, PathBuf, bool)> = Vec::new();
    if let Some(base) = platform_data_base(env) {
        candidates.push((
            DataDirSource::PlatformDefault,
            base.join("bugsee").join(&token),
            false,
        ));
    }
    candidates.push((
        DataDirSource::TempFallback,
        temp.join(private_temp_name()).join(&token),
        true,
    ));

    let mut skipped = Vec::new();
    let mut found = None;
    let mut recovery_dirs = Vec::new();
    for (source, dir, private) in candidates {
        match prepare_dir(&dir, private) {
            Ok(()) => {
                found = Some((source, dir));
                break;
            }
            Err(e) => {
                skipped.push(format!("{}: {e}", dir.display()));
                // The shared temp area is where a planted directory would be
                // refused, so there the tree must be a real directory of ours
                // (and so must its parent) to be trusted for recovery.
                let trusted = if private {
                    trusted_existing_dir(&dir) && dir.parent().is_some_and(trusted_existing_dir)
                } else {
                    dir.is_dir()
                };
                if trusted {
                    recovery_dirs.push(dir);
                }
            }
        }
    }

    let legacy = temp.join("bugsee").join(&token);
    // Also with no usable directory: leftovers there are exactly what a launch
    // that cannot write anywhere new should still deliver.
    // It must not be a directory we already use or recover from (on Windows the
    // temp fallback IS the legacy location): a second recovery of the same
    // session in one launch would deliver it twice and burn its attempt cap.
    let others: Vec<&Path> = found
        .as_ref()
        .map(|(_, dir)| dir.as_path())
        .into_iter()
        .chain(recovery_dirs.iter().map(PathBuf::as_path))
        .collect();
    let legacy_dir = legacy_is_adoptable(&legacy, &others).then_some(legacy);
    match found {
        Some((source, dir)) => DataDirResolution {
            dir: Some(dir),
            source,
            skipped,
            explicit_rejected: None,
            recovery_dirs,
            legacy_dir,
        },
        None => DataDirResolution {
            dir: None,
            source: DataDirSource::None,
            skipped,
            explicit_rejected: None,
            recovery_dirs,
            legacy_dir,
        },
    }
}

/// The per-user data base directory for this platform, if its inputs are set.
fn platform_data_base(env: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let set = |name: &str| env(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        set("LOCALAPPDATA")
    } else if cfg!(target_vendor = "apple") {
        set("HOME").map(|h| h.join("Library").join("Application Support"))
    } else {
        set("XDG_DATA_HOME").or_else(|| set("HOME").map(|h| h.join(".local").join("share")))
    }
}

/// The per-user directory name under the shared temp dir. The system temp
/// directory is world-writable on unix, so a fixed name would let another user
/// pre-create (or symlink) it and read or plant our reports.
#[cfg(unix)]
fn private_temp_name() -> String {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    format!("bugsee-{}", unsafe { libc::geteuid() })
}
#[cfg(not(unix))]
fn private_temp_name() -> String {
    "bugsee".to_string()
}

/// Create `dir` and prove a file can be written in it. Checking writability (not
/// just existence) is what catches a read-only root file system or a volume
/// mounted read-only. With `private` (the shared temp area) each created
/// component is `0700` and an existing one is refused unless it is a real
/// directory owned by us.
fn prepare_dir(dir: &Path, private: bool) -> std::io::Result<()> {
    if private {
        make_private(dir)?;
    } else {
        std::fs::create_dir_all(dir)?;
    }
    probe_writable(dir)
}

#[cfg(unix)]
fn make_private(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    // The shared temp dir itself is the system's; only the two components below
    // it are ours to vet.
    let leaf = dir;
    let top = leaf.parent().unwrap_or(leaf);
    if let Some(shared) = top.parent() {
        std::fs::create_dir_all(shared)?;
    }
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    for component in [top, leaf] {
        match std::fs::DirBuilder::new().mode(0o700).create(component) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        // `symlink_metadata`: a symlink planted at our name must not be followed.
        let meta = std::fs::symlink_metadata(component)?;
        if !meta.file_type().is_dir() {
            return Err(std::io::Error::other(
                "not a real directory (symlink or file at our private name)",
            ));
        }
        if meta.uid() != uid {
            return Err(std::io::Error::other("owned by another user"));
        }
        if meta.mode() & 0o077 != 0 {
            std::fs::set_permissions(component, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}
#[cfg(not(unix))]
fn make_private(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Whether `dir` exists and may be trusted to hold OUR leftovers: a real
/// directory (not a symlink) owned by the current user. The legacy location is
/// in the shared temp area, where anyone could have planted files.
fn trusted_existing_dir(dir: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if !meta.file_type().is_dir() {
        return false;
    }
    owned_by_us(&meta)
}

#[cfg(unix)]
fn owned_by_us(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    meta.uid() == unsafe { libc::geteuid() }
}
#[cfg(not(unix))]
fn owned_by_us(_meta: &std::fs::Metadata) -> bool {
    true
}

/// Whether `legacy` (`<temp>/bugsee/<token>`) may be recovered from. Both it AND
/// `<temp>/bugsee` must be real directories owned by us: a symlink at either
/// would let someone else's tree, or our own live data directory, be processed
/// (recovering our live session as a crash). Paths are compared canonicalised,
/// not as strings, so another spelling of our own directory is rejected too.
fn legacy_is_adoptable(legacy: &Path, others: &[&Path]) -> bool {
    let Some(parent) = legacy.parent() else {
        return false;
    };
    if !trusted_existing_dir(parent) || !trusted_existing_dir(legacy) {
        return false;
    }
    let Ok(legacy) = legacy.canonicalize() else {
        return false;
    };
    // An unresolvable path cannot be shown distinct, so it counts as a collision.
    others
        .iter()
        .all(|other| other.canonicalize().is_ok_and(|c| c != legacy))
}

/// Prove a file can be created in `dir`. `create_new` with an unpredictable name
/// refuses to follow or reuse anything pre-planted at that path.
fn probe_writable(dir: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let probe = dir.join(format!(
        ".bugsee-probe-{}-{}",
        std::process::id(),
        bugsee_core::util::random_hex(8)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(&probe).and_then(|mut f| f.write_all(b"1"));
    let _ = std::fs::remove_file(&probe);
    result
}

/// Where the SDK keeps its state right now; see
/// [`Bugsee::storage_status`](crate::Bugsee::storage_status).
///
/// On ephemeral storage, crash recovery only works if the directory outlives
/// the process (a volume mount). The SDK cannot tell a volume from a scratch
/// disk, so check [`may_be_ephemeral`](StorageStatus::may_be_ephemeral) and
/// your own deployment.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct StorageStatus {
    /// `Disk` when the data directory is usable; `Memory` when it is not.
    pub mode: bugsee_core::runtime::StorageMode,
    /// The directory in use; `None` in memory mode.
    pub data_dir: Option<PathBuf>,
    /// Which resolution step produced `data_dir`.
    pub source: DataDirSource,
    /// Default candidates rejected before the one in use, with the error for each.
    pub skipped: Vec<String>,
    /// Set when the directory the host asked for (`data_dir` or
    /// `BUGSEE_DATA_DIR`) was unusable. It is final: the SDK is in memory mode,
    /// not on some other disk location.
    pub explicit_rejected: Option<String>,
    /// Why the SDK is in memory mode, if it is.
    pub reason: Option<String>,
    /// A disk write has failed since launch (full, read-only, removed). Reports
    /// still go out, but crash recovery can no longer be relied on.
    pub degraded: bool,
}

impl StorageStatus {
    /// Whether a fatal crash can be recovered on the next launch: true only with
    /// a usable data directory that has not failed since launch. (It also needs
    /// that directory to survive the process; see
    /// [`may_be_ephemeral`](Self::may_be_ephemeral).)
    pub fn crash_recovery_available(&self) -> bool {
        self.mode == bugsee_core::runtime::StorageMode::Disk && !self.degraded
    }

    /// Whether the directory is the temp-dir fallback, which is commonly wiped
    /// on restart and so may not preserve a crash for the next launch. Set
    /// [`LaunchOptions::data_dir`] (or `BUGSEE_DATA_DIR`) to a volume to fix it.
    pub fn may_be_ephemeral(&self) -> bool {
        self.source == DataDirSource::TempFallback
    }
}

fn short_token(token: &str) -> String {
    token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_signals_default_and_setter() {
        assert_eq!(
            LaunchOptions::new("T").crash_signals,
            CrashSignals::DEFAULT,
            "the SDK chooses unless told"
        );
        let o = LaunchOptions::new("T").crash_signals(CrashSignals::ABRT | CrashSignals::ILL);
        assert_eq!(o.crash_signals.bits(), 0b1001);
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bugsee-resolve-{}",
            bugsee_core::util::random_hex(8)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A path no directory can be created at: a child of a regular file.
    fn blocked(scratch: &Path, name: &str) -> PathBuf {
        let file = scratch.join(name);
        std::fs::write(&file, b"x").unwrap();
        file.join("sub")
    }

    fn env_of<'a>(vars: &'a [(&'a str, OsString)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
        }
    }

    fn home_env(home: &Path) -> Vec<(&'static str, OsString)> {
        vec![
            ("HOME", home.as_os_str().to_owned()),
            ("XDG_DATA_HOME", home.as_os_str().to_owned()),
            ("LOCALAPPDATA", home.as_os_str().to_owned()),
        ]
    }

    #[test]
    fn explicit_directory_wins_when_writable() {
        let s = scratch();
        let explicit = s.join("explicit");
        let env = [(DATA_DIR_ENV, s.join("from-env").into_os_string())];
        let r = resolve_data_dir(Some(&explicit), "tok", &env_of(&env), &|| s.join("tmp"));
        assert_eq!(r.source, DataDirSource::Explicit);
        assert_eq!(r.dir.as_deref(), Some(explicit.as_path()));
        assert!(r.skipped.is_empty() && r.explicit_rejected.is_none());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn unwritable_explicit_is_final_and_never_falls_to_another_location() {
        let s = scratch();
        let good_env = s.join("from-env");
        let env = [(DATA_DIR_ENV, good_env.clone().into_os_string())];
        let mut full_env = env.to_vec();
        full_env.extend(home_env(&s.join("home")));
        let r = resolve_data_dir(Some(&blocked(&s, "f1")), "tok", &env_of(&full_env), &|| {
            s.join("tmp")
        });
        assert!(r.dir.is_none());
        assert_eq!(r.source, DataDirSource::None);
        assert!(r.explicit_rejected.is_some());
        assert!(
            !good_env.exists(),
            "the environment variable must not be tried"
        );
        assert!(!s.join("home").exists() && !s.join("tmp").exists());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn unwritable_environment_directory_is_final_too() {
        let s = scratch();
        let mut env = vec![(DATA_DIR_ENV, blocked(&s, "f2").into_os_string())];
        env.extend(home_env(&s.join("home")));
        let r = resolve_data_dir(None, "tok", &env_of(&env), &|| s.join("tmp"));
        assert!(r.dir.is_none() && r.explicit_rejected.is_some());
        assert!(!s.join("home").exists() && !s.join("tmp").exists());
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn environment_variable_is_used_without_an_explicit_directory() {
        let s = scratch();
        let good = s.join("from-env");
        let env = [(DATA_DIR_ENV, good.clone().into_os_string())];
        let r = resolve_data_dir(None, "tok", &env_of(&env), &|| s.join("tmp"));
        assert_eq!(r.source, DataDirSource::Environment);
        assert_eq!(r.dir, Some(good));
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn platform_default_is_used_when_home_is_set() {
        let s = scratch();
        let home = s.join("home");
        let r = resolve_data_dir(None, "tok-1", &env_of(&home_env(&home)), &|| s.join("tmp"));
        assert_eq!(r.source, DataDirSource::PlatformDefault);
        assert!(r.dir.unwrap().starts_with(&home));
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn no_home_falls_back_to_a_private_temp_directory() {
        let s = scratch();
        let tmp = s.join("tmp");
        let r = resolve_data_dir(None, "tok-1", &env_of(&[]), &|| tmp.clone());
        assert_eq!(r.source, DataDirSource::TempFallback);
        let dir = r.dir.unwrap();
        assert_eq!(dir, tmp.join(private_temp_name()).join("tok1"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [dir.as_path(), dir.parent().unwrap()] {
                let mode = std::fs::metadata(d).unwrap().permissions().mode();
                assert_eq!(mode & 0o077, 0, "{} must be private", d.display());
            }
        }
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn temp_fallback_refuses_a_symlink_planted_at_the_private_name() {
        let s = scratch();
        let tmp = s.join("tmp");
        let elsewhere = s.join("elsewhere");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, tmp.join(private_temp_name())).unwrap();
        let r = resolve_data_dir(None, "tok", &env_of(&[]), &|| tmp.clone());
        assert!(r.dir.is_none(), "must not follow the symlink");
        assert_eq!(r.skipped.len(), 1);
        assert!(
            std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
            "nothing may be created through the symlink"
        );
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn nothing_writable_resolves_to_none_and_lists_every_default_attempt() {
        let s = scratch();
        let blocked_home = blocked(&s, "f3");
        let r = resolve_data_dir(None, "tok", &env_of(&home_env(&blocked_home)), &|| {
            blocked(&s, "f4")
        });
        assert_eq!(r.source, DataDirSource::None);
        assert!(r.dir.is_none());
        assert_eq!(r.skipped.len(), 2);
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn an_empty_environment_variable_is_ignored() {
        let s = scratch();
        let env = [(DATA_DIR_ENV, OsString::new())];
        let r = resolve_data_dir(None, "tok", &env_of(&env), &|| s.join("tmp"));
        assert_eq!(r.source, DataDirSource::TempFallback);
        let _ = std::fs::remove_dir_all(&s);
    }

    // Unix only: elsewhere the temp fallback IS the old location.
    #[cfg(unix)]
    #[test]
    fn the_previous_default_location_is_offered_for_recovery_only_if_it_exists() {
        let s = scratch();
        let tmp = s.join("tmp");
        let r = resolve_data_dir(None, "tok", &env_of(&[]), &|| tmp.clone());
        assert!(r.legacy_dir.is_none(), "nothing to adopt yet");

        let legacy = tmp.join("bugsee").join("tok");
        std::fs::create_dir_all(&legacy).unwrap();
        let r = resolve_data_dir(None, "tok", &env_of(&[]), &|| tmp.clone());
        assert_eq!(r.legacy_dir, Some(legacy.clone()));

        // A host that chose its directory never used the legacy one.
        let explicit = s.join("explicit");
        let r = resolve_data_dir(Some(&explicit), "tok", &env_of(&[]), &|| tmp.clone());
        assert!(r.legacy_dir.is_none());
        let _ = std::fs::remove_dir_all(&s);
    }
    #[cfg(unix)]
    #[test]
    fn a_symlinked_legacy_location_is_never_adopted() {
        let s = scratch();
        let tmp = s.join("tmp");
        let other = s.join("other");
        std::fs::create_dir_all(other.join("tok")).unwrap();
        std::fs::create_dir_all(&tmp).unwrap();
        // `<temp>/bugsee` itself is a symlink to a tree that has our token dir.
        std::os::unix::fs::symlink(&other, tmp.join("bugsee")).unwrap();
        let r = resolve_data_dir(None, "tok", &env_of(&[]), &|| tmp.clone());
        assert!(r.dir.is_some() && r.legacy_dir.is_none());

        // The token directory itself being a symlink is refused as well.
        std::fs::remove_file(tmp.join("bugsee")).unwrap();
        std::fs::create_dir_all(tmp.join("bugsee")).unwrap();
        std::os::unix::fs::symlink(other.join("tok"), tmp.join("bugsee").join("tok")).unwrap();
        let r = resolve_data_dir(None, "tok", &env_of(&[]), &|| tmp.clone());
        assert!(r.legacy_dir.is_none());
        let _ = std::fs::remove_dir_all(&s);
    }

    // The platform default must be `<XDG_DATA_HOME>/bugsee/<token>` to collide.
    #[cfg(all(unix, not(target_vendor = "apple")))]
    #[test]
    fn the_legacy_location_is_skipped_when_it_is_our_own_directory_by_another_spelling() {
        let s = scratch();
        let tmp = s.join("tmp");
        let legacy = tmp.join("bugsee").join("tok");
        std::fs::create_dir_all(&legacy).unwrap();
        // The platform default resolves to the same directory, spelled with `..`.
        let base = tmp.join("elsewhere").join("..");
        std::fs::create_dir_all(tmp.join("elsewhere")).unwrap();
        let env = [
            ("HOME", base.clone().into_os_string()),
            ("XDG_DATA_HOME", base.into_os_string()),
        ];
        let r = resolve_data_dir(None, "tok", &env_of(&env), &|| tmp.clone());
        assert_eq!(r.source, DataDirSource::PlatformDefault);
        assert!(
            r.legacy_dir.is_none(),
            "our live data directory must not be recovered as a legacy one"
        );
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn a_rejected_directory_that_exists_is_kept_for_recovery() {
        use std::os::unix::fs::PermissionsExt;
        let s = scratch();
        let ro = s.join("ro");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(ro.join("p"), b"x").is_ok() {
            let _ = std::fs::remove_dir_all(&s);
            return; // permission bits not enforced (root)
        }
        let r = resolve_data_dir(Some(&ro), "tok", &env_of(&[]), &|| s.join("tmp"));
        assert!(r.dir.is_none() && r.explicit_rejected.is_some());
        assert_eq!(
            r.recovery_dirs,
            vec![ro.clone()],
            "its queue and crashed sessions must still be drained"
        );

        // A missing directory has nothing to recover.
        let r = resolve_data_dir(Some(&blocked(&s, "f5")), "tok", &env_of(&[]), &|| {
            s.join("tmp")
        });
        assert!(r.recovery_dirs.is_empty());
        let _ = std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn the_legacy_location_is_adopted_even_when_no_new_default_is_usable() {
        let s = scratch();
        let tmp = s.join("tmp");
        let legacy = tmp.join("bugsee").join("tok");
        std::fs::create_dir_all(&legacy).unwrap();
        // The private temp name is occupied by a symlink, and there is no home.
        std::os::unix::fs::symlink(s.join("elsewhere"), tmp.join(private_temp_name())).unwrap();
        let r = resolve_data_dir(None, "tok", &env_of(&[]), &|| tmp.clone());
        assert!(r.dir.is_none(), "no new directory is usable");
        assert_eq!(r.legacy_dir, Some(legacy));
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(all(unix, not(target_vendor = "apple")))]
    #[test]
    fn a_full_default_that_loses_to_a_later_one_is_still_recovered_from() {
        use std::os::unix::fs::PermissionsExt;
        let s = scratch();
        let home = s.join("home");
        let default = home.join("bugsee").join("tok");
        std::fs::create_dir_all(&default).unwrap();
        std::fs::set_permissions(&default, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(default.join("p"), b"x").is_ok() {
            let _ = std::fs::remove_dir_all(&s);
            return; // permission bits not enforced (root)
        }
        // The platform default is full/read-only; the temp fallback is writable.
        let r = resolve_data_dir(None, "tok", &env_of(&home_env(&home)), &|| s.join("tmp"));
        assert_eq!(r.source, DataDirSource::TempFallback);
        assert_eq!(r.recovery_dirs, vec![default.clone()]);
        let _ = std::fs::set_permissions(&default, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&s);
    }

    #[cfg(unix)]
    #[test]
    fn a_full_private_temp_tree_is_recovered_from_when_nothing_is_writable() {
        use std::os::unix::fs::PermissionsExt;
        let s = scratch();
        let tmp = s.join("tmp");
        let tree = tmp.join(private_temp_name()).join("tok");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(tree.join("p"), b"x").is_ok() {
            let _ = std::fs::remove_dir_all(&s);
            return; // permission bits not enforced (root)
        }
        let r = resolve_data_dir(None, "tok", &env_of(&[]), &|| tmp.clone());
        assert!(r.dir.is_none());
        assert_eq!(r.recovery_dirs, vec![tree.clone()]);
        let _ = std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&s);
    }

    /// Platform-agnostic: wherever the temp fallback coincides with the legacy
    /// location (Windows), an unwritable existing tree there must be offered for
    /// recovery once, as a recovery dir or as the legacy dir, never both.
    #[test]
    fn an_unwritable_temp_tree_is_recovered_from_exactly_once() {
        let s = scratch();
        let tmp = s.join("tmp");
        // Make BOTH the private-named tree and the legacy tree exist; on unix
        // they differ, on Windows they are the same directory.
        for tree in [
            tmp.join(private_temp_name()).join("tok"),
            tmp.join("bugsee").join("tok"),
        ] {
            std::fs::create_dir_all(&tree).unwrap();
        }
        // Block writes everywhere: no home, and the writability probe cannot
        // create files because the trees are read-only (unix) -- elsewhere the
        // dirs simply win, which is fine: the invariant below still holds.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for tree in [
                tmp.join(private_temp_name()).join("tok"),
                tmp.join("bugsee").join("tok"),
            ] {
                std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o500)).unwrap();
            }
        }
        let r = resolve_data_dir(None, "tok", &env_of(&[]), &|| tmp.clone());
        let mut all: Vec<PathBuf> = r.recovery_dirs.clone();
        all.extend(r.legacy_dir.clone());
        all.extend(r.dir.clone());
        let canon: Vec<PathBuf> = all.iter().filter_map(|p| p.canonicalize().ok()).collect();
        let mut unique = canon.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(
            canon.len(),
            unique.len(),
            "one directory must not be in two roles: {all:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for tree in [
                tmp.join(private_temp_name()).join("tok"),
                tmp.join("bugsee").join("tok"),
            ] {
                let _ = std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o755));
            }
        }
        let _ = std::fs::remove_dir_all(&s);
    }

    #[test]
    fn an_explicit_directory_never_asks_for_the_temp_location() {
        let s = scratch();
        let r = resolve_data_dir(Some(&s.join("explicit")), "tok", &env_of(&[]), &|| {
            panic!("temp_dir must not be resolved eagerly")
        });
        assert_eq!(r.source, DataDirSource::Explicit);
        let _ = std::fs::remove_dir_all(&s);
    }
}
