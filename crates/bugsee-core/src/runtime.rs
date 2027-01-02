//
//  runtime.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The capture runtime: a capture worker that owns the part store and drains
//! entries, plus an uploader thread that delivers reports from the durable
//! on-disk queue with retry. Producers only enqueue; all disk and network work
//! happens off the caller's thread.
//!
//! Robustness invariants (post crash-review hardening):
//! - Locks use poison-recovery (`lock_recover`) so an internal panic never
//!   propagates a poisoned-mutex panic onto a host thread.
//! - The worker and uploader wrap each iteration in `catch_unwind`, so a panic
//!   in a host callback (`before_send`, `TelemetrySampler`, `Transport`) cannot
//!   silently kill capture/delivery for the process lifetime. NOTE: this
//!   containment relies on the unwinding panic runtime; under `panic = "abort"`
//!   `catch_unwind` is inert and a host-callback panic aborts the process. The
//!   crate is intended to be built `panic = "unwind"` (its own release profile
//!   sets this); native fatal-crash capture still works under `abort`, but
//!   per-callback containment does not (DESIGN.md §5/§9).
//! - The producer→worker channel is bounded by an in-flight counter (drop-newest
//!   under back-pressure) so a burst or a stalled worker cannot grow RSS without
//!   limit.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bugsee_evidence::layout::{self, GenerationId};
use serde_json::Value;

use crate::capture::{export, PartStore, WindowCaps};
use crate::crash_flush::CrashFlush;
use crate::fork::{ForkLock, ForkLockable};
use crate::model::entry::{Breadcrumb, CaptureEntry, TraceEntry};
use crate::model::enums::IssueType;
use crate::model::environment::Environment;
use crate::model::report::TimeWindow;
use crate::model::scope::{Scope, Staged};
use crate::record_queue::{RecordQueue, Taken};
use crate::reporting::{self, AssembledReport, ReportMeta};
use crate::session::Session;
use crate::transport::{self, Transport, TransportError};
use crate::util::epoch_ms;
use crate::{queue, recovery};

/// Maximum upload attempts before a queued report is abandoned.
const UPLOAD_RETRY_CAP: u32 = 60;
/// Maximum next-launch recovery attempts for one pending session before it is
/// abandoned (guards against a corrupt-parts poison pill re-running every launch).
const MAX_RECOVERY_ATTEMPTS: u32 = 3;
/// Default time `launch` may spend queueing the previous run's crashes.
pub const DEFAULT_LAUNCH_RECOVERY_BUDGET: Duration = Duration::from_millis(500);
/// Default cap on crashed sessions queued on the launch path.
pub const DEFAULT_LAUNCH_RECOVERY_SESSIONS: usize = 8;
/// Default in-flight capture-entry cap (drop-newest beyond this).
const DEFAULT_MAX_QUEUED: usize = 8192;
/// Default in-flight *report* cap. Reports are far heavier than capture entries
/// (each carries a `ReportMeta` + `crash_json`, and processing does snapshot +
/// ZIP + enqueue), so a report storm — e.g. `capture_error` on a hot path during
/// an outage — must not grow the channel without bound. Over this cap, new
/// NON-crash reports are dropped-newest; crash reports are never dropped.
const DEFAULT_MAX_REPORT_QUEUED: usize = 256;
/// How long a message that must see everything recorded before it (a report, a
/// flush, a stop) waits for a record that is claimed and not yet copied.
const RECORD_PATIENCE: Duration = Duration::from_millis(5);
/// The same for a stop, the last chance to take a record that was accepted: long
/// enough for a producer that was preempted in the middle of its copy.
const STOP_RECORD_PATIENCE: Duration = Duration::from_millis(250);

/// Where a recorder keeps its state.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageMode {
    /// The data directory is usable: capture parts, the liveness marker and the
    /// retry queue are on disk, so a crash can be recovered on the next launch.
    Disk,
    /// No usable data directory (read-only, missing, full, ...). Handled errors
    /// and manual reports are still delivered, from memory, but there is no
    /// capture window and nothing survives the process: fatal crashes cannot be
    /// recovered and an unsent report is lost on exit.
    Memory,
}

/// Most reports held in memory awaiting delivery. Reports are rare and a bundle
/// is small, so this only bounds a pathological storm while offline.
const MAX_MEMORY_REPORTS: usize = 16;

/// A report waiting in memory for delivery, because it could not be queued on disk.
struct MemReport {
    /// Identifies the entry across the unlocked delivery attempt.
    id: u64,
    report: AssembledReport,
    retry: u32,
    next_attempt_ms: i64,
    /// Presigned upload endpoint cached after a failed PUT, so a retry resumes at
    /// the PUT instead of minting a duplicate issue (mirrors the disk queue).
    endpoint: Option<String>,
}

/// A callback run on every report before delivery. Mutate the metadata in place;
/// return `false` to drop the report entirely.
pub type BeforeSend = Box<dyn Fn(&mut ReportMeta) -> bool + Send + Sync>;

/// Why a report was abandoned instead of delivered.
///
/// Every variant means the report is GONE — it has been removed from the
/// durable queue and will not be retried.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropReason {
    /// The server rejected it and retrying cannot help — a validation failure,
    /// an unknown app token, and so on. Carries the server's own message when
    /// it sent one, which is otherwise the only account of why.
    Rejected(String),
    /// The server reported an identical crash already recorded.
    Duplicate,
    /// Too many similar crashes; the signatures are now blacklisted locally so
    /// the same crash-on-launch loop stops re-uploading.
    TooManySimilar,
    /// Delivery kept failing transiently until the durable retry cap.
    RetriesExhausted,
    /// The report could not be stored on disk and the in-memory backlog was
    /// full, so it was dropped rather than queued. Only seen with an unusable
    /// data directory.
    StorageUnavailable,
    /// Suppressed by the [`RateLimiter`](crate::ratelimit::RateLimiter) before
    /// it was assembled (a noisy error loop). Fires once per suppressed report
    /// from the capture worker thread, so keep the hook cheap. The running
    /// count is attached to the next admitted non-crash report as the
    /// `bugsee.reports_suppressed` attribute.
    RateLimited,
}

/// Called when a report is abandoned. See [`DropReason`].
///
/// Exists because delivery is otherwise SILENT: the queue is drained on success
/// and on permanent failure alike, so [`Recorder::flush`] returning `true`
/// cannot distinguish "delivered" from "thrown away", and this crate does no
/// logging. Without a hook a host has no way to learn that its crash reports
/// are being rejected.
///
/// Runs on the uploader thread. A panic here is contained by the uploader's
/// `catch_unwind`, like any other host callback.
pub type OnReportDropped = Box<dyn Fn(DropReason) + Send + Sync>;

/// A callback run on every breadcrumb before it is captured. Return the
/// (possibly-mutated) breadcrumb to keep it, or `None` to drop it.
pub type BeforeBreadcrumb = Box<dyn Fn(Breadcrumb) -> Option<Breadcrumb> + Send + Sync>;

/// Produces system/process telemetry samples appended as `traces.system` on
/// each rotation tick. Implemented by the host layer (e.g. via `sysinfo`).
pub trait TelemetrySampler: Send {
    /// Return `(trace_name, value)` pairs for this tick (e.g. `cpu_usage`).
    fn sample(&mut self) -> Vec<(String, Value)>;
}

/// Configuration for a [`Recorder`].
pub struct RecorderConfig {
    pub data_dir: PathBuf,
    pub app_token: String,
    pub sdk_version: String,
    pub caps: WindowCaps,
    pub rotate_interval: Duration,
    /// Optional telemetry sampler run each rotation tick.
    pub sampler: Option<Box<dyn TelemetrySampler>>,
    /// Facts core cannot see from `std` alone (OS version, memory). Supplied by
    /// the host layer; absent fields are simply omitted from the environment.
    pub host_facts: crate::model::environment::HostFacts,
    /// Application identity (package id / version / build). Core cannot infer a
    /// host's version, so it must be supplied; unset fields are omitted.
    pub app_identity: crate::model::environment::AppIdentity,
    /// Re-samples the run-time environment facts (free memory, battery,
    /// locale, …) for each report, as the mobile SDKs do. `None` keeps the
    /// launch-time values of `host_facts.volatile` on every report.
    pub volatile_facts: Option<Arc<dyn crate::model::environment::VolatileFactsSource>>,
    /// `environment.sdk.options`: the host's effective configuration.
    pub sdk_options: serde_json::Map<String, Value>,
    /// Base delay for upload retry backoff (doubles per attempt, capped at 300 s).
    pub upload_backoff_base: Duration,
    /// Optional callback to mutate or drop reports before delivery.
    pub before_send: Option<BeforeSend>,
    /// Notified whenever a report is abandoned rather than delivered.
    pub on_report_dropped: Option<OnReportDropped>,
    /// Optional callback to mutate or drop breadcrumbs before capture.
    pub before_breadcrumb: Option<BeforeBreadcrumb>,
    /// Fraction of non-fatal (`error`) reports to keep, in `[0, 1]`. Crashes are
    /// never sampled out.
    pub sample_rate: f64,
    /// PII scrubber applied to every report at assembly. On by default.
    pub scrub: crate::scrub::ScrubConfig,
    /// Report-volume limits applied before the durable queue. On by default.
    pub rate_limit: crate::ratelimit::RateLimitConfig,
    /// Max in-flight capture entries before new ones are dropped (back-pressure).
    pub max_queued_entries: usize,
    /// A queue the recorder also takes entries from, for a host that records
    /// through a foreign interface (see [`crate::record_queue`]). The same queue may
    /// serve one recorder after another, never two at once. `None`, the
    /// default, costs nothing.
    pub record_queue: Option<Arc<RecordQueue>>,
    /// `Some(reason)` skips the disk entirely and runs in [`StorageMode::Memory`].
    /// For a host layer that already established no data directory is usable;
    /// the reason is logged and reported by [`Recorder::storage_reason`].
    pub memory_only: Option<String>,
    /// A previous default data directory to drain once at launch: recover its
    /// crashed sessions and deliver its queue. For a host layer that moved its
    /// default location and must not strand reports left at the old one.
    pub legacy_data_dir: Option<PathBuf>,
    /// Time [`Recorder::recover_on_launch_path`] waits for the launch-path pass
    /// (a hard bound; the pass then finishes in the background) and after which
    /// the pass starts no further session. Zero, the default here, disables the
    /// pass: all recovery happens on the worker thread. The facade sets
    /// [`DEFAULT_LAUNCH_RECOVERY_BUDGET`]. With a non-zero budget the worker holds
    /// its own recovery back until the pass has run, so the host layer must call
    /// [`Recorder::recover_on_launch_path`] (or the worker waits out a few seconds).
    pub launch_recovery_budget: Duration,
    /// Most crashed sessions the launch-path pass recovers.
    pub launch_recovery_max_sessions: usize,
    /// More existing directories to recover from and drain once, like
    /// `legacy_data_dir`: trusted trees that could not take new files (a full or
    /// read-only default) even though a later default was writable.
    pub extra_data_dirs: Vec<PathBuf>,
    /// Record how this session ends (issue #12, see [`crate::health`]). Off by
    /// default: nothing consumes it yet.
    pub release_health: bool,
    /// This process's dump level, as far as recovery is concerned: a dump an
    /// out-of-process writer left is bundled with a recovered crash only if the
    /// writer recorded [`recovery::DumpLevel::Stacks`] **and** this is still
    /// `Stacks`. The default, [`recovery::DumpLevel::Minimal`], bundles none.
    pub dump_level: recovery::DumpLevel,
    /// A session started before the launch (see [`crate::early`]): the recorder
    /// takes it over instead of starting its own, so the crash evidence an early
    /// handler may already be writing stays under the session that continues.
    /// Used only when it lives in [`RecorderConfig::data_dir`] and the run is not
    /// [`RecorderConfig::memory_only`]; otherwise it is ended cleanly and the
    /// recorder begins a session of its own.
    pub adopt_session: Option<Session>,
}

impl RecorderConfig {
    /// A config with default caps and a 1 s rotation interval.
    pub fn new(data_dir: impl Into<PathBuf>, app_token: impl Into<String>) -> Self {
        RecorderConfig {
            data_dir: data_dir.into(),
            app_token: app_token.into(),
            sdk_version: env!("CARGO_PKG_VERSION").to_string(),
            caps: WindowCaps::default(),
            rotate_interval: Duration::from_secs(1),
            sampler: None,
            host_facts: Default::default(),
            app_identity: Default::default(),
            volatile_facts: None,
            sdk_options: serde_json::Map::new(),
            upload_backoff_base: Duration::from_secs(30),
            before_send: None,
            on_report_dropped: None,
            before_breadcrumb: None,
            sample_rate: 1.0,
            scrub: Default::default(),
            rate_limit: Default::default(),
            max_queued_entries: DEFAULT_MAX_QUEUED,
            record_queue: None,
            memory_only: None,
            legacy_data_dir: None,
            launch_recovery_budget: Duration::ZERO,
            launch_recovery_max_sessions: DEFAULT_LAUNCH_RECOVERY_SESSIONS,
            extra_data_dirs: Vec::new(),
            release_health: false,
            dump_level: recovery::DumpLevel::default(),
            adopt_session: None,
        }
    }
}

/// A handle to a report snapshot taken at `create_report` time. The window is
/// hard-linked on disk immediately, so later eviction cannot erode it. Dropping
/// the handle without delivering it removes the on-disk links — so no path
/// (timeout, worker-gone, shutdown race) can leak the snapshot directory.
pub struct SnapshotHandle {
    dir: PathBuf,
    window: TimeWindow,
}

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        // Cleanup is unconditional: the assembler finishes reading the dir before
        // the handle drops, and every not-delivered path (timeout, worker-gone,
        // shutdown race) then reclaims the hard links here.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// State shared between the facade, the capture worker, and the uploader.
struct Shared {
    scope: ForkLock<Scope>,
    /// Where the scope is persisted for this session (`None` in memory mode).
    /// Locked only while holding `scope`.
    scope_file: ForkLock<Option<PathBuf>>,
    /// Version of the newest scope snapshot taken (assigned under `scope`).
    scope_version: AtomicU64,
    /// What the scope file holds, as far as this process knows; held across the
    /// commit so snapshots reach the file in order.
    scope_written: ForkLock<ScopeWritten>,
    /// The newest scope can never be persisted (too large), so a missing file is
    /// expected and must not be re-staged on every call. Cleared by the next
    /// scope that stages.
    scope_unpersistable: AtomicBool,
    /// A transient write failure kept an older file that now lags the in-memory
    /// scope: retry on the next scope call even if nothing changed.
    scope_lagging: AtomicBool,
    /// Earliest time (epoch ms) an unchanged scope is re-staged after a failed
    /// write, so a bad disk costs one attempt per [`SCOPE_RETRY_MS`], not one per
    /// call. A scope that changed is always written.
    scope_retry_at: AtomicI64,
    env: Environment,
    /// Refreshes `env`'s run-time facts for each report ([`report_env`]).
    volatile_facts: Option<Arc<dyn crate::model::environment::VolatileFactsSource>>,
    /// This launch's data directory (empty in memory mode), to tell its own
    /// recovered sessions from those of a previous location.
    data_dir: PathBuf,
    environment_json: Vec<u8>,
    app_token: String,
    session: ForkLock<Option<String>>,
    transport: Arc<dyn Transport>,
    before_send: Option<BeforeSend>,
    on_report_dropped: Option<OnReportDropped>,
    before_breadcrumb: Option<BeforeBreadcrumb>,
    sample_rate: f64,
    scrubber: Option<crate::scrub::Scrubber>,
    limiter: crate::ratelimit::RateLimiter,
    /// Capture entries handed to the worker but not yet written. They wait here,
    /// not in the channel, so a process that ends under the loader lock with the
    /// worker already terminated can still write them
    /// ([`Recorder::end_after_threads_terminated`]).
    tail: ForkLock<std::collections::VecDeque<CaptureEntry>>,
    /// In-flight capture entries queued to the worker (back-pressure counter).
    queued: AtomicUsize,
    max_queued: usize,
    /// The queue of raw records, when the host asked for one, and the number
    /// this recorder consumes it with.
    record_queue: Option<Arc<RecordQueue>>,
    record_owner: AtomicU64,
    /// The length of the capture window, which bounds the times a record may
    /// give.
    window_ms: i64,
    /// Odd while the capture worker is inside a host filter, and different for
    /// each call, so that a crash flush can tell one that does not return.
    in_filter: AtomicU64,
    /// In-flight report messages queued to the worker (heavier than captures, so
    /// bounded separately; drop-newest non-crash reports over the cap).
    report_queued: AtomicUsize,
    max_report_queued: usize,
    /// Reports (and deferred snapshots) handed to the worker and not yet fully
    /// handled, the one being built included. Unlike `report_queued` it drops
    /// only after the work is done, so a process that ends under the loader lock
    /// can tell whether a report was in flight.
    reports_in_flight: AtomicUsize,
    /// Whether telemetry sampling is paused (mirrors the facade's pause state).
    paused: AtomicBool,
    /// Set when the recorder is being stopped: a flush in progress gives up at
    /// once, so the stop is acknowledged inside its bound (and the session can
    /// end cleanly) instead of waiting out the flush's whole deadline.
    stopping: AtomicBool,
    /// Reports that could not be queued on disk, delivered from memory. An entry
    /// stays here until its delivery is settled, so the length is the real backlog.
    mem_queue: ForkLock<Vec<MemReport>>,
    next_mem_id: AtomicU64,
    /// Crash signatures the server refused as too similar, remembered in memory
    /// (the on-disk `.blacklist` is unavailable or unreadable with no usable disk).
    mem_blacklist: ForkLock<BTreeSet<String>>,
    /// Queued bundles that were delivered but could not be deleted (read-only or
    /// full directory). Skipped from then on, or every drain would send them again.
    delivered_stuck: ForkLock<BTreeSet<PathBuf>>,
    /// Set the first time a disk write fails while running in disk mode: the
    /// recorder is no longer fully durable (see [`Recorder::is_degraded`]).
    degraded: AtomicBool,
    /// The launch-path recovery pass to run, taken by
    /// [`Recorder::recover_on_launch_path`]; `None` when not armed.
    launch_plan: ForkLock<Option<LaunchPlan>>,
    /// Generations a pass claimed and took past the wait for writers (the launch
    /// pass from its claim on; the worker's passes once they are past the wait),
    /// which later passes skip: one that could only be held in memory still has its
    /// evidence on disk, and doing it again would report it twice.
    launch_attempted: ForkLock<BTreeSet<GenerationId>>,
    /// Whether the worker holds its own recovery until the launch-path pass is
    /// over (it is armed and the pass has not finished).
    launch_armed: AtomicBool,
    launch_done: AtomicBool,
    /// Set when the launch pass left a session for the worker (queue cap), so a
    /// worker that already did its one pass runs another.
    launch_deferred: AtomicBool,
    launch_wait_ms: AtomicU64,
    /// The generations a pass deferred because a writer other than the dead
    /// process was still at work in them (the worker looks at exactly these again,
    /// throttled, rather than waiting; looking at every session again would
    /// re-deliver one that could not be queued; one another pass already took past
    /// the wait is skipped through `launch_attempted`). Not `launch_deferred`,
    /// which has no throttle.
    writers_deferred: ForkLock<BTreeSet<GenerationId>>,
    /// How recovery builds reports: the dump level it bundles at.
    build_options: recovery::BuildOptions,
    /// This session's health record (issue #12); `None` unless release health is
    /// on and the session is on disk (memory mode has no recovery, so a crash
    /// would never be seen and every session would read as healthy).
    health: ForkLock<Option<crate::health::HealthTracker>>,
    /// Handled errors this session has seen. Counted with an atomic so the
    /// reporting path (a caller's thread, under the facade's lock) never does
    /// file I/O; the worker's tick persists it into `health`.
    health_errors: AtomicU64,
    /// Register the session at launch instead of with the first report
    /// (release health on): see [`register_eagerly`].
    eager_session: AtomicBool,
}

/// What the launch-path recovery pass needs, fixed at launch.
struct LaunchPlan {
    dir: PathBuf,
    /// This session's generation; `None` when it has none (memory mode).
    generation: Option<GenerationId>,
    budget: Duration,
    max_sessions: usize,
    /// This session's marker, whose heartbeat the pass keeps fresh.
    heartbeat_of: Option<PathBuf>,
}

/// Minimum gap between retries of a failed scope write that nothing changed.
const SCOPE_RETRY_MS: i64 = 1_000;

/// Whether a retry gated by `retry_at` is due at `now` (both epoch ms). The wall
/// clock is not monotonic: a retry time more than one back-off window ahead can
/// only mean the clock stepped backwards after the failure, so it is due rather
/// than suppressed for as long as the step.
fn scope_retry_due(retry_at: i64, now: i64) -> bool {
    now >= retry_at || retry_at - now > SCOPE_RETRY_MS
}

/// The scope file as this process last left it.
#[derive(Default)]
struct ScopeWritten {
    /// Version of the newest snapshot committed (or attempted).
    version: u64,
    /// The file the identity below was written to.
    path: Option<PathBuf>,
    /// The scope on disk at `path` (empty when there is no file).
    scope: Scope,
    /// A temp file a failed rename left behind, with its version and scope: the
    /// newest complete snapshot, which recovery prefers over `scope.bgsfile`.
    kept_tmp: Option<(u64, Scope)>,
}

impl Shared {
    /// Start taking records, now that a worker is there to take them.
    fn attach_record_queue(&self, worker: &WorkerTx) {
        if let Some(queue) = &self.record_queue {
            queue.set_window(self.window_ms);
            self.record_owner.store(queue.attach(), Ordering::SeqCst);
            // The worker may be waiting already, as one with nothing to take.
            let _ = worker.send(Msg::Wake);
        }
    }

    /// Accept no more records: everything accepted so far is still taken.
    fn close_record_queue(&self) {
        if let Some(queue) = &self.record_queue {
            queue.close(self.record_owner.load(Ordering::SeqCst));
        }
    }

    /// The entry of a record, filtered as it asks. With no host code allowed
    /// (`host_code` false), one that has a filter to pass is left out.
    fn entry_of_record(
        &self,
        queue: &RecordQueue,
        record: &Taken<'_>,
        host_code: bool,
    ) -> Option<CaptureEntry> {
        let (entry, filter) = queue.decode(record, self.window_ms)?;
        match (entry, &self.before_breadcrumb) {
            (CaptureEntry::Breadcrumb(crumb), Some(hook)) if filter => {
                if !host_code {
                    return None;
                }
                self.in_filter.fetch_add(1, Ordering::SeqCst);
                let kept = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook(crumb)));
                self.in_filter.fetch_add(1, Ordering::SeqCst);
                kept.unwrap_or(None).map(CaptureEntry::Breadcrumb)
            }
            (entry, _) => Some(entry),
        }
    }

    /// Give `f` the records still queued, one at a time, for a process whose
    /// capture worker can no longer run. Those reached after `until` are
    /// dropped. Runs no host code.
    fn records_left(&self, until: Option<Instant>, mut f: impl FnMut(CaptureEntry)) {
        let Some(queue) = &self.record_queue else {
            return;
        };
        let owner = self.record_owner.load(Ordering::SeqCst);
        let mut take = |record: Taken<'_>| {
            if until.is_some_and(|until| Instant::now() > until) {
                return;
            }
            let entry = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.entry_of_record(queue, &record, false)
            }));
            if let Some(entry) = entry.ok().flatten() {
                f(entry);
            }
        };
        // A worker that stopped in the middle of taking records still holds the
        // queue: read them where they are.
        if !queue.drain(owner, Some(Duration::ZERO), &mut take) {
            queue.peek(owner, &mut take);
        }
    }

    /// Mutate the scope and persist it into the session directory, so a crash of
    /// this session is recovered with the identity it had. Written on change (the
    /// crash path never touches it); best-effort, since scope is enrichment.
    ///
    /// The file I/O runs after the scope lock is released: a snapshot and a
    /// version are taken under it, and [`Shared::persist_scope`] keeps an older
    /// snapshot from overwriting a newer one.
    fn with_scope<R>(&self, f: impl FnOnce(&mut Scope) -> R) -> R {
        let (result, job) = {
            let mut guard = self.scope.lock();
            let before = guard.clone();
            let result = f(&mut guard);
            // Only a real change is written (hosts may set the same value per
            // request), or a missing file is restored (a failed write, or a data
            // directory that vanished and was healed, must not outlast the next call).
            let job = if *guard != before || self.scope_file_missing(&guard) {
                self.scope_job(&guard)
            } else {
                None
            };
            (result, job)
        };
        if let Some(job) = job {
            self.persist_scope(job);
        }
        result
    }

    /// The session file needs another attempt with nothing changed: it lags the
    /// in-memory scope after a failed write (including a failed removal, which
    /// matters for an empty scope: a logged-out identity must not linger), or a
    /// non-empty scope's file is gone. Scope lock held.
    fn scope_file_missing(&self, scope: &Scope) -> bool {
        scope_retry_due(self.scope_retry_at.load(Ordering::Relaxed), epoch_ms())
            && (self.scope_lagging.load(Ordering::Relaxed)
                || (!self.scope_unpersistable.load(Ordering::Relaxed)
                    && !scope.is_empty()
                    && self.scope_file.lock().as_ref().is_some_and(|p| !p.exists())))
    }

    /// A versioned snapshot to persist, or `None` without a session file.
    /// Call with the scope lock held (that is what orders the versions).
    fn scope_job(&self, scope: &Scope) -> Option<(u64, PathBuf, Scope)> {
        let path = self.scope_file.lock().clone()?;
        let version = self.scope_version.fetch_add(1, Ordering::SeqCst) + 1;
        Some((version, path, scope.clone()))
    }

    fn persist_scope(&self, (version, path, snapshot): (u64, PathBuf, Scope)) {
        // Serialise and write the temp file with no lock held; only the rename
        // (and the version check that keeps snapshots in order) is under one.
        let staged = snapshot.stage(&path, version);
        let mut written = self.scope_written.lock();
        if version <= written.version {
            staged.discard();
            return;
        }
        written.version = version;
        self.scope_unpersistable
            .store(matches!(staged, Staged::TooLarge), Ordering::Relaxed);
        // If this write fails, the old file is still right when the new scope
        // only adds to it (anything stale is merely missing), so keep it;
        // otherwise (an identity, label or attribute changed or went away) remove
        // it, so a crash reports less rather than something wrong.
        let same_file = written.path.as_ref() == Some(&path);
        if !same_file {
            written.kept_tmp = None;
        }
        let keep_stale = same_file && snapshot.extends(&written.scope);
        let transient = !matches!(staged, Staged::TooLarge);
        let was_ready = matches!(staged, Staged::Ready(_));
        let was_remove = matches!(staged, Staged::Remove);
        let result = staged.commit(&path, version, keep_stale);
        // Temp files below this version can no longer win. A write that stages
        // nothing (too large, or the disk refused) is no newer than a temp file a
        // failed rename left earlier, so that one stays while the new scope only
        // adds to it, and goes once the scope moves on (an identity change must
        // not leave the previous one to be recovered).
        let mut sweep_floor = version;
        match result {
            Ok(()) => {
                written.kept_tmp = None;
                self.scope_lagging.store(false, Ordering::Relaxed);
                self.scope_retry_at.store(0, Ordering::Relaxed);
                written.path = Some(path.clone());
                written.scope = snapshot;
            }
            Err(_) => {
                // After the attempt (which tried to unlink the old file unless
                // keeping it), is the old file still there?
                let dest_exists = path.exists();
                if was_ready {
                    written.kept_tmp = Some((version, snapshot.clone()));
                } else if was_remove {
                    written.kept_tmp = None;
                } else if let Some((kept_version, kept)) = written.kept_tmp.take() {
                    // Kept while the new scope only adds to it, or while the old
                    // file still lingers (recovery prefers the temp over it).
                    if snapshot.extends(&kept) || dest_exists {
                        sweep_floor = kept_version;
                        written.kept_tmp = Some((kept_version, kept));
                    }
                }
                // Not keeping the old file means removing it; if that unlink
                // failed too (read-only directory, a scanner holding it open) the
                // old scope is still on disk, so remember it as such.
                let survives = keep_stale || dest_exists;
                if !survives {
                    written.path = Some(path.clone());
                    written.scope = Scope::default(); // the file is gone
                }
                // A surviving file is behind the in-memory scope: retry next
                // call. A hopeless (too large) scope is retried only to get a
                // surviving old identity removed, not to be written.
                self.scope_lagging
                    .store(survives && (transient || !keep_stale), Ordering::Relaxed);
                self.scope_retry_at
                    .store(epoch_ms() + SCOPE_RETRY_MS, Ordering::Relaxed);
                self.degraded.store(true, Ordering::Relaxed);
                static WARNED: AtomicBool = AtomicBool::new(false);
                crate::util::warn_once(
                    &WARNED,
                    "could not persist the session scope (identity, labels, attributes); a \
                     crash before the next successful write is reported with the last \
                     persisted scope, or none if something in it changed",
                );
            }
        }
        // The scan runs outside the ordering lock (it also takes fork prepare).
        drop(written);
        Scope::sweep_older(&path, sweep_floor);
    }

    /// Point scope persistence at `path` and write the current scope there (a
    /// fork child's new session inherits the parent's scope in memory).
    fn bind_scope_file(&self, path: Option<PathBuf>) {
        let job = {
            let guard = self.scope.lock();
            *self.scope_file.lock() = path;
            self.scope_job(&guard)
        };
        if let Some(job) = job {
            self.persist_scope(job);
        }
    }
}

/// The recorder's own locks join the `fork()` lock protocol, so a forked child
/// never inherits the scope or the cached access token locked by a thread (the
/// capture worker merges the scope into every report) that did not survive.
impl ForkLockable for Shared {
    fn fork_lock(&self) {
        self.scope.fork_lock();
        self.scope_file.fork_lock();
        self.scope_written.fork_lock();
        self.session.fork_lock();
        self.mem_queue.fork_lock();
        self.mem_blacklist.fork_lock();
        self.delivered_stuck.fork_lock();
        self.launch_plan.fork_lock();
        self.launch_attempted.fork_lock();
        self.writers_deferred.fork_lock();
        self.health.fork_lock();
        self.tail.fork_lock();
        self.limiter.fork_lock();
    }
    fn fork_unlock(&self) {
        self.limiter.fork_unlock();
        self.tail.fork_unlock();
        self.health.fork_unlock();
        self.writers_deferred.fork_unlock();
        self.launch_attempted.fork_unlock();
        self.launch_plan.fork_unlock();
        self.delivered_stuck.fork_unlock();
        self.mem_blacklist.fork_unlock();
        self.mem_queue.fork_unlock();
        self.session.fork_unlock();
        self.scope_written.fork_unlock();
        self.scope_file.fork_unlock();
        self.scope.fork_unlock();
    }
}

enum Msg {
    /// Capture entries are waiting in `Shared::tail`.
    Wake,
    Report {
        meta: ReportMeta,
        window_end: i64,
        crash_json: Option<Vec<u8>>,
    },
    /// Snapshot the window now, returning a handle (deferred `create_report`).
    Snapshot {
        window_end: i64,
        ack: Sender<Option<SnapshotHandle>>,
    },
    /// Deliver a report from a pre-taken snapshot.
    UploadSnapshot {
        handle: SnapshotHandle,
        meta: ReportMeta,
    },
    Flush(Sender<()>),
    Stop(Sender<()>),
}

/// The sending end of the worker's channel. A worker that also has a record
/// queue parks instead of blocking in the channel, so a send unparks it.
#[derive(Clone)]
struct WorkerTx {
    tx: Sender<Msg>,
    queue: Option<Arc<RecordQueue>>,
}

impl WorkerTx {
    fn send(&self, msg: Msg) -> Result<(), ()> {
        self.tx.send(msg).map_err(|_| ())?;
        if let Some(queue) = &self.queue {
            queue.unpark();
        }
        Ok(())
    }
}

enum UploadMsg {
    Wake,
    /// Force-drain (up to `deadline`) and report whether the queue is empty.
    Drain {
        deadline: Duration,
        ack: Sender<bool>,
    },
    Stop(Sender<()>),
}

/// The fork epoch ([`crate::fork::fork_epoch`]) whose lock registry has been reset
/// (0: the original process, whose registry is its own).
static REGISTRY_RESET_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Reset the process-wide claim registry for fork epoch `epoch`, unless it was
/// already reset for it. Returns whether it reset. Epoch 0 is the original
/// process, whose registry is its own, so it never resets.
///
/// # Safety
///
/// As [`crate::claim::reset_after_fork`], for the first call with a new epoch.
#[doc(hidden)]
pub unsafe fn reset_claim_registry_once_per_epoch(epoch: u64) -> bool {
    if REGISTRY_RESET_EPOCH.swap(epoch, Ordering::SeqCst) == epoch {
        return false;
    }
    // SAFETY: forwarded to the caller.
    unsafe { crate::claim::reset_after_fork() };
    true
}

/// The running capture pipeline.
pub struct Recorder {
    tx: WorkerTx,
    upload_tx: Sender<UploadMsg>,
    shared: Arc<Shared>,
    caps: WindowCaps,
    data_dir: PathBuf,
    /// `None` in memory mode: there is no liveness marker to own.
    session: Option<Session>,
    storage: StorageMode,
    storage_reason: Option<String>,
    rotate_interval: Duration,
    backoff_base: Duration,
    worker: Option<JoinHandle<()>>,
    uploader: Option<JoinHandle<()>>,
    /// Lets a crash handler ask the worker to drain in-flight entries
    /// ([`crate::crash_flush`]). `None` in memory mode (nothing to flush to).
    crash_flush: Option<CrashFlush>,
}

/// The two pipeline threads and the channels that feed them.
struct Pipeline {
    tx: WorkerTx,
    upload_tx: Sender<UploadMsg>,
    worker: JoinHandle<()>,
    uploader: JoinHandle<()>,
    crash_flush: Option<CrashFlush>,
}

/// Why [`Recorder::launch_adopting`] failed, and what it can give back.
pub struct LaunchFailure {
    /// What went wrong.
    pub error: std::io::Error,
    /// The session the launch had open when it failed (the one it was asked to
    /// adopt, when that was usable), with its liveness marker still in place.
    /// `None` when there is no session to give back.
    pub session: Option<Session>,
}

thread_local! {
    static FAIL_NEXT_LAUNCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the next [`Recorder::launch`] on this thread fail at the point where its
/// threads would be started, as a thread that cannot be spawned does. For tests
/// of what a failed launch leaves behind; not part of the API.
#[doc(hidden)]
pub fn fail_next_launch_on_this_thread() {
    FAIL_NEXT_LAUNCH.with(|f| f.set(true));
}

impl Recorder {
    /// Start the workers and begin capturing. Recovers any prior session that
    /// ended abnormally, queueing it for delivery.
    ///
    /// Recovery of the newest crashed sessions can be made to finish on the
    /// launch path with [`Recorder::recover_on_launch_path`], which the host layer
    /// calls after installing its crash handlers (see there). Whatever it does not
    /// cover is recovered by the worker thread.
    pub fn launch(config: RecorderConfig, transport: Arc<dyn Transport>) -> std::io::Result<Self> {
        Self::launch_adopting(config, transport).map_err(|failure| {
            // The session handed in was dropped with the failed launch, which
            // leaves its liveness marker: end it, or the next launch would report
            // an abnormal exit that never happened.
            if let Some(session) = &failure.session {
                session.end();
            }
            failure.error
        })
    }

    /// [`Recorder::launch`] for a caller that wants to keep what it handed in: a
    /// launch that fails gives the session back (see [`LaunchFailure`]) instead
    /// of ending it, so the caller can leave an early start as it was.
    pub fn launch_adopting(
        config: RecorderConfig,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, Box<LaunchFailure>> {
        Self::launch_inner(config, transport)
    }

    fn launch_inner(
        mut config: RecorderConfig,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, Box<LaunchFailure>> {
        let adopt = config.adopt_session.take();
        let mut env = Environment::detect_with(
            &config.sdk_version,
            &config.host_facts,
            &config.app_identity,
        );
        env.sdk.options = config.sdk_options.clone();
        // An unusable data directory degrades to memory mode instead of failing
        // the launch: the host must not lose error reporting (or its startup)
        // because a volume is read-only or full. Decided before the environment
        // is serialized, so the options it carries say where reports live.
        let (disk, storage_reason) = if let Some(reason) = config.memory_only.clone() {
            if let Some(early) = &adopt {
                early.end();
            }
            (None, Some(reason))
        } else {
            match open_disk_adopting(&config.data_dir, config.caps, adopt) {
                Ok(disk) => (Some(disk), None),
                Err(e) => (None, Some(format!("{}: {e}", config.data_dir.display()))),
            }
        };
        let mode = if disk.is_some() { "Disk" } else { "Memory" };
        env.sdk.options.insert("storage_mode".into(), mode.into());
        // `data_dir_source` names the step that produced the directory IN USE,
        // as the facade's `StorageStatus::source` does: with no directory in
        // use there is none, whichever step picked the one that failed.
        if disk.is_none() {
            if let Some(source) = env.sdk.options.get_mut("data_dir_source") {
                *source = "None".into();
            }
        }
        let scrubber = config
            .scrub
            .enabled
            .then(|| crate::scrub::Scrubber::new(config.scrub.clone()));
        // The session-registration body carries the environment too (paths,
        // host facts), so it is scrubbed like every report's request.json.
        let mut environment_json = serde_json::to_vec(&env).unwrap_or_default();
        if let Some(clean) = scrubber
            .as_ref()
            .and_then(|s| s.scrub_json_bytes(&environment_json))
        {
            environment_json = clean;
        }
        let shared = Arc::new(Shared {
            scope: ForkLock::new(Scope::default()),
            scope_file: ForkLock::new(None),
            scope_version: AtomicU64::new(0),
            scope_written: ForkLock::new(ScopeWritten::default()),
            scope_unpersistable: AtomicBool::new(false),
            scope_lagging: AtomicBool::new(false),
            scope_retry_at: AtomicI64::new(0),
            env,
            volatile_facts: config.volatile_facts.clone(),
            data_dir: config.data_dir.clone(),
            environment_json,
            app_token: config.app_token.clone(),
            session: ForkLock::new(None),
            transport,
            before_send: config.before_send,
            on_report_dropped: config.on_report_dropped,
            before_breadcrumb: config.before_breadcrumb,
            sample_rate: config.sample_rate,
            scrubber,
            limiter: crate::ratelimit::RateLimiter::new(config.rate_limit),
            tail: ForkLock::new(std::collections::VecDeque::new()),
            queued: AtomicUsize::new(0),
            max_queued: config.max_queued_entries.max(1),
            record_queue: config.record_queue.clone(),
            record_owner: AtomicU64::new(0),
            window_ms: config.caps.max_window_ms,
            in_filter: AtomicU64::new(0),
            report_queued: AtomicUsize::new(0),
            max_report_queued: DEFAULT_MAX_REPORT_QUEUED,
            reports_in_flight: AtomicUsize::new(0),
            paused: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            mem_queue: ForkLock::new(Vec::new()),
            next_mem_id: AtomicU64::new(0),
            mem_blacklist: ForkLock::new(BTreeSet::new()),
            delivered_stuck: ForkLock::new(BTreeSet::new()),
            degraded: AtomicBool::new(false),
            launch_plan: ForkLock::new(None),
            launch_attempted: ForkLock::new(BTreeSet::new()),
            launch_armed: AtomicBool::new(false),
            launch_done: AtomicBool::new(false),
            launch_deferred: AtomicBool::new(false),
            launch_wait_ms: AtomicU64::new(0),
            writers_deferred: ForkLock::new(BTreeSet::new()),
            build_options: recovery::BuildOptions::default().with_dump_level(config.dump_level),
            health: ForkLock::new(None),
            health_errors: AtomicU64::new(0),
            eager_session: AtomicBool::new(false),
        });

        crate::fork::install_fork_hook();
        crate::fork::register_weak(&shared);

        let data_dir = config.data_dir.clone();
        if let Some(reason) = &storage_reason {
            static WARNED: AtomicBool = AtomicBool::new(false);
            crate::util::warn_once(
                &WARNED,
                &format!(
                    "data directory unusable ({reason}); running in memory only: handled \
                     errors and manual reports are still sent, but crashes cannot be \
                     recovered and nothing survives this process"
                ),
            );
        }
        let (session, store) = match disk {
            Some((session, store)) => (Some(session), Some(store)),
            None => (None, None),
        };
        shared.bind_scope_file(
            session
                .as_ref()
                .map(|s| scope_file_path(&data_dir, s.generation())),
        );
        // Only a session that can be recovered is registered eagerly: a memory-mode
        // run could never contribute its crash, so counting it would read healthy.
        shared
            .eager_session
            .store(config.release_health && session.is_some(), Ordering::SeqCst);
        if config.release_health {
            if let Some(session) = &session {
                *shared.health.lock() = crate::health::HealthTracker::start(
                    &data_dir,
                    session.generation(),
                    &shared.env,
                );
            }
        }
        // A directory that cannot take NEW files may still hold reports and crashes
        // a previous run persisted (that is what a full disk looks like), and
        // recovering them only reads and deletes. So an existing directory is
        // still drained and recovered from in memory mode.
        let drain_dir = (session.is_some() || data_dir.is_dir()).then_some(data_dir.as_path());
        // Arm the launch-path recovery pass (issue #10). It does not run here:
        // the host layer runs it with `recover_on_launch_path` once its crash
        // handlers are installed, so a fault inside the pass is captured with a
        // stack. Until then the worker holds its own recovery back.
        if let (Some(dir), false) = (drain_dir, config.launch_recovery_budget.is_zero()) {
            *shared.launch_plan.lock() = Some(LaunchPlan {
                dir: dir.to_path_buf(),
                generation: session.as_ref().map(Session::generation),
                budget: config.launch_recovery_budget,
                max_sessions: config.launch_recovery_max_sessions,
                heartbeat_of: session
                    .as_ref()
                    .map(|s| Session::marker_path(dir, s.generation())),
            });
            let wait_ms = config.launch_recovery_budget.as_millis() as u64;
            shared.launch_wait_ms.store(wait_ms, Ordering::SeqCst);
            shared.launch_armed.store(true, Ordering::SeqCst);
        }
        // A launch that fails leaves no live health record behind: its generation may
        // be one the adopted early session goes on with, and nothing ends the record.
        let discard_health = |shared: &Shared| {
            if let Some(tracker) = shared.health.lock().take() {
                tracker.discard();
            }
        };
        if FAIL_NEXT_LAUNCH.with(|f| f.replace(false)) {
            discard_health(&shared);
            return Err(Box::new(LaunchFailure {
                error: std::io::Error::other("injected launch failure"),
                session,
            }));
        }
        let pipeline = match spawn_pipeline(
            &shared,
            store.is_some().then_some(data_dir.as_path()),
            drain_dir,
            session.as_ref().map(Session::generation),
            store,
            config.caps,
            config.rotate_interval,
            config.upload_backoff_base,
            config.sampler,
            true,
            distinct_extra_dirs(
                &data_dir,
                config
                    .legacy_data_dir
                    .into_iter()
                    .chain(config.extra_data_dirs)
                    .collect(),
            ),
        ) {
            Ok(pipeline) => pipeline,
            Err(error) => {
                discard_health(&shared);
                return Err(Box::new(LaunchFailure { error, session }));
            }
        };

        shared.attach_record_queue(&pipeline.tx);
        Ok(Recorder {
            tx: pipeline.tx,
            upload_tx: pipeline.upload_tx,
            shared,
            caps: config.caps,
            data_dir,
            storage: if session.is_some() {
                StorageMode::Disk
            } else {
                StorageMode::Memory
            },
            storage_reason,
            session,
            rotate_interval: config.rotate_interval,
            backoff_base: config.upload_backoff_base,
            worker: Some(pipeline.worker),
            uploader: Some(pipeline.uploader),
            crash_flush: pipeline.crash_flush,
        })
    }

    /// Bring a recorder back to life in a **fork child**.
    ///
    /// `fork()` copies this struct but not its threads: the capture worker and
    /// the uploader do not exist in the child, so every channel send would
    /// succeed into a queue nobody reads and the child would silently stop
    /// reporting. This abandons the dead pipeline (never joined — there is
    /// nothing to join) and starts a fresh one, keeping everything that makes the
    /// recorder *this app's* recorder: hooks, scope, transport, environment.
    ///
    /// The child gets its **own session generation and liveness marker**, so a
    /// crash in the child is recovered as the child's, and it never touches the
    /// parent's capture parts. It does recover sessions that died after the parent
    /// launched (a sibling worker that crashed), guarded by claims so siblings do
    /// not both do it; it does not force-drain the shared queue (the parent's
    /// uploader is already on it) or reap queue sidecars (the parent may be
    /// mid-enqueue).
    ///
    /// `sampler` replaces the telemetry sampler, which died with the worker.
    ///
    /// **Contract** (not enforced by the type): call it only in a fork child, never
    /// concurrently with another revival, and before any thread of the child uses
    /// the claim registry. It resets that registry once per fork epoch.
    pub fn revive_after_fork(
        &mut self,
        sampler: Option<Box<dyn TelemetrySampler>>,
    ) -> std::io::Result<()> {
        // The registry of held claims is the parent's, and may be mid-update.
        // Once per fork epoch for the whole process (not per recorder): a retry
        // after a failed attempt, or a second recorder, may already have threads
        // taking claims. The original process is epoch 0 and never resets.
        //
        // SAFETY: the threads that use the registry (the worker, uploader and
        // crash-flush helper of every recorder, and the recovery pass) were the
        // parent's and do not exist in the child, and the first revival of an
        // epoch resets before it starts any thread of its own (every later one
        // skips). The caller (the `bugsee` facade) serialises revivals and starts
        // no claim on a host thread before the first one has finished; see the
        // contract on this method.
        unsafe { reset_claim_registry_once_per_epoch(crate::fork::fork_epoch()) };

        // The parent's threads are not ours to join; drop their handles without
        // running anything.
        std::mem::forget(self.worker.take());
        std::mem::forget(self.uploader.take());
        // Likewise the parent's crash-flush helper thread (and its wake handle,
        // which the parent still uses).
        std::mem::forget(self.crash_flush.take());

        // Entries queued to the dead worker will never be processed, so the
        // back-pressure counters they incremented would stay high forever and
        // eventually drop everything.
        // The parent's entries not yet written belong to the parent's session.
        self.shared.tail.lock().clear();
        if let Some(queue) = &self.shared.record_queue {
            // SAFETY: a fork child (this method's contract), whose host threads
            // wait for the revival before they record.
            unsafe { queue.reset_after_fork() };
        }
        self.shared.queued.store(0, Ordering::SeqCst);
        self.shared.report_queued.store(0, Ordering::SeqCst);
        self.shared.reports_in_flight.store(0, Ordering::SeqCst);

        // The parent's unsent in-memory reports are the PARENT's to send; the child
        // inheriting them would deliver every one a second time.
        self.shared.mem_queue.lock().clear();
        self.shared.mem_blacklist.lock().clear();
        self.shared.delivered_stuck.lock().clear();

        // A child that cannot open its own session degrades to memory rather than
        // failing: the parent's disk may be gone or read-only by now.
        let disk = match self.storage {
            StorageMode::Disk => match open_disk(&self.data_dir, self.caps) {
                Ok(disk) => Some(disk),
                Err(e) => {
                    self.storage = StorageMode::Memory;
                    self.storage_reason = Some(format!("{}: {e}", self.data_dir.display()));
                    None
                }
            },
            StorageMode::Memory => None,
        };
        let (session, store) = match disk {
            Some((session, store)) => (Some(session), Some(store)),
            None => (None, None),
        };
        // The child is a session of its own: the parent's record stays the
        // parent's (never finished or counted from here), and a child that fell
        // back to memory tracks nothing.
        {
            let mut health = self.shared.health.lock();
            self.shared.health_errors.store(0, Ordering::SeqCst);
            let enabled = health.is_some();
            *health = match (&session, enabled) {
                (Some(s), true) => crate::health::HealthTracker::start(
                    &self.data_dir,
                    s.generation(),
                    &self.shared.env,
                ),
                _ => None,
            };
        }
        // Until the child's own session file is bound below, scope changes must
        // not touch the parent's (a failed revive keeps running with this recorder).
        self.shared.bind_scope_file(None);
        let pipeline = spawn_pipeline(
            &self.shared,
            store.is_some().then_some(self.data_dir.as_path()),
            store.is_some().then_some(self.data_dir.as_path()),
            session.as_ref().map(Session::generation),
            store,
            self.caps,
            self.rotate_interval,
            self.backoff_base,
            sampler,
            false,
            Vec::new(),
        )?;

        self.shared.bind_scope_file(
            session
                .as_ref()
                .map(|s| scope_file_path(&self.data_dir, s.generation())),
        );
        // The parent's session is still the parent's: leave its marker alone.
        std::mem::forget(std::mem::replace(&mut self.session, session));
        // The old channel senders must be LEAKED, never dropped. Dropping the last
        // sender disconnects the channel, which wakes the (nonexistent) receiver
        // thread through its parker — on macOS a libdispatch semaphore inherited
        // from the parent, which libdispatch refuses to signal in a forked process
        // (it traps, killing the child). Nothing here will ever read them again.
        std::mem::forget(std::mem::replace(&mut self.tx, pipeline.tx));
        std::mem::forget(std::mem::replace(&mut self.upload_tx, pipeline.upload_tx));
        self.worker = Some(pipeline.worker);
        self.uploader = Some(pipeline.uploader);
        self.crash_flush = pipeline.crash_flush;
        self.shared.attach_record_queue(&self.tx);
        Ok(())
    }

    /// Run the launch-path recovery pass (issue #10): turn the newest crashed
    /// sessions of earlier runs into queued reports before returning.
    ///
    /// Call it once, after the crash handlers are installed (so a fault inside the
    /// pass is captured with a stack, attributed to this session) and without
    /// holding any lock a `before_send` hook might take. The pass runs on a helper
    /// thread and this waits at most [`RecorderConfig::launch_recovery_budget`]
    /// for it: on timeout it returns and the pass finishes in the background, so
    /// `launch` has a hard upper bound whatever the host's hook does. `before_send`
    /// can therefore run on an SDK thread before this returns.
    ///
    /// Does nothing when the budget is zero or it already ran. A recorder whose
    /// budget is non-zero holds its worker's own recovery back until this has
    /// finished, for at most the budget plus a few seconds.
    pub fn recover_on_launch_path(&self) {
        self.handle().recover_on_launch_path();
    }

    /// Enqueue an entry. Never waits on the worker (only a brief queue lock); drops (newest) under back-pressure or if
    /// the worker is gone.
    pub fn capture(&self, entry: CaptureEntry) {
        capture_into(&self.shared, &self.tx, entry);
    }

    /// A cheap, cloneable handle for the operations the facade must run WITHOUT
    /// holding its global lock — anything that blocks (`flush`, `create_snapshot`)
    /// or runs host callbacks (`before_breadcrumb`). Holding a mutex across those
    /// would stall all capture or (for a re-entrant callback) deadlock.
    pub fn handle(&self) -> RecorderHandle {
        RecorderHandle {
            tx: self.tx.clone(),
            upload_tx: self.upload_tx.clone(),
            shared: Arc::clone(&self.shared),
        }
    }

    /// Apply the configured `before_breadcrumb` hook to `crumb`. Returns the
    /// (possibly-mutated) breadcrumb to keep, or `None` to drop it. With no hook
    /// configured the breadcrumb passes through unchanged. A panicking hook is
    /// contained and drops just that breadcrumb (never crashes the caller).
    pub fn before_breadcrumb(&self, crumb: Breadcrumb) -> Option<Breadcrumb> {
        self.handle().before_breadcrumb(crumb)
    }

    /// Route the facade's pause state into the recorder so the worker skips
    /// telemetry sampling while paused (in addition to the facade gating
    /// producer entries).
    pub fn set_paused(&self, paused: bool) {
        self.shared.paused.store(paused, Ordering::Relaxed);
    }

    /// Mutate the ambient scope (email / labels / attributes).
    pub fn with_scope<R>(&self, f: impl FnOnce(&mut Scope) -> R) -> R {
        self.shared.with_scope(f)
    }

    /// Trigger a report with `meta`, snapshotting the window ending now.
    pub fn report(&self, meta: ReportMeta, crash_json: Option<Vec<u8>>) {
        self.report_at(meta, epoch_ms(), crash_json);
    }

    /// Like [`Recorder::report`] but with an explicit window-end timestamp.
    pub fn report_at(&self, meta: ReportMeta, window_end: i64, crash_json: Option<Vec<u8>>) {
        report_into(&self.shared, &self.tx, meta, window_end, crash_json);
    }

    /// Snapshot the window now (hard-links on disk), returning a handle to
    /// upload later. Blocks briefly on the worker; returns `None` on failure.
    pub fn create_snapshot(&self, window_end: i64) -> Option<SnapshotHandle> {
        self.handle().create_snapshot(window_end)
    }

    /// Deliver a report from a snapshot handle produced by [`create_snapshot`].
    pub fn upload_snapshot(&self, handle: SnapshotHandle, meta: ReportMeta) {
        self.handle().upload_snapshot(handle, meta)
    }

    /// Discard a snapshot handle without uploading. Dropping it reclaims the
    /// on-disk links via `SnapshotHandle::Drop`.
    pub fn discard_snapshot(handle: SnapshotHandle) {
        drop(handle);
    }

    /// Block until captured work is persisted and the queue is fully drained, or
    /// `timeout` elapses. Returns `true` only if the outbound queue is empty.
    pub fn flush(&self, timeout: Duration) -> bool {
        self.handle().flush(timeout)
    }

    /// The running session's health record, when release health is on.
    pub fn session_health(&self) -> Option<crate::health::SessionRecord> {
        self.handle().session_health()
    }

    /// Finished sessions recorded in this data directory (clean ends and
    /// recovered crashes), oldest first, until acknowledged. Empty unless the
    /// session is tracked on disk.
    pub fn finished_sessions(&self) -> Vec<crate::health::SessionRecord> {
        self.handle().finished_sessions()
    }

    /// Data directory root for this recorder.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Where this recorder keeps its state. In [`StorageMode::Memory`] crash
    /// capture is pointless (nothing could be recovered), so the host layer
    /// should not install the native handler.
    pub fn storage_mode(&self) -> StorageMode {
        self.storage
    }

    /// Reports suppressed by the rate limiter since launch.
    pub fn suppressed_reports(&self) -> u64 {
        self.shared.limiter.suppressed_total()
    }

    /// Whether a disk write has failed since launch (disk full, permission
    /// denied, directory removed). Reports still go out, rebuilt without capture
    /// context or held in memory, but crash recovery can no longer be relied on.
    pub fn is_degraded(&self) -> bool {
        self.shared.degraded.load(Ordering::Relaxed)
    }

    /// Why the recorder fell back to [`StorageMode::Memory`], if it did.
    pub fn storage_reason(&self) -> Option<&str> {
        self.storage_reason.as_deref()
    }

    /// Path where the native crash handler should write its crash-info marker.
    pub fn crash_info_path(&self) -> PathBuf {
        self.crash_dir().join(crate::recovery::CRASH_INFO_NAME)
    }

    /// Path where the panic observer should persist its snapshot.
    pub fn panic_info_path(&self) -> PathBuf {
        self.crash_dir().join(crate::panic_info::PANIC_INFO_NAME)
    }

    /// This session's `crash/` directory: where the crash evidence and the panic
    /// files go. A recorder with no session (memory mode) names a directory that
    /// never exists, so nothing written there survives.
    fn crash_dir(&self) -> PathBuf {
        let generation = self
            .session
            .as_ref()
            .map_or(GenerationId::new(0, 0), Session::generation);
        layout::crash_dir(&layout::generation_dir(&self.data_dir, generation))
    }

    /// Configured window caps.
    pub fn caps(&self) -> WindowCaps {
        self.caps
    }
}

impl Recorder {
    /// Whether a native crash handler has already left evidence of a fault for
    /// this session (a crash record or a minidump). A host's own handler may end
    /// the process after that with a plain exit, and a clean end then would
    /// remove the marker that makes recovery report it.
    #[doc(hidden)]
    pub fn has_crash_evidence(&self) -> bool {
        let dir = self.crash_dir();
        [recovery::CRASH_INFO_NAME, layout::MINIDUMP_NAME]
            .iter()
            .any(|name| dir.join(name).exists())
    }

    /// Write the capture entries still waiting for the worker straight into the
    /// session's newest part, for the next launch (a recovered session's report
    /// window, or a queued report's). Best effort and bounded: `try_lock`,
    /// one `write` per channel (never a partial record unless the process dies
    /// in it, which readers already tolerate), a time and size budget, and
    /// nothing at all if the part cannot be found. Returns `false` if the queue's
    /// lock was held (by a thread that died), so the caller keeps the session
    /// an abnormal exit.
    fn write_tail_after_threads_terminated(&self) -> bool {
        const BUDGET: Duration = Duration::from_millis(250);
        let start = Instant::now();
        let Some(session) = &self.session else {
            return true;
        };
        let (mut entries, tail_taken): (Vec<CaptureEntry>, bool) = match self.shared.tail.try_lock()
        {
            Some(mut tail) => (std::mem::take(&mut *tail).into(), true),
            // Held by a thread that died: those entries cannot be had. The
            // queued records need no lock.
            None => (Vec::new(), false),
        };
        self.shared.close_record_queue();
        // Reading stops half way through the budget, to leave time to write.
        self.shared
            .records_left(Some(start + BUDGET / 2), |entry| entries.push(entry));
        if entries.is_empty() {
            return tail_taken;
        }
        let parts = layout::parts_dir(&session.generation_dir());
        // The part the worker was appending to: the highest numbered.
        let Some(current) = std::fs::read_dir(&parts)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u64>().ok())
            .max()
        else {
            return tail_taken;
        };
        let dir = layout::part_dir(&session.generation_dir(), current);
        let mut by_channel: std::collections::BTreeMap<&'static str, Vec<u8>> = Default::default();
        for (n, entry) in entries.iter().enumerate() {
            if n % 64 == 0 && start.elapsed() > BUDGET {
                break;
            }
            if let Some((channel, ts, bytes)) = capture_record(entry) {
                crate::capture::record::frame(ts, &bytes, by_channel.entry(channel).or_default());
            }
        }
        for (channel, buf) in by_channel {
            let path = dir.join(format!("{channel}{}", layout::PART_SUFFIX));
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = std::io::Write::write_all(&mut file, &buf);
            }
        }
        tail_taken
    }

    /// End the session cleanly from a process that is already being torn down
    /// (Windows `DLL_PROCESS_DETACH` after `ExitProcess`): every other thread,
    /// the capture worker and uploader included, has been terminated, and the
    /// loader lock is held. Nothing may wait on a thread, join one or spawn one,
    /// so this does none of what `Drop` does; it only finishes the health record
    /// and removes the liveness marker, with `try_lock` on every lock a
    /// terminated thread could have died holding.
    ///
    /// Writes the capture entries still waiting for the worker (best effort, see
    /// `write_tail_after_threads_terminated`). Returns `false` and leaves the
    /// marker, so the session stays an abnormal exit that the next launch
    /// reports with that window, if a report was still in flight (it cannot be
    /// built from here: that runs host callbacks) or the health lock was
    /// unavailable. The caller must forget the recorder rather than drop it (its
    /// `Drop` waits for the dead worker), and must never call this on a live
    /// recorder.
    #[doc(hidden)]
    pub fn end_after_threads_terminated(&self) -> bool {
        self.shared.launch_done.store(true, Ordering::SeqCst);
        self.shared.stopping.store(true, Ordering::SeqCst);
        // The captured entries the worker had not written yet, written here.
        if !self.write_tail_after_threads_terminated() {
            return false;
        }
        // A report still queued for the worker cannot be built from here (that
        // runs host callbacks); the session stays an abnormal exit, whose
        // recovery report carries the window written above.
        if self.shared.reports_in_flight.load(Ordering::SeqCst) > 0 {
            return false;
        }
        match self.shared.health.try_lock() {
            Some(mut health) => {
                if let Some(health) = health.take() {
                    health.finish_clean(self.shared.health_errors.load(Ordering::SeqCst));
                }
            }
            None => return false,
        }
        if let Some(session) = &self.session {
            session.end();
        }
        true
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        // A worker still holding its recovery for the launch-path pass must not
        // make the stop below time out.
        self.shared.launch_done.store(true, Ordering::SeqCst);
        // Signal both threads; JOIN only if they acknowledge within the timeout.
        // A thread wedged in a host callback with no timeout is DETACHED (its
        // JoinHandle dropped un-joined) rather than hanging the stopping thread
        // forever. (Called only after the facade released its global lock.)
        self.shared.stopping.store(true, Ordering::SeqCst);
        // Before the stop is sent, so the worker's last pass takes every record
        // that was accepted.
        self.shared.close_record_queue();
        let (tx, rx) = channel();
        let worker_acked =
            self.tx.send(Msg::Stop(tx)).is_ok() && rx.recv_timeout(Duration::from_secs(2)).is_ok();
        if let Some(handle) = self.worker.take() {
            if worker_acked {
                let _ = handle.join();
            }
        }
        // Only now stop answering crash handlers: until the worker has acked
        // `Stop` it can still hold queued entries a crash flush must wait for.
        drop(self.crash_flush.take());
        let (utx, urx) = channel();
        let uploader_acked = self.upload_tx.send(UploadMsg::Stop(utx)).is_ok()
            && urx.recv_timeout(Duration::from_secs(2)).is_ok();
        if let Some(handle) = self.uploader.take() {
            if uploader_acked {
                let _ = handle.join();
            }
        }
        // Only mark a genuinely clean shutdown. If the capture worker merely DETACHED
        // (didn't ack in time — e.g. a slow flush), it may still be writing this
        // session's data, so removing the marker now would make next-launch
        // recovery miss the generation entirely if the process then dies mid-tail.
        // Leaving the marker costs at worst a false-positive abnormal-exit report
        // (or a clean re-skip by gc once the detached flush finishes) — far safer
        // than silently losing a crash.
        //
        // `thread::panicking()` is the precise "we are dying FROM a panic"
        // signal: an uncaught panic unwinds out of `main`, drops the launch
        // guard and lands here on the still-unwinding thread. Keeping the
        // liveness marker in that case is what lets next-launch recovery report
        // the fatal panic — without it we would shut down "cleanly", drop the
        // marker, and the panic that killed the process would go unreported
        // (the Rust default is `panic = "unwind"`, so this is the common case).
        // A panic that was merely *contained* never reaches here while
        // unwinding, and its snapshot is deleted by `report_caught`, so this
        // cannot turn a handled panic into a phantom crash.
        // The uploader is deliberately NOT part of this condition: it never
        // writes session parts, and it can be inside an HTTP call that no signal
        // can interrupt (connect/read timeouts are tens of seconds). Waiting on
        // it would turn every stop during a slow upload into a false
        // abnormal-exit report. The cost is at-least-once delivery: a report
        // whose upload was cut short is re-sent next launch.
        //
        // The health record is the exception: it is finished whenever the stop
        // is not a death by panic, whatever the threads acked. A detached
        // thread leaves the marker, so the next launch recovers the session
        // too, and finds this record already there (`finalize_dead` is
        // idempotent), so the clean end is counted once and as what it was.
        if std::thread::panicking() && self.session.is_some() {
            // Dying of a panic: say so beside the parts, so recovery does not
            // have to guess from the clock whether the panic snapshot is stale
            // (a slow unwind keeps the worker capturing for a while).
            let _ = std::fs::write(
                self.crash_dir()
                    .join(crate::panic_info::PANIC_UNWINDING_NAME),
                b"",
            );
        }
        if !std::thread::panicking() {
            if let Some(health) = self.shared.health.lock().take() {
                health.finish_clean(self.shared.health_errors.load(Ordering::SeqCst));
            }
        }
        if worker_acked && !std::thread::panicking() {
            if let Some(session) = &self.session {
                // The finished health record first, then the marker: a death in
                // between leaves a marker that recovery settles idempotently.
                session.end();
            }
        } else if !worker_acked {
            // A detached capture worker may still be writing this session's data
            // (the uploader writes none, so its detaching does not matter): keep
            // the liveness lock until the process exits so no peer recovers (and
            // deletes) the session underneath it.
            if let Some(session) = &mut self.session {
                session.keep_lock_until_exit();
            }
        }
    }
}

/// A cheap cloneable view of the recorder's channels + shared state. The facade
/// clones one out under a brief lock, releases the lock, and then does any
/// blocking / host-callback work through it — never holding the global mutex
/// across a blocking wait or user code.
#[derive(Clone)]
pub struct RecorderHandle {
    tx: WorkerTx,
    upload_tx: Sender<UploadMsg>,
    shared: Arc<Shared>,
}

impl RecorderHandle {
    /// See [`Recorder::session_health`]. The error count is read live.
    pub fn session_health(&self) -> Option<crate::health::SessionRecord> {
        let mut record = self.shared.health.lock().as_ref()?.record().clone();
        record.errors = self.shared.health_errors.load(Ordering::SeqCst);
        Some(record)
    }

    /// The data directory of the tracked session, cloned out so file I/O runs
    /// outside every lock. `None` when nothing is tracked (release health off,
    /// or memory mode, whose recovery-less sessions could never show a crash).
    fn health_dir(&self) -> Option<PathBuf> {
        self.shared
            .health
            .lock()
            .as_ref()
            .map(|h| h.data_dir().to_path_buf())
    }

    /// See [`Recorder::finished_sessions`].
    pub fn finished_sessions(&self) -> Vec<crate::health::SessionRecord> {
        self.health_dir()
            .map(|d| crate::health::finished(&d))
            .unwrap_or_default()
    }

    /// Forget a finished session (see [`crate::health::acknowledge`]).
    pub fn acknowledge_session(&self, generation: GenerationId) {
        if let Some(dir) = self.health_dir() {
            crate::health::acknowledge(&dir, generation);
        }
    }

    /// See [`Recorder::recover_on_launch_path`].
    pub fn recover_on_launch_path(&self) {
        let Some(plan) = self.shared.launch_plan.lock().take() else {
            return;
        };
        let budget = plan.budget;
        let shared = Arc::clone(&self.shared);
        let spawned = crate::thread::spawn_sdk_thread("bugsee-launch-recovery", move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_launch_recovery(&shared, &plan);
            }));
            shared.launch_done.store(true, Ordering::SeqCst);
        });
        match spawned {
            // Poll, never park: this thread's parker (a libdispatch semaphore on
            // macOS) would then be inherited in whatever state it was left by a
            // later `fork`, whose child traps in libdispatch when it parks.
            Ok(_) => {
                let deadline = Instant::now() + budget;
                while !self.shared.launch_done.load(Ordering::SeqCst) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            // No thread: the worker's own pass recovers everything.
            Err(_) => self.shared.launch_done.store(true, Ordering::SeqCst),
        }
    }

    /// Enqueue a capture entry (bounded, drop-newest under back-pressure).
    pub fn capture(&self, entry: CaptureEntry) {
        capture_into(&self.shared, &self.tx, entry);
    }

    /// Trigger a report with an explicit window-end timestamp.
    pub fn report_at(&self, meta: ReportMeta, window_end: i64, crash_json: Option<Vec<u8>>) {
        report_into(&self.shared, &self.tx, meta, window_end, crash_json);
    }

    /// Mutate the ambient scope.
    pub fn with_scope<R>(&self, f: impl FnOnce(&mut Scope) -> R) -> R {
        self.shared.with_scope(f)
    }

    /// Set the paused flag (gates telemetry sampling).
    pub fn set_paused(&self, paused: bool) {
        self.shared.paused.store(paused, Ordering::Relaxed);
    }

    /// Run the `before_breadcrumb` hook (panic-contained), off any caller lock.
    pub fn before_breadcrumb(&self, crumb: Breadcrumb) -> Option<Breadcrumb> {
        match &self.shared.before_breadcrumb {
            Some(hook) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook(crumb)))
                .unwrap_or(None),
            None => Some(crumb),
        }
    }

    /// Snapshot the window now (blocks briefly on the worker). Returns `None` on
    /// failure or timeout.
    pub fn create_snapshot(&self, window_end: i64) -> Option<SnapshotHandle> {
        let (ack, rx) = channel();
        if self.tx.send(Msg::Snapshot { window_end, ack }).is_err() {
            return None;
        }
        rx.recv_timeout(Duration::from_secs(5)).ok().flatten()
    }

    /// Deliver a report from a pre-taken snapshot.
    pub fn upload_snapshot(&self, handle: SnapshotHandle, meta: ReportMeta) {
        self.shared.reports_in_flight.fetch_add(1, Ordering::SeqCst);
        if self.tx.send(Msg::UploadSnapshot { handle, meta }).is_err() {
            self.shared.reports_in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Block until captured work is persisted and the queue drains, or `timeout`.
    /// Returns `true` only if the outbound queue is empty.
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (tx, rx) = channel();
        if self.tx.send(Msg::Flush(tx)).is_err() {
            return false;
        }
        if rx.recv_timeout(timeout).is_err() {
            return false;
        }
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        let (utx, urx) = channel();
        if self
            .upload_tx
            .send(UploadMsg::Drain {
                deadline: remaining,
                ack: utx,
            })
            .is_err()
        {
            return false;
        }
        urx.recv_timeout(remaining).unwrap_or(false)
    }
}

/// Bounded, drop-newest capture enqueue shared by `Recorder` and `RecorderHandle`.
fn capture_into(shared: &Arc<Shared>, tx: &WorkerTx, entry: CaptureEntry) {
    // Atomically reserve a slot; if that pushes us over the cap, release it and
    // drop (so the bound holds precisely even under concurrent producers).
    if shared.queued.fetch_add(1, Ordering::Relaxed) >= shared.max_queued {
        shared.queued.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    shared.tail.lock().push_back(entry);
    if tx.send(Msg::Wake).is_err() {
        // The worker is gone, so nothing will ever write the entry.
        shared.tail.lock().pop_back();
        shared.queued.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Bounded report enqueue shared by `Recorder` and `RecorderHandle`. Non-crash
/// reports are dropped-newest once the in-flight report backlog exceeds the cap,
/// so a report storm can't grow the channel (RSS) without bound (F18); crash
/// reports are never dropped. The worker decrements `report_queued` as it drains
/// each `Msg::Report`.
fn report_into(
    shared: &Arc<Shared>,
    tx: &WorkerTx,
    meta: ReportMeta,
    window_end: i64,
    crash_json: Option<Vec<u8>>,
) {
    // A handled error counts against the session's health whatever becomes of
    // the report (sampled out, dropped, rate limited): the session had an error.
    // A panic on a non-main thread arrives here as an `Error` too, never as a
    // crash: the process survives it.
    if meta.issue_type == IssueType::Error {
        shared.health_errors.fetch_add(1, Ordering::Relaxed);
    }
    // Every enqueued report increments the counter (the worker decrements on
    // drain), but only NON-crash reports are subject to the drop-newest cap.
    let prev = shared.report_queued.fetch_add(1, Ordering::Relaxed);
    if meta.issue_type != IssueType::Crash && prev >= shared.max_report_queued {
        shared.report_queued.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    shared.reports_in_flight.fetch_add(1, Ordering::SeqCst);
    if tx
        .send(Msg::Report {
            meta,
            window_end,
            crash_json,
        })
        .is_err()
    {
        shared.report_queued.fetch_sub(1, Ordering::Relaxed);
        shared.reports_in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `extra` without duplicates and without `data_dir` itself, compared by
/// canonical path. Recovering one directory twice in a launch would deliver its
/// sessions twice and burn their attempt cap.
fn distinct_extra_dirs(data_dir: &Path, extra: Vec<PathBuf>) -> Vec<PathBuf> {
    let key = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let mut seen = vec![key(data_dir)];
    let mut out = Vec::new();
    for dir in extra {
        let k = key(&dir);
        if !seen.contains(&k) {
            seen.push(k);
            out.push(dir);
        }
    }
    out
}

/// [`open_disk`], taking over `early` when it lives in `data_dir`; otherwise
/// `early` is ended cleanly and a session of its own begins.
fn open_disk_adopting(
    data_dir: &Path,
    caps: WindowCaps,
    early: Option<Session>,
) -> std::io::Result<(Session, PartStore)> {
    let Some(early) = early else {
        return open_disk(data_dir, caps);
    };
    let key = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    if key(early.data_dir()) != key(data_dir) {
        // Never had a recorder or parts: end it and remove it, or a host that
        // always starts early in one directory and launches in another would
        // leave one directory behind per run.
        let dir = early.generation_dir();
        early.end();
        // Drop it first: its lock handle must be closed before the directory goes
        // (Windows refuses to delete under an open lock file).
        drop(early);
        let _ = std::fs::remove_dir_all(dir);
        return open_disk(data_dir, caps);
    }
    match PartStore::new(&early.generation_dir(), caps) {
        Ok(store) => Ok((early, store)),
        Err(e) => {
            early.end();
            Err(e)
        }
    }
}

/// Claim a session and open its part store, or fail without leaving a liveness
/// marker behind (a marker with no store would be recovered as a phantom crash).
fn open_disk(data_dir: &Path, caps: WindowCaps) -> std::io::Result<(Session, PartStore)> {
    let session = Session::begin(data_dir)?;
    match PartStore::new(&session.generation_dir(), caps) {
        Ok(store) => Ok((session, store)),
        Err(e) => {
            session.end();
            Err(e)
        }
    }
}

/// Start the uploader and the capture worker for `generation`.
///
/// `fresh_launch` is true for a process's first pipeline and false for one
/// revived in a fork child: only a fresh launch recovers crashed prior sessions
/// and force-drains the durable queue.
#[allow(clippy::too_many_arguments)]
fn spawn_pipeline(
    shared: &Arc<Shared>,
    data_dir: Option<&Path>,
    drain_dir: Option<&Path>,
    generation: Option<GenerationId>,
    store: Option<PartStore>,
    caps: WindowCaps,
    rotate_interval: Duration,
    backoff_base: Duration,
    sampler: Option<Box<dyn TelemetrySampler>>,
    fresh_launch: bool,
    legacy_data_dirs: Vec<PathBuf>,
) -> std::io::Result<Pipeline> {
    // Uploader thread: drains the durable queue with retry.
    let (upload_tx, upload_rx) = channel();
    let uploader_shared = Arc::clone(shared);
    let uploader_data_dir = drain_dir.map(Path::to_path_buf);
    let uploader_legacy = legacy_data_dirs.clone();
    // Set once the worker has finished recovering the legacy directory, so the
    // uploader does not retire it while recovery is still about to fill its queue.
    let legacy_ready = Arc::new(AtomicBool::new(legacy_data_dirs.is_empty()));
    let uploader_ready = Arc::clone(&legacy_ready);
    let uploader = crate::thread::spawn_sdk_thread("bugsee-uploader", move || {
        uploader_loop(
            upload_rx,
            uploader_shared,
            uploader_data_dir,
            uploader_legacy,
            uploader_ready,
            backoff_base,
            fresh_launch,
        )
    })?;

    // Capture worker: owns the part store; enqueues reports.
    let (tx, rx) = channel();
    let tx = WorkerTx {
        tx,
        queue: shared.record_queue.clone(),
    };
    let worker_shared = Arc::clone(shared);
    let worker_data_dir = data_dir.map(Path::to_path_buf);
    let worker_drain_dir = drain_dir.map(Path::to_path_buf);
    let worker_recover_dir = worker_drain_dir.clone();
    let marker = data_dir
        .zip(generation)
        .map(|(d, g)| Session::marker_path(d, g));
    // Recovery can run long (a host `before_send`, many sessions); it keeps this
    // session's heartbeat going meanwhile, as the worker loop is not yet running.
    let beat_marker = marker.clone();
    let worker_upload_tx = upload_tx.clone();
    let crash_flush = store
        .as_ref()
        .and_then(|s| install_crash_flush(shared, &tx, s.parts_root().to_path_buf()));
    // What a recovered report of this session can say about it (see
    // `context`). Written here, before the worker starts (which may spend a long
    // time recovering earlier sessions first); the worker owns it from then on.
    // Only a session with a capture window has anywhere to keep it.
    let context = match (&store, data_dir, generation) {
        (Some(_), Some(dir), Some(generation)) => Some(SessionContextFile::start(
            layout::generation_dir(dir, generation),
            &shared.env,
        )),
        _ => None,
    };

    let flush_id = crash_flush.as_ref().map(CrashFlush::id);
    let worker = crate::thread::spawn_sdk_thread("bugsee-capture", move || {
        // A crash on this thread cannot wait for itself to flush.
        let _pipeline = crate::crash_flush::register_pipeline_thread();
        if let Some(id) = flush_id {
            CrashFlush::bind_worker_thread(id);
        }
        let _beat = bind_heartbeat(beat_marker.clone());
        if let (true, Some(dir)) = (fresh_launch, &worker_data_dir) {
            crate::claim::warn_if_locks_do_not_exclude(dir);
        }
        // Queue any crashed prior session before capturing this one.
        // Contained: a panic here (e.g. a host before_send on a recovered
        // crash) must not abort the thread before worker_loop starts.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // Reap orphaned queue sidecars from a prior killed enqueue/remove
            // first (runs before this session enqueues anything). Only a fresh
            // launch: a fork child's parent may be mid-enqueue right now, and
            // its in-flight sidecars would look orphaned.
            if let (true, Some(dir)) = (fresh_launch, &worker_drain_dir) {
                queue::gc_orphans(dir);
            }
            // With no writable disk the in-memory set is the only blacklist
            // `process_report` consults, so seed it from what is on disk.
            if let Some(dir) = &worker_drain_dir {
                let known = queue::blacklisted_signatures(dir);
                if !known.is_empty() {
                    worker_shared.mem_blacklist.lock().extend(known);
                }
            }
            // A fork child recovers too. A prefork master recovers only at ITS
            // launch, and its own generation is the lowest, so it can never
            // recover a worker that died later; the next worker started from
            // it must, or that crash waits for the master to restart. Claims
            // keep siblings from recovering the same session twice.
            if let Some(dir) = &worker_drain_dir {
                if fresh_launch {
                    wait_for_launch_pass(&worker_shared);
                }
                if fresh_launch && !crate::crash_flush::is_dying() {
                    // Earlier layouts are removed, not migrated (nothing
                    // shipped with them).
                    recovery::remove_legacy(dir);
                }
                run_recovery(
                    &worker_shared,
                    dir,
                    generation,
                    beat_marker.as_deref(),
                    fresh_launch,
                );
            }
            // Best effort, once: sessions a previous default location left
            // behind. No generation of ours lives there, so none is skipped.
            for dir in &legacy_data_dirs {
                if crate::crash_flush::is_dying() {
                    break;
                }
                let known = queue::blacklisted_signatures(dir);
                if !known.is_empty() {
                    worker_shared.mem_blacklist.lock().extend(known);
                }
                queue::gc_orphans(dir);
                // A directory of an earlier layout is cleared (not migrated) first.
                recovery::remove_legacy(dir);
                run_recovery(&worker_shared, dir, None, beat_marker.as_deref(), false);
            }
        }));
        legacy_ready.store(true, Ordering::SeqCst);
        let _ = worker_upload_tx.send(UploadMsg::Wake);
        worker_loop(
            rx,
            store,
            worker_shared,
            rotate_interval,
            worker_data_dir,
            marker,
            caps,
            sampler,
            worker_upload_tx,
            generation,
            worker_recover_dir,
            context,
        );
    })?;

    Ok(Pipeline {
        tx,
        upload_tx,
        worker,
        uploader,
        crash_flush,
    })
}

/// How long the helper waits for the worker to acknowledge a crash-time flush.
/// The crash handler gives up on its own, far sooner (its budget); this only
/// bounds how long a permanently wedged worker can occupy the helper. It must
/// outlast any legitimate drain (the queue is capped), or a slow-but-healthy
/// worker would make the helper report failure for a request whose budget was
/// longer than this.
const CRASH_FLUSH_ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Register this pipeline as the process's crash-time flush target. A failure
/// (no pipe/event available) just forgoes the best-effort flush.
///
/// The flush asks the worker. When the worker is the thread that faulted it cannot
/// answer, so the helper salvages instead: it takes the capture entries waiting in
/// `Shared::tail` and appends them to the newest part itself, in order. It never
/// waits on the worker: if the worker faulted holding the tail lock, nothing is
/// salvaged. Lost: the entries the worker had already taken from the tail when it
/// faulted, and queued messages that are not capture entries (the worker that
/// would have served them is gone).
fn install_crash_flush(
    shared: &Arc<Shared>,
    tx: &WorkerTx,
    parts_root: PathBuf,
) -> Option<CrashFlush> {
    let tx = tx.clone();
    // Weak: the registration is process-wide and must not keep a retired
    // recorder's state alive.
    let shared = Arc::downgrade(shared);
    let (flush_shared, flush_parts) = (shared.clone(), parts_root.clone());
    CrashFlush::install_with_salvage(
        move || {
            let (ack, done) = channel();
            if tx.send(Msg::Flush(ack)).is_err() {
                return false;
            }
            // Poll, so a worker that faults while this waits turns it into a
            // prompt failure and the helper moves on to the salvage request.
            // A host filter that does not return (it may need a lock the dying
            // thread holds) is not waited for either: salvage from here.
            let mut stuck: Option<(u64, Instant)> = None;
            let deadline = Instant::now() + CRASH_FLUSH_ACK_TIMEOUT;
            loop {
                match done.recv_timeout(Duration::from_millis(5)) {
                    Ok(()) => return true,
                    Err(RecvTimeoutError::Disconnected) => return false,
                    Err(RecvTimeoutError::Timeout) => {
                        if crate::crash_flush::worker_faulted() || Instant::now() >= deadline {
                            return false;
                        }
                        let Some(shared) = flush_shared.upgrade() else {
                            continue;
                        };
                        let call = shared.in_filter.load(Ordering::SeqCst);
                        if call % 2 == 0 || !crate::crash_flush::is_dying() {
                            continue;
                        }
                        match stuck {
                            Some((seen, since)) if seen == call => {
                                if since.elapsed() >= FILTER_PATIENCE {
                                    return salvage(&shared, &flush_parts);
                                }
                            }
                            _ => stuck = Some((call, Instant::now())),
                        }
                    }
                }
            }
        },
        move || {
            shared
                .upgrade()
                .is_some_and(|shared| salvage(&shared, &parts_root))
        },
    )
    .ok()
}

/// Write the entries the capture worker can no longer write, from another
/// thread. Runs no host code.
fn salvage(shared: &Shared, parts_root: &Path) -> bool {
    // Never wait on the worker: one that faulted inside the tail lock
    // leaves it held for good. Producers on other threads hold it for an
    // instant, so a short bounded retry tells the two apart.
    let deadline = Instant::now() + Duration::from_millis(5);
    let tail = loop {
        if let Some(mut tail) = shared.tail.try_lock() {
            break Some(std::mem::take(&mut *tail));
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::yield_now();
    };
    // A tail that cannot be had does not keep the queued records, which
    // need no lock, from being written.
    let tail_taken = tail.is_some();
    let tail = tail.unwrap_or_default();
    shared.queued.fetch_sub(tail.len(), Ordering::Relaxed);
    let mut out = None;
    let (mut wrote, mut failed) = (0usize, 0usize);
    let mut write = |entry: CaptureEntry| {
        // Per entry, like the worker: a panic on one must not abandon
        // the rest of the drain.
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if out.is_none() {
                out = crate::capture::store::Salvage::open(parts_root).ok();
            }
            out.as_mut().is_some_and(|out| {
                capture_record(&entry)
                    .is_some_and(|(channel, ts, bytes)| out.append(channel, ts, &bytes).is_ok())
            })
        }))
        .unwrap_or(false);
        if ok {
            wrote += 1;
        } else {
            failed += 1;
        }
    };
    // Each written as it is had: the handler's budget can run out while
    // a full queue is still being read.
    tail.into_iter().for_each(&mut write);
    shared.records_left(None, &mut write);
    // Best effort per entry: one that cannot be encoded or written must
    // not keep the handler waiting out its budget for the rest.
    tail_taken && (wrote > 0 || failed == 0)
}

/// Recover any prior generation that ended abnormally, queueing it for delivery.
/// The crashed session's state is discarded ONLY after the report is durably
/// enqueued — a failure leaves it on disk for a later attempt (no crash loss).
///
/// `heartbeat_of` is this session's marker, touched as the pass makes progress so a
/// peer does not take a long recovery for a dead session. With `skip_launch_pass`,
/// generations a pass already took past the wait are left alone.
fn run_recovery(
    shared: &Shared,
    data_dir: &Path,
    own: Option<GenerationId>,
    heartbeat_of: Option<&Path>,
    skip_launch_pass: bool,
) {
    // A dying process starts no scan or GC a kill cannot finish: the worker must
    // reach its loop to answer the crash handler's in-flight flush (crash_flush).
    if crate::crash_flush::is_dying() {
        return;
    }
    let beat = || {
        if let Some(marker) = heartbeat_of {
            touch_heartbeat(marker);
        }
    };
    beat();
    for pending in recovery::find_pending(data_dir, own) {
        if crate::crash_flush::is_dying() {
            return;
        }
        beat();
        if skip_launch_pass && shared.launch_attempted.lock().contains(&pending.generation) {
            continue;
        }
        // The worker never waits on a writer: it defers and is re-run.
        recover_claimed(shared, data_dir, &pending, false, None);
    }
    // Reap generations left by cleanly-exited or already-recovered sessions.
    if !crate::crash_flush::is_dying() {
        recovery::gc_orphans(data_dir, own);
    }
}

/// Look again at exactly the sessions a writer held up (the worker's throttled
/// re-scan): any other pending session was already handled by an earlier pass, and
/// one that could not be queued then must not be reported again.
///
/// A session this pass did not get to settle (a peer held its recovery claim, a
/// liveness probe skipped it for a moment, the pass was cut short) goes back into
/// the set as long as its marker is still there, so the next tick looks again.
fn rescan_deferred(
    shared: &Shared,
    data_dir: &Path,
    own: Option<GenerationId>,
    heartbeat_of: Option<&Path>,
    only: BTreeSet<GenerationId>,
) {
    /// Puts back, on any exit (a panic included), the sessions not settled.
    struct Unsettled<'a> {
        shared: &'a Shared,
        data_dir: &'a Path,
        left: BTreeSet<GenerationId>,
    }
    impl Drop for Unsettled<'_> {
        fn drop(&mut self) {
            // No two locks are held at once (the fork hook takes them in a fixed
            // order): decide first, with nothing held, then insert.
            let mut back = Vec::new();
            for id in &self.left {
                // Another pass that got past the wait owns it now.
                if self.shared.launch_attempted.lock().contains(id) {
                    continue;
                }
                let marker = layout::crash_dir(&layout::generation_dir(self.data_dir, *id))
                    .join(layout::ALIVE_NAME);
                // An unreadable answer is never "gone".
                if marker.try_exists().unwrap_or(true) {
                    back.push(*id);
                }
            }
            if !back.is_empty() {
                self.shared.writers_deferred.lock().extend(back);
            }
        }
    }
    let mut guard = Unsettled {
        shared,
        data_dir,
        left: only,
    };
    if crate::crash_flush::is_dying() {
        return;
    }
    if let Some(marker) = heartbeat_of {
        touch_heartbeat(marker);
    }
    for pending in recovery::find_pending(data_dir, own) {
        if crate::crash_flush::is_dying() {
            return;
        }
        if guard.left.contains(&pending.generation)
            && !shared.launch_attempted.lock().contains(&pending.generation)
            && recover_claimed(shared, data_dir, &pending, false, None)
        {
            // Settled here; a deferral again re-inserted it itself.
            guard.left.remove(&pending.generation);
        }
    }
}

/// Claim one pending session and recover it. Returns whether this process won the
/// claim: a session another process holds is skipped. `launch_pass` applies the
/// launch path's dedup and queue cap to the recovered report. `wait_until` is how
/// long the pass may wait for a writer other than the dead process (a monitor
/// still finishing its dump): the launch pass waits inside its remaining budget,
/// the worker's pass (`None`) never waits and defers instead.
fn recover_claimed(
    shared: &Shared,
    data_dir: &Path,
    pending: &recovery::PendingSession,
    launch_pass: bool,
    wait_until: Option<Instant>,
) -> bool {
    // Several processes share this directory (a prefork master and its
    // workers, above all): exactly one recovers a given session.
    let Some(claim) = recovery::claim_pending(data_dir, pending) else {
        return false;
    };
    if launch_pass {
        shared.launch_attempted.lock().insert(pending.generation);
    }
    // A writer other than the dead process may still be producing evidence: wait
    // for it inside the budget, or leave the session for a later pass. This comes
    // *before* the attempt is counted, so that a host that is killed while it
    // waits (a crash loop under a supervisor, with the launch budget as short as
    // it is) does not spend the session's attempts on a wait and abandon it.
    if wait_for_writers(pending, wait_until) == WriterWait::Deferred {
        // Only now is the claim let go, and only then does the worker look again:
        // a re-scan that began earlier would find the claim still held and skip.
        drop(claim);
        shared.launch_attempted.lock().remove(&pending.generation);
        shared.writers_deferred.lock().insert(pending.generation);
        return true;
    }
    // Past the wait, this pass owns the session's report: any later pass (the
    // worker's re-scan of deferred sessions, a re-run) leaves it alone, so a report
    // that could only be held in memory is not made a second time.
    shared.launch_attempted.lock().insert(pending.generation);
    // Count the attempt *before* processing: a corrupt session that panics or
    // faults in the build/assemble path is a poison pill that would otherwise
    // re-run on every launch. After the cap, abandon it.
    let attempts = recovery::bump_attempts(data_dir, pending);
    if attempts > MAX_RECOVERY_ATTEMPTS {
        // A live writer keeps its evidence: the session is released, not deleted.
        recovery::settle(data_dir, pending);
        // The claim's own file cannot be removed while it is held (Windows): the
        // caller lets go first, then takes what is left.
        drop(claim);
        recovery::collect_remainder(pending);
        return true;
    }
    // Isolate each pending so one corrupt session cannot block recovering the
    // rest (a panic here would otherwise unwind the entire loop).
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        recover_one(shared, data_dir, pending, launch_pass);
    }));
    drop(claim);
    recovery::collect_remainder(pending);
    true
}

/// How often a pass that is waiting on a writer looks again.
const WRITER_POLL: Duration = Duration::from_millis(25);
/// The least time between the worker's re-scans for sessions a writer held up.
const WRITER_RESCAN_EVERY: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
enum WriterWait {
    /// Nothing more to wait for: the evidence is as final as it will get (no
    /// writer, or one a stall cap has given up on).
    Proceed,
    /// A writer is still at work and the pass may not wait longer: the session was
    /// left for a later pass.
    Deferred,
}

/// The step between claiming a session and resolving its evidence: wait for any
/// writer still at work in its `crash/` directory.
///
/// The launch pass polls until `wait_until`; the worker's pass has none and
/// defers at once. A deferral writes nothing: the evidence, the marker and the
/// live health record stay as they are, and no attempt has been counted yet (the
/// caller counts one only after this returns, so the session's attempts are
/// not spent by waiting; `DiscardMode::Defer` is for a caller that already
/// counted). The caller then drops its claim and records the generation for the throttled re-scan.
/// The stall caps live on disk, so a wedged writer is given up on after at most
/// 30 s from the first sighting, in this process or another.
fn wait_for_writers(pending: &recovery::PendingSession, wait_until: Option<Instant>) -> WriterWait {
    // Started only if the pass actually waits.
    let mut keepalive = None;
    loop {
        if crate::crash_flush::is_dying() {
            break;
        }
        match recovery::writer_state(pending) {
            recovery::WriterState::Gone
            | recovery::WriterState::Stalled
            | recovery::WriterState::Unknown => return WriterWait::Proceed,
            recovery::WriterState::Active => {}
        }
        match wait_until {
            Some(until) if Instant::now() < until => {
                keepalive.get_or_insert_with(HeartbeatKeepalive::start);
                std::thread::sleep(
                    WRITER_POLL.min(until.saturating_duration_since(Instant::now())),
                );
            }
            _ => break,
        }
    }
    WriterWait::Deferred
}

/// How long the worker holds its recovery back for the launch-path pass beyond
/// the pass's own budget. The pass runs host code (`before_send`) that can block;
/// the worker must not stall capture behind it for good.
const LAUNCH_PASS_GRACE: Duration = Duration::from_secs(5);

/// Hold the worker's recovery until the launch-path pass has finished, so the two
/// do not interleave (claims would keep them exclusive, but the pass's contract is
/// that it handles the newest sessions first). A no-op when the pass is not armed.
/// Bounded: if the host layer never runs the pass, or the pass wedges, the worker
/// goes ahead.
fn wait_for_launch_pass(shared: &Shared) {
    if !shared.launch_armed.load(Ordering::SeqCst) {
        return;
    }
    let wait = Duration::from_millis(shared.launch_wait_ms.load(Ordering::SeqCst));
    let deadline = Instant::now() + wait + LAUNCH_PASS_GRACE;
    // A dying process stops waiting at once: the worker must be free to answer the
    // crash handler's in-flight flush (crash_flush), which a crash INSIDE the
    // launch pass would otherwise leave queued behind this wait.
    while !shared.launch_done.load(Ordering::SeqCst)
        && !crate::crash_flush::is_dying()
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The launch-path recovery pass (issue #10): turn the newest crashed sessions
/// into durable queue entries BEFORE `launch` returns, so a host that dies again
/// within milliseconds (a crash loop under a supervisor) cannot outrun the report
/// of the crash before it. Only the queueing is synchronous; upload stays on the
/// uploader thread.
///
/// Bounded: at most `max_sessions` (plus as many already-attempted ones, so a
/// session that faults in recovery still reaches `MAX_RECOVERY_ATTEMPTS`) are
/// recovered, and no new session is started once `budget` has elapsed. The budget is checked between sessions, so one session
/// can overrun it; the newest session is always attempted whatever the budget,
/// since it is the one a crash loop is about to make unreachable. Newest first:
/// the latest crash is the one most likely to be on the build now running, and
/// what is left is not lost, since the worker's unbounded pass recovers the rest.
///
/// Records the generations it claimed in `launch_attempted`, for the worker's pass
/// to skip.
fn run_launch_recovery(shared: &Shared, plan: &LaunchPlan) {
    let _beat = bind_heartbeat(plan.heartbeat_of.clone());
    let started = Instant::now();
    let mut claimed = 0;
    for pending in recovery::find_pending_bounded(&plan.dir, plan.generation, plan.max_sessions) {
        // A crash is in progress: start no more sessions (claims are refused too).
        if crate::crash_flush::is_dying() {
            break;
        }
        if let Some(marker) = &plan.heartbeat_of {
            touch_heartbeat(marker);
        }
        if claimed > 0 && started.elapsed() >= plan.budget {
            break;
        }
        if recover_claimed(
            shared,
            &plan.dir,
            &pending,
            true,
            Some(started + plan.budget),
        ) {
            claimed += 1;
        }
    }
}

/// Build, filter, assemble and enqueue one pending session's crash report,
/// discarding its on-disk evidence only once it is safely queued.
fn recover_one(
    shared: &Shared,
    data_dir: &Path,
    pending: &recovery::PendingSession,
    launch_pass: bool,
) {
    // Assembling a large crash can outlast the heartbeat window on its own.
    let _keepalive = HeartbeatKeepalive::start();
    let span = export::report_span(&pending.parts_dir()).ok().flatten();
    let now = epoch_ms();
    let (start, end) = span.unwrap_or((now, now));
    let mut built =
        recovery::build_report_with(&recovery::resolve(pending), end, &shared.build_options);
    // A crash can land between the scope temp-file write and its rename; take the
    // freshest complete scope (the generation directory is discarded once queued).
    if let Some(scope) =
        Scope::load_recovering(&pending.generation_dir.join(crate::model::scope::SCOPE_FILE))
    {
        apply_scope(&scope, &mut built.meta);
    }

    // Apply before_send to recovered crashes too (host redaction/drop).
    if !call_before_send(shared, &mut built.meta)
        || mem_blacklisted(shared, &built.meta.signatures)
        || queue::any_blacklisted(data_dir, &built.meta.signatures)
    {
        recovery::settle(data_dir, pending);
        return;
    }
    // A recovered crash carries the scope (email/labels/attributes) its OWN
    // session persisted, never this process's ambient scope: that describes the
    // new run. Both recovery passes go through here, so they agree.
    if launch_pass {
        match queue::admit_recovered(data_dir, &built.meta.signatures) {
            queue::Admission::Admit => {}
            // A crash loop reports the same crash on every start: the first one
            // is already queued, and another copy adds nothing.
            queue::Admission::Duplicate => {
                recovery::settle(data_dir, pending);
                return;
            }
            // A unique crash the queue has no room for on the launch path:
            // keep its evidence and leave it to the worker's pass, which does not
            // cap, rather than destroy it.
            queue::Admission::Full => {
                shared.launch_attempted.lock().remove(&pending.generation);
                // Not a failed attempt: a supervisor crash loop would otherwise
                // burn the session's attempts on queue refusals and abandon it.
                recovery::undo_attempt(data_dir, pending);
                shared.launch_deferred.store(true, Ordering::SeqCst);
                return;
            }
        }
    }

    let window = TimeWindow { start, end };
    // A recovered report names the release that died, which after an update is
    // not the one now running.
    // Not re-sampled: what this process reads now describes the new run, and
    // `for_recovered_session` clears the instantaneous facts anyway.
    let mut env = shared.env.clone();
    env.for_recovered_session(built.session_app.take(), data_dir == shared.data_dir, end);
    // Scrubbed here, once: the recovered crash's capture channels, crash.json and
    // metadata all pass through `assemble_docs`, whichever way it is delivered.
    let assembled = reporting::assemble_scrubbed(
        &pending.parts_dir(),
        window,
        &built.meta,
        &env,
        Some(built.crash_json),
        &built.extra_files,
        &shared.app_token,
        end,
        shared.scrubber.as_ref(),
    );
    // A full or read-only directory cannot take the queue entry; deliver from
    // memory instead of losing the crash for this launch. The evidence stays on
    // disk (nothing to discard it with), so a later launch with a healthy disk
    // reports it again and a duplicate may be sent.
    let delivered = match assembled {
        Ok(assembled) => {
            if queue::enqueue(data_dir, &assembled).is_ok() {
                true
            } else {
                hold_in_memory(shared, assembled);
                // A failed WRITE says nothing about the evidence (the volume is
                // full or read-only), unlike an assemble failure, so it must not
                // use up the session's attempts: a supervisor crash loop would
                // kill the process before the memory copy is sent, and three such
                // launches would discard a crash that was never delivered. The
                // launch pass keeps its claim so the worker does not hold it twice.
                recovery::undo_attempt(data_dir, pending);
                false
            }
        }
        Err(_) => false,
    };

    // Only destroy the crash evidence once it is safely queued.
    if delivered {
        recovery::settle(data_dir, pending);
    }
}

/// The persisted-scope path for `generation`.
fn scope_file_path(data_dir: &Path, generation: GenerationId) -> PathBuf {
    layout::generation_dir(data_dir, generation).join(crate::model::scope::SCOPE_FILE)
}

/// Merge ambient scope (email / labels / attributes) into a report's metadata.
fn merge_scope(shared: &Shared, meta: &mut ReportMeta) {
    apply_scope(&shared.scope.lock(), meta);
}

fn apply_scope(scope: &Scope, meta: &mut ReportMeta) {
    if meta.email.is_none() {
        meta.email = scope.email.clone();
    }
    for label in &scope.labels {
        if !meta.labels.contains(label) {
            meta.labels.push(label.clone());
        }
    }
    for (k, v) in &scope.attributes {
        meta.attrs.entry(k.clone()).or_insert_with(|| v.clone());
    }
}

/// The channel and the on-disk record of one capture entry: its channel name,
/// timestamp and JSON payload.
fn capture_record(entry: &CaptureEntry) -> Option<(&'static str, i64, Vec<u8>)> {
    let value = entry.to_json().ok()?;
    let bytes = serde_json::to_vec(&value).ok()?;
    Some((entry.wire_type(), entry.timestamp(), bytes))
}

/// Write the entries waiting in `Shared::tail` and in the record queue into the
/// part store. With `patience`, see [`RecordQueue::drain`]. `false` when the
/// record queue could not be consumed.
fn write_tail(
    mut store: Option<&mut PartStore>,
    shared: &Shared,
    patience: Option<Duration>,
    beat: &mut dyn FnMut(),
) -> bool {
    let entries = std::mem::take(&mut *shared.tail.lock());
    for entry in entries {
        shared.queued.fetch_sub(1, Ordering::Relaxed);
        write_entry(store.as_deref_mut(), shared, || Some(entry));
    }
    let Some(queue) = &shared.record_queue else {
        return true;
    };
    let owner = shared.record_owner.load(Ordering::SeqCst);
    queue.drain(owner, patience, |record| {
        write_entry(store.as_deref_mut(), shared, || {
            shared.entry_of_record(queue, &record, true)
        });
        beat();
    })
}

/// Append one entry. A panic while making, serializing or appending it must not
/// kill the worker.
fn write_entry(
    store: Option<&mut PartStore>,
    shared: &Shared,
    entry: impl FnOnce() -> Option<CaptureEntry>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Memory mode has no capture window: the entry is dropped.
        let Some(store) = store else {
            return;
        };
        if let Some((channel, ts, bytes)) = entry().as_ref().and_then(capture_record) {
            if store.append(channel, ts, &bytes).is_err() {
                shared.degraded.store(true, Ordering::Relaxed);
            }
        }
    }));
}

/// How long a crash flush gives one host filter call before it stops waiting
/// for the worker.
const FILTER_PATIENCE: Duration = Duration::from_millis(10);

/// How often the worker looks behind a record that is still being copied.
const RECORD_SWEEP_EVERY: Duration = Duration::from_secs(1);

/// The worker's wait for its next message, when it also has records to take: it
/// parks, and a send or a record unparks it. `take` is `false` while the queue
/// cannot be consumed, so that it is not waited on in a spin.
fn wait_with_queue(
    rx: &Receiver<Msg>,
    queue: &RecordQueue,
    owner: u64,
    take: bool,
    timeout: Duration,
) -> Result<Msg, RecvTimeoutError> {
    let next = || match rx.try_recv() {
        Ok(msg) => Some(Ok(msg)),
        Err(TryRecvError::Disconnected) => Some(Err(RecvTimeoutError::Disconnected)),
        Err(TryRecvError::Empty) => None,
    };
    let ready = || take && queue.ready(owner);
    if let Some(received) = next() {
        return received;
    }
    if ready() {
        return Err(RecvTimeoutError::Timeout);
    }
    queue.prepare_sleep();
    // Looked at again: what arrived before the announcement woke nobody.
    let mut received = next();
    if received.is_none() && !ready() {
        std::thread::park_timeout(timeout);
        received = next();
    }
    queue.awake();
    received.unwrap_or(Err(RecvTimeoutError::Timeout))
}

#[allow(clippy::too_many_arguments)]
fn worker_loop(
    rx: Receiver<Msg>,
    mut store: Option<PartStore>,
    shared: Arc<Shared>,
    rotate_interval: Duration,
    data_dir: Option<PathBuf>,
    marker: Option<PathBuf>,
    caps: WindowCaps,
    mut sampler: Option<Box<dyn TelemetrySampler>>,
    upload_tx: Sender<UploadMsg>,
    generation: Option<GenerationId>,
    recover_dir: Option<PathBuf>,
    mut context: Option<SessionContextFile>,
) {
    // Rotation/eviction/telemetry must run on a wall-clock cadence, NOT only when
    // `recv_timeout` times out. Under sustained capture traffic every `recv`
    // returns `Ok` before the interval elapses, resetting the timer forever, so
    // the old "only on Timeout" placement starved the sliding window: parts never
    // rotated/evicted (bypassing `max_bytes`/`max_window`) and telemetry never
    // sampled (F17). Instead we recv with a timeout bounded by the next rotation
    // deadline and run the tick whenever that deadline passes, message or not.
    let mut next_rotate = Instant::now() + rotate_interval;
    let mut next_heartbeat = Instant::now() + HEARTBEAT_EVERY;
    let mut next_writer_rescan = Instant::now();
    let mut waker_set = false;
    let mut next_sweep = Instant::now() + RECORD_SWEEP_EVERY;
    let mut take_records = true;
    loop {
        let mut timeout = next_rotate
            .saturating_duration_since(Instant::now())
            .min(HEARTBEAT_EVERY);
        let owner = shared.record_owner.load(Ordering::SeqCst);
        let received = match &shared.record_queue {
            // Only the queue's consumer parks on it: a worker that is not (yet,
            // or any longer) must leave the wake-ups to the one that is.
            Some(queue) if queue.consumes(owner) => {
                if !waker_set {
                    queue.set_waker();
                    waker_set = true;
                }
                if !take_records {
                    timeout = timeout.min(RECORD_PATIENCE);
                }
                wait_with_queue(&rx, queue, owner, take_records, timeout)
            }
            _ => rx.recv_timeout(timeout),
        };
        // Entries first, so everything handed over before this message (a
        // report, a flush, a stop) is written before it is handled.
        let patience = match &received {
            Ok(Msg::Stop(_)) => Some(STOP_RECORD_PATIENCE),
            // Now and then, what is queued behind a record that is not being
            // finished is taken too, so that it reaches the disk.
            Ok(Msg::Wake) | Err(_) if Instant::now() >= next_sweep => {
                next_sweep = Instant::now() + RECORD_SWEEP_EVERY;
                Some(Duration::ZERO)
            }
            Ok(Msg::Wake) | Err(_) => None,
            Ok(_) => Some(RECORD_PATIENCE),
        };
        // A drain can run many host filters: the heartbeat is kept between them.
        let mut beat = || {
            if Instant::now() >= next_heartbeat {
                if let Some(marker) = &marker {
                    touch_heartbeat(marker);
                }
                next_heartbeat = Instant::now() + HEARTBEAT_EVERY;
            }
        };
        take_records = write_tail(store.as_mut(), &shared, patience, &mut beat);
        match received {
            Ok(Msg::Wake) => {}
            Ok(Msg::Report {
                meta,
                window_end,
                crash_json,
            }) => {
                shared.report_queued.fetch_sub(1, Ordering::Relaxed);
                let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    process_report(
                        store.as_mut(),
                        &shared,
                        data_dir.as_deref(),
                        caps,
                        meta,
                        window_end,
                        crash_json,
                        context.as_mut(),
                    )
                    .is_ok()
                }))
                .unwrap_or(false);
                shared.reports_in_flight.fetch_sub(1, Ordering::SeqCst);
                if ok {
                    let _ = upload_tx.send(UploadMsg::Wake);
                }
            }
            Ok(Msg::Snapshot { window_end, ack }) => {
                let handle = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    take_snapshot(store.as_mut()?, data_dir.as_deref()?, caps, window_end)
                }))
                .ok()
                .flatten();
                let _ = ack.send(handle);
            }
            Ok(Msg::UploadSnapshot { handle, meta }) => {
                let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    deliver_snapshot(&shared, data_dir.as_deref(), handle, meta)
                }))
                .unwrap_or(false);
                shared.reports_in_flight.fetch_sub(1, Ordering::SeqCst);
                if ok {
                    let _ = upload_tx.send(UploadMsg::Wake);
                }
            }
            Ok(Msg::Flush(ack)) => {
                if let Some(store) = store.as_mut() {
                    let _ = store.flush();
                }
                let _ = ack.send(());
            }
            Ok(Msg::Stop(ack)) => {
                if let Some(store) = store.as_mut() {
                    let _ = store.flush();
                }
                let _ = ack.send(());
                break;
            }
            Err(RecvTimeoutError::Timeout) => { /* fall through to the rotation tick */ }
            Err(RecvTimeoutError::Disconnected) => break,
        }
        // Run the rotation/eviction/telemetry tick whenever the interval has
        // elapsed — via a message OR a timeout — so steady traffic can't starve it.
        if Instant::now() >= next_rotate {
            rotate_tick(store.as_mut(), &shared, &mut sampler);
            if let Some(health) = shared.health.lock().as_mut() {
                health.sync_errors(shared.health_errors.load(Ordering::SeqCst));
            }
            next_rotate = Instant::now() + rotate_interval;
        }
        // The launch-path pass left a session for us (queue cap) after our one
        // pass had already run, because it outlived the wait: take it now.
        // `recover_dir` is the tree startup recovery used: it exists in memory
        // mode too, where `data_dir` (the capture tree) does not.
        if let Some(dir) = &recover_dir {
            if shared.launch_done.load(Ordering::SeqCst)
                && shared.launch_deferred.swap(false, Ordering::SeqCst)
            {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_recovery(&shared, dir, generation, marker.as_deref(), true);
                }));
                let _ = upload_tx.send(UploadMsg::Wake);
            }
        }
        // Sessions a writer held up: look again, at most every couple of seconds.
        if let Some(dir) = &recover_dir {
            if Instant::now() >= next_writer_rescan && !shared.writers_deferred.lock().is_empty() {
                next_writer_rescan = Instant::now() + WRITER_RESCAN_EVERY;
                let only = std::mem::take(&mut *shared.writers_deferred.lock());
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    rescan_deferred(&shared, dir, generation, marker.as_deref(), only);
                }));
                let _ = upload_tx.send(UploadMsg::Wake);
            }
        }
        // Independent of the rotation interval (which a host may set large).
        if Instant::now() >= next_heartbeat {
            if let Some(marker) = &marker {
                ensure_marker(&shared, marker);
                touch_heartbeat(marker);
            }
            next_heartbeat = Instant::now() + HEARTBEAT_EVERY;
        }
    }
}

/// How often the worker checks the liveness marker and touches the heartbeat
/// file of a session that keeps one (no usable file lock, or a wiped tree).
const HEARTBEAT_EVERY: Duration = Duration::from_secs(2);

/// Touch this session's heartbeat file, if it keeps one (see
/// `recovery::heartbeat_path`). Never creates it: a session with a kernel lock
/// normally has none, and one that has ended must not leave one behind.
fn touch_heartbeat(marker: &Path) {
    let beat = recovery::heartbeat_path(marker);
    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&beat) {
        let _ = file.set_modified(std::time::SystemTime::now());
    }
}

/// Make sure this session's liveness marker still exists. If the data directory
/// was removed and recreated under us (`create_dir_all` heals the tree but not
/// the marker), the next launch would not see this session as live, and its
/// crash would be dropped as an orphan. Rewrite it and mark the recorder
/// degraded: the capture window it had is gone with the removed files.
///
/// The heartbeat file is recreated with it, for every session: the wipe took the
/// `alive.bgslock` file too (the lock now guards an unlinked inode, invisible to
/// peers), so the heartbeat is the only signal a peer in another pid namespace
/// can see.
fn ensure_marker(shared: &Shared, marker: &Path) {
    if marker.exists() {
        // A peer's orphan sweep can delete the heartbeat between the two writes
        // below. With no lock file visible either, the heartbeat is the only
        // liveness signal: put it back.
        let lock = marker.with_file_name(layout::ALIVE_LOCK_NAME);
        let beat = recovery::heartbeat_path(marker);
        if !lock.exists() && !beat.exists() {
            let _ = std::fs::write(beat, b"");
        }
        return;
    }
    shared.degraded.store(true, Ordering::Relaxed);
    // `crash/` and, with it, the generation directory; `parts/` is recreated by
    // the part writer.
    if let Some(parent) = marker.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(recovery::heartbeat_path(marker), b"");
    let _ = std::fs::write(marker, std::process::id().to_string());
}

thread_local! {
    /// The marker whose heartbeat the current thread is responsible for, set on
    /// the threads that run host callbacks and long recovery steps.
    static HEARTBEAT_OF: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

thread_local! {
    /// Whether a [`HeartbeatKeepalive`] is live on this thread.
    static BEATING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Clears this thread's heartbeat marker when dropped.
struct HeartbeatBinding;

impl Drop for HeartbeatBinding {
    fn drop(&mut self) {
        HEARTBEAT_OF.with(|h| *h.borrow_mut() = None);
    }
}

/// Make `marker` the heartbeat the current thread keeps alive across long steps
/// (see [`HeartbeatKeepalive`]).
fn bind_heartbeat(marker: Option<PathBuf>) -> HeartbeatBinding {
    HEARTBEAT_OF.with(|h| *h.borrow_mut() = marker);
    HeartbeatBinding
}

/// Keeps this session's heartbeat fresh while the thread is stuck in one long
/// step (a host `before_send`, assembling a huge crash): the worker loop and
/// recovery pass only beat between steps, and a step longer than the staleness
/// window would let a peer recover this live session as a crash. A helper thread
/// beats until the guard drops (the guard never joins it). It starts only for a
/// session whose heartbeat file exists and never nests. The helper only sleeps
/// and touches a file, so nothing of it is inherited usefully or harmfully by a
/// `fork` child. Used around host callbacks and recovery steps rare enough (a
/// report, a recovered crash) to spend a thread each, which includes every session
/// after a wiped tree; not around the per-tick telemetry sampler.
struct HeartbeatKeepalive {
    stop: Option<Arc<AtomicBool>>,
}

impl HeartbeatKeepalive {
    fn start() -> Self {
        let Some(marker) = HEARTBEAT_OF.with(|h| h.borrow().clone()) else {
            return Self { stop: None };
        };
        if !recovery::heartbeat_path(&marker).exists() {
            return Self { stop: None };
        }
        // Nested: the outer guard already beats.
        if BEATING.with(|b| b.replace(true)) {
            return Self { stop: None };
        }
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let spawned = crate::thread::spawn_sdk_thread("bugsee-heartbeat", move || {
            let mut next = Instant::now() + HEARTBEAT_EVERY;
            while !flag.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(50));
                if !flag.load(Ordering::Relaxed) && Instant::now() >= next {
                    touch_heartbeat(&marker);
                    next = Instant::now() + HEARTBEAT_EVERY;
                }
            }
        });
        if spawned.is_err() {
            BEATING.with(|b| b.set(false));
            return Self { stop: None };
        }
        Self { stop: Some(stop) }
    }
}

impl Drop for HeartbeatKeepalive {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop {
            stop.store(true, Ordering::Relaxed);
            BEATING.with(|b| b.set(false));
        }
    }
}

/// Run the host's `before_send` (if any) with the heartbeat kept alive: the
/// callback is host code of unbounded duration. `true` keeps the report.
fn call_before_send(shared: &Shared, meta: &mut ReportMeta) -> bool {
    match &shared.before_send {
        Some(hook) => {
            let _keepalive = HeartbeatKeepalive::start();
            hook(meta)
        }
        None => true,
    }
}

/// One rotation tick: sample telemetry (unless paused) then roll + evict the
/// window. Panic-contained so a host `TelemetrySampler` panic can't kill the
/// worker.
fn rotate_tick(
    mut store: Option<&mut PartStore>,
    shared: &Shared,
    sampler: &mut Option<Box<dyn TelemetrySampler>>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Skip telemetry sampling while paused; rotation/eviction still runs so
        // the window keeps sliding.
        if !shared.paused.load(Ordering::Relaxed) {
            if let Some(sampler) = sampler.as_mut() {
                let ts = epoch_ms();
                for (name, value) in sampler.sample() {
                    let entry = TraceEntry {
                        timestamp: ts,
                        display_id: None,
                        name: Some(name),
                        value,
                        custom: Default::default(),
                    };
                    if let (Some(store), Ok(bytes)) = (store.as_mut(), serde_json::to_vec(&entry)) {
                        let _ = store.append(crate::capture::store::SAMPLER_CHANNEL, ts, &bytes);
                    }
                }
            }
        }
        if let Some(store) = store.as_mut() {
            let _ = store.rotate();
        }
    }));
}

/// Snapshot the current window into a fresh report dir and return a handle.
fn take_snapshot(
    store: &mut PartStore,
    data_dir: &Path,
    caps: WindowCaps,
    window_end: i64,
) -> Option<SnapshotHandle> {
    let window_start = window_end.saturating_sub(caps.max_window_ms);
    let report_id = crate::util::random_hex(8);
    let dir = data_dir.join("reports").join(&report_id);
    std::fs::create_dir_all(&dir).ok()?;
    // Build the handle BEFORE snapshotting so a snapshot_into failure cleans up
    // the created dir via the handle's Drop (no orphan on the error path).
    let handle = SnapshotHandle {
        dir: dir.clone(),
        window: TimeWindow {
            start: window_start,
            end: window_end,
        },
    };
    store.snapshot_into(&dir, window_start, window_end).ok()?;
    Some(handle)
}

/// Assemble + enqueue a report from a pre-taken snapshot (deferred upload path).
fn deliver_snapshot(
    shared: &Shared,
    data_dir: Option<&Path>,
    handle: SnapshotHandle,
    mut meta: ReportMeta,
) -> bool {
    merge_scope(shared, &mut meta);
    if !call_before_send(shared, &mut meta) {
        return false; // handle's Drop reclaims the snapshot dir
    }
    let Some(carried) = admit(shared, &mut meta) else {
        return false;
    };
    // The snapshot dir is reclaimed by `handle`'s Drop on return (any path).
    let assembled = reporting::assemble_scrubbed(
        &handle.dir,
        handle.window,
        &meta,
        &report_env(shared),
        None,
        &[],
        &shared.app_token,
        handle.window.end,
        shared.scrubber.as_ref(),
    )
    // The snapshot became unreadable (disk gone): still send what we know.
    .or_else(|_| {
        shared.degraded.store(true, Ordering::Relaxed);
        assemble_in_memory(shared, &meta, handle.window, None)
    });
    match assembled {
        Ok(assembled) => persist_or_hold(shared, data_dir, assembled),
        Err(_) => {
            shared.limiter.restore_suppressed(carried);
            false
        }
    }
}

/// Queue `assembled` on disk, or hold it in memory if the disk refuses it
/// (read-only, full, directory removed) or there is no disk. Always `true`: the
/// report is held either way.
fn persist_or_hold(shared: &Shared, data_dir: Option<&Path>, assembled: AssembledReport) -> bool {
    if let Some(dir) = data_dir {
        if queue::enqueue(dir, &assembled).is_ok() {
            return true;
        }
        shared.degraded.store(true, Ordering::Relaxed);
        // A failed enqueue can leave a partial sidecar set; the next launch's
        // orphan sweep reaps it. Do not retry the disk for this report.
    }
    hold_in_memory(shared, assembled);
    true
}

/// The environment for a report assembled now: the launch-time one with its
/// run-time facts (free memory, battery, locale, …) re-sampled, as the mobile
/// SDKs build a fresh environment for every report.
fn report_env(shared: &Shared) -> Environment {
    let mut env = shared.env.clone();
    if let Some(source) = &shared.volatile_facts {
        env.apply_volatile(&source.sample());
    }
    env
}

/// Assemble a bundle with no capture context and no file system access.
fn assemble_in_memory(
    shared: &Shared,
    meta: &ReportMeta,
    window: TimeWindow,
    crash_json: Option<Vec<u8>>,
) -> std::io::Result<AssembledReport> {
    reporting::assemble_docs(
        Vec::new(),
        window,
        meta,
        &report_env(shared),
        crash_json,
        &[],
        &shared.app_token,
        window.end,
        shared.scrubber.as_ref(),
    )
}

fn mem_blacklisted(shared: &Shared, sigs: &[String]) -> bool {
    if sigs.is_empty() {
        return false;
    }
    let set = shared.mem_blacklist.lock();
    sigs.iter().any(|s| set.contains(s))
}

/// Park a report in the bounded in-memory queue for the uploader. Over the cap
/// the NEWEST report is dropped (and the host told), keeping the backlog bounded.
fn hold_in_memory(shared: &Shared, report: AssembledReport) {
    let full = {
        let mut queue = shared.mem_queue.lock();
        if queue.len() >= MAX_MEMORY_REPORTS {
            true
        } else {
            queue.push(MemReport {
                id: shared.next_mem_id.fetch_add(1, Ordering::Relaxed),
                report,
                retry: 0,
                next_attempt_ms: 0,
                endpoint: None,
            });
            false
        }
    };
    if full {
        notify_dropped(shared, DropReason::StorageUnavailable);
    }
}

/// Apply the rate limiter. On admission, folds the count of reports suppressed
/// since the last admitted non-crash one into `meta` (so the backend can see
/// volume was cut) and returns that count, which the caller must hand back via
/// `limiter.restore_suppressed` if the report then fails to assemble. `None`
/// means the report was suppressed.
fn admit(shared: &Shared, meta: &mut ReportMeta) -> Option<u64> {
    use crate::ratelimit::Decision;
    let sig = meta.signatures.first().map_or("", String::as_str);
    match shared.limiter.check(meta.issue_type, sig) {
        Decision::Allow { suppressed_before } => {
            if suppressed_before > 0 {
                meta.attrs.insert(
                    "bugsee.reports_suppressed".into(),
                    Value::from(suppressed_before),
                );
            }
            Some(suppressed_before)
        }
        Decision::Deny => {
            notify_dropped(shared, DropReason::RateLimited);
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_report(
    store: Option<&mut PartStore>,
    shared: &Shared,
    data_dir: Option<&Path>,
    caps: WindowCaps,
    mut meta: ReportMeta,
    window_end: i64,
    crash_json: Option<Vec<u8>>,
    context: Option<&mut SessionContextFile>,
) -> std::io::Result<()> {
    merge_scope(shared, &mut meta);

    // before_send: let the host mutate or drop the report before any disk work.
    if !call_before_send(shared, &mut meta) {
        return Ok(());
    }

    // Sampling: drop a fraction of non-fatal reports (never crashes).
    if meta.issue_type == IssueType::Error
        && shared.sample_rate < 1.0
        && crate::util::random_unit_f64() >= shared.sample_rate
    {
        return Ok(());
    }

    // Suppress reports the server blacklisted (the too-many-similar verdict). Order
    // matters for a storm: the in-memory set is a lock + hash, so it goes first;
    // the rate limiter comes next (also lock + hash), so a flood of denied
    // reports never touches the disk; only the reports the limiter ADMITS pay
    // for the on-disk `.blacklist` read (which, unlike the in-memory set, also
    // sees blacklistings written by sibling processes sharing the directory).
    if mem_blacklisted(shared, &meta.signatures) {
        return Ok(());
    }
    let Some(carried) = admit(shared, &mut meta) else {
        return Ok(());
    };
    if data_dir.is_some_and(|dir| queue::any_blacklisted(dir, &meta.signatures)) {
        // Dropped after all: hand the suppressed-count summary back.
        shared.limiter.restore_suppressed(carried);
        return Ok(());
    }

    // A handled error that is going out is the session's last known trouble, in
    // case the session then dies without a trace. After the limiter, so a storm
    // costs no more file writes than it does reports.
    if let (Some(context), IssueType::Error) = (context, meta.issue_type) {
        context.note_error(&meta, crash_json.as_deref(), shared.scrubber.as_ref());
    }

    let window_start = window_end.saturating_sub(caps.max_window_ms);
    let window = TimeWindow {
        start: window_start,
        end: window_end,
    };

    // With a usable disk, snapshot + assemble from it. Any failure along the way
    // (most plausibly disk-full or a vanished directory) falls back to a bundle
    // without capture context, so the report still goes out.
    let has_disk = store.is_some() && data_dir.is_some();
    let from_disk = match (store, data_dir) {
        (Some(store), Some(data_dir)) => {
            assemble_from_disk(store, shared, data_dir, &meta, window, crash_json.clone())
        }
        _ => None,
    };
    let assembled = match from_disk {
        Some(assembled) => assembled,
        None => {
            if has_disk {
                shared.degraded.store(true, Ordering::Relaxed);
            }
            match assemble_in_memory(shared, &meta, window, crash_json) {
                Ok(assembled) => assembled,
                Err(e) => {
                    shared.limiter.restore_suppressed(carried);
                    return Err(e);
                }
            }
        }
    };

    // Persist to the durable queue; the uploader delivers it. Failing that, hold
    // it in memory.
    persist_or_hold(shared, data_dir, assembled);
    Ok(())
}

/// The worker's handle on its session's [`crate::context::SessionContext`] file.
struct SessionContextFile {
    generation_dir: PathBuf,
    context: crate::context::SessionContext,
}

impl SessionContextFile {
    /// Record the session's identity now. Best-effort.
    fn start(generation_dir: PathBuf, env: &Environment) -> Self {
        let file = SessionContextFile {
            generation_dir,
            context: crate::context::SessionContext::new(env, epoch_ms()),
        };
        file.write();
        file
    }

    fn write(&self) {
        let _ = self.context.write(&self.generation_dir);
    }

    /// Remember a handled error: its type and message from the report's crash
    /// document, else the report's own summary.
    fn note_error(
        &mut self,
        meta: &ReportMeta,
        crash_json: Option<&[u8]>,
        scrubber: Option<&crate::scrub::Scrubber>,
    ) {
        let from_doc = crash_json
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            .and_then(|v| {
                let e = v.get("exception")?;
                let name = e.get("name")?.as_str()?;
                Some(match e.get("reason").and_then(|r| r.as_str()) {
                    Some(reason) if !reason.is_empty() => format!("{name}: {reason}"),
                    _ => name.to_string(),
                })
            });
        let Some(text) = from_doc.or_else(|| meta.summary.clone()) else {
            return;
        };
        // Scrubbed whole, then cut: a secret split by the cut would slip past.
        let text = match scrubber {
            Some(s) => s.scrub_str(&text).into_owned(),
            None => text,
        };
        self.context.note_error(epoch_ms(), &text);
        self.write();
    }
}

/// Snapshot the window into a fresh report dir and assemble it, or `None` if the
/// disk refuses any step.
fn assemble_from_disk(
    store: &mut PartStore,
    shared: &Shared,
    data_dir: &Path,
    meta: &ReportMeta,
    window: TimeWindow,
    crash_json: Option<Vec<u8>>,
) -> Option<AssembledReport> {
    let report_id = crate::util::random_hex(8);
    let report_dir = data_dir.join("reports").join(&report_id);
    // Own the report dir with a `SnapshotHandle` BEFORE creating it so EVERY exit
    // path reclaims its hard links via Drop. The earlier manual `remove_dir_all`
    // ran only after a successful assemble, so a `snapshot_into`/`assemble`
    // failure (most plausibly disk-full) permanently orphaned a `reports/<id>` dir
    // full of hard-linked parts, and `reports/` was never GC'd (F7).
    let handle = SnapshotHandle {
        dir: report_dir,
        window,
    };
    std::fs::create_dir_all(&handle.dir).ok()?;

    store
        .snapshot_into(&handle.dir, window.start, window.end)
        .ok()?;
    reporting::assemble_scrubbed(
        &handle.dir,
        window,
        meta,
        &report_env(shared),
        crash_json,
        &[],
        &shared.app_token,
        window.end,
        shared.scrubber.as_ref(),
    )
    .ok()
}

/// Minimum spacing between eager session-registration attempts while offline.
const EAGER_RETRY: Duration = Duration::from_secs(30);

/// Register the session now, once: a no-op when a token is already held
/// (an earlier attempt, or a delivery, got one), so there is exactly one
/// session registration per launch that is online. Never fails the caller: errors
/// are dropped and the lazy path in [`transport::deliver`] registers later. The
/// lock is not held across the network call.
fn register_eagerly(shared: &Shared) {
    if shared.session.lock().is_some() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(token) = shared
            .transport
            .register_session(&shared.app_token, &shared.environment_json)
        {
            shared.session.lock().get_or_insert(token);
        }
    }));
}

fn uploader_loop(
    rx: Receiver<UploadMsg>,
    shared: Arc<Shared>,
    data_dir: Option<PathBuf>,
    legacy_data_dirs: Vec<PathBuf>,
    legacy_ready: Arc<AtomicBool>,
    backoff_base: Duration,
    fresh_launch: bool,
) {
    let poll = Duration::from_secs(5);
    let mut legacy = legacy_data_dirs;
    // Release health: registration is otherwise lazy (only a delivery
    // registers), so a run that never uploads would never register its session. Best effort, on this thread, before
    // anything else; failure (offline) is silent and retried at most every
    // `EAGER_RETRY` from the poll below, falling back to the lazy path.
    let eager = fresh_launch && shared.eager_session.load(Ordering::SeqCst);
    let mut last_eager = Instant::now();
    if eager {
        register_eagerly(&shared);
    }
    // A fresh launch retries any queued report immediately (force), ignoring
    // backoff scheduled by the prior session. A fork child skips this: the
    // parent's uploader is already working the shared queue. Guarded so a
    // panicking Transport impl can't kill the uploader.
    if fresh_launch {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drain_all(&shared, data_dir.as_deref(), &legacy, backoff_base, true)
        }));
    }
    loop {
        match rx.recv_timeout(poll) {
            Ok(UploadMsg::Wake) => {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    drain_all(&shared, data_dir.as_deref(), &legacy, backoff_base, false)
                }));
            }
            Ok(UploadMsg::Drain { deadline, ack }) => {
                let empty = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let dirs: Vec<&Path> = data_dir
                        .as_deref()
                        .into_iter()
                        .chain(legacy.iter().map(PathBuf::as_path))
                        .collect();
                    drain_until_empty(&shared, &dirs, backoff_base, deadline)
                }))
                .unwrap_or(false);
                let _ = ack.send(empty);
            }
            Ok(UploadMsg::Stop(ack)) => {
                // A report held in memory has no next launch to be retried by, so
                // give it one last bounded attempt (the stopper waits 2 s for the
                // ack). Disk reports survive in `queue/` and need nothing here.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    drain_memory(
                        &shared,
                        backoff_base,
                        true,
                        false,
                        Some(Instant::now() + Duration::from_millis(1500)),
                        // `stopping` is set by now; this IS the stop-time drain.
                        false,
                    )
                }));
                let _ = ack.send(());
                break;
            }
            Err(RecvTimeoutError::Timeout) => {
                if eager && last_eager.elapsed() >= EAGER_RETRY {
                    last_eager = Instant::now();
                    register_eagerly(&shared);
                }
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    drain_all(&shared, data_dir.as_deref(), &legacy, backoff_base, false)
                }));
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
        retire_legacy(&shared, &mut legacy, &legacy_ready);
    }
}

/// Retire a queued report whose work is over (delivered, or abandoned for any
/// reason). If the directory will not let us delete it (read-only or full), it is
/// remembered so no later drain selects it again: otherwise a terminal verdict on
/// such a directory would be re-sent every 20 ms of a flush and every poll.
fn retire_queued(shared: &Shared, report: &queue::QueuedReport) {
    queue::remove(report);
    if report.bundle.exists() {
        shared.delivered_stuck.lock().insert(report.bundle.clone());
    }
}

/// Queued reports in `dir` still awaiting delivery: everything on disk except
/// bundles already delivered whose deletion failed.
fn pending_reports(shared: &Shared, dir: &Path) -> Vec<queue::QueuedReport> {
    let mut all = queue::list_pending(dir);
    let stuck = shared.delivered_stuck.lock();
    if !stuck.is_empty() {
        all.retain(|r| !stuck.contains(&r.bundle));
    }
    all
}

/// Stop polling the legacy directory once recovery has run (it runs once per
/// launch, so nothing new can appear) and its queue is empty.
fn retire_legacy(shared: &Shared, legacy: &mut Vec<PathBuf>, ready: &AtomicBool) {
    if !ready.load(Ordering::SeqCst) {
        return;
    }
    legacy.retain(|dir| !pending_reports(shared, dir).is_empty());
}

/// [`drain`] the data directory, then the legacy one a launch was asked to adopt.
fn drain_all(
    shared: &Shared,
    data_dir: Option<&Path>,
    legacy: &[PathBuf],
    backoff_base: Duration,
    force: bool,
) -> bool {
    let mut attempted = drain(shared, data_dir, backoff_base, force);
    for dir in legacy {
        attempted |= drain_disk(shared, dir, backoff_base, force);
    }
    attempted
}

/// Attempt delivery of every due queued report once. On the flush path `force`
/// is set so backing-off reports are retried immediately. Returns whether any
/// report was attempted (used to pace `drain_until_empty`).
fn drain(shared: &Shared, data_dir: Option<&Path>, backoff_base: Duration, force: bool) -> bool {
    // Not `honor_stop`: the scheduled pass behaves as before #8, and the
    // stop-time drain relies on it having had its one attempt.
    let attempted = drain_memory(shared, backoff_base, force, true, None, false);
    match data_dir {
        Some(dir) => drain_disk(shared, dir, backoff_base, force) | attempted,
        None => attempted,
    }
}

/// The on-disk half of [`drain`].
fn drain_disk(shared: &Shared, data_dir: &Path, backoff_base: Duration, force: bool) -> bool {
    let now = epoch_ms();
    let mut attempted = false;
    for report in pending_reports(shared, data_dir) {
        // Another process sharing the queue may be delivering this one.
        let Some(_claim) = queue::try_claim_lenient(&report) else {
            continue;
        };
        let Ok((zip, request_json, retry, next_attempt)) = queue::load(&report) else {
            continue;
        };
        if !force && now < next_attempt {
            continue; // still backing off
        }
        attempted = true;
        // Scheduled/startup attempts are backoff-paced, so they count toward the
        // durable retry cap.
        deliver_queued(
            shared,
            data_dir,
            backoff_base,
            &report,
            zip,
            request_json,
            retry,
            now,
            true,
        );
    }
    attempted
}

/// Deliver one already-loaded queued report, updating its durable retry/backoff
/// state (or removing it) per the transport outcome.
///
/// `count_failure` controls whether a transient failure advances the durable
/// retry counter toward the [`UPLOAD_RETRY_CAP`] abandon-and-delete threshold.
/// It is `true` on the backoff-paced drain path (each attempt is a real, spaced
/// try) and `false` on a forced flush, which may re-attempt a report many times
/// before its deadline: counting there would race the counter to the cap in ~1 s
/// and permanently delete a still-deliverable crash bundle (F13). A forced flush
/// leaves the counter untouched — the scheduled path still abandons a genuinely
/// dead report over its normal backoff schedule.
#[allow(clippy::too_many_arguments)]
fn deliver_queued(
    shared: &Shared,
    data_dir: &Path,
    backoff_base: Duration,
    report: &queue::QueuedReport,
    zip: Vec<u8>,
    request_json: Vec<u8>,
    retry: u32,
    now: i64,
    count_failure: bool,
) {
    let assembled = AssembledReport {
        bundle_name: queue::bundle_name(report),
        zip,
        request_json,
    };
    // Resume at the PUT if a prior attempt created the issue but the PUT failed
    // (F14): re-POSTing create_issue mints a duplicate issue, or is refused as a duplicate and
    // deletes the bundle unuploaded.
    let cached_endpoint = queue::endpoint(report);
    let mut endpoint_out: Option<String> = None;
    match transport::deliver(
        &*shared.transport,
        &shared.app_token,
        &shared.environment_json,
        &shared.session,
        &assembled,
        cached_endpoint.as_deref(),
        &mut endpoint_out,
    ) {
        Ok(()) => retire_queued(shared, report),
        // A transient failure OR a still-expired session are both retryable.
        Err(TransportError::Transient(_)) | Err(TransportError::SessionExpired) => {
            // Persist the presigned endpoint if the failure left one to resume
            // from; otherwise drop any stale cached endpoint (F14).
            match endpoint_out {
                Some(ep) => queue::set_endpoint(report, &ep),
                None => queue::clear_endpoint(report),
            }
            if count_failure {
                let n = retry + 1;
                if n >= UPLOAD_RETRY_CAP {
                    retire_queued(shared, report);
                    notify_dropped(shared, DropReason::RetriesExhausted);
                } else {
                    queue::set_meta(report, n, now + backoff_delay(n, backoff_base));
                }
            }
            // else (forced flush): leave retry/backoff untouched — the report
            // stays queued to be re-attempted within this flush and, if still
            // failing, on the next scheduled drain / launch.
        }
        Err(TransportError::TooManySimilar { signatures }) => {
            // Blacklist so future identical crashes aren't re-uploaded.
            let sigs = if signatures.is_empty() {
                queue::signatures_of(&assembled)
            } else {
                signatures
            };
            queue::blacklist_add(data_dir, &sigs);
            shared.mem_blacklist.lock().extend(sigs);
            retire_queued(shared, report);
            notify_dropped(shared, DropReason::TooManySimilar);
        }
        // Duplicate / permanent — abandon the report.
        Err(e) => {
            retire_queued(shared, report);
            notify_dropped(shared, drop_reason_for(e));
        }
    }
}

/// Classify a terminal transport error for [`DropReason`].
fn drop_reason_for(err: TransportError) -> DropReason {
    match err {
        TransportError::DuplicateDropped => DropReason::Duplicate,
        // The server's own words: the report is being deleted, so this text is
        // the only record of why it never arrived.
        TransportError::Permanent(detail) => DropReason::Rejected(detail),
        other => DropReason::Rejected(format!("{other:?}")),
    }
}

/// Tell the host a report was abandoned, if it asked to know.
fn notify_dropped(shared: &Shared, reason: DropReason) {
    if let Some(hook) = &shared.on_report_dropped {
        let _keepalive = HeartbeatKeepalive::start();
        hook(reason);
    }
}

/// Attempt delivery of the in-memory backlog. Mirrors [`deliver_queued`]: a
/// transient failure keeps the report (counting toward the retry cap only on the
/// backoff-paced path), anything terminal drops it and tells the host.
///
/// An entry STAYS in the queue while it is being delivered (the lock is held only
/// to pick it and to settle it, never across the network), so the queue length is
/// the true backlog and [`MAX_MEMORY_REPORTS`] holds. Stops at `deadline`, like
/// the disk loop in [`drain_until_empty`]. With `honor_stop`, also stops as soon
/// as the recorder is being stopped (only an explicit flush passes `true`).
fn drain_memory(
    shared: &Shared,
    backoff_base: Duration,
    force: bool,
    count_failure: bool,
    deadline: Option<Instant>,
    honor_stop: bool,
) -> bool {
    let mut attempted = false;
    // Each entry is tried once per call, whatever its outcome.
    let mut tried: Vec<u64> = Vec::new();
    loop {
        if deadline.is_some_and(|d| Instant::now() >= d)
            || (honor_stop && shared.stopping.load(Ordering::SeqCst))
        {
            break;
        }
        // A dying process starts no delivery it cannot finish (crash_flush).
        if crate::crash_flush::is_dying() {
            break;
        }
        let now = epoch_ms();
        let next = shared
            .mem_queue
            .lock()
            .iter()
            .find(|m| !tried.contains(&m.id) && (force || now >= m.next_attempt_ms))
            .map(|m| (m.id, m.report.clone(), m.endpoint.clone()));
        let Some((id, report, cached_endpoint)) = next else {
            break;
        };
        tried.push(id);
        attempted = true;

        let mut endpoint_out = None;
        let result = transport::deliver(
            &*shared.transport,
            &shared.app_token,
            &shared.environment_json,
            &shared.session,
            &report,
            cached_endpoint.as_deref(),
            &mut endpoint_out,
        );

        // Settle: `None` keeps the (updated) entry, `Some(reason)` ends it.
        let mut dropped = None;
        let mut queue = shared.mem_queue.lock();
        let Some(pos) = queue.iter().position(|m| m.id == id) else {
            continue; // cleared under us (fork child); nothing to settle
        };
        match result {
            Ok(()) => {
                queue.remove(pos);
            }
            Err(TransportError::Transient(_)) | Err(TransportError::SessionExpired) => {
                let item = &mut queue[pos];
                item.endpoint = endpoint_out;
                if count_failure {
                    item.retry += 1;
                    if item.retry >= UPLOAD_RETRY_CAP {
                        queue.remove(pos);
                        dropped = Some(DropReason::RetriesExhausted);
                    } else {
                        item.next_attempt_ms = now + backoff_delay(item.retry, backoff_base);
                    }
                }
            }
            Err(TransportError::TooManySimilar { signatures }) => {
                queue.remove(pos);
                dropped = Some(DropReason::TooManySimilar);
                // Stop the same fault from being sent again: no disk to blacklist on.
                let sigs = if signatures.is_empty() {
                    queue::signatures_of(&report)
                } else {
                    signatures
                };
                // Lock order: the queue lock is held; the blacklist is a leaf.
                shared.mem_blacklist.lock().extend(sigs);
            }
            Err(e) => {
                queue.remove(pos);
                dropped = Some(drop_reason_for(e));
            }
        }
        drop(queue);
        if let Some(reason) = dropped {
            notify_dropped(shared, reason);
        }
    }
    attempted
}

/// Exponential backoff: `base * 2^(retry-1)`, capped at 300 s.
fn backoff_delay(retry: u32, base: Duration) -> i64 {
    let shift = retry.saturating_sub(1).min(20);
    let ms = (base.as_millis() as u64)
        .saturating_mul(1u64 << shift)
        .min(300_000);
    ms as i64
}

/// Drain until the queue is empty or `deadline` elapses, ignoring backoff so a
/// report in its backoff window is still attempted on an explicit flush. Forced
/// attempts do NOT count toward the durable retry cap (`count_failure = false`),
/// so a fast-failing offline flush re-attempts a report until the deadline
/// without ever racing its counter to the cap and deleting it (F13); a
/// flaky-but-recovering transport still delivers within the flush. Returns
/// whether the queue ended up empty.
fn drain_until_empty(
    shared: &Shared,
    dirs: &[&Path],
    backoff_base: Duration,
    deadline: Duration,
) -> bool {
    let start = Instant::now();
    loop {
        if shared.stopping.load(Ordering::SeqCst) {
            return false; // stop wins; what is queued stays queued
        }
        let now = epoch_ms();
        drain_memory(
            shared,
            backoff_base,
            true,
            false,
            Some(start + deadline),
            true,
        );
        // A stop that arrived during the memory pass must not be followed by a
        // blocking disk upload: the uploader has to reach `UploadMsg::Stop` and
        // run the stop-time memory drain, which a hung HTTP call would starve.
        if shared.stopping.load(Ordering::SeqCst) {
            return false;
        }
        'dirs: for &data_dir in dirs {
            for report in pending_reports(shared, data_dir) {
                let Some(_claim) = queue::try_claim_lenient(&report) else {
                    continue; // a peer is delivering it; the loop below waits it out
                };
                if shared.stopping.load(Ordering::SeqCst) {
                    return false; // checked after the claim so no upload starts
                }
                let Ok((zip, request_json, retry, _next)) = queue::load(&report) else {
                    continue;
                };
                deliver_queued(
                    shared,
                    data_dir,
                    backoff_base,
                    &report,
                    zip,
                    request_json,
                    retry,
                    now,
                    false,
                );
                if start.elapsed() >= deadline || shared.stopping.load(Ordering::SeqCst) {
                    break 'dirs;
                }
            }
        }
        let disk_empty = dirs.iter().all(|d| pending_reports(shared, d).is_empty());
        if disk_empty && shared.mem_queue.lock().is_empty() {
            return true;
        }
        if start.elapsed() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scope_retry_backoff_survives_a_clock_stepping_backwards() {
        let at = 1_000_000;
        // Normal: not due inside the window, due once it has passed.
        assert!(!scope_retry_due(at, at - 1));
        assert!(scope_retry_due(at, at));
        assert!(scope_retry_due(at, at + 5));
        // The clock stepped back by minutes after the failure: `at` is now far
        // beyond one back-off window, which can only mean a step, so retry.
        assert!(scope_retry_due(at, at - SCOPE_RETRY_MS - 1));
        assert!(scope_retry_due(at, at - 600_000));
        // Right at the edge of a legitimate window it still waits.
        assert!(!scope_retry_due(at, at - SCOPE_RETRY_MS));
        // Never failed.
        assert!(scope_retry_due(0, 12345));
    }
    use crate::model::enums::BreadcrumbLevel;
    use crate::transport::MockTransport;

    fn tmp_dir() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("bugsee-bc-{}", crate::util::random_hex(8)));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn crumb(msg: &str) -> Breadcrumb {
        Breadcrumb {
            timestamp: 0,
            crumb_type: None,
            category: None,
            level: BreadcrumbLevel::Info,
            message: Some(msg.to_string()),
            data: None,
        }
    }

    #[test]
    fn before_breadcrumb_drops_and_mutates() {
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::default());
        let mut config = RecorderConfig::new(&dir, "T");
        config.before_breadcrumb = Some(Box::new(|mut b: Breadcrumb| match b.message.as_deref() {
            Some("drop") => None,
            _ => {
                b.category = Some("mutated".into());
                Some(b)
            }
        }));
        let recorder = Recorder::launch(config, transport).unwrap();

        // A hook returning None drops the breadcrumb.
        assert!(recorder.before_breadcrumb(crumb("drop")).is_none());
        // A kept breadcrumb carries the hook's mutation.
        let kept = recorder.before_breadcrumb(crumb("keep")).expect("kept");
        assert_eq!(kept.category.as_deref(), Some("mutated"));

        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_tail_the_worker_never_wrote_is_written_for_the_next_launch() {
        // The tail's lock is a registered fork lock; a concurrent fork test
        // would hold it and make the write give up.
        let _serial = crate::fork::test_serial();
        use crate::model::entry::LogEntry;
        use crate::model::enums::{LogLevel, LogSource};
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::default());
        let mut config = RecorderConfig::new(&dir, "T");
        // No rotation tick before the test is done; the entry stays in the tail
        // unless the worker's periodic wake (at least once every 2 s) drains it first (see
        // below).
        config.rotate_interval = Duration::from_secs(3600);
        let recorder = Recorder::launch(config, transport).unwrap();
        recorder
            .shared
            .tail
            .lock()
            .push_back(CaptureEntry::Log(LogEntry {
                timestamp: epoch_ms(),
                level: LogLevel::Info,
                source: LogSource::Custom,
                tag: None,
                message: Some("tail-marker".into()),
                custom: Default::default(),
            }));

        // The result is not asserted: the worker's periodic wake may already have
        // drained the tail (this returns `true` and writes nothing) or be
        // mid-drain, holding the lock (`false`); either way the worker writes the
        // entry. That is independent of forks, and a slow worker append can still
        // outlast the read below; this test does not close that race.
        recorder.write_tail_after_threads_terminated();

        let session = recorder.session.as_ref().unwrap();
        let parts = layout::parts_dir(&session.generation_dir());
        let mut found = false;
        for part in std::fs::read_dir(&parts).unwrap().flatten() {
            let file = part.path().join(format!("log{}", layout::PART_SUFFIX));
            if let Ok(bytes) = std::fs::read(file) {
                found |= String::from_utf8_lossy(&bytes).contains("tail-marker");
            }
        }
        assert!(found, "the entry reached the newest part");
        assert!(recorder.shared.tail.lock().is_empty(), "taken, not copied");

        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Windows exit path, with the worker stopped in the middle of taking
    /// records (here: held up in the filter): what is still queued is written,
    /// but for what has yet to pass the filter, which cannot run there.
    #[test]
    fn records_the_worker_never_took_are_written_for_the_next_launch() {
        use crate::model::enums::BreadcrumbLevel;
        use crate::record_queue::{Record, RecordData, RecordOutcome, RecordQueue};
        let _serial = crate::fork::test_serial();
        let dir = tmp_dir();
        let queue = Arc::new(RecordQueue::new());
        let (entered, release) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let mut config = RecorderConfig::new(&dir, "T");
        config.rotate_interval = Duration::from_secs(3600);
        config.record_queue = Some(Arc::clone(&queue));
        let (in_hook, go) = (Arc::clone(&entered), Arc::clone(&release));
        config.before_breadcrumb = Some(Box::new(move |c| {
            in_hook.store(true, Ordering::SeqCst);
            while !go.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            Some(c)
        }));
        let recorder = Recorder::launch(config, Arc::new(MockTransport::default())).unwrap();
        let crumb = |message: &str, filter: bool| {
            let mut record = Record::now(RecordData::Breadcrumb {
                level: BreadcrumbLevel::Info,
                message: Some(message.as_bytes()),
                category: None,
                crumb_type: None,
                data: None,
            });
            record.filter = filter;
            assert_eq!(queue.record(&record), RecordOutcome::Queued);
        };
        crumb("holds-the-worker", true);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !entered.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        crumb("queued-marker", false);
        crumb("unfiltered-marker", true);

        assert!(recorder.write_tail_after_threads_terminated());
        assert_eq!(
            queue.record(&Record::now(RecordData::Log {
                level: crate::model::enums::LogLevel::Info,
                source: crate::model::enums::LogSource::Custom,
                tag: None,
                message: b"after the end",
            })),
            RecordOutcome::Closed
        );

        let session = recorder.session.as_ref().unwrap();
        let mut written = String::new();
        for part in std::fs::read_dir(layout::parts_dir(&session.generation_dir()))
            .unwrap()
            .flatten()
        {
            let file = part
                .path()
                .join(format!("breadcrumbs{}", layout::PART_SUFFIX));
            written += &String::from_utf8_lossy(&std::fs::read(file).unwrap_or_default());
        }
        assert!(written.contains("queued-marker"), "{written}");
        assert!(!written.contains("unfiltered-marker"), "{written}");

        release.store(true, Ordering::SeqCst);
        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A thread that died holding the tail's lock costs the tail, not the
    /// queued records.
    #[test]
    fn a_held_tail_does_not_cost_the_queued_records() {
        use crate::record_queue::{Record, RecordData, RecordQueue};
        let _serial = crate::fork::test_serial();
        let dir = tmp_dir();
        let queue = Arc::new(RecordQueue::new());
        let mut config = RecorderConfig::new(&dir, "T");
        config.rotate_interval = Duration::from_secs(3600);
        config.record_queue = Some(Arc::clone(&queue));
        let recorder = Recorder::launch(config, Arc::new(MockTransport::default())).unwrap();
        let tail = recorder.shared.tail.lock();
        queue.record(&Record::now(RecordData::Event {
            name: b"kept-marker",
            params: None,
        }));
        // `false`: the session stays an abnormal exit. The worker takes the tail
        // first, so it is stuck too and the record is still queued.
        assert!(!recorder.write_tail_after_threads_terminated());
        let session = recorder.session.as_ref().unwrap();
        let mut written = String::new();
        for part in std::fs::read_dir(layout::parts_dir(&session.generation_dir()))
            .unwrap()
            .flatten()
        {
            let file = part
                .path()
                .join(format!("events.user{}", layout::PART_SUFFIX));
            written += &String::from_utf8_lossy(&std::fs::read(file).unwrap_or_default());
        }
        assert!(written.contains("kept-marker"), "{written}");
        drop(tail);
        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_behind_one_never_finished_still_reach_the_disk() {
        use crate::record_queue::{Record, RecordData, RecordQueue};
        let _serial = crate::fork::test_serial();
        let dir = tmp_dir();
        let queue = Arc::new(RecordQueue::new());
        let mut config = RecorderConfig::new(&dir, "T");
        config.rotate_interval = Duration::from_secs(3600);
        config.record_queue = Some(Arc::clone(&queue));
        let recorder = Recorder::launch(config, Arc::new(MockTransport::default())).unwrap();
        queue.abandon_claim();
        queue.record(&Record::now(RecordData::Event {
            name: b"behind-marker",
            params: None,
        }));
        let session = recorder.session.as_ref().unwrap();
        let written = || {
            let mut all = String::new();
            for part in std::fs::read_dir(layout::parts_dir(&session.generation_dir()))
                .unwrap()
                .flatten()
            {
                let file = part
                    .path()
                    .join(format!("events.user{}", layout::PART_SUFFIX));
                all += &String::from_utf8_lossy(&std::fs::read(file).unwrap_or_default());
            }
            all
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        // Under steady Rust traffic too, which only ever wakes the worker.
        while !written().contains("behind-marker") {
            assert!(Instant::now() < deadline, "never written");
            recorder.capture(CaptureEntry::Breadcrumb(crumb("traffic")));
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn before_breadcrumb_passthrough_without_hook() {
        let dir = tmp_dir();
        let transport = Arc::new(MockTransport::default());
        let recorder = Recorder::launch(RecorderConfig::new(&dir, "T"), transport).unwrap();
        // No hook configured: the breadcrumb passes through unchanged.
        assert!(recorder.before_breadcrumb(crumb("x")).is_some());
        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_long_step_keeps_the_heartbeat_fresh_and_a_beatless_session_spawns_nothing() {
        let dir = tmp_dir();
        let marker = dir.join(layout::ALIVE_NAME);
        let beat = recovery::heartbeat_path(&marker);
        let age = || {
            std::fs::metadata(&beat)
                .unwrap()
                .modified()
                .unwrap()
                .elapsed()
                .unwrap_or_default()
        };

        // No heartbeat file (a session with a kernel lock): nothing to keep.
        let _bound = bind_heartbeat(Some(marker.clone()));
        assert!(HeartbeatKeepalive::start().stop.is_none());
        assert!(!beat.exists(), "the keepalive never creates the file");

        let old = std::time::SystemTime::now() - Duration::from_secs(600);
        let f = std::fs::File::create(&beat).unwrap();
        f.set_modified(old).unwrap();
        {
            let _keepalive = HeartbeatKeepalive::start();
            // A nested guard does not start a second thread.
            assert!(HeartbeatKeepalive::start().stop.is_none());
            std::thread::sleep(HEARTBEAT_EVERY + Duration::from_millis(700));
            assert!(
                age() < Duration::from_secs(5),
                "beat refreshed during the step"
            );
        }
        // Dropped: beating stops, and a new guard can start.
        f.set_modified(old).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(age() > Duration::from_secs(60), "no beat after the guard");
        assert!(HeartbeatKeepalive::start().stop.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_before_send_longer_than_the_beat_interval_keeps_the_heartbeat_fresh() {
        let dir = tmp_dir();
        // Every generation's heartbeat file (here, the one session's).
        fn list_beats(data: &Path) -> Vec<PathBuf> {
            std::fs::read_dir(layout::generations_dir(data))
                .map(|rd| {
                    rd.flatten()
                        .map(|e| layout::crash_dir(&e.path()).join(layout::ALIVE_BEAT_NAME))
                        .filter(|p| p.exists())
                        .collect()
                })
                .unwrap_or_default()
        }
        let result = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let seen = Arc::clone(&result);
        let hook_data = dir.clone();
        let mut config = RecorderConfig::new(&dir, "T");
        config.before_send = Some(Box::new(move |_meta| {
            let old = std::time::SystemTime::now() - Duration::from_secs(600);
            let files = list_beats(&hook_data);
            for f in &files {
                std::fs::File::options()
                    .write(true)
                    .open(f)
                    .unwrap()
                    .set_modified(old)
                    .unwrap();
            }
            std::thread::sleep(HEARTBEAT_EVERY + Duration::from_millis(900));
            let fresh = !files.is_empty()
                && files.iter().all(|f| {
                    std::fs::metadata(f)
                        .and_then(|m| m.modified())
                        .map(|t| t.elapsed().unwrap_or_default() < Duration::from_secs(60))
                        .unwrap_or(false)
                });
            seen.store(if fresh { 1 } else { 2 }, Ordering::SeqCst);
            false
        }));
        // A session that could not take a kernel lock keeps a heartbeat file.
        crate::claim::FORCE_UNSUPPORTED.with(|f| f.set(true));
        let recorder = Recorder::launch(config, Arc::new(MockTransport::default())).unwrap();
        crate::claim::FORCE_UNSUPPORTED.with(|f| f.set(false));
        assert!(
            !list_beats(&dir).is_empty(),
            "a lock-less session keeps a heartbeat"
        );
        recorder.report(crate::reporting::manual_upload_meta(), None);
        let start = Instant::now();
        while result.load(Ordering::SeqCst) == 0 && start.elapsed() < Duration::from_secs(15) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            result.load(Ordering::SeqCst),
            1,
            "beat refreshed inside the hook"
        );
        drop(recorder);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
