//
//  lib.rs
//  bugsee-panic
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The Rust panic observer and `catch_unwind` boundary guards.
//!
//! A single chained global hook captures the panic message, location, and a
//! pre-unwind backtrace into a thread-local slot and persists a snapshot file
//! (and reads it back before rewriting it, and checks that it exists when
//! the runtime's cut-short notice arrives; it does no other I/O unless it
//! reports, because a worker thread died or the host opted in, or drains the
//! capture worker before a likely-fatal panic). Boundary guards
//! then read that context after `catch_unwind` and hand a [`PanicReport`] to the
//! registered [`PanicReporter`], which decides recovery and delivery.
//!
//! See `DESIGN.md` §9.

use std::cell::RefCell;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, OnceLock};

use bugsee_core::model::crash::{Frame, FrameData};
use bugsee_core::panic_info::PanicInfo;
use bugsee_core::util::epoch_ms;

/// A captured panic, handed to the reporter.
pub struct PanicReport {
    pub reason: String,
    pub file: Option<String>,
    pub line: u32,
    pub column: u32,
    pub frames: Vec<Frame>,
    /// `true` when the panic was contained by a guard; `false` if it escaped.
    pub handled: bool,
    /// Name of the thread that panicked, when it is **not** the main thread.
    ///
    /// `None` means the panic happened on the process's main thread (Rust's
    /// `main`, or the host's own main thread under the C API). `Some(name)`
    /// marks a panic that killed only a worker thread — the process survived it,
    /// so it is reported as a non-fatal error rather than a crash, and the
    /// thread name rides the report as context.
    pub thread: Option<String>,
    /// The snapshot on disk of a main-thread panic reported from the hook (see
    /// [`set_report_from_hook`]), `None` for every other report or when no
    /// snapshot could be stored. A reporter that stores the report uses it to
    /// keep next-launch recovery from reporting the same panic again.
    pub snapshot: Option<PanicInfo>,
}

/// A sink for captured panics (implemented by the host SDK layer).
pub trait PanicReporter: Send + Sync {
    /// Handle a captured panic. Must not itself panic.
    fn report_panic(&self, report: PanicReport);
}

#[derive(Clone)]
struct CapturedContext {
    reason: String,
    file: Option<String>,
    line: u32,
    column: u32,
    frames: Vec<Frame>,
}

thread_local! {
    static LAST_PANIC: RefCell<Option<CapturedContext>> = const { RefCell::new(None) };
}

thread_local! {
    /// Which panic this thread's hook ran for last, without the frames. Unlike
    /// [`LAST_PANIC`] a [`guard`] never consumes it: it is how a guard entered
    /// during an unwind tells whether the snapshot on disk is this thread's own.
    /// A guard that catches a nested panic puts the outer panic's identity back.
    static LAST_PANIC_KEY: RefCell<Option<CapturedContext>> = const { RefCell::new(None) };
}

thread_local! {
    /// Whether the hook has run on this thread since a [`guard`] last consumed its
    /// context (a guard nested in an unwind puts the flag back as it found it). A plain `Cell` with no destructor, so it can still be read while
    /// thread-locals with destructors (such as `LAST_PANIC`) are being torn down.
    static HOOK_RAN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

static REPORTER: OnceLock<Arc<dyn PanicReporter>> = OnceLock::new();
static INSTALL: Once = Once::new();
/// Where to persist the panic snapshot for next-launch abort correlation.
///
/// Stored with the fork epoch it was set in. After a `fork()` the path points
/// into the PARENT's session, and the child's panic hook can run before the SDK
/// has had a chance to retarget it; a path from an earlier epoch is therefore
/// ignored rather than written to (which would put the child's panic into the
/// parent's session, to be welded onto the parent's next abort).
static SNAPSHOT_PATH: bugsee_core::fork::ForkMutex<Option<(PathBuf, u64)>> =
    bugsee_core::fork::ForkMutex::new(|| None);

/// The snapshot path, if it was set in the current fork epoch.
fn current_snapshot_path(slot: &Option<(PathBuf, u64)>) -> Option<&PathBuf> {
    slot.as_ref()
        .filter(|(_, epoch)| *epoch == bugsee_core::fork::fork_epoch())
        .map(|(path, _)| path)
}

/// Set the on-disk path where the observer persists a panic snapshot (used to
/// correlate an aborting panic with its `SIGABRT` on the next launch).
pub fn set_snapshot_path(path: PathBuf) {
    *SNAPSHOT_PATH.lock() = Some((path, bugsee_core::fork::fork_epoch()));
}

/// Register the snapshot-path lock with the fork protocol now, so a caller that
/// holds another registered lock never registers it first (a registration waits
/// for the lock a forking thread holds while it waits for ours).
pub fn ensure_registered() {
    SNAPSHOT_PATH.ensure_registered();
}

/// Clear the persisted-snapshot path.
pub fn clear_snapshot_path() {
    *SNAPSHOT_PATH.lock() = None;
}

/// Opt-in: also report a main-thread panic from inside the hook, without
/// relying on next-launch recovery. See [`set_report_from_hook`].
static REPORT_FROM_HOOK: AtomicBool = AtomicBool::new(false);

/// Report panics **immediately, from inside the panic hook**, rather than the
/// default mark-and-recover behaviour.
///
/// Default (`false`): a panic on the **main** thread is only captured. An
/// uncaught one that kills the process is reported on the **next launch** by
/// recovery, and one caught at a [`guard`] boundary is reported there as
/// `handled`. A panic on a **worker** (non-main) thread that no [`guard`] covers is
/// reported from the hook in this mode too, as a non-fatal error naming the
/// thread: it does not unwind out of `main`, so (unless the build aborts on
/// panic) there is no process death for recovery to observe.
///
/// Enabled (`true`): the hook also builds the report for a **main-thread** panic
/// and hands it to the reporter straight away, so delivery does not wait for a
/// next launch. In both modes nothing is reported from the hook while a
/// [`guard`] is on the stack, because the guard reports it.
///
/// The hook itself always allocates and captures a backtrace, and writes a
/// snapshot file when the SDK has set a snapshot path. The trade-off of enabling
/// this is that the report's own allocation, disk and network work then also
/// runs on a thread that is about to die. Prefer the default unless you need
/// immediate delivery of a main-thread panic.
pub fn set_report_from_hook(enabled: bool) {
    REPORT_FROM_HOOK.store(enabled, Ordering::SeqCst);
}

/// Whether hook-time reporting is enabled.
pub fn reports_from_hook() -> bool {
    REPORT_FROM_HOOK.load(Ordering::SeqCst)
}

thread_local! {
    /// How many [`guard`] frames are active on this thread.
    ///
    /// The hook cannot know whether a panic will be caught — but it *can* know
    /// whether one of our `catch_unwind` boundaries is on the stack ready to
    /// catch it. Reporting inline while a guard is active would double-report:
    /// once from the hook and again from `report_caught`. So inline reporting is
    /// gated on this being zero, i.e. nothing of ours will contain this panic.
    static GUARD_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Whether a [`guard`] boundary is active on the current thread (and will
/// therefore catch and report this panic itself).
fn guard_active() -> bool {
    // `try_with`: called from the panic hook, which must not panic.
    GUARD_DEPTH.try_with(|d| d.get() > 0).unwrap_or(false)
}

/// The current thread's name when it is a **worker** thread, else `None`.
///
/// Used to decide whether a panic is process-fatal. This is a heuristic, and
/// deliberately biased toward `None` (treat as main / process-fatal), because
/// the failure modes are asymmetric:
/// - a false `Some` would down-grade a genuinely fatal panic to a non-fatal
///   error **and** skip the recovery path, losing the crash;
/// - a false `None` merely falls back to mark-and-recover, which for a surviving
///   process reports nothing — the status quo we are improving on.
///
/// Rust names the thread that runs its own `main` `"main"`. A host that owns
/// the process entry point (a C API embedder, a plugin host) has no such name on
/// its main thread, so the operating system is asked too: the process's real
/// main thread is never a worker. Any other unnamed thread (`None` from
/// `Thread::name()`) cannot be labelled and is reported as `"<unnamed>"`.
///
/// Caveat: under `panic = "abort"` **every** panic is process-fatal regardless of
/// thread, and there is no runtime way to detect that build setting. Under abort
/// a worker-thread panic reported here is followed by the process dying, which
/// the SIGABRT correlation path also records.
fn worker_thread_name() -> Option<String> {
    if bugsee_core::main_thread::is_main_thread() {
        return None;
    }
    let current = std::thread::current();
    match current.name() {
        Some("main") => None,
        Some(name) => Some(name.to_string()),
        None => Some("<unnamed>".to_string()),
    }
}

/// Install the chained global panic observer and register `reporter`.
/// Idempotent — the hook is installed at most once; the first reporter wins.
pub fn install(reporter: Arc<dyn PanicReporter>) {
    let _ = REPORTER.set(reporter);
    INSTALL.call_once(|| {
        // Windows cannot answer "is this the main thread" on demand; the hook
        // must not do the lookup, so it is done here.
        bugsee_core::main_thread::init();
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let (file, line, column) = match info.location() {
                Some(loc) => (Some(loc.file().to_string()), loc.line(), loc.column()),
                None => (None, 0, 0),
            };
            let reason = payload_message(info.payload());

            // The runtime's own notice that an unwind was cut short ("panic in a
            // destructor during cleanup", "panic in a function that cannot
            // unwind") is raised AFTER the hook already ran for the panic that
            // started the unwind, and is followed by an immediate abort. Recording
            // it would overwrite the snapshot of the real panic with a message
            // that names nothing the user wrote. Leave what is there. Only when
            // a panic was seen on this thread: a foreign (C++, Objective-C)
            // exception that reaches such a frame raises the same notice with no
            // Rust panic before it, and then the notice is all there is to record.
            // ...and only while a snapshot is still there to keep: another
            // thread's caught panic deletes it, and then the notice is the only
            // evidence left.
            if should_skip_notice(
                &reason,
                file.as_deref(),
                panicked_before_on_this_thread(),
                snapshot_file_exists,
            ) {
                previous(info);
                return;
            }

            // Everything below runs inside the runtime's panic-hook region, where
            // ANY panic aborts the process on the spot, even one wrapped in
            // `catch_unwind`. So the hook cannot be made panic-safe by catching:
            // it is made so by persisting the evidence FIRST (reason, location,
            // time: nothing here can fail but the write itself) and only then
            // doing the work that has more ways to go wrong. A hook that dies
            // later (frame capture, the reporter, a chained hook) still leaves a
            // snapshot naming the panic for next-launch recovery.
            let (frames, snapshot) = persist_snapshot(
                &reason,
                file.as_deref(),
                line,
                column,
                capture_frames,
                &write_snapshot,
            );

            // Decide whether to report right here, or leave it to a `guard`
            // boundary / next-launch recovery.
            //
            // A panic on a NON-MAIN thread is always reported inline. It kills
            // only that thread — the process survives — so there is no
            // next-launch recovery to fall back on (nothing died), and equally
            // no crash-time isolation concern: the process is healthy and this
            // is just an ordinary report on an ordinary thread. Without this
            // such panics are invisible.
            //
            // A main-thread panic keeps the default mark-and-recover path, where
            // the fault path stays minimal, unless the host opted in.
            // …but never while one of our guards is on the stack: it will catch
            // this panic and report it as `handled`, so reporting here too would
            // emit the same panic twice.
            let worker_thread = worker_thread_name();
            let will_be_caught = guard_active();
            // A main-thread panic nothing will catch is the process's last act under
            // `panic = "abort"` (and usually under unwind too): drain the capture
            // worker so the events emitted just before it are on disk. Bounded and
            // best effort; a no-op when the SDK has no disk pipeline.
            let likely_fatal = !will_be_caught && worker_thread.is_none();
            if !will_be_caught
                && (worker_thread.is_some() || REPORT_FROM_HOOK.load(Ordering::SeqCst))
            {
                if let Some(reporter) = REPORTER.get() {
                    // `handled` drives crash-vs-error downstream. A worker-thread
                    // panic did NOT terminate the process, so reporting it as a
                    // crash would corrupt crash-free-session rates; it is a
                    // non-fatal error, distinguished from a caught panic by the
                    // `thread` field. A main-thread panic reported from here
                    // (opt-in) genuinely is fatal.
                    let is_worker = worker_thread.is_some();
                    reporter.report_panic(PanicReport {
                        reason: reason.clone(),
                        file: file.clone(),
                        line,
                        column,
                        frames: frames.clone(),
                        handled: is_worker,
                        thread: worker_thread,
                        // A worker's panic is an error report; if it ends the
                        // process (`panic = "abort"`), recovery's is the crash.
                        snapshot: snapshot.filter(|_| !is_worker),
                    });
                    // The snapshot stays even for a worker-thread panic: under
                    // `panic = "abort"` the process dies after this hook chain
                    // and the snapshot is what correlates the SIGABRT with the
                    // panic. One a surviving process leaves behind is ruled out
                    // at recovery (`panic_is_recent`), not here.
                }
            }

            // `try_with`: a panic on a thread whose thread-locals are already torn
            // down (one raised from another thread-local's destructor) must not
            // turn into a panic here, which would abort the process. (The header
            // is on disk by now, so that would not lose the panic anyway.)
            let _ = HOOK_RAN.try_with(|ran| ran.set(true));
            let _ = LAST_PANIC_KEY.try_with(|slot| {
                if let Ok(mut slot) = slot.try_borrow_mut() {
                    *slot = Some(CapturedContext {
                        reason: reason.clone(),
                        file: file.clone(),
                        line,
                        column,
                        frames: Vec::new(),
                    });
                }
            });
            let _ = LAST_PANIC.try_with(|slot| {
                if let Ok(mut slot) = slot.try_borrow_mut() {
                    *slot = Some(CapturedContext {
                        reason,
                        file,
                        line,
                        column,
                        frames,
                    });
                }
            });
            if likely_fatal {
                // Runs AFTER the inline report above (when `report_panics_from_hook`
                // is on), so that report's processing is ahead of the flush marker
                // in the worker's queue and is part of what is waited for. A panic
                // the host goes on to catch outside our guards pays up to the
                // budget once. The same budget the native handler uses.
                let _ = bugsee_core::crash_flush::flush_in_flight(
                    bugsee_core::crash_flush::DEFAULT_BUDGET,
                );
            }
            // Preserve prior hook behavior (default abort message, other SDKs).
            previous(info);
        }));
    });
}

/// Whether the hook ran on this thread since a [`guard`] last consumed a panic's
/// context.
fn panicked_before_on_this_thread() -> bool {
    HOOK_RAN.try_with(|ran| ran.get()).unwrap_or(false)
}

/// Whether the hook leaves the snapshot alone for this panic: it is the runtime's
/// own notice, the hook already ran for a panic on this thread, and a snapshot is
/// still on disk to keep.
fn should_skip_notice(
    reason: &str,
    file: Option<&str>,
    panicked_before: bool,
    snapshot_exists: impl FnOnce() -> bool,
) -> bool {
    // The snapshot check takes the path lock and stats the file: only the notice
    // itself pays for it, so another thread's header write is never made to lose
    // the lock to an ordinary panic.
    is_unwind_cut_short_notice(reason, file) && panicked_before && snapshot_exists()
}

/// Whether this is the runtime's own "an unwind was cut short" notice rather than
/// a panic raised by code. See the call site.
fn is_unwind_cut_short_notice(reason: &str, file: Option<&str>) -> bool {
    const NOTICES: [&str; 2] = [
        "panic in a destructor during cleanup",
        "panic in a function that cannot unwind",
    ];
    NOTICES.contains(&reason)
        && file.is_some_and(|f| f.replace('\\', "/").ends_with("/core/src/panicking.rs"))
}

/// Persist the snapshot of a panic that is being raised, header first.
///
/// Step one writes only what is already in hand (reason, location, time), so it
/// cannot be lost to a failure in step two, the backtrace capture (`capture`,
/// which allocates, walks the stack and resolves symbols). Step two rewrites the
/// snapshot with the frames. Returns the captured frames, and what identifies
/// the snapshot now on disk (`None` if neither write landed), without its frames.
///
/// `sink` stores one snapshot; for the rewrite it is given the time of this
/// panic's header, so it can leave a snapshot another thread's panic has written
/// meanwhile alone. The hook passes [`write_snapshot`].
fn persist_snapshot(
    reason: &str,
    file: Option<&str>,
    line: u32,
    column: u32,
    capture: impl FnOnce() -> Vec<Frame>,
    sink: &dyn Fn(&PanicInfo, Option<i64>) -> bool,
) -> (Vec<Frame>, Option<PanicInfo>) {
    let mut snapshot = PanicInfo {
        reason: reason.to_string(),
        file: file.map(str::to_string),
        line,
        column,
        timestamp: epoch_ms(),
        frames: Vec::new(),
    };
    let header_time = snapshot.timestamp;
    // A header that did not land (the path lock was busy, the write failed) is not
    // there for the rewrite to check: then the rewrite is a plain write.
    let landed = sink(&snapshot, None);
    let mut stored = landed.then(|| snapshot.clone());
    let frames = capture();
    if !frames.is_empty() {
        // Stamped again: recovery reads the age of the panic from it, and the
        // capture above can take a while.
        snapshot.timestamp = epoch_ms();
        snapshot.frames = frames.clone();
        if sink(&snapshot, landed.then_some(header_time)) {
            stored = Some(PanicInfo {
                frames: Vec::new(),
                ..snapshot
            });
        }
    }
    (frames, stored)
}

/// Whether `existing` (what is on disk) is still the header written at
/// `header_time` for the same panic (`own`: reason and location), or is gone: only then may the rewrite with frames
/// replace it. Another panic's snapshot, written while this one captured its
/// frames, is left alone.
fn rewrite_may_replace(existing: Option<&PanicInfo>, header_time: i64, own: &PanicInfo) -> bool {
    existing.is_none_or(|e| {
        e.timestamp == header_time
            && e.reason == own.reason
            && e.file == own.file
            && e.line == own.line
            && e.column == own.column
    })
}

/// Whether a snapshot file is on disk at the current snapshot path. A busy lock
/// counts as "yes": another thread is writing one.
fn snapshot_file_exists() -> bool {
    match SNAPSHOT_PATH.try_lock() {
        None => true,
        Some(guard) => current_snapshot_path(&guard).is_some_and(|p| p.exists()),
    }
}

/// Write `snapshot` to the snapshot path, if one is set in this fork epoch.
/// `rewrite` is `Some(header time)` for the rewrite with frames. Returns whether it
/// is stored. Best effort, and `try_lock` so a panic raised while the path is being
/// set cannot deadlock the hook.
fn write_snapshot(snapshot: &PanicInfo, rewrite: Option<i64>) -> bool {
    match SNAPSHOT_PATH.try_lock() {
        Some(guard) => current_snapshot_path(&guard)
            .is_some_and(|path| write_snapshot_at(path, snapshot, rewrite)),
        None => false,
    }
}

/// [`write_snapshot`] to a known `path`.
fn write_snapshot_at(path: &std::path::Path, snapshot: &PanicInfo, rewrite: Option<i64>) -> bool {
    match rewrite {
        Some(header_time) => {
            let existing = PanicInfo::read_from(path);
            if rewrite_may_replace(existing.as_ref(), header_time, snapshot) {
                snapshot.rewrite_to(path).is_ok()
            } else {
                false
            }
        }
        None => snapshot.write_to(path).is_ok(),
    }
}

/// Run `f` inside a panic boundary. On a Rust panic the pre-unwind context is
/// reported as `handled` and the payload is returned as `Err`.
pub fn guard<R>(f: impl FnOnce() -> R) -> std::thread::Result<R> {
    // Tell the hook a catch boundary is active on this thread, so it does not
    // ALSO report the panic inline (which would double-report it — once as
    // uncaught from the hook, once as handled from here). Restored on every
    // path, including the unwinding one.
    //
    // A guard entered from a destructor that runs while another panic unwinds is
    // nested in that panic: what the outer panic left behind is kept aside, so a
    // panic caught here cannot take it with it.
    let outer = std::thread::panicking().then(OuterPanic::capture);
    GUARD_DEPTH.with(|d| d.set(d.get().saturating_add(1)));
    let result = panic::catch_unwind(AssertUnwindSafe(f));
    GUARD_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));

    match result {
        Ok(value) => {
            // A nested panic the closure caught itself (a plain `catch_unwind`)
            // left its own context and snapshot behind: the outer panic's are put
            // back.
            if let Some(mut outer) = outer {
                outer.restore_after_return();
            }
            Ok(value)
        }
        Err(payload) => {
            report_caught(&payload, outer);
            Err(payload)
        }
    }
}

/// What a panic that is still unwinding has left behind, kept aside by a [`guard`]
/// entered while it unwinds (from a destructor), so the guard can put it back
/// after it catches a panic of its own.
struct OuterPanic {
    /// The panic's snapshot, as it was on disk when the guard was entered.
    snapshot: Option<PanicInfo>,
    /// Whether the hook had run on this thread (see [`HOOK_RAN`]).
    hook_ran: bool,
    /// The outer panic's identity (see [`LAST_PANIC_KEY`]), put back afterwards.
    key: Option<CapturedContext>,
    /// The outer panic's captured context (location and frames), which a guard that
    /// reports the nested panic would otherwise take and overwrite. Put back
    /// afterwards, so an enclosing guard reports the outer panic with its own
    /// location and frames. The two reports stay independent.
    context: Option<CapturedContext>,
}

impl OuterPanic {
    fn capture() -> OuterPanic {
        // Blocking lock, as in `report_caught`: nothing on this path runs inside
        // the panic hook.
        let on_disk = current_snapshot_path(&SNAPSHOT_PATH.lock())
            .and_then(|path| PanicInfo::read_from(path));
        // The file is one per process: keep it only when it is THIS thread's
        // panic (the context its hook stored), not another thread's.
        let key = LAST_PANIC_KEY
            .try_with(|slot| slot.try_borrow().ok().and_then(|k| k.clone()))
            .unwrap_or(None);
        let snapshot = owned_snapshot(on_disk, key.as_ref());
        // Taken, not copied: it is put back on every path out of the guard.
        let context = LAST_PANIC
            .try_with(|slot| slot.try_borrow_mut().ok().and_then(|mut c| c.take()))
            .unwrap_or(None);
        OuterPanic {
            snapshot,
            key,
            context,
            hook_ran: panicked_before_on_this_thread(),
        }
    }
}

impl OuterPanic {
    /// Put the outer panic back after the guarded closure returned normally: the
    /// snapshot too, when a nested panic that the closure caught itself replaced it.
    fn restore_after_return(&mut self) {
        let caught_key = LAST_PANIC_KEY
            .try_with(|slot| slot.try_borrow().ok().and_then(|k| k.clone()))
            .unwrap_or(None);
        if let Some(kept) = &self.snapshot {
            if let Some(path) = current_snapshot_path(&SNAPSHOT_PATH.lock()) {
                let on_disk = PanicInfo::read_from(path);
                // Nothing to do while the file still is the outer panic's own: the
                // same panic, and not a later one raised from the same place (the
                // time tells them apart).
                let untouched = match (&on_disk, &self.key) {
                    (Some(d), Some(k)) => is_snapshot_of(d, k) && d.timestamp == kept.timestamp,
                    _ => false,
                };
                if !untouched {
                    put_back_snapshot(path, kept, on_disk.as_ref(), caught_key.as_ref());
                }
            }
        }
        self.restore_in_memory();
    }

    /// Put the outer panic's in-memory identity and context back, over whatever a
    /// nested panic (caught here or inside the guarded closure) left.
    fn restore_in_memory(&mut self) {
        let key = self.key.take();
        let context = self.context.take();
        let _ = LAST_PANIC_KEY.try_with(|slot| {
            if let Ok(mut slot) = slot.try_borrow_mut() {
                *slot = key;
            }
        });
        let _ = LAST_PANIC.try_with(|slot| {
            if let Ok(mut slot) = slot.try_borrow_mut() {
                *slot = context;
            }
        });
    }
}

/// Write the outer panic's snapshot `kept` back to `path` when [`may_restore_outer`]
/// allows it over `on_disk` (`caught`: the nested panic's identity).
fn put_back_snapshot(
    path: &std::path::Path,
    kept: &PanicInfo,
    on_disk: Option<&PanicInfo>,
    caught: Option<&CapturedContext>,
) {
    if may_restore_outer(on_disk, caught) {
        // Neither write landing leaves the nested panic's snapshot, which would
        // name a panic that was caught: delete it, as without an outer panic.
        if kept.write_to(path).is_err() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// `on_disk`, when it is the snapshot of the panic whose context is `last`.
fn owned_snapshot(on_disk: Option<PanicInfo>, last: Option<&CapturedContext>) -> Option<PanicInfo> {
    on_disk.filter(|d| last.is_some_and(|c| is_snapshot_of(d, c)))
}

/// Whether the outer panic's snapshot may be written back over what is on disk
/// after a guard caught a nested panic (`ctx`, `None` when the hook could not
/// store its context).
///
/// Yes when the file is gone or cannot be parsed (a torn write of the nested
/// panic's own: the caller holds the path lock, so no other thread is writing it),
/// or is the caught panic's own snapshot, or cannot be attributed because the
/// context is missing: the outer panic is known to be unwinding, so it is the
/// likelier fate. No only when the file is another panic's parseable snapshot.
fn may_restore_outer(on_disk: Option<&PanicInfo>, ctx: Option<&CapturedContext>) -> bool {
    match (on_disk, ctx) {
        (None, _) => true,
        (Some(_), None) => true,
        (Some(d), Some(c)) => is_snapshot_of(d, c),
    }
}

/// Whether `on_disk` is the snapshot of the caught panic `ctx`, so deleting or
/// replacing it takes nothing from anyone else.
fn is_snapshot_of(on_disk: &PanicInfo, ctx: &CapturedContext) -> bool {
    on_disk.reason == ctx.reason
        && on_disk.file == ctx.file
        && on_disk.line == ctx.line
        && on_disk.column == ctx.column
}

/// Spawn an SDK-owned thread whose root contains any panic (reported as
/// `handled`, since the process survives). Like every SDK thread it gets an
/// alternate signal stack at start while native crash capture is installed.
pub fn spawn_guarded<F>(name: &str, f: F) -> std::io::Result<std::thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    bugsee_core::thread::spawn_sdk_thread(name, move || {
        let _ = guard(f);
    })
}

fn report_caught(payload: &(dyn std::any::Any + Send), mut outer: Option<OuterPanic>) {
    HOOK_RAN.with(|ran| ran.set(outer.as_ref().is_some_and(|o| o.hook_ran)));
    // The caught panic's identity, read before the outer one is put back below.
    // Unlike `ctx` it is still there when an inner guard consumed that.
    let caught_key = LAST_PANIC_KEY
        .try_with(|slot| slot.try_borrow().ok().and_then(|k| k.clone()))
        .unwrap_or(None);
    let ctx = LAST_PANIC.with(|slot| slot.borrow_mut().take());
    // The nested panic's hook replaced the outer panic's identity and context; a
    // later guard in the same unwind, or an enclosing guard that catches the outer
    // panic, needs them.
    if let Some(o) = outer.as_mut() {
        o.restore_in_memory();
    }

    // The observer persists a snapshot for EVERY panic (it can't know at hook
    // time whether the panic will be caught). Since this panic was contained,
    // delete that snapshot so a later crash does not misread it as fatal. Use a
    // BLOCKING lock (unlike the hook, which must `try_lock` to avoid a reentrant
    // self-deadlock): this runs AFTER `catch_unwind` returns — the panic has
    // fully unwound and released any locks — so a spuriously-lost `try_lock` race
    // must not silently skip the cleanup and strand a stale snapshot.
    //
    // Inside a panic that is still unwinding (`outer`), the snapshot this panic
    // replaced was that outer panic's, and the process may yet die of it: put it
    // back instead. A snapshot some other panic wrote meanwhile is left alone.
    if let Some(path) = current_snapshot_path(&SNAPSHOT_PATH.lock()) {
        match outer.as_ref().and_then(|o| o.snapshot.as_ref()) {
            Some(kept) => {
                let caught = caught_key.as_ref().or(ctx.as_ref());
                put_back_snapshot(path, kept, PanicInfo::read_from(path).as_ref(), caught);
            }
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    let Some(reporter) = REPORTER.get() else {
        return;
    };
    // `thread: None` — this panic was CAUGHT, so it is a handled error
    // regardless of which thread it happened on; the `thread` field exists to
    // mark an *uncaught* worker-thread panic.
    let report = match ctx {
        Some(c) => PanicReport {
            reason: c.reason,
            file: c.file,
            line: c.line,
            column: c.column,
            frames: c.frames,
            handled: true,
            thread: None,
            snapshot: None,
        },
        // No hook context (hook not installed) — fall back to the payload.
        None => PanicReport {
            reason: payload_message(payload),
            file: None,
            line: 0,
            column: 0,
            frames: Vec::new(),
            handled: true,
            thread: None,
            snapshot: None,
        },
    };
    reporter.report_panic(report);
}

/// Extract a human-readable message from a panic payload.
fn payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "Box<dyn Any>".to_string()
    }
}

/// Capture and resolve the current backtrace as `crash.json` frames, hiding
/// SDK-internal frames.
fn capture_frames() -> Vec<Frame> {
    let mut frames = Vec::new();
    let bt = backtrace::Backtrace::new();
    for frame in bt.frames() {
        for symbol in frame.symbols() {
            let name = symbol
                .name()
                .map(|n| bugsee_core::model::crash::symbol_display(&n))
                .unwrap_or_else(|| "<unknown>".to_string());
            let file = symbol.filename().map(|p| p.to_string_lossy().into_owned());
            let line = symbol.lineno().map(|l| l as i64).unwrap_or(-1);
            // Shared with the handled-error capture path (bugsee/src/frames.rs)
            // so the two cannot drift: an unhidden panic-runtime frame becomes
            // the reported crash site and collapses distinct panics into one
            // group.
            let hidden = bugsee_core::model::crash::is_internal_frame(&name);
            let trace = match (&file, line) {
                (Some(f), l) if l >= 0 => format!("{name} ({f}:{l})"),
                (Some(f), _) => format!("{name} ({f})"),
                (None, _) => name.clone(),
            };
            frames.push(Frame {
                trace,
                hidden,
                data: FrameData {
                    source: file,
                    member_class: None,
                    member: Some(name),
                    line,
                },
            });
        }
    }
    // `unwrap`, an out-of-range index and the like report from inside the
    // standard library: show the application's line that called it.
    bugsee_core::model::crash::hide_panic_origin_frames(&mut frames);
    frames
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn captured_frames_lead_with_hidden_sdk_frames_and_carry_no_hash() {
        let frames = capture_frames();
        assert!(frames.len() > 3, "frames: {frames:?}");
        let leading = frames.iter().take_while(|f| f.hidden).count();
        assert!(leading >= 3, "leading hidden frames: {leading}: {frames:?}");
        for f in &frames {
            let member = f.data.member.as_deref().unwrap_or("");
            assert!(!member.contains("]::"), "crate hash in {member:?}");
        }
    }

    /// A report's reason, file, line and number of frames.
    type Detail = (String, Option<String>, u32, usize);

    #[derive(Default)]
    struct Collector {
        reports: Mutex<Vec<(String, bool, Option<String>)>>,
        /// Per report: reason, file, line, number of frames.
        details: Mutex<Vec<Detail>>,
    }
    impl PanicReporter for Collector {
        fn report_panic(&self, report: PanicReport) {
            self.details.lock().unwrap().push((
                report.reason.clone(),
                report.file.clone(),
                report.line,
                report.frames.len(),
            ));
            self.reports
                .lock()
                .unwrap()
                .push((report.reason, report.handled, report.thread));
        }
    }

    /// `REPORTER` is a `OnceLock` (first install wins) and the hook is global, so
    /// every test in this binary must share ONE collector. Tests run in parallel
    /// against it and filter by their own unique panic message.
    fn collector() -> Arc<Collector> {
        static COLLECTOR: OnceLock<Arc<Collector>> = OnceLock::new();
        let c = COLLECTOR.get_or_init(|| Arc::new(Collector::default()));
        install(c.clone());
        c.clone()
    }

    /// Every report whose reason contains `needle`.
    fn matching(c: &Collector, needle: &str) -> Vec<(String, bool, Option<String>)> {
        c.reports
            .lock()
            .unwrap()
            .iter()
            .filter(|(reason, _, _)| reason.contains(needle))
            .cloned()
            .collect()
    }

    #[test]
    fn guard_contains_panic_and_reports_reason() {
        let c = collector();
        let result = guard(|| {
            panic!("boom in guard");
        });
        assert!(result.is_err(), "panic contained, not propagated");
        assert!(
            !matching(&c, "boom in guard").is_empty(),
            "the caught panic was reported"
        );
    }

    #[test]
    fn guard_passes_through_ok() {
        assert_eq!(guard(|| 2 + 2).unwrap(), 4);
    }

    /// A caught panic must be reported EXACTLY ONCE — by the guard, as handled.
    ///
    /// Regression: the hook reports uncaught worker-thread panics inline, and
    /// cargo runs every test on a *named worker thread*, so without the
    /// guard-depth gate this panic was reported twice (once inline as uncaught,
    /// once by the guard as handled).
    #[test]
    fn caught_panic_on_a_worker_thread_is_reported_once() {
        let c = collector();
        let _ = guard(|| panic!("caught once only"));

        let found = matching(&c, "caught once only");
        assert_eq!(found.len(), 1, "reported exactly once: {found:?}");
        assert!(found[0].1, "a caught panic is handled");
        assert!(
            found[0].2.is_none(),
            "a caught panic carries no uncaught-thread marker"
        );
    }

    /// An UNCAUGHT panic on a worker thread is reported inline by the hook —
    /// nothing catches it and the process survives, so no other path would ever
    /// surface it.
    #[test]
    fn uncaught_worker_thread_panic_is_reported_inline() {
        let c = collector();

        // No `guard` here: let the panic kill the thread, as user code would.
        let handle = std::thread::Builder::new()
            .name("worker-under-test".into())
            .spawn(|| panic!("uncaught on a worker"))
            .unwrap();
        assert!(handle.join().is_err(), "the worker thread died");

        let found = matching(&c, "uncaught on a worker");
        assert_eq!(found.len(), 1, "reported exactly once: {found:?}");
        assert!(
            found[0].1,
            "the process survived, so it is a non-fatal error, not a crash"
        );
        assert_eq!(
            found[0].2.as_deref(),
            Some("worker-under-test"),
            "annotated with the thread that died"
        );
    }

    #[test]
    fn guard_depth_is_restored_after_an_unwinding_panic() {
        assert!(!guard_active());
        let _ = guard(|| panic!("unwind through the guard"));
        assert!(!guard_active(), "depth restored on the panicking path");
    }

    #[test]
    fn the_header_is_persisted_before_the_backtrace_is_captured() {
        let writes = std::cell::RefCell::new(Vec::<(String, usize, bool)>::new());
        let sink = |s: &PanicInfo, rewrite: Option<i64>| {
            writes
                .borrow_mut()
                .push((s.reason.clone(), s.frames.len(), rewrite.is_some()));
            true
        };
        let (frames, _) = persist_snapshot(
            "header first",
            Some("a.rs"),
            7,
            3,
            || {
                // A capture that dies here (it allocates and resolves symbols)
                // must find the evidence already stored.
                assert_eq!(
                    *writes.borrow(),
                    vec![("header first".to_string(), 0, false)]
                );
                vec![Frame {
                    trace: "f".into(),
                    hidden: false,
                    data: FrameData {
                        source: None,
                        member_class: None,
                        member: Some("f".into()),
                        line: -1,
                    },
                }]
            },
            &sink,
        );
        assert_eq!(frames.len(), 1);
        assert_eq!(
            *writes.borrow(),
            vec![
                ("header first".to_string(), 0, false),
                ("header first".to_string(), 1, true)
            ],
            "the snapshot is then rewritten with the frames"
        );
    }

    #[test]
    fn a_rewrite_leaves_another_panics_snapshot_alone() {
        let info = |reason: &str, timestamp| PanicInfo {
            reason: reason.into(),
            file: None,
            line: 0,
            column: 0,
            timestamp,
            frames: Vec::new(),
        };
        // Its own header, or nothing left (a caught panic deleted it): replace.
        let own = info("a", 6);
        assert!(rewrite_may_replace(Some(&info("a", 5)), 5, &own));
        assert!(rewrite_may_replace(None, 5, &own));
        // Another thread's panic wrote since: keep it.
        assert!(!rewrite_may_replace(Some(&info("b", 9)), 5, &own));
        assert!(!rewrite_may_replace(Some(&info("a", 9)), 5, &own));
        // Same message and millisecond, another place in the code.
        let mut elsewhere = info("a", 5);
        elsewhere.line = 7;
        assert!(!rewrite_may_replace(Some(&elsewhere), 5, &own));
    }

    #[test]
    fn a_header_that_did_not_land_is_followed_by_a_plain_write() {
        let seen = std::cell::RefCell::new(Vec::new());
        let sink = |_: &PanicInfo, rewrite: Option<i64>| {
            seen.borrow_mut().push(rewrite.is_some());
            false
        };
        let frame = Frame {
            trace: "f".into(),
            hidden: false,
            data: FrameData {
                source: None,
                member_class: None,
                member: Some("f".into()),
                line: -1,
            },
        };
        persist_snapshot("x", None, 0, 0, || vec![frame], &sink);
        assert_eq!(*seen.borrow(), vec![false, false]);
    }

    /// What the reporter is told about the snapshot is what is on disk: the
    /// rewrite's time, the header's when the rewrite did not land, nothing when
    /// neither did.
    #[test]
    fn persisting_returns_the_identity_of_the_snapshot_that_landed() {
        let frame = || {
            std::thread::sleep(std::time::Duration::from_millis(5));
            vec![Frame {
                trace: "f".into(),
                hidden: false,
                data: FrameData {
                    source: None,
                    member_class: None,
                    member: None,
                    line: -1,
                },
            }]
        };
        for (header_lands, rewrite_lands) in [(true, true), (true, false), (false, false)] {
            let disk = std::cell::RefCell::new(None::<PanicInfo>);
            let sink = |s: &PanicInfo, rewrite: Option<i64>| {
                let lands = if s.frames.is_empty() && rewrite.is_none() {
                    header_lands
                } else {
                    rewrite_lands
                };
                if lands {
                    *disk.borrow_mut() = Some(s.clone());
                }
                lands
            };
            let (_, stored) = persist_snapshot("x", Some("a.rs"), 1, 2, frame, &sink);
            let disk = disk.borrow();
            assert_eq!(stored.is_some(), disk.is_some());
            if let (Some(stored), Some(disk)) = (stored, disk.as_ref()) {
                assert!(stored.same_panic(disk), "{stored:?} vs {disk:?}");
                assert!(stored.frames.is_empty());
            }
        }
    }

    #[test]
    fn write_snapshot_at_keeps_another_panics_snapshot_and_recreates_a_deleted_one() {
        let dir = std::env::temp_dir().join(format!(
            "bugsee-panic-write-{}",
            bugsee_core::util::random_hex(6)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("panic_info.bgsfile");
        let info = |reason: &str, timestamp| PanicInfo {
            reason: reason.into(),
            file: None,
            line: 0,
            column: 0,
            timestamp,
            frames: Vec::new(),
        };
        // Own header, then the rewrite replaces it.
        assert!(write_snapshot_at(&path, &info("mine", 5), None));
        assert!(write_snapshot_at(&path, &info("mine", 6), Some(5)));
        assert_eq!(PanicInfo::read_from(&path).unwrap().timestamp, 6);
        // Another panic wrote meanwhile: the rewrite leaves it.
        assert!(write_snapshot_at(&path, &info("theirs", 9), None));
        assert!(!write_snapshot_at(&path, &info("mine", 10), Some(5)));
        assert_eq!(PanicInfo::read_from(&path).unwrap().reason, "theirs");
        // A caught panic deleted it: the rewrite recreates it.
        std::fs::remove_file(&path).unwrap();
        assert!(write_snapshot_at(&path, &info("mine", 11), Some(5)));
        assert_eq!(PanicInfo::read_from(&path).unwrap().reason, "mine");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_notice_is_recorded_unless_all_three_conditions_hold() {
        let r = "panic in a destructor during cleanup";
        let core = Some("/rustc/x/library/core/src/panicking.rs");
        assert!(should_skip_notice(r, core, true, || true));
        assert!(
            !should_skip_notice(r, core, false, || true),
            "foreign exception"
        );
        assert!(
            !should_skip_notice(r, core, true, || false),
            "snapshot gone"
        );
        assert!(!should_skip_notice(r, Some("src/lib.rs"), true, || true));
        // An ordinary panic never looks for the snapshot.
        assert!(!should_skip_notice("boom", core, true, || unreachable!()));
    }

    #[test]
    fn a_caught_panic_owns_only_its_own_snapshot() {
        let ctx = CapturedContext {
            reason: "nested".into(),
            file: Some("a.rs".into()),
            line: 4,
            column: 9,
            frames: Vec::new(),
        };
        let mut on_disk = PanicInfo {
            reason: "nested".into(),
            file: Some("a.rs".into()),
            line: 4,
            column: 9,
            timestamp: 1,
            frames: Vec::new(),
        };
        assert!(is_snapshot_of(&on_disk, &ctx));
        on_disk.line = 5;
        assert!(!is_snapshot_of(&on_disk, &ctx), "another location");
        on_disk.line = 4;
        assert!(may_restore_outer(Some(&on_disk), Some(&ctx)));
        assert!(may_restore_outer(None, Some(&ctx)), "deleted or unreadable");
        assert!(may_restore_outer(Some(&on_disk), None), "no context");
        on_disk.reason = "outer".into();
        assert!(!is_snapshot_of(&on_disk, &ctx), "another panic");
        assert!(!may_restore_outer(Some(&on_disk), Some(&ctx)));
    }

    #[test]
    fn only_this_threads_own_snapshot_is_kept_as_the_outer_one() {
        let ctx = CapturedContext {
            reason: "outer".into(),
            file: Some("a.rs".into()),
            line: 1,
            column: 2,
            frames: Vec::new(),
        };
        let snap = |reason: &str| PanicInfo {
            reason: reason.into(),
            file: Some("a.rs".into()),
            line: 1,
            column: 2,
            timestamp: 1,
            frames: Vec::new(),
        };
        assert!(owned_snapshot(Some(snap("outer")), Some(&ctx)).is_some());
        assert!(owned_snapshot(Some(snap("other thread")), Some(&ctx)).is_none());
        assert!(owned_snapshot(Some(snap("outer")), None).is_none());
        assert!(owned_snapshot(None, Some(&ctx)).is_none());
    }

    /// The one report whose reason contains `needle`: its file, line and frames.
    fn detail(c: &Collector, needle: &str) -> Detail {
        let found: Vec<_> = c
            .details
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.0.contains(needle))
            .cloned()
            .collect();
        assert_eq!(found.len(), 1, "exactly one report for {needle}: {found:?}");
        found[0].clone()
    }

    /// The line a `panic!("... {}", line!())` was raised on, from its reason.
    fn line_in(reason: &str) -> u32 {
        reason.rsplit(' ').next().unwrap().parse().unwrap()
    }

    /// A destructor holding a guard that catches a panic of its own.
    struct PanicsInAGuard(&'static str);
    impl Drop for PanicsInAGuard {
        fn drop(&mut self) {
            let name = self.0;
            let _ = guard(|| panic!("{name} {}", line!()));
        }
    }

    /// The outer panic, caught by an enclosing guard after a nested guard caught a
    /// panic during its unwind, is reported with its own location and frames; the
    /// nested panic is a second, independent report with its own.
    #[test]
    fn an_outer_panic_keeps_its_context_across_a_nested_guard() {
        let c = collector();
        let _ = guard(|| {
            let _d = PanicsInAGuard("ctx-nested-a");
            panic!("ctx-outer-a {}", line!())
        });
        let outer = detail(&c, "ctx-outer-a");
        let nested = detail(&c, "ctx-nested-a");
        assert!(outer.1.is_some(), "the outer panic keeps its file");
        assert_eq!(outer.2, line_in(&outer.0), "and its line");
        assert!(outer.3 > 0, "and its frames");
        assert_eq!(nested.2, line_in(&nested.0), "the nested one has its own");
        assert_ne!(outer.2, nested.2);
        assert!(nested.3 > 0);
        for r in [&outer.0, &nested.0] {
            assert!(matching(&c, r).iter().all(|(_, handled, _)| *handled));
        }
    }

    /// A guard nested inside another guard, during an unwind: each panic is
    /// reported with its own context, and the outermost is not lost.
    #[test]
    fn a_guard_nested_in_a_guard_during_an_unwind_keeps_every_context() {
        struct MiddleGuard;
        impl Drop for MiddleGuard {
            fn drop(&mut self) {
                let _ = guard(|| {
                    let _inner = PanicsInAGuard("ctx-inner-b");
                    panic!("ctx-middle-b {}", line!())
                });
            }
        }
        let c = collector();
        let _ = guard(|| {
            let _d = MiddleGuard;
            panic!("ctx-outer-b {}", line!())
        });
        for name in ["ctx-outer-b", "ctx-middle-b", "ctx-inner-b"] {
            let d = detail(&c, name);
            assert!(d.1.is_some(), "{name} keeps its file");
            assert_eq!(d.2, line_in(&d.0), "{name} keeps its line");
            assert!(d.3 > 0, "{name} keeps its frames");
        }
    }

    /// A nested panic the guarded closure catches by itself (a plain
    /// `catch_unwind`) does not replace the outer panic's context either.
    #[test]
    fn a_nested_panic_caught_without_a_guard_leaves_the_outer_context_alone() {
        struct CatchesPlainly;
        impl Drop for CatchesPlainly {
            fn drop(&mut self) {
                let _ = guard(|| {
                    let _ = panic::catch_unwind(|| panic!("ctx-plain-c {}", line!()));
                });
            }
        }
        let c = collector();
        let _ = guard(|| {
            let _d = CatchesPlainly;
            panic!("ctx-outer-c {}", line!())
        });
        let outer = detail(&c, "ctx-outer-c");
        assert_eq!(outer.2, line_in(&outer.0), "the outer panic's own line");
        assert!(outer.3 > 0);
        assert!(matching(&c, "ctx-plain-c").is_empty(), "never reported");
    }

    #[test]
    fn no_frames_means_one_write() {
        let writes = std::cell::Cell::new(0);
        let sink = |_: &PanicInfo, _: Option<i64>| {
            writes.set(writes.get() + 1);
            true
        };
        persist_snapshot("x", None, 0, 0, Vec::new, &sink);
        assert_eq!(writes.get(), 1);
    }

    #[test]
    fn only_the_runtimes_own_cut_short_notice_is_skipped() {
        let core = Some("/rustc/abc/library/core/src/panicking.rs");
        assert!(is_unwind_cut_short_notice(
            "panic in a destructor during cleanup",
            core
        ));
        assert!(is_unwind_cut_short_notice(
            "panic in a function that cannot unwind",
            Some(r"C:\rustc\library\core\src\panicking.rs")
        ));
        // The same words from user code are an ordinary panic.
        assert!(!is_unwind_cut_short_notice(
            "panic in a destructor during cleanup",
            Some("src/main.rs")
        ));
        assert!(!is_unwind_cut_short_notice("boom", core));
        assert!(!is_unwind_cut_short_notice(
            "panic in a destructor during cleanup",
            Some("x/mycore/src/panicking.rs")
        ));
        assert!(!is_unwind_cut_short_notice(
            "panic in a destructor during cleanup",
            None
        ));
    }

    /// Pins that `payload_message` only downcasts (`&str` / `String`) and names
    /// anything else. The panicking-`Display` scenarios themselves are the
    /// `double_panic_display` and `panic_message_display_panics` end-to-end cases.
    #[test]
    fn a_payload_type_whose_display_panics_is_never_formatted() {
        struct Hostile;
        impl std::fmt::Display for Hostile {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("display of the payload panics")
            }
        }
        let c = collector();
        // A thread of its own name: other tests panic with non-string payloads too.
        std::thread::Builder::new()
            .name("hostile-display-payload".into())
            // Not guarded: a worker thread that dies is reported with its name.
            .spawn(|| std::panic::panic_any(Hostile))
            .unwrap()
            .join()
            .expect_err("the thread panicked");
        let found: Vec<_> = matching(&c, "Box<dyn Any>")
            .into_iter()
            .filter(|(_, _, thread)| thread.as_deref() == Some("hostile-display-payload"))
            .collect();
        assert_eq!(found.len(), 1, "the panic was reported once: {found:?}");
    }

    /// The runtime's notice is skipped only when the hook already ran for a panic
    /// on this thread; one raised by a foreign exception has nothing before it.
    #[test]
    fn a_cut_short_notice_is_only_skippable_after_a_panic_on_this_thread() {
        let _ = collector();
        std::thread::spawn(|| {
            assert!(!panicked_before_on_this_thread(), "fresh thread");
            let _ = panic::catch_unwind(|| panic!("seen by the hook"));
            assert!(panicked_before_on_this_thread(), "the hook ran here");
        })
        .join()
        .unwrap();
    }

    /// The check must still work while thread-locals with destructors (such as
    /// `LAST_PANIC`) are being torn down, and a `guard` must clear it.
    #[test]
    fn the_prior_panic_check_survives_teardown_and_a_guard_clears_it() {
        struct Probe(std::sync::mpsc::Sender<bool>);
        impl Drop for Probe {
            fn drop(&mut self) {
                let _ = self.0.send(panicked_before_on_this_thread());
            }
        }
        thread_local! {
            static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
        }
        let _ = collector();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Registered before `LAST_PANIC` (which the hook first uses), so it is
            // destroyed after it: thread-locals go in reverse order of registration.
            PROBE.with(|p| *p.borrow_mut() = Some(Probe(tx)));
            let _ = guard(|| panic!("consumed by a guard"));
            assert!(!panicked_before_on_this_thread(), "a guard clears it");
            let _ = panic::catch_unwind(|| panic!("left set"));
            assert!(panicked_before_on_this_thread());
        })
        .join()
        .unwrap();
        assert!(rx.recv().unwrap(), "readable during thread-local teardown");
    }
}
