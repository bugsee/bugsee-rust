//
//  lib.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Native fatal-crash capture.
//!
//! Installs a process crash handler that, on a fatal signal/exception, writes a tiny **async-signal-safe** crash-info marker
//! next to the current session's capture parts, then lets default handling
//! terminate the process. The marker is picked up on the next launch by
//! `bugsee-core`'s recovery path, which builds the thin native `crash.json`.
//!
//! The crash-time path does no allocation, locking, or formatting through the
//! standard library — only stack buffers and raw `open`/`write`/`close`.
//!
//! See `DESIGN.md` §5, §9, §12.

//! # Coexisting with a host runtime
//!
//! Runtimes embedding the SDK (CLR, JVM, V8, Dart, Ruby…) fault on purpose and
//! recover. The guarantees, per platform:
//!
//! * **Linux/Android/macOS** — the SDK installs *over* the existing handlers and calls
//!   the previous one itself. A cheap marker header (signal, address, time) is
//!   written first; the stack is unwound only if the host *declines* (restores the
//!   default action), so a host that recovers hundreds of faults a second pays
//!   almost nothing. If the host recovers, the marker is **deleted** — unless
//!   another thread has written its own since — and the SDK stays armed. A
//!   handler installed *after* the SDK sits in front of it and the SDK never sees
//!   what it handles; one that declines by calling down the chain still gets a
//!   full report. A fault that looks like a stack overflow is unwound first,
//!   because Rust's own handler for it ends in `abort()`.
//!
//!   Stack overflow needs an alternate signal stack on the faulting thread. The
//!   SDK sets one up on the thread that installs it. Rust's standard library
//!   does for the threads it spawns, but only in a Rust executable: when the SDK
//!   is loaded into a C, C++ or other host, even Rust threads have none, and so
//!   do threads that host creates. An overflow on such a thread kills the process
//!   without a marker (the next launch sees only an abnormal exit). A thread
//!   calls [`prepare_current_thread`] early in its life to be covered (the `bugsee`
//!   facade and the C ABI expose it, and the threads the SDK starts itself make the
//!   call). Android's C library already gives every thread a small one, which the
//!   handler then works within. Windows has no equivalent yet.
//!
//!   Limits: `SIGABRT` is always treated as fatal. A host that ends the process
//!   from inside its own handler (its own dump, then `_exit`) leaves a marker
//!   with a header but no frames. A host that leaves its handler by `siglongjmp`
//!   keeps the marker (it is discarded if the session ends cleanly). On macOS a
//!   signal that was merely *sent* is delivered with the siginfo of a fault, so
//!   `si_code` cannot tell them apart. On Apple arm64 the saved exception state
//!   proves most sent signals (the thread was in a system call, such as the
//!   `kill` or `pthread_kill` that sent it); where it does not (a signal that
//!   lands while the thread runs user code, and every Apple x86_64 target) a host
//!   that swallows one by resetting the default action leaves a marker (same
//!   cleanup).
//! * **Windows** — reporting happens in the unhandled-exception filter, which
//!   runs only after every structured handler declined, so a fault a host
//!   recovers from there never reaches it. The hooks (written here, not taken
//!   from a crate) stay armed after an event the process survives, so later heap
//!   corruption and CRT aborts are still seen. The CRT
//!   `abort()`, invalid-parameter, purecall and heap-corruption paths are hooked
//!   too, and each chains to what the host had installed: a host's
//!   invalid-parameter handler that returns lets the process go on (the marker
//!   written for the event is removed), and a host `SIGABRT` function is called. A `SIGABRT` is always
//!   treated as fatal (its marker stays, and it is discarded if the session ends
//!   cleanly), and an event a host may recover does not flush in-flight entries.
//!   Rust's own `abort()` (and so an aborting panic) and any other
//!   fast-fail (`int 0x29`) end the process without reaching any in-process
//!   handler: those are reported from the panic snapshot when one exists, and as
//!   an abnormal exit otherwise. The full table is in DESIGN.md section 12.
//!
//! # Choosing which crashes are intercepted
//!
//! [`CrashSignals`] (carried by [`BackendConfig`]) selects the kinds. On Unix a
//! signal whose bit is clear is never passed to `sigaction`, so its previous owner
//! keeps it untouched. On Windows an event of an unselected kind passes on with
//! nothing recorded, and with `ABRT` clear the CRT hooks are not installed. `NONE`
//! installs nothing. See [`CrashSignals::resolve`] for the value rules.
//!
//! Three more kinds are optional signals on Unix and nothing on Windows: `SYS`
//! (in the default set) and the opt-in `QUIT` and `PIPE`. None is installed over
//! `SIG_IGN`; `SYS` is also left alone when any other handler already owns it (a
//! sandbox; on Android the handler is the platform's crash dumper and is chained
//! to), while `QUIT` and `PIPE` are chained to like the fault signals; `QUIT`
//! is ignored on Android, where the runtime owns it. A `seccomp` kill action ends
//! the process (`SECCOMP_RET_KILL_PROCESS`) or the calling thread
//! (`SECCOMP_RET_KILL_THREAD`) with `SIGSYS` before any handler runs, which no
//! in-process code can observe.
//!
//! # Supported platforms
//!
//! Linux, Android, macOS and Windows. Unix targets use the SDK's own signal
//! handler; the Windows hooks are the SDK's own too. Neither has an
//! iOS (or tvOS/watchOS) backend, so on every other target this crate compiles to a stub whose [`install`] returns
//! an `Unsupported` error — the facade treats that as "no native capture"
//! rather than failing the build, which is what lets the iOS C ABI link at all.
//! Native crash capture for iOS needs its own backend; it is not provided here.

#[cfg(any(windows, test))]
mod cxx_exception;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows",
    test
))]
mod sinks;
#[cfg(windows)]
mod windows_hooks;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
mod modules;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
mod budget;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
mod policy;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
mod imp {
    use bugsee_native_api::CrashSignals;

    #[cfg(unix)]
    use self::posix::WRITER;
    #[cfg(any(unix, windows))]
    use crate::budget::Watchdog;
    #[cfg(windows)]
    use crate::budget::TEST_WEDGE_HANDLER;
    #[cfg(windows)]
    pub use crate::budget::{wedge_handler_for_test, WATCHDOG_EXIT_CODE};
    #[cfg(windows)]
    use crate::cxx_exception;
    #[cfg(windows)]
    use crate::policy::{accepts_code, exception_to_signal};
    #[cfg(any(unix, windows))]
    use crate::sinks::SinkSet;
    #[cfg(windows)]
    use crate::windows_hooks::{self, CrashContext};
    #[cfg(any(unix, windows))]
    use bugsee_native_api::{CrashEvent, EvidenceSink, FrameDemand, Outcome, Ticket};
    #[cfg(unix)]
    use bugsee_native_api::{EventKind, Origin, SetTicket};

    /// Max crashing-thread frames captured for the dedup signature.
    // Gated to the platforms whose handler actually captures frames. Widening
    // this cfg is part of adding Windows native capture — the helper is needed
    // verbatim there, so it is gated rather than `allow(dead_code)`d.
    #[cfg(any(
        windows,
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android"
    ))]
    const MAX_FRAMES: usize = 64;
    #[cfg(any(unix, windows))]
    use bugsee_evidence::format::{crash_info, ByteWriter};
    // `MODULES_NAME`: the module-map file (base→name) written next to `crash_info.bgsfile`
    // at install time and read back by recovery to turn crash-time frame PCs into
    // stable module offsets. Defined once, in the evidence layout.
    use bugsee_evidence::layout::MODULES_NAME;

    /// Keeps the in-process crash handler installed for its lifetime (dropping it
    /// puts the previously installed handlers back).
    #[cfg(windows)]
    pub(crate) struct InProcessGuard {
        _private: (),
    }

    #[cfg(windows)]
    impl Drop for InProcessGuard {
        fn drop(&mut self) {
            windows_hooks::uninstall();
            track_stop();
        }
    }

    /// Keeps the in-process crash handler installed for its lifetime (dropping it
    /// puts the previously installed handlers back).
    #[cfg(unix)]
    pub(crate) struct InProcessGuard {
        _private: (),
    }

    #[cfg(unix)]
    impl Drop for InProcessGuard {
        fn drop(&mut self) {
            posix::uninstall();
            track_stop();
        }
    }

    impl bugsee_native_api::BackendGuard for InProcessGuard {}

    /// What installing with no crash kinds selected returns.
    struct NoopGuard;
    impl bugsee_native_api::BackendGuard for NoopGuard {}

    /// The in-process backend: a POSIX signal handler (on macOS too: there
    /// is no Mach exception handler) or, on Windows, an unhandled-exception filter
    /// and a vectored handler with CRT hooks, written in Rust, that writes an
    /// async-signal-safe marker for next-launch recovery. Needs no helper process
    /// and no third-party native code, which is why it is the default wherever
    /// nothing better exists.
    pub struct InProcessBackend;

    impl bugsee_native_api::CrashBackend for InProcessBackend {
        fn name(&self) -> &'static str {
            "in-process"
        }

        fn install(
            &self,
            config: &bugsee_native_api::BackendConfig,
        ) -> std::io::Result<Box<dyn bugsee_native_api::BackendGuard>> {
            // `NONE` installs nothing at all (the facade does not even ask), so the
            // configured sinks and observers are never called.
            let signals = crate::effective_signals(config.crash_signals.resolve());
            if signals == CrashSignals::NONE {
                return Ok(Box::new(NoopGuard));
            }
            let guard = install_in_process(config, signals)?;
            Ok(Box::new(guard))
        }
    }

    /// The marker path the handler writes to, behind an atomic so [`rebind`] can
    /// retarget a live handler (a fork child must not write into its parent's
    /// session). A load is async-signal-safe; the buffers are leaked on purpose,
    /// because a handler running on another thread may still be reading the old
    /// one, and a path is a few dozen bytes.
    static MARKER_PATH: std::sync::atomic::AtomicPtr<Vec<PathChar>> =
        std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

    /// In a `fork()` child the inherited marker path points into the PARENT's
    /// session. Until the child installs its own handler, a crash would write there
    /// and be recovered as the parent's — so the hook clears the path (an atomic
    /// store, the one thing a multithreaded child may safely do) and the handler
    /// then records nothing rather than something misattributed. The published sink
    /// set takes the same hook: the sinks and observers in it (and in the retired
    /// ones and the overflow stack) release what they share with the parent and the
    /// pointer is cleared, so the child's handler has no secondary sink to call (see `sinks::fork_child`).
    #[cfg(unix)]
    fn install_fork_hook() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            extern "C" fn child() {
                MARKER_PATH.store(std::ptr::null_mut(), std::sync::atomic::Ordering::Release);
                crate::modules::fork_child();
                #[cfg(any(target_os = "linux", target_os = "android"))]
                track::fork_child();
                #[cfg(any(target_os = "linux", target_os = "android"))]
                pivot::fork_child();
                posix::fork_child();
                crate::sinks::fork_child();
            }
            // SAFETY: registers a plain `extern "C"` fn that only does atomic
            // operations and calls the sinks' own async-signal-safe
            // `after_fork_child`. Failure (ENOMEM) just leaves the hook uninstalled.
            unsafe {
                libc::pthread_atfork(None, None, Some(child));
            }
        });
    }

    fn publish_marker_path(path: &std::path::Path) {
        let leaked = Box::into_raw(Box::new(path_to_cbytes(path)));
        MARKER_PATH.store(leaked, std::sync::atomic::Ordering::Release);
    }

    /// Install the native crash handler, writing the marker to `crash_info_path` on
    /// a fatal crash. Keep the returned guard alive for the handler to stay active.
    fn install_in_process(
        config: &bugsee_native_api::BackendConfig,
        signals: CrashSignals,
    ) -> std::io::Result<InProcessGuard> {
        let crash_info_path = config.crash_info_path.clone();
        // Refused before anything is published, so a bad configuration leaves the
        // running handler (if any) as it was.
        let sinks: &'static SinkSet = Box::leak(Box::new(build_sink_set(config)?));
        #[cfg(unix)]
        install_fork_hook();
        publish_marker_path(&crash_info_path);

        // The deadline thread must exist BEFORE a crash: creating a thread inside an
        // exception handler can deadlock on the loader lock.
        #[cfg(windows)]
        Watchdog::start();

        // Fill the module table NOW and keep it current from here on: `dyld`,
        // `dl_iterate_phdr` and the Windows module calls take the loader lock, so
        // none of them can run at crash time. The handler only reads the table
        // (see `modules.rs`), and recovery joins the bases with the crash-time frame
        // PCs to derive ASLR-invariant offsets. The file written here is the list
        // as of install: what stays on disk if the process dies without the
        // handler running, and what the handler replaces when it does.
        track_start();
        if let Some(dir) = crash_info_path.parent() {
            write_modules_file(&dir.join(MODULES_NAME));
        }

        #[cfg(unix)]
        {
            resolve_abort_message_slot();
            posix::install(signals.bits(), sinks).inspect_err(|_| track_stop())?;
            Ok(InProcessGuard { _private: () })
        }
        #[cfg(windows)]
        {
            let selection = windows_hooks::Selection {
                bits: signals.bits(),
                // With `ABRT` clear the CRT hooks (abort, invalid parameter,
                // purecall, heap corruption) are not installed at all.
                crt_hooks: signals.contains(CrashSignals::ABRT),
                accepts: accepts_code,
            };
            windows_hooks::install(sinks, handle_event, selection).map_err(|e| {
                // Never published: nothing can be using it.
                sinks.release_owned();
                track_stop();
                std::io::Error::new(e.kind(), format!("crash handler attach failed: {e}"))
            })?;
            Ok(InProcessGuard { _private: () })
        }
    }

    /// The Windows hooks' callback: runs once per event, on the faulting thread.
    /// Never claims the event - every hook continues to the previous handler, or
    /// the default action, so the process terminates as it would have (and a host
    /// reporter also sees it).
    ///
    /// Builds the [`CrashEvent`] and drives the sink set: `begin` (the header),
    /// then, for an event the process is not expected to survive, the fixed fatal
    /// sequence of [`SinkSet::fatal`]; for one the host may recover from, the
    /// frames only (no decision is made here: the hooks' settle point retracts the
    /// event if the host recovers). Records the event's ticket and its
    /// faulting thread for that settle point.
    #[cfg(windows)]
    fn handle_event(sinks: &'static SinkSet, cc: &CrashContext) {
        // The watchdog ends the process when the handler overruns its budget, which
        // is only right for an event the process is not expected to survive. For one
        // the host may recover, a slow marker write must not kill a healthy process.
        let watchdog = (!cc.may_recover).then(Watchdog::arm);
        // SAFETY: `cc` was built by the hooks from the OS's exception pointers, and
        // the hooks call this with their owner lock held.
        let ev = unsafe { build_event(cc) };
        let t = sinks.begin(ev);
        if cc.may_recover {
            sinks.unwind(ev, &t);
        } else {
            // The flush marks the runtime as dying for good, so only a dying
            // process runs it, and only when there was a marker to complete.
            sinks.fatal(ev, &t, false, !t.get(0).is_none());
        }
        windows_hooks::record_ticket(ev.tid, &t);
        if let Some(watchdog) = watchdog {
            watchdog.disarm();
        }
    }

    /// Where the event being handled lives. The hooks serve one event at a time
    /// (their owner lock is held for the whole callback, and a fault inside the
    /// callback passes through instead of re-entering), so one slot is enough, and
    /// keeping the event here rather than on the stack keeps the handler's frames
    /// no deeper than before the sink set.
    #[cfg(windows)]
    struct EventSlot(core::cell::UnsafeCell<core::mem::MaybeUninit<CrashEvent>>);

    // SAFETY: only written and read by the thread that holds the hooks' owner lock.
    #[cfg(windows)]
    unsafe impl Sync for EventSlot {}

    #[cfg(windows)]
    static EVENT_SLOT: EventSlot =
        EventSlot(core::cell::UnsafeCell::new(core::mem::MaybeUninit::uninit()));

    /// The Windows [`CrashEvent`] of a hook's [`CrashContext`], built in
    /// [`EVENT_SLOT`].
    ///
    /// # Safety
    /// `cc.exception_pointers` is null or valid (the hooks' own contract), and the
    /// caller holds the hooks' owner lock, so no other thread uses the slot, and drops
    /// the returned reference before the callback returns (the lock is released
    /// after that).
    #[cfg(windows)]
    #[inline(never)]
    unsafe fn build_event(cc: &CrashContext) -> &'static CrashEvent {
        let mut pc = 0usize;
        if !cc.exception_pointers.is_null() {
            let record = unsafe { (*cc.exception_pointers).ExceptionRecord };
            if !record.is_null() {
                pc = unsafe { (*record).ExceptionAddress } as usize;
            }
        }
        let ev = CrashEvent {
            kind: cc.kind,
            origin: cc.origin,
            may_recover: cc.may_recover,
            frames: FrameDemand::Full,
            signo: exception_to_signal(cc.exception_code),
            // Mirrors POSIX `si_code`, which Windows has no equivalent of: the access
            // type IS available in ExceptionInformation[0], but putting it in a field
            // consumers read as an si_code would be a wrong answer in a right-shaped
            // slot.
            code: 0,
            native_code: cc.exception_code,
            address: unsafe { fault_address(cc) },
            pc,
            fp: 0,
            sp: 0,
            tid: unsafe { win32::GetCurrentThreadId() },
            fault_seq: u64::from(cc.seq),
            // The writer stamps the time when it writes the header.
            time_ms: 0,
            saved: core::ptr::null(),
            ctx: cc.exception_pointers.cast(),
        };
        // SAFETY: per the contract, nobody else uses the slot; it is initialised here
        // and stays so (an event is `Copy`, with no destructor).
        unsafe { (*EVENT_SLOT.0.get()).write(ev) }
    }

    /// The primary sink: writes `crash_info.bgsfile` at the marker path. `begin`
    /// reads the path from [`MARKER_PATH`], so a rebound handler writes to its new
    /// session, and the event's ticket carries it from there on; the writer itself
    /// holds no state.
    #[cfg(windows)]
    pub(crate) struct InProcessWriter;

    #[cfg(windows)]
    static WRITER: InProcessWriter = InProcessWriter;

    #[cfg(windows)]
    impl InProcessWriter {
        /// The marker path published right now, if any (read by `begin`, and by a
        /// `commit` under `Ticket::NONE`, which has no event path to follow).
        fn current_path() -> Option<&'static Vec<PathChar>> {
            let path = MARKER_PATH.load(std::sync::atomic::Ordering::Acquire);
            // SAFETY: only ever a leaked `Box<Vec<_>>`, never freed.
            (!path.is_null()).then(|| unsafe { &*path })
        }

        /// The path an event's ticket names: the one `begin` wrote its header to,
        /// whatever has been published since (a handler that is rebound mid-event
        /// must not split one event over two sessions).
        ///
        /// # Safety
        /// `t` is `NONE` or a ticket this writer's `begin` returned.
        unsafe fn path_of(t: Ticket) -> Option<&'static [PathChar]> {
            if t.is_none() {
                return None;
            }
            // SAFETY: per the contract, `t` holds the address of a leaked
            // `Vec<PathChar>` (see `begin`), which is never freed.
            Some(unsafe { &*(t.raw() as usize as *const Vec<PathChar>) }.as_slice())
        }
    }

    /// `begin` is the header, `unwind` the frames, `commit` finalises (there is
    /// nothing left to do on Windows: the flush belongs to [`SinkSet::fatal`]) and
    /// `retract` removes the marker. There is no in-flight count on Windows (the
    /// hooks serialise events under their owner lock), so `end` stays a no-op. A
    /// ticket is the address of the leaked marker path the header went to, so every
    /// later call of the event acts on that same file; it is `NONE` when no path
    /// was published.
    // SAFETY: class S. `begin` and `retract` do raw `CreateFileW`, `WriteFile` and
    // `DeleteFileW` calls on fixed buffers; `unwind` (and a `commit` under
    // `Ticket::NONE`) walks the stack, best effort.
    #[cfg(windows)]
    unsafe impl EvidenceSink for InProcessWriter {
        #[inline(never)]
        fn begin(&self, ev: &CrashEvent) -> Ticket {
            let Some(path) = Self::current_path() else {
                return Ticket::NONE;
            };
            if TEST_WEDGE_HANDLER.load(core::sync::atomic::Ordering::SeqCst) {
                loop {
                    core::hint::spin_loop();
                }
            }
            // Header first and independently: it must survive even if the capture
            // after it faults (F29).
            unsafe { write_header(path, ev) };
            Ticket::from_raw(path as *const Vec<PathChar> as usize as u64)
        }

        #[inline(never)]
        fn unwind(&self, ev: &CrashEvent, t: Ticket) {
            // SAFETY: the ticket came from `begin` (the sink set only hands a sink its own).
            if let Some(path) = unsafe { Self::path_of(t) } {
                // Before the walk: this read cannot fault and is bounded, while the
                // walk is the step that can, and what it loses (the frames) it
                // loses alone.
                if ev.native_code as u32 == cxx_exception::CXX_EXCEPTION_CODE {
                    append_cxx_exception(path, ev);
                }
                write_frames(path, ev);
            }
        }

        #[inline(never)]
        fn commit(&self, ev: &CrashEvent, t: Ticket) -> Outcome {
            // Under a ticket the header and the frames are already on disk. With
            // none (no `begin` ran for this event) the whole report is written.
            if t.is_none() {
                if let Some(path) = Self::current_path() {
                    unsafe { write_header(path, ev) };
                    if ev.native_code as u32 == cxx_exception::CXX_EXCEPTION_CODE {
                        append_cxx_exception(path, ev);
                    }
                    write_frames(path, ev);
                }
            }
            Outcome::Done
        }

        #[inline(never)]
        fn retract(&self, _tid: u32, t: Ticket) {
            // SAFETY: as in `unwind`. (The ticket is the marker's own path, and
            // there is one marker at a time, so the thread id adds nothing here.)
            if let Some(path) = unsafe { Self::path_of(t) } {
                discard_marker(path);
            }
        }
    }

    /// For an uncaught C++ exception, append the thrown type and its message
    /// (`cxx_type=`, `cxx_what=`) to the marker. Anything else, and an exception
    /// whose throw data does not read back, appends nothing.
    ///
    /// Out of line so the buffers it holds are gone before the frame walk starts.
    #[cfg(windows)]
    #[inline(never)]
    fn append_cxx_exception(path: &[PathChar], ev: &CrashEvent) {
        const INVALID_HANDLE_VALUE: isize = -1;

        if ev.ctx.is_null() {
            return;
        }
        // SAFETY: `ctx` is the event's `EXCEPTION_POINTERS` (the hooks' contract:
        // null or valid for the whole callback), and its record likewise.
        let record =
            unsafe { (*ev.ctx.cast::<windows_hooks::ExceptionPointers>()).ExceptionRecord };
        if record.is_null() {
            return;
        }
        let record = unsafe { &*record };
        if record.ExceptionCode as u32 != cxx_exception::CXX_EXCEPTION_CODE {
            return;
        }
        let n = (record.NumberParameters as usize).min(record.ExceptionInformation.len());
        let Some(params) = record.ExceptionInformation.get(..n) else {
            return;
        };
        let Some(found) = cxx_exception::read(
            &cxx_exception::OwnProcess,
            cxx_exception::Layout::NATIVE,
            params,
        ) else {
            return;
        };
        let handle = unsafe { open_marker(path, true) };
        if handle as isize == INVALID_HANDLE_VALUE {
            return;
        }
        // One line at a time, each in its own buffer, so one that fails to write
        // costs only itself.
        if !found.type_name().is_empty() {
            let mut w = ByteWriter::new();
            crash_info::cxx_type(&mut w, found.type_name());
            unsafe { write_all(handle, w.as_bytes()) };
        }
        if !found.what().is_empty() {
            let mut w = ByteWriter::new();
            crash_info::cxx_what(&mut w, found.what());
            unsafe { write_all(handle, w.as_bytes()) };
        }
        unsafe { win32::CloseHandle(handle) };
    }

    /// Capture the crashing thread's frames and append them to the marker.
    ///
    /// Always inlined into its caller (`unwind`, which has the same stack frame as
    /// the old `on_crash` and is `inline(never)`), so the walk sees the same number
    /// of handler frames above the host's as before the sink set.
    #[cfg(windows)]
    #[inline(always)]
    fn write_frames(path: &[PathChar], ev: &CrashEvent) {
        let mut frames = [0usize; MAX_FRAMES];
        // The module list before the walk (see the unix `on_crash_frames`).
        // SAFETY: as below.
        unsafe { dump_modules(path) };
        let n = unsafe { capture_frames(ev, &mut frames) };
        if n > 0 {
            unsafe { append_frames(path, &frames[..n]) };
        }
        // SAFETY: as above.
        unsafe { dump_modules(path) };
    }

    /// Replace the module file next to the marker with the module table as it is
    /// now (see the unix `dump_modules`): the table is read without a lock, the
    /// paths are built in stack buffers, the file goes to a temporary name and is
    /// moved over the old one only once whole. `CreateFileW`, `WriteFile` and
    /// `MoveFileExW` take no loader lock and allocate nothing.
    #[cfg(windows)]
    #[inline(never)]
    unsafe fn dump_modules(marker: &[PathChar]) {
        const INVALID_HANDLE_VALUE: isize = -1;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;

        if !crate::modules::changed_since_written() {
            return;
        }
        let generation = crate::modules::generation_now();
        let Some(mut bufs) = DumpBufs::take() else {
            return;
        };
        let DumpBufs { dst, tmp, chunk } = bufs.get();
        if !crate::modules::sibling_path(marker, b"\\/", MODULES_NAME, "", dst)
            || !crate::modules::sibling_path(marker, b"\\/", MODULES_NAME, ".tmp", tmp)
        {
            return;
        }
        let handle = unsafe { open_marker(&tmp[..], false) };
        if handle as isize == INVALID_HANDLE_VALUE {
            return;
        }
        let mut wrote = 0usize;
        let mut ok = true;
        crate::modules::render_with(chunk, |piece| {
            if ok {
                let mut written: u32 = 0;
                let done = unsafe {
                    win32::WriteFile(
                        handle,
                        piece.as_ptr(),
                        piece.len() as u32,
                        &mut written,
                        core::ptr::null_mut(),
                    )
                };
                ok = done != 0 && written as usize == piece.len();
            }
            wrote += piece.len();
        });
        unsafe {
            win32::CloseHandle(handle);
            if ok && wrote > 0 {
                if win32::MoveFileExW(tmp.as_ptr(), dst.as_ptr(), MOVEFILE_REPLACE_EXISTING) != 0 {
                    crate::modules::mark_written(generation);
                }
            } else {
                win32::DeleteFileW(tmp.as_ptr());
            }
        }
    }

    /// The host's own invalid-parameter handler returned, so the process goes on
    /// and the marker written for the event is not a crash: remove it.
    #[cfg(windows)]
    fn discard_marker(path: &[PathChar]) {
        // SAFETY: a leaked, NUL-terminated UTF-16 path, never freed.
        unsafe { win32::DeleteFileW(path.as_ptr()) };
    }

    /// Test-only seams: a tap that mirrors every call on the primary sink (the
    /// primary is not configurable; secondary sinks and observers come in through
    /// `BackendConfig::with_sink` and `with_observer`), and a tap where the
    /// in-flight flush runs. The primary tap is taken when a handler is installed;
    /// the flush tap is read at every flush.
    #[cfg(any(unix, windows))]
    mod test_seams {
        use super::*;
        use std::sync::{Arc, Mutex};

        type Shared = Arc<dyn EvidenceSink + Send + Sync>;

        pub(super) static PRIMARY_TAP: Mutex<Option<Shared>> = Mutex::new(None);
        pub(super) static FLUSH_TAP: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);
        /// Called where a report written after the fault was decided fatal has its
        /// header on disk, before the frames and, where one is staged, before it is
        /// swapped in.
        #[cfg(unix)]
        pub(super) static HEADER_TAP: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);

        /// Called by a thread that starts waiting at the first-wins gate (once).
        #[cfg(unix)]
        pub(super) static GATE_WAIT_TAP: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);
        /// Called where the handler has put itself back after a host left the default
        /// in place, before the report is finished.
        #[cfg(unix)]
        pub(super) static REINSTALL_TAP: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);
        /// Overrides the pause that breaks a run of identical faults, in ms (0 = the
        /// real one).
        #[cfg(unix)]
        pub(super) static REPEAT_GAP_MS: core::sync::atomic::AtomicU32 =
            core::sync::atomic::AtomicU32::new(0);
        /// Overrides how long the gate holds a second thread, in ms (0 = the real one).
        #[cfg(unix)]
        pub(super) static GATE_WAIT_MS: core::sync::atomic::AtomicU32 =
            core::sync::atomic::AtomicU32::new(0);
        /// Overrides the window of a repeat of a fault its host gave up, in ms plus one
        /// (0 = the real one).
        #[cfg(unix)]
        pub(super) static GIVEN_UP_WINDOW_MS: core::sync::atomic::AtomicU32 =
            core::sync::atomic::AtomicU32::new(0);

        #[cfg(unix)]
        #[inline(never)]
        pub(super) fn gate_waiting() {
            let tap = GATE_WAIT_TAP.load(core::sync::atomic::Ordering::SeqCst);
            if tap != 0 {
                // SAFETY: only ever stored from a `fn()` by `tap_gate_wait_for_test`.
                unsafe { core::mem::transmute::<usize, fn()>(tap)() };
            }
        }

        /// Called where the first pass of a fault its host gave up has recorded it,
        /// before it returns.
        #[cfg(unix)]
        pub(super) static NOTED_TAP: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);

        /// Called where another thread's fault, recovered by its host, is about to
        /// take our handler off again.
        #[cfg(unix)]
        pub(super) static UNDO_TAP: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);

        #[cfg(unix)]
        #[inline(never)]
        pub(super) fn before_undo() {
            let tap = UNDO_TAP.load(core::sync::atomic::Ordering::SeqCst);
            if tap != 0 {
                // SAFETY: only ever stored from a `fn()` by `tap_before_undo_for_test`.
                unsafe { core::mem::transmute::<usize, fn()>(tap)() };
            }
        }

        #[cfg(unix)]
        #[inline(never)]
        pub(super) fn given_up_noted() {
            let tap = NOTED_TAP.load(core::sync::atomic::Ordering::SeqCst);
            if tap != 0 {
                // SAFETY: only ever stored from a `fn()` by `tap_given_up_noted_for_test`.
                unsafe { core::mem::transmute::<usize, fn()>(tap)() };
            }
        }

        #[cfg(unix)]
        #[inline(never)]
        pub(super) fn reinstalled() {
            let tap = REINSTALL_TAP.load(core::sync::atomic::Ordering::SeqCst);
            if tap != 0 {
                // SAFETY: only ever stored from a `fn()` by `tap_reinstalled_for_test`.
                unsafe { core::mem::transmute::<usize, fn()>(tap)() };
            }
        }

        #[cfg(unix)]
        #[inline(never)]
        pub(super) fn header_written() {
            let tap = HEADER_TAP.load(core::sync::atomic::Ordering::SeqCst);
            if tap != 0 {
                // SAFETY: only ever stored from a `fn()` by `tap_header_written_for_test`.
                unsafe { core::mem::transmute::<usize, fn()>(tap)() };
            }
        }

        /// The real writer, with every call mirrored to a recording sink first.
        pub(super) struct TappedPrimary {
            pub(super) tap: &'static (dyn EvidenceSink + Send + Sync),
        }

        // SAFETY: test only; forwards to the real writer, after the tap (before it for
        // `end`).
        unsafe impl EvidenceSink for TappedPrimary {
            fn begin(&self, ev: &CrashEvent) -> Ticket {
                let _ = self.tap.begin(ev);
                WRITER.begin(ev)
            }
            fn unwind(&self, ev: &CrashEvent, t: Ticket) {
                self.tap.unwind(ev, t);
                WRITER.unwind(ev, t);
            }
            fn commit(&self, ev: &CrashEvent, t: Ticket) -> Outcome {
                let _ = self.tap.commit(ev, t);
                WRITER.commit(ev, t)
            }
            fn fatal_decided(&self, t: Ticket) {
                self.tap.fatal_decided(t);
                WRITER.fatal_decided(t);
            }
            fn end(&self) {
                // After the writer's: the tap sees the flight as over.
                WRITER.end();
                self.tap.end();
            }
            fn retract(&self, tid: u32, t: Ticket) {
                self.tap.retract(tid, t);
                WRITER.retract(tid, t);
            }
        }

        /// Leak an `Arc` so a `&'static` reference to its sink can be kept.
        pub(super) fn leak(sink: Shared) -> &'static (dyn EvidenceSink + Send + Sync) {
            let leaked: &'static Shared = Box::leak(Box::new(sink));
            &**leaked
        }
    }

    /// Mirror every call the next installed set makes on its primary sink to
    /// `sink`, which observes and decides nothing. Tests only.
    #[cfg(any(unix, windows))]
    #[doc(hidden)]
    pub fn tap_primary_sink_for_test(sink: std::sync::Arc<dyn EvidenceSink + Send + Sync>) {
        if let Ok(mut tap) = test_seams::PRIMARY_TAP.lock() {
            *tap = Some(sink);
        }
    }

    /// Call `f` where a report written after its fault was decided fatal has its
    /// header on disk, before the frames and, where one is staged, before it is
    /// swapped in. Tests only.
    #[cfg(unix)]
    #[doc(hidden)]
    pub fn tap_header_written_for_test(f: fn()) {
        test_seams::HEADER_TAP.store(f as usize, core::sync::atomic::Ordering::SeqCst);
    }

    /// Call `f` on a thread that starts waiting at the first-wins gate (once per
    /// wait). Tests only.
    #[cfg(unix)]
    #[doc(hidden)]
    pub fn tap_gate_wait_for_test(f: fn()) {
        test_seams::GATE_WAIT_TAP.store(f as usize, core::sync::atomic::Ordering::SeqCst);
    }

    /// Call `f` where another thread's recovered fault is about to take our handler
    /// off again (after it found no record waiting). Tests only.
    #[cfg(unix)]
    #[doc(hidden)]
    pub fn tap_before_undo_for_test(f: fn()) {
        test_seams::UNDO_TAP.store(f as usize, core::sync::atomic::Ordering::SeqCst);
    }

    /// Call `f` where the first pass of a fault its host gave up has recorded it,
    /// just before it returns to the retry. Tests only.
    #[cfg(unix)]
    #[doc(hidden)]
    pub fn tap_given_up_noted_for_test(f: fn()) {
        test_seams::NOTED_TAP.store(f as usize, core::sync::atomic::Ordering::SeqCst);
    }

    /// Call `f` where the handler has put itself back after a host left the default
    /// in place (before the report is finished). Tests only.
    #[cfg(unix)]
    #[doc(hidden)]
    pub fn tap_reinstalled_for_test(f: fn()) {
        test_seams::REINSTALL_TAP.store(f as usize, core::sync::atomic::Ordering::SeqCst);
    }

    /// The pause that breaks a run of identical faults, in milliseconds (0 puts the
    /// real one back). Tests only.
    #[cfg(unix)]
    #[doc(hidden)]
    pub fn set_repeat_gap_for_test(ms: u32) {
        test_seams::REPEAT_GAP_MS.store(ms, core::sync::atomic::Ordering::SeqCst);
    }

    /// How long the first-wins gate holds a second thread, in milliseconds (0 puts
    /// the real bound back). Tests only.
    #[cfg(unix)]
    #[doc(hidden)]
    pub fn set_gate_wait_for_test(ms: u32) {
        test_seams::GATE_WAIT_MS.store(ms, core::sync::atomic::Ordering::SeqCst);
    }

    /// The window in which a fault counts as the retry of one its host gave up, in
    /// milliseconds (0 means no fault ever does; `u32::MAX` puts the real one back).
    /// Tests only.
    #[cfg(unix)]
    #[doc(hidden)]
    pub fn set_given_up_window_for_test(ms: u32) {
        test_seams::GIVEN_UP_WINDOW_MS.store(
            if ms == u32::MAX { 0 } else { ms + 1 },
            core::sync::atomic::Ordering::SeqCst,
        );
    }

    /// Call `f` where the in-flight flush runs (just before it). Tests only.
    #[cfg(any(unix, windows))]
    #[doc(hidden)]
    pub fn tap_flush_for_test(f: fn()) {
        test_seams::FLUSH_TAP.store(f as usize, core::sync::atomic::Ordering::SeqCst);
    }

    /// The set a handler is installed with: the in-process writer (with a tap on
    /// it, only when a test asked for one) and the configured secondary sinks and
    /// observers. Refuses more than the set holds rather than dropping any.
    #[cfg(any(unix, windows))]
    fn build_sink_set(config: &bugsee_native_api::BackendConfig) -> std::io::Result<SinkSet> {
        let primary: &'static dyn EvidenceSink = match test_seams::PRIMARY_TAP
            .lock()
            .ok()
            .and_then(|mut tap| tap.take())
        {
            Some(tap) => Box::leak(Box::new(test_seams::TappedPrimary {
                tap: test_seams::leak(tap),
            })),
            None => &WRITER,
        };
        let mut set = SinkSet::new(primary, flush_inflight_events);
        if !set.add_shared(config.sinks(), config.observers()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a sink set holds at most two secondary sinks and two observers",
            ));
        }
        Ok(set)
    }

    /// How long a dying process waits for the capture worker to write out the
    /// entries still queued when it faulted (see `bugsee_core::crash_flush`), in
    /// milliseconds. Small against [`bugsee_native_api::HANDLER_BUDGET_SECS`] on purpose: it is a
    /// courtesy, never something the process may be held for, and it runs only
    /// AFTER the marker is complete, so giving up costs the last few events and
    /// nothing else.
    #[cfg(any(unix, windows))]
    static INFLIGHT_FLUSH_BUDGET_MS: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(
            bugsee_core::crash_flush::DEFAULT_BUDGET.as_millis() as u64
        );

    /// Override the in-flight flush budget. Tests only: they use a long one to
    /// prove the mechanism independent of how fast the machine drains.
    #[cfg(any(unix, windows))]
    #[doc(hidden)]
    pub fn set_inflight_flush_budget_for_test(budget: std::time::Duration) {
        INFLIGHT_FLUSH_BUDGET_MS.store(
            budget.as_millis() as u64,
            core::sync::atomic::Ordering::SeqCst,
        );
    }

    /// Best-effort drain of in-flight capture entries. Async-signal-safe (atomics,
    /// one non-blocking write, a bounded poll loop); the heavy lifting happens on
    /// the capture worker (or, when the worker itself faulted, on the helper that
    /// salvages its queue). Call only once the marker is on disk. Also raises the
    /// dying flag, so the runtime starts no new claims in the window.
    #[cfg(any(unix, windows))]
    #[inline(never)]
    fn flush_inflight_events() {
        let tap = test_seams::FLUSH_TAP.load(core::sync::atomic::Ordering::SeqCst);
        if tap != 0 {
            // SAFETY: only ever stored from a `fn()` by `tap_flush_for_test`.
            unsafe { core::mem::transmute::<usize, fn()>(tap)() };
        }
        let ms = INFLIGHT_FLUSH_BUDGET_MS.load(core::sync::atomic::Ordering::Relaxed);
        let _ = bugsee_core::crash_flush::flush_for_crash(std::time::Duration::from_millis(ms));
    }

    /// The element type of the prepared path: bytes for the POSIX `open`, UTF-16
    /// units for `CreateFileW`. Both are NUL-terminated at install time so the
    /// crash-time path allocates nothing.
    #[cfg(unix)]
    type PathChar = u8;
    #[cfg(windows)]
    type PathChar = u16;
    #[cfg(not(any(unix, windows)))]
    type PathChar = u8;

    /// Make sure a stack overflow on the calling thread can still reach the crash
    /// handler. Returns whether the thread now has an alternate signal stack.
    ///
    /// A signal handler runs on the thread that faulted, and a stack overflow
    /// leaves that thread no stack to run on unless it has an alternate signal
    /// stack. The SDK gives one to the thread that installs it. Rust's standard
    /// library gives one to the threads it spawns, but only in a Rust executable;
    /// threads made by C or C++ code or another runtime, and every thread when
    /// the SDK is loaded as a library into a non-Rust host, have none, and an
    /// overflow there kills the process before any marker is written (on Android
    /// the C library already gives each thread a small stack, which is kept).
    /// Call this from such a thread, early in its life, and it gets a 128 KiB
    /// stack that is unmapped again when the thread exits. A stack the thread
    /// already has is never replaced (and `true` then only means it has one, not
    /// that it is large enough to unwind on). The stack lives until the thread's
    /// Rust thread-local destructors run, so a fault in a destructor that runs
    /// after them (a C library's own `pthread_key` destructors, for example) has
    /// none again. It does not depend on a handler being
    /// installed yet, so it is safe to call before the SDK starts. Cheap to call
    /// repeatedly; allocates, so it is not for use inside a signal handler.
    ///
    /// Returns `false` when the stack could not be set up, or on a target where
    /// there is nothing to set up: Windows is not covered by this call (a
    /// foreign thread there keeps whatever stack reserve it was created with) and
    /// targets without native capture have no handler.
    pub fn prepare_current_thread() -> bool {
        #[cfg(unix)]
        {
            posix::prepare_current_thread()
        }
        #[cfg(windows)]
        {
            false
        }
    }

    /// Whether [`prepare_current_thread`] does anything on this target: `false`
    /// means every call is a no-op that returns `false` (Windows), `true` means
    /// a `false` return is a failure to set the stack up.
    pub const THREAD_PREPARE_SUPPORTED: bool = cfg!(unix);

    /// Register the fork hook the handler needs, without installing the handler.
    ///
    /// The first install registers it with `pthread_atfork`, which takes the C
    /// library's fork lock: a caller that holds a lock a forking thread's prepare
    /// step also wants calls this first, so the registration never happens under
    /// it. Idempotent; a no-op on Windows.
    pub fn prepare_fork_hook() {
        #[cfg(unix)]
        install_fork_hook();
    }

    /// The loaded-module map, exposed for tests only.
    ///
    /// Lets a test cross-check the identity this crate reports at crash time
    /// against `symbolic` — the crate the CLI keys an upload on. A mismatch
    /// there is silent: symbolication simply resolves nothing.
    #[doc(hidden)]
    pub fn snapshot_modules_for_test() -> Vec<(usize, usize, String, String)> {
        snapshot_modules()
    }

    /// The modules the crash handler would write out right now, for tests only:
    /// `(base, size, code_id, name)` of what the module table holds, which a
    /// notification or the poller keeps current.
    #[doc(hidden)]
    pub fn tracked_modules_for_test() -> Vec<(usize, usize, String, String)> {
        crate::modules::entries()
    }

    /// NUL-terminated path, prepared at install time so the crash-time path
    /// performs no allocation.
    #[cfg(unix)]
    fn path_to_cbytes(path: &std::path::Path) -> Vec<PathChar> {
        use std::os::unix::ffi::OsStrExt;
        // Use the real OS bytes (paths are not guaranteed UTF-8); a lossy conversion
        // would target the wrong file and silently lose the crash marker.
        let mut bytes = path.as_os_str().as_bytes().to_vec();
        bytes.push(0);
        bytes
    }

    /// UTF-16 for `CreateFileW`, deliberately not the ANSI `CreateFileA`.
    ///
    /// A Windows path is UTF-16 natively, and the ANSI form goes through the
    /// active code page: a data directory under a profile like `C:\Users\Ünal`
    /// would resolve to a different path or fail outright, losing the crash marker
    /// on exactly the machines least able to report it. `encode_wide` is the
    /// lossless conversion.
    #[cfg(windows)]
    fn path_to_cbytes(path: &std::path::Path) -> Vec<PathChar> {
        use std::os::windows::ffi::OsStrExt;
        let mut units: Vec<u16> = path.as_os_str().encode_wide().collect();
        units.push(0);
        units
    }

    #[cfg(not(any(unix, windows)))]
    fn path_to_cbytes(path: &std::path::Path) -> Vec<PathChar> {
        let mut bytes = path.to_string_lossy().into_owned().into_bytes();
        bytes.push(0);
        bytes
    }

    /// The interrupted registers needed to unwind from a fault, read from the
    /// signal's `ucontext` while it is still valid.
    #[cfg(unix)]
    #[derive(Clone, Copy)]
    struct Regs {
        pc: usize,
        fp: usize,
    }

    #[cfg(unix)]
    unsafe fn regs_of(uc: *const libc::c_void) -> Regs {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: `uc` is the kernel-provided `ucontext_t` of the fault.
            let ucp = uc as *const libc::ucontext_t;
            let pc = unsafe { context_pc(ucp) };
            Regs {
                pc: pc.unwrap_or(0),
                fp: 0,
            }
        }
        #[cfg(target_vendor = "apple")]
        {
            // SAFETY: as above.
            let (pc, fp, _sp) = unsafe { context_regs(uc as *const DarwinUcontext) };
            Regs { pc, fp }
        }
    }

    /// Run the unwind on a stack of the SDK's own when the signal stack is too
    /// small for it (a spawned thread's 8 KiB, less a CPU-dependent kernel frame).
    ///
    /// One stack is enough: every caller holds the marker latch, so unwinds are
    /// exclusive. It is mapped at install, never from the handler.
    ///
    /// The switch is a few instructions of assembly whose CFI keeps the unwind
    /// going through it: the frame pointer is saved BEFORE `sp` moves and the CFA
    /// is defined from it, so the unwinder reads the caller's frame off the original
    /// stack and carries on into the interrupted code.
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod pivot {
        use super::{capture_and_append, PathChar, Regs};
        use core::sync::atomic::{AtomicUsize, Ordering};

        const STACK_BYTES: usize = 128 * 1024;

        /// Top of the SDK unwind stack (16-byte aligned); 0 until mapped.
        static TOP: AtomicUsize = AtomicUsize::new(0);

        #[cfg(target_arch = "x86_64")]
        core::arch::global_asm!(
            ".text",
            ".p2align 4",
            ".globl bugsee_native_switch_stack",
            ".hidden bugsee_native_switch_stack",
            ".type bugsee_native_switch_stack,@function",
            "bugsee_native_switch_stack:",
            ".cfi_startproc",
            "push rbp",
            ".cfi_def_cfa_offset 16",
            ".cfi_offset rbp, -16",
            "mov rbp, rsp",
            ".cfi_def_cfa_register rbp",
            "mov rax, rsi",
            "mov rsp, rdi",
            "mov rdi, rdx",
            "mov rsi, rbp",
            "call rax",
            "mov rsp, rbp",
            "pop rbp",
            ".cfi_def_cfa rsp, 8",
            "ret",
            ".cfi_endproc",
            ".size bugsee_native_switch_stack, .-bugsee_native_switch_stack",
        );

        #[cfg(target_arch = "aarch64")]
        core::arch::global_asm!(
            ".text",
            ".p2align 2",
            ".globl bugsee_native_switch_stack",
            ".hidden bugsee_native_switch_stack",
            ".type bugsee_native_switch_stack,%function",
            "bugsee_native_switch_stack:",
            ".cfi_startproc",
            "stp x29, x30, [sp, #-16]!",
            ".cfi_def_cfa_offset 16",
            ".cfi_offset x29, -16",
            ".cfi_offset x30, -8",
            "mov x29, sp",
            ".cfi_def_cfa_register x29",
            "mov x16, x1",
            "mov sp, x0",
            "mov x0, x2",
            "mov x1, x29",
            "blr x16",
            "mov sp, x29",
            "ldp x29, x30, [sp], #16",
            ".cfi_def_cfa sp, 0",
            "ret",
            ".cfi_endproc",
            ".size bugsee_native_switch_stack, .-bugsee_native_switch_stack",
        );

        extern "C" {
            /// Call `f(arg, old_sp)` with `sp = new_sp`, then switch back. `old_sp`
            /// is the stack pointer the switch saved the caller's frame at: the
            /// caller's stack is free below it, so a second switch to it runs code
            /// on the original stack again (see [`on_host_stack`]).
            fn bugsee_native_switch_stack(
                new_sp: usize,
                f: extern "C" fn(*mut core::ffi::c_void, usize),
                arg: *mut core::ffi::c_void,
            );
        }

        struct Job<'a> {
            path: &'a [PathChar],
            regs: Regs,
        }

        extern "C" fn trampoline(arg: *mut core::ffi::c_void, _old_sp: usize) {
            // SAFETY: `arg` is the `Job` `run` keeps alive across the switch.
            let job = unsafe { &*arg.cast::<Job<'_>>() };
            capture_and_append(job.path, job.regs);
        }

        /// Map the stack (with a guard page below it). Idempotent; called at
        /// install, outside any signal handler. A failure leaves `TOP` at 0 and
        /// the unwind falls back to keeping the header alone.
        pub(super) fn ensure() {
            ensure_ring();
            if TOP.load(Ordering::Acquire) != 0 {
                return;
            }
            // SAFETY: anonymous mapping; leaked on purpose, a handler may be
            // running on it for as long as the process lives.
            unsafe {
                let page = libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize;
                let map = libc::mmap(
                    core::ptr::null_mut(),
                    page + STACK_BYTES,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                if map == libc::MAP_FAILED {
                    return;
                }
                let base = (map as usize + page) as *mut libc::c_void;
                if libc::mprotect(base, STACK_BYTES, libc::PROT_READ | libc::PROT_WRITE) != 0 {
                    libc::munmap(map, page + STACK_BYTES);
                    return;
                }
                TOP.store((base as usize + STACK_BYTES) & !15, Ordering::Release);
            }
        }

        pub(super) fn run(path: &[PathChar], regs: Regs) {
            let top = TOP.load(Ordering::Acquire);
            if top == 0 {
                return;
            }
            let mut job = Job { path, regs };
            // SAFETY: plain async-signal-safe libc calls on stack data; `top` is
            // the 16-aligned top of a mapped, private stack that only this latch
            // holder uses; `job` outlives the call.
            unsafe {
                // While `sp` is on the SDK stack it is outside the thread's alternate
                // stack, so the kernel would start a signal frame for any
                // `SA_ONSTACK` signal at the TOP of that stack, over the live
                // handler frames and the fault's own signal frame. Hold the
                // asynchronous ones back until the unwind is over. Faults stay
                // deliverable (the handler's own latch ends the process cleanly),
                // as does SIGABRT; SIGALRM is the watchdog's, whose default action
                // terminates without building a frame.
                let mut block: libc::sigset_t = core::mem::zeroed();
                libc::sigfillset(&mut block);
                for sig in [
                    libc::SIGSEGV,
                    libc::SIGBUS,
                    libc::SIGILL,
                    libc::SIGFPE,
                    libc::SIGTRAP,
                    libc::SIGABRT,
                    libc::SIGALRM,
                ] {
                    libc::sigdelset(&mut block, sig);
                }
                let mut old: libc::sigset_t = core::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut old);
                bugsee_native_switch_stack(
                    top,
                    trampoline,
                    core::ptr::addr_of_mut!(job).cast::<core::ffi::c_void>(),
                );
                libc::pthread_sigmask(libc::SIG_SETMASK, &old, core::ptr::null_mut());
            }
        }

        // ---- The entry pivot (#223) -------------------------------------------------
        //
        // A thread's alternate signal stack is whatever its creator gave it, and
        // Rust's `std` gives a spawned thread 8 KiB. The kernel's signal frame takes
        // 2-4 KiB of that (more with wide vector state), and the handler's first
        // phases need a few KiB more, so on such a thread the handler overflowed
        // before it had written anything and the process died with no report.
        //
        // So when the stack the handler was entered on has less than
        // `PIVOT_BELOW` left, the whole handler runs on a stack of the SDK's: one of
        // `RING_SLOTS` pivot stacks mapped at install (a guard page below each),
        // claimed by compare-and-swap. The host's handler is the exception: it runs
        // on the thread's own alternate stack, as it would without us, never on a
        // pivot (see [`on_host_stack`]). When every slot is taken the handler runs
        // where it was entered, exactly as before.
        //
        // The `ucontext` and `siginfo` stay where the kernel put them, on the original
        // stack, so register capture and unwinding read them as they always did.
        //
        // While the handler is on a pivot its `sp` is outside the thread's alternate
        // stack, so the kernel would build the frame of any further `SA_ONSTACK` signal
        // over the live one at the TOP of that stack: over the siginfo, ucontext and
        // entry frame the outer activation still reads and returns through. So every
        // signal is blocked for that time (the mask is the host's again while its
        // handler runs). That includes the fault signals and `SIGABRT`, which can be
        // SENT to a thread (`pthread_kill`, `tgkill`): one sent then is held back
        // and delivered once the mask opens again, which is on the original stack
        // (when the host's handler is about to run, or as the pivot is left), where
        // a host that swallows it still does, with the room that stack then has, as
        // without the SDK. (A `SIGABRT` is the exception: reaching us while the host's
        // handler is about to run, it is taken for that host's own `abort()` and ends
        // the process of `SIGABRT`, see `aborting_inside_host`.) A signal that is
        // blocked when the thread faults
        // synchronously is not deferred: the kernel ends the process with its
        // default action. So a fault in the SDK's own code on a pivot kills the
        // process outright, as does a `SIGSYS` trap of a seccomp sandbox on a call
        // the SDK makes there, and a breakpoint instruction in that code (under a
        // debugger it still stops there, but `SIGTRAP` is then reset to its default
        // action for the rest of the process). A fault
        // there ended the process before (the latch for one while writing the marker,
        // the overwritten frames for the rest), and what is already on disk stays:
        // the header is written before anything that can fault. SIGALRM, the
        // watchdog's, is blocked too; it unblocks it itself while it is armed.
        //
        // The mask is changed with the system call, not libc's wrapper: on Android a
        // runtime's signal chain (ART's) wraps `sigprocmask` and `pthread_sigmask`
        // and, outside its own handler, drops the signals it has claimed (the faults)
        // from a request to block them, which would leave exactly those deliverable.
        //
        // Known limits. A host that leaves its handler by `siglongjmp` keeps the slot
        // it was running under until that thread pivots again at the same depth, or
        // exits: the ring is sized for that (8 slots), and once it is used up the
        // handler runs where it was entered, as before. Signals left unblocked (on
        // glibc its reserved real-time signals: cancellation and the setuid
        // broadcast, whose handlers do not run on the alternate stack), and the
        // `abort()` of the SDK's own code (which unblocks `SIGABRT` itself), would
        // still build their frame over the live one when handled `SA_ONSTACK`. Which
        // threads pivot depends on the room left, not on who made the stack: any
        // alternate stack with under 16 KiB left once the kernel's frame is on it
        // (Rust's 8 KiB, and where `SIGSTKSZ` is 16 KiB the whole stack), while a
        // larger one is not pivoted. A stack armed with `SS_AUTODISARM` reads as
        // disabled inside the handler, so it is not pivoted either (nor does it need
        // the blocking: a nested signal is built below `sp`).
        //
        // The code that needs the pivot to be a legal stack switch: CFI in the asm
        // keeps unwinders working across it; a shadow stack (CET) follows call and
        // return, not `sp`, and both are balanced; BTI and pointer authentication
        // need nothing, the asm is entered by a direct call and the indirect call
        // lands on a function that carries its own landing pad and signs its own
        // return address.

        /// Pivot stacks in the ring.
        const RING_SLOTS: usize = 8;
        /// The handler is moved off an alternate stack with less than this left.
        /// Above the unwinder's own need (`MIN_UNWIND_HEADROOM`) because the other
        /// phases and the frames of the code that calls them come first.
        const PIVOT_BELOW: usize = 16 * 1024;
        /// "No slot": the handler stays where it was entered.
        pub(super) const NONE: usize = usize::MAX;

        /// Change the calling thread's signal mask by system call (see the entry
        /// pivot's note on why not through libc). The kernel's set is the first 8
        /// bytes of a `sigset_t`.
        ///
        /// # Safety
        /// `set` and `old` are null or point to a `sigset_t`.
        unsafe fn set_mask(how: libc::c_int, set: *const libc::sigset_t, old: *mut libc::sigset_t) {
            // SAFETY: the caller's pointers; no libc state is touched.
            unsafe { libc::syscall(libc::SYS_rt_sigprocmask, how, set, old, 8usize) };
        }

        struct Cell<T>(core::cell::UnsafeCell<T>);
        // SAFETY: `BLOCK_SET` is written once before any handler is armed; a slot's
        // `mask` is written only by the thread that owns the slot.
        unsafe impl<T> Sync for Cell<T> {}

        struct Slot {
            /// `pthread_self` of the thread running on the slot; 0 when free.
            owner: AtomicUsize,
            /// Its kernel thread id (set just after the claim; 0 until then).
            tid: core::sync::atomic::AtomicI32,
            /// Where the owner's activation entered (an address on its original
            /// alternate stack), and the base of that stack: a later activation of
            /// the same thread at the same depth or higher proves this one is dead
            /// (the host left its handler by `siglongjmp`).
            entry_sp: AtomicUsize,
            alt_lo: AtomicUsize,
            /// Where the original stack is free again (below the handler's entry).
            host_sp: AtomicUsize,
            /// The signal mask the handler was entered with.
            mask: Cell<libc::sigset_t>,
        }
        static SLOTS: [Slot; RING_SLOTS] = [const {
            Slot {
                owner: AtomicUsize::new(0),
                tid: core::sync::atomic::AtomicI32::new(0),
                entry_sp: AtomicUsize::new(0),
                alt_lo: AtomicUsize::new(0),
                host_sp: AtomicUsize::new(0),
                // SAFETY: an all-zero `sigset_t` is valid (and overwritten before use).
                mask: Cell(core::cell::UnsafeCell::new(unsafe { core::mem::zeroed() })),
            }
        }; RING_SLOTS];
        /// What is blocked while the handler is on a pivot.
        static BLOCK_SET: Cell<libc::sigset_t> =
            // SAFETY: as above; filled by `ensure_ring`.
            Cell(core::cell::UnsafeCell::new(unsafe { core::mem::zeroed() }));
        /// Start of the ring mapping, 0 until it is mapped.
        static RING_BASE: AtomicUsize = AtomicUsize::new(0);
        static RING_PAGE: AtomicUsize = AtomicUsize::new(0);

        /// Distance between two slots: a guard page, then the stack.
        fn stride(page: usize) -> usize {
            page + STACK_BYTES
        }

        /// Map the ring (every slot with a guard page below it) and prepare the
        /// blocked set. Idempotent; at install, outside any handler; a failure
        /// leaves the ring unused and the handler runs where it is entered.
        fn ensure_ring() {
            if RING_BASE.load(Ordering::Acquire) != 0 {
                return;
            }
            // SAFETY: anonymous mapping, leaked on purpose (a handler may be
            // running on it for as long as the process lives); `BLOCK_SET` is not
            // read before `RING_BASE` is published.
            unsafe {
                let page = libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize;
                let len = RING_SLOTS * stride(page);
                let map = libc::mmap(
                    core::ptr::null_mut(),
                    len,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                if map == libc::MAP_FAILED {
                    return;
                }
                for i in 0..RING_SLOTS {
                    let usable = (map as usize + i * stride(page) + page) as *mut libc::c_void;
                    if libc::mprotect(usable, STACK_BYTES, libc::PROT_READ | libc::PROT_WRITE) != 0
                    {
                        libc::munmap(map, len);
                        return;
                    }
                }
                // Everything (see the entry pivot's note): a signal sent to the thread
                // while the handler is on a pivot waits, whatever it is. Except, on
                // glibc, its reserved real-time signals (cancellation, the setuid
                // broadcast): those are its to take, and its handlers for them do
                // not run on the alternate stack. musl's do, and so do Android's
                // (the runtime's, the debugger's): their senders wait, bounded by
                // the handler, so they are blocked too. (musl's `sigfillset` leaves
                // them out, so the bits are set in the kernel's word directly.)
                libc::sigfillset(BLOCK_SET.0.get());
                #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
                for sig in 32..libc::SIGRTMIN() {
                    *BLOCK_SET.0.get().cast::<u64>() |= 1u64 << (sig - 1);
                }
                RING_PAGE.store(page, Ordering::Release);
                RING_BASE.store(map as usize, Ordering::Release);
            }
        }

        /// The slot whose stack `sp` is on, if any.
        fn slot_of(sp: usize) -> Option<usize> {
            let base = RING_BASE.load(Ordering::Acquire);
            if base == 0 || sp < base {
                return None;
            }
            let page = RING_PAGE.load(Ordering::Acquire);
            let (i, within) = ((sp - base) / stride(page), (sp - base) % stride(page));
            (i < RING_SLOTS && within >= page).then_some(i)
        }

        /// Top of slot `i`'s stack, 16-aligned.
        fn top_of(i: usize) -> usize {
            let page = RING_PAGE.load(Ordering::Acquire);
            RING_BASE.load(Ordering::Acquire) + i * stride(page) + page + STACK_BYTES
        }

        /// Claim a free slot for this thread, first giving back the ones an earlier
        /// activation of it left behind.
        fn claim(entry_sp: usize, alt_lo: usize) -> usize {
            // SAFETY: reads this thread's own id.
            let me = unsafe { libc::pthread_self() } as usize;
            for s in &SLOTS {
                let theirs = s.entry_sp.load(Ordering::Acquire);
                // (`theirs == 0`: still being set up by an activation of this thread
                // that a signal interrupted between its claim and its stores, which
                // is live, not dead.)
                if s.owner.load(Ordering::Acquire) == me
                    && theirs != 0
                    && s.alt_lo.load(Ordering::Acquire) == alt_lo
                    && theirs <= entry_sp
                {
                    // A live outer activation of this thread entered ABOVE this one;
                    // one at or below it is dead (left by `siglongjmp`). (No signal
                    // can arrive over a live pivot activation but the ones left
                    // unblocked, see the entry pivot's limits.) Marked first, as the
                    // reaper does: a slot of a dead thread whose `pthread_t` this
                    // thread has (stacks are cached and reused) may be in its hands
                    // at the same moment, and only one of them may clear it.
                    if s.owner
                        .compare_exchange(me, CLEARING, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        free_slot(s);
                    }
                }
            }
            // SAFETY: plain syscall.
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
            for pass in 0..2 {
                for (i, s) in SLOTS.iter().enumerate() {
                    if s.owner
                        .compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        // The thread id first: a slot left half set up (a host that
                        // leaves a nested handler by `siglongjmp` in these few stores)
                        // can then only be one that has no id yet, which is a single
                        // store's window, instead of three.
                        s.tid.store(tid, Ordering::Release);
                        s.entry_sp.store(entry_sp, Ordering::Release);
                        s.alt_lo.store(alt_lo, Ordering::Release);
                        return i;
                    }
                }
                // Full: give back the slots of threads that no longer exist (one that
                // left its host handler by `siglongjmp` and then exited).
                if pass == 0 {
                    reap_dead_threads();
                }
            }
            NONE
        }

        /// Owner value of a slot being emptied: not free, and no thread's.
        const CLEARING: usize = usize::MAX;

        /// Empty a slot: its fields go first, so that whoever claims it next never
        /// meets the last owner's.
        fn free_slot(s: &Slot) {
            s.entry_sp.store(0, Ordering::Release);
            s.tid.store(0, Ordering::Release);
            s.owner.store(0, Ordering::Release);
        }

        /// Free every slot whose owner thread has exited.
        fn reap_dead_threads() {
            for s in &SLOTS {
                let (owner, tid) = (
                    s.owner.load(Ordering::Acquire),
                    s.tid.load(Ordering::Acquire),
                );
                if owner == 0 || owner == CLEARING || tid == 0 {
                    continue;
                }
                // SAFETY: signal 0 only checks that the thread exists.
                let gone = unsafe {
                    libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, 0) == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                };
                // Marked first, so that nobody claims the slot (or reaps it again)
                // while its fields are cleared.
                if gone
                    && s.owner
                        .compare_exchange(owner, CLEARING, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    // A thread id can be reused: if the slot was freed and claimed anew
                    // between the reads above and the swap, its `tid` is not the one
                    // that was checked, and it is live. Put it back, but only if it
                    // is still marked: that activation may have returned and freed
                    // the slot in the meantime, and the owner must not come back
                    // over that.
                    if s.tid.load(Ordering::Acquire) == tid {
                        free_slot(s);
                    } else {
                        let _ = s.owner.compare_exchange(
                            CLEARING,
                            owner,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                }
            }
        }

        /// Called first thing by the handler, on whatever stack it was entered:
        /// does this entry need a pivot, and is a slot free for it? Returns the slot,
        /// or `NONE`. Deliberately tiny, and out of line: its frame is the only
        /// stack the handler spends before the switch.
        #[inline(never)]
        pub(super) fn enter() -> usize {
            if RING_BASE.load(Ordering::Acquire) == 0 {
                return NONE;
            }
            let here = 0u8;
            let sp = core::ptr::addr_of!(here) as usize;
            // SAFETY: sigaltstack query into a zeroed struct.
            let (lo, size, flags) = unsafe {
                let mut cur: libc::stack_t = core::mem::zeroed();
                if libc::sigaltstack(core::ptr::null(), &mut cur) != 0 {
                    return NONE;
                }
                (cur.ss_sp as usize, cur.ss_size, cur.ss_flags)
            };
            // Not on the alternate stack (the thread's own stack has room), or no
            // alternate stack to measure.
            if flags & libc::SS_DISABLE != 0 || sp < lo || sp >= lo + size {
                return NONE;
            }
            if sp - lo >= PIVOT_BELOW {
                return NONE;
            }
            claim(sp, lo)
        }

        /// What the handler body is called with across the switch.
        struct Entry {
            body: unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void, usize),
            sig: libc::c_int,
            info: *mut libc::siginfo_t,
            uc: *mut libc::c_void,
            slot: usize,
        }

        extern "C" fn entry_trampoline(arg: *mut core::ffi::c_void, old_sp: usize) {
            // SAFETY: `arg` is the `Entry` `run_on_slot` keeps alive across the switch.
            let e = unsafe { &*arg.cast::<Entry>() };
            SLOTS[e.slot].host_sp.store(old_sp, Ordering::Release);
            // SAFETY: the handler's own arguments, as the kernel gave them.
            unsafe { (e.body)(e.sig, e.info, e.uc, old_sp) };
        }

        /// Run the handler body on slot `slot`'s stack, then give the slot back.
        ///
        /// # Safety
        /// `slot` came from `enter` on this thread; the rest are the handler's own
        /// arguments.
        #[inline(never)]
        pub(super) unsafe fn run_on_slot(
            slot: usize,
            body: unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void, usize),
            sig: libc::c_int,
            info: *mut libc::siginfo_t,
            uc: *mut libc::c_void,
        ) {
            let mut e = Entry {
                body,
                sig,
                info,
                uc,
                slot,
            };
            // SAFETY: async-signal-safe calls; the slot is this thread's.
            unsafe {
                set_mask(libc::SIG_BLOCK, BLOCK_SET.0.get(), SLOTS[slot].mask.0.get());
                bugsee_native_switch_stack(
                    top_of(slot) & !15,
                    entry_trampoline,
                    core::ptr::addr_of_mut!(e).cast::<core::ffi::c_void>(),
                );
            }
            // Back on the original stack, the pivot no longer in use: the slot goes
            // back before the mask opens (a host that leaves a nested handler by
            // `siglongjmp` then cannot strand it), and the mask the handler was
            // entered with is put back, so a caller that does not return through
            // `sigreturn` is not left blocked. (The mask is read first: a slot that is
            // free may be claimed, and its mask written, by another thread.)
            // The kernel's mask is the first 8 bytes of the set: a word is all it
            // takes, and little stack is left here to spend.
            let mut entry_mask = 0u64;
            // SAFETY: 8 bytes out of the slot's set into a word.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    SLOTS[slot].mask.0.get().cast::<u8>(),
                    core::ptr::addr_of_mut!(entry_mask).cast::<u8>(),
                    8,
                );
            }
            free_slot(&SLOTS[slot]);
            // SAFETY: the word is a kernel-format mask, as `set_mask` reads it.
            unsafe {
                set_mask(
                    libc::SIG_SETMASK,
                    core::ptr::addr_of!(entry_mask).cast(),
                    core::ptr::null_mut(),
                )
            };
        }

        /// Run `f` where the handler was entered when the handler is on a pivot: the
        /// host's handler (and the code that calls it) must see the stack and the
        /// signal mask it would have without the SDK, and a nested signal in it is
        /// then told apart from a fresh one by position on that stack. On the stack
        /// the handler was entered on, `f` simply runs.
        pub(super) fn on_host_stack<R, F: FnOnce() -> R>(f: F) -> R {
            // `slot_of` of a local: the frame is on the pivot or it is not.
            let here = 0u8;
            let Some(slot) = slot_of(core::ptr::addr_of!(here) as usize) else {
                return f();
            };
            struct Hop<F, R> {
                f: Option<F>,
                out: Option<R>,
                mask: *const libc::sigset_t,
            }
            extern "C" fn hop<F: FnOnce() -> R, R>(arg: *mut core::ffi::c_void, _old_sp: usize) {
                // SAFETY: `arg` is the `Hop` below, alive across the switch.
                let h = unsafe { &mut *arg.cast::<Hop<F, R>>() };
                if let Some(f) = h.f.take() {
                    // Both mask changes happen here, on the original stack: while
                    // `sp` is still on the pivot an unblocked signal would build its
                    // frame at the top of the alternate stack, over the live one.
                    // SAFETY: the mask is the one the kernel entered the handler with.
                    unsafe {
                        set_mask(libc::SIG_SETMASK, h.mask, core::ptr::null_mut());
                    }
                    h.out = Some(f());
                    // SAFETY: as above.
                    unsafe {
                        set_mask(libc::SIG_BLOCK, BLOCK_SET.0.get(), core::ptr::null_mut());
                    }
                }
            }
            let s = &SLOTS[slot];
            let mut h = Hop {
                f: Some(f),
                out: None,
                mask: s.mask.0.get(),
            };
            // SAFETY: the original stack is free below `host_sp`.
            unsafe {
                bugsee_native_switch_stack(
                    s.host_sp.load(Ordering::Acquire) & !15,
                    hop::<F, R>,
                    core::ptr::addr_of_mut!(h).cast::<core::ffi::c_void>(),
                );
            }
            match h.out.take() {
                Some(r) => r,
                // Not reachable: `hop` always runs `f` to completion.
                None => unsafe { libc::_exit(1) },
            }
        }

        /// Is the caller's frame on a pivot stack?
        pub(super) fn on_pivot() -> bool {
            let here = 0u8;
            slot_of(core::ptr::addr_of!(here) as usize).is_some()
        }

        /// For a frame at `here`: where the host's frames will be (see
        /// [`on_host_stack`]), which is `here` unless it is on a pivot.
        pub(super) fn host_stack_ref(here: usize) -> usize {
            match slot_of(here) {
                Some(i) => SLOTS[i].host_sp.load(Ordering::Acquire) & !15,
                None => here,
            }
        }

        /// In a fork child only the forking thread exists: every slot another thread
        /// held is free again, and the child's own is kept if it forked from inside
        /// the handler.
        pub(super) fn fork_child() {
            // SAFETY: reads this thread's own ids.
            let (me, tid) = unsafe {
                (
                    libc::pthread_self() as usize,
                    libc::syscall(libc::SYS_gettid),
                )
            };
            for s in &SLOTS {
                if s.owner.load(Ordering::Acquire) != me {
                    free_slot(s);
                } else {
                    // The slot holds the PARENT's thread id: `reap_dead_threads` would
                    // look for that one in this process, not find it, and free a slot
                    // that is live.
                    s.tid.store(tid as i32, Ordering::Release);
                }
            }
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            /// The ring is process-wide: tests that hold slots take turns.
            static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
            /// The test's turn, with every slot free (an earlier test may have left
            /// some behind on purpose).
            fn exclusive() -> std::sync::MutexGuard<'static, ()> {
                let turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
                for s in &SLOTS {
                    free_slot(s);
                }
                turn
            }

            #[test]
            fn the_ring_is_claimed_released_and_exhausted() {
                let _turn = exclusive();
                ensure_ring();
                assert_ne!(RING_BASE.load(Ordering::Acquire), 0);
                // All the slots held by distinct threads: one more finds none.
                let (tx, rx) = std::sync::mpsc::channel();
                let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
                let go_rx = std::sync::Arc::new(std::sync::Mutex::new(go_rx));
                let mut hs = vec![];
                for _ in 0..RING_SLOTS {
                    let (tx, go) = (tx.clone(), go_rx.clone());
                    hs.push(std::thread::spawn(move || {
                        let i = claim(1000, 0x1000);
                        tx.send(i).unwrap();
                        let _ = go.lock().unwrap().recv();
                        SLOTS[i].owner.store(0, Ordering::Release);
                    }));
                }
                let mut got: Vec<usize> = (0..RING_SLOTS).map(|_| rx.recv().unwrap()).collect();
                got.sort();
                assert_eq!(got, (0..RING_SLOTS).collect::<Vec<_>>());
                assert_eq!(claim(1000, 0x1000), NONE, "ring exhausted");
                for _ in 0..RING_SLOTS {
                    go_tx.send(()).unwrap();
                }
                for h in hs {
                    h.join().unwrap();
                }
                let i = claim(1000, 0x1000);
                assert_ne!(i, NONE, "released slots are claimable again");
                SLOTS[i].owner.store(0, Ordering::Release);
            }

            #[test]
            fn a_dead_activation_of_this_thread_is_reclaimed_a_live_one_is_not() {
                let _turn = exclusive();
                ensure_ring();
                std::thread::spawn(|| {
                    // An outer activation entered at 5000 is live while an inner one
                    // enters at 4000 (deeper: lower address) ...
                    let outer = claim(5000, 0x2000);
                    let inner = claim(4000, 0x2000);
                    assert_ne!(outer, inner);
                    assert_eq!(SLOTS[outer].owner.load(Ordering::Acquire), unsafe {
                        libc::pthread_self() as usize
                    });
                    // ... but a later one at 5000 or above proves both dead.
                    let again = claim(5000, 0x2000);
                    assert_ne!(again, NONE);
                    let me = unsafe { libc::pthread_self() } as usize;
                    assert_eq!(
                        SLOTS
                            .iter()
                            .filter(|s| s.owner.load(Ordering::Acquire) == me)
                            .count(),
                        1,
                        "only the new activation holds a slot"
                    );
                    SLOTS[again].owner.store(0, Ordering::Release);
                })
                .join()
                .unwrap();
            }

            #[test]
            fn a_slot_still_being_set_up_is_not_taken_for_a_dead_one() {
                let _turn = exclusive();
                ensure_ring();
                std::thread::spawn(|| {
                    // As if a signal arrived between the claim and its stores.
                    let me = unsafe { libc::pthread_self() } as usize;
                    SLOTS[0].alt_lo.store(0x6000, Ordering::Release);
                    SLOTS[0].entry_sp.store(0, Ordering::Release);
                    SLOTS[0].owner.store(me, Ordering::Release);
                    let nested = claim(2000, 0x6000);
                    assert_ne!(nested, 0, "the half-made slot stays with its owner");
                    assert_ne!(nested, NONE);
                    SLOTS[nested].owner.store(0, Ordering::Release);
                    SLOTS[0].owner.store(0, Ordering::Release);
                })
                .join()
                .unwrap();
            }

            #[test]
            fn a_slot_of_an_exited_thread_is_taken_back_when_the_ring_is_full() {
                let _turn = exclusive();
                ensure_ring();
                // One thread per slot claims it and exits without giving it back. They
                // are alive together, so each has a thread id of its own.
                let all_claimed = std::sync::Arc::new(std::sync::Barrier::new(RING_SLOTS));
                let hs: Vec<_> = (0..RING_SLOTS)
                    .map(|_| {
                        let all_claimed = all_claimed.clone();
                        std::thread::spawn(move || {
                            let i = claim(1000, 0x4000);
                            all_claimed.wait();
                            i
                        })
                    })
                    .collect();
                let claimed: Vec<usize> = hs.into_iter().map(|h| h.join().unwrap()).collect();
                assert!(claimed.iter().all(|&i| i != NONE), "{claimed:?}");
                // The ring now looks full, but every owner is gone.
                let again = claim(1000, 0x5000);
                assert_ne!(again, NONE, "dead owners' slots are reclaimed");
                free_slot(&SLOTS[again]);
            }

            /// What the handler blocks on a pivot is everything: a fault signal or
            /// `SIGABRT` sent to the thread then would be built over the live frame.
            #[test]
            fn every_signal_is_blocked_while_on_a_pivot() {
                let _turn = exclusive();
                ensure_ring();
                for sig in [
                    libc::SIGSEGV,
                    libc::SIGBUS,
                    libc::SIGILL,
                    libc::SIGFPE,
                    libc::SIGTRAP,
                    libc::SIGSYS,
                    libc::SIGABRT,
                    libc::SIGALRM,
                    libc::SIGQUIT,
                    libc::SIGPIPE,
                    libc::SIGUSR1,
                    // musl's and Android's reserved real-time signals (glibc's are left
                    // to it, see `ensure_ring`).
                    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
                    33,
                ] {
                    // SAFETY: reads the set `ensure_ring` filled.
                    let blocked = unsafe { libc::sigismember(BLOCK_SET.0.get(), sig) };
                    assert_eq!(blocked, 1, "signal {sig} must be blocked on a pivot");
                }
            }

            /// A fork child's kept slot must carry the CHILD's thread id: with the
            /// parent's, the first reap in the child finds no such thread and frees a
            /// slot that is live.
            #[test]
            fn a_fork_childs_slot_is_reaped_by_its_own_thread_id_only() {
                let _turn = exclusive();
                ensure_ring();
                // SAFETY: plain syscall.
                let parent_tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                let slot = claim(5000, 0x7000);
                assert_ne!(slot, NONE);
                assert_eq!(SLOTS[slot].tid.load(Ordering::Acquire), parent_tid);
                // SAFETY: the child only does atomics and syscalls, then `_exit`s (the
                // test process is multi-threaded, so nothing that allocates or locks).
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    fork_child();
                    // SAFETY: plain syscall.
                    let own = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                    let mut code = 0;
                    if SLOTS[slot].tid.load(Ordering::Acquire) != own {
                        code = 1;
                    }
                    reap_dead_threads();
                    if SLOTS[slot].owner.load(Ordering::Acquire)
                        != unsafe { libc::pthread_self() } as usize
                    {
                        code = 2;
                    }
                    // SAFETY: ends the child without running the test harness.
                    unsafe { libc::_exit(code) };
                }
                assert!(pid > 0, "fork");
                let mut status = 0;
                // SAFETY: waits for the child just forked.
                unsafe { libc::waitpid(pid, &mut status, 0) };
                free_slot(&SLOTS[slot]);
                assert!(libc::WIFEXITED(status), "child status {status:#x}");
                assert_eq!(
                    libc::WEXITSTATUS(status),
                    0,
                    "1: the child's slot kept the parent's tid; 2: a live slot was reaped"
                );
            }

            #[test]
            fn a_slot_is_found_from_a_stack_address_inside_it_only() {
                let _turn = exclusive();
                ensure_ring();
                let top = top_of(2);
                assert_eq!(slot_of(top - 16), Some(2));
                assert_eq!(slot_of(top - STACK_BYTES), Some(2));
                // The guard page below the slot belongs to no slot.
                assert_eq!(slot_of(top - STACK_BYTES - 1), None);
                assert_eq!(slot_of(0x1000), None);
            }

            #[test]
            fn work_runs_on_a_slots_stack_and_hops_back_to_the_original() {
                let _turn = exclusive();
                ensure_ring();
                let slot = claim(usize::MAX - 1, 0x3000);
                assert_ne!(slot, NONE);
                struct Out(usize, usize, bool, bool, bool);
                let mut out = Out(0, 0, false, false, false);
                unsafe extern "C" fn body(
                    _sig: libc::c_int,
                    _info: *mut libc::siginfo_t,
                    uc: *mut libc::c_void,
                    _old_sp: usize,
                ) {
                    let out = &mut *uc.cast::<Out>();
                    let here = 0u8;
                    out.0 = core::ptr::addr_of!(here) as usize;
                    out.1 = on_host_stack(|| {
                        // The host sees the mask the handler was entered with.
                        let mut seen: libc::sigset_t = core::mem::zeroed();
                        set_mask(libc::SIG_BLOCK, core::ptr::null(), &mut seen);
                        out.4 = [libc::SIGSEGV, libc::SIGBUS, libc::SIGABRT, libc::SIGILL]
                            .iter()
                            .all(|&sig| libc::sigismember(&seen, sig) == 0);
                        let there = 0u8;
                        core::ptr::addr_of!(there) as usize
                    });
                    out.2 = slot_of(out.0).is_some() && slot_of(out.1).is_none();
                    // What the kernel holds as the thread's mask on the pivot.
                    let mut now: libc::sigset_t = core::mem::zeroed();
                    set_mask(libc::SIG_BLOCK, core::ptr::null(), &mut now);
                    out.3 = [libc::SIGSEGV, libc::SIGBUS, libc::SIGABRT, libc::SIGILL]
                        .iter()
                        .all(|&sig| libc::sigismember(&now, sig) == 1);
                }
                let before = 0u8;
                let origin = core::ptr::addr_of!(before) as usize;
                // SAFETY: a slot claimed above; `out` outlives the call.
                unsafe {
                    run_on_slot(
                        slot,
                        body,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::addr_of_mut!(out).cast(),
                    )
                };
                assert!(
                    out.2,
                    "body on the pivot, host work off it: {:x?}",
                    (out.0, out.1)
                );
                // The hop lands just below the caller's frame, on the test's own stack.
                assert!(origin.abs_diff(out.1) < 64 * 1024);
                assert!(out.3, "the fault signals and SIGABRT blocked on the pivot");
                assert!(
                    out.4,
                    "the entry mask (nothing blocked here) in the host's hop"
                );
                assert_eq!(SLOTS[slot].owner.load(Ordering::Acquire), 0, "given back");
            }
        }
    }

    /// No pivot on this target: a signal stack too small to unwind keeps the
    /// header's PC alone.
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    mod pivot {
        use super::{PathChar, Regs};
        pub(super) const NONE: usize = usize::MAX;
        pub(super) fn ensure() {}
        pub(super) fn run(_: &[PathChar], _: Regs) {}
        pub(super) fn enter() -> usize {
            NONE
        }
        pub(super) unsafe fn run_on_slot(
            _: usize,
            _: unsafe extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void, usize),
            _: libc::c_int,
            _: *mut libc::siginfo_t,
            _: *mut libc::c_void,
        ) {
        }
        pub(super) fn on_host_stack<R>(f: impl FnOnce() -> R) -> R {
            f()
        }
        pub(super) fn fork_child() {}
        pub(super) fn host_stack_ref(here: usize) -> usize {
            here
        }
        pub(super) fn on_pivot() -> bool {
            false
        }
    }

    /// Stack the frame unwinder needs to run safely: measured at ~5.4 KiB on
    /// aarch64 Linux (the larger of the two architectures checked), plus the
    /// marker-append path and margin.
    #[cfg(unix)]
    const MIN_UNWIND_HEADROOM: usize = 8 * 1024;

    /// Bytes left below the current stack pointer when running on the thread's
    /// alternate signal stack; `None` when not on it (the thread's own stack has
    /// room, and an overflow there is already running on the alternate stack).
    #[cfg(unix)]
    #[inline(never)]
    fn alt_stack_headroom() -> Option<usize> {
        let here = 0u8;
        let sp = core::ptr::addr_of!(here) as usize;
        // SAFETY: sigaltstack query into a zeroed struct.
        unsafe {
            let mut cur: libc::stack_t = core::mem::zeroed();
            if libc::sigaltstack(core::ptr::null(), &mut cur) != 0 {
                return None;
            }
            let base = cur.ss_sp as usize;
            if cur.ss_flags & libc::SS_DISABLE != 0 || sp < base || sp >= base + cur.ss_size {
                return None;
            }
            Some(sp - base)
        }
    }

    /// Unwind from the interrupted registers and append `frame=` lines to a marker
    /// whose header is already on disk (F29: a re-fault here loses only the frames).
    /// Linux frame capture runs `backtrace::trace_unsynchronized` on the crashing
    /// thread, which is NOT async-signal-safe (it may lock / re-fault).
    #[cfg(unix)]
    fn on_crash_frames(path_cbytes: &[PathChar], regs: Regs) {
        // The module list first where the stack has room for it: unlike the walk
        // below it uses static buffers and raw system calls, so a walk that faults,
        // or is cut short by the watchdog, no longer takes the list with it. On a
        // nearly spent signal stack it follows the frames instead, on the SDK's own
        // stack (see `capture_and_append`); a second call changes nothing.
        if alt_stack_headroom().is_none_or(|left| left >= MIN_UNWIND_HEADROOM) {
            // SAFETY: as in `capture_and_append`.
            unsafe { dump_modules(path_cbytes) };
        }
        // The unwinder needs about 5.4 KiB on aarch64 Linux (3 KiB measured on
        // x86_64); on a signal stack with less than `MIN_UNWIND_HEADROOM` left it
        // would overflow and the process would die of SIGSEGV instead of the
        // fault's own signal, with the report missing. Run it on the SDK's own
        // stack instead; without one (an architecture the pivot does not cover, or
        // an allocation that failed at install) keep the header's PC alone rather
        // than risk the overflow.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if alt_stack_headroom().is_some_and(|left| left < MIN_UNWIND_HEADROOM) {
            pivot::run(path_cbytes, regs);
            return;
        }
        capture_and_append(path_cbytes, regs);
    }

    /// Unwind the crashing thread and append the frames to the marker. Runs on
    /// whatever stack the caller is on; see [`on_crash_frames`].
    #[cfg(unix)]
    fn capture_and_append(path_cbytes: &[PathChar], regs: Regs) {
        // The buffers are statics, not locals: this runs on a signal stack that may
        // be only a few KiB (Rust gives each thread one sized for its own tiny
        // handler), and the unwinder needs most of it. The marker latch, held by
        // every caller, makes the access exclusive.
        struct Bufs(core::cell::UnsafeCell<([usize; MAX_FRAMES], [usize; RAW_FRAMES])>);
        // SAFETY: only touched while holding the marker latch.
        unsafe impl Sync for Bufs {}
        static BUFS: Bufs = Bufs(core::cell::UnsafeCell::new((
            [0; MAX_FRAMES],
            [0; RAW_FRAMES],
        )));
        // SAFETY: exclusive by the latch (see above).
        let (frames, _raw) = unsafe { &mut *BUFS.0.get() };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let n = capture_frames((regs.pc != 0).then_some(regs.pc), frames, _raw);
        #[cfg(target_vendor = "apple")]
        // SAFETY: fault-safe reads of the crashed thread's own stack.
        let n = unsafe { capture_frames(regs.pc, regs.fp, frames) };
        // The header already carries the interrupted PC as the first frame.
        let skip = usize::from(n > 0 && regs.pc != 0 && frames[0] == regs.pc);
        // SAFETY: as in `on_crash_header`.
        unsafe { append_frames(path_cbytes, &frames[skip..n]) };
        // The frames are on disk; now the module list they will be joined with, as
        // it is at this moment (a library loaded since install is in it).
        // SAFETY: as above.
        unsafe { dump_modules(path_cbytes) };
    }

    /// The fault address for a signal that carries one (SIGSEGV/SIGBUS/SIGILL/
    /// SIGFPE/SIGTRAP); `0` otherwise.
    #[cfg(unix)]
    unsafe fn fault_address(si: *const libc::siginfo_t, signo: i32) -> usize {
        // `libc` constants: SIGBUS differs between Linux (7) and BSD/Apple (10).
        if !matches!(
            signo,
            libc::SIGILL | libc::SIGTRAP | libc::SIGBUS | libc::SIGFPE | libc::SIGSEGV
        ) {
            return 0;
        }
        // SAFETY: `si` is the kernel-provided `siginfo_t` of a fault signal, whose
        // `_sigfault` union member holds the address.
        unsafe { (*si).si_addr() as usize }
    }

    /// Write the guaranteed crash-info marker (signal/code/address/time) using only
    /// async-signal-safe primitives. Frame lines are appended separately via
    /// [`append_frames`] so this essential header is persisted BEFORE any (possibly
    /// non-async-signal-safe) frame capture runs — a re-fault there then loses only
    /// the frames, not the whole crash report (F29).
    ///
    /// `pc` (the interrupted instruction, `0` when unknown) goes in as the first
    /// `frame=` line, so the one frame we know exactly survives even if unwinding
    /// the rest later fails on a small signal stack.
    ///
    /// Returns the still-open descriptor (positioned after the header) for
    /// [`write_header`] to append to, or `-1` when the file could not be opened or
    /// the header not written whole (no room).
    #[cfg(unix)]
    #[inline(never)]
    unsafe fn write_marker(
        path_cbytes: &[PathChar],
        signo: i32,
        code: i32,
        addr: usize,
        pc: usize,
    ) -> libc::c_int {
        let fd = unsafe {
            libc::open(
                path_cbytes.as_ptr() as *const libc::c_char,
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                0o600,
            )
        };
        if fd < 0 {
            return -1;
        }
        // Crash time (epoch ms) via clock_gettime — async-signal-safe, lets
        // next-launch recovery bound panic↔crash correlation by freshness.
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // `tv_sec`/`tv_nsec` are `time_t`/`c_long`, whose widths vary by target
        // (e.g. 32-bit on some platforms), so the casts to `i64` are needed for
        // portability even where clippy sees them as no-ops on this host.
        #[allow(clippy::unnecessary_cast)]
        let time_ms = if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) } == 0 {
            ts.tv_sec as i64 * 1000 + ts.tv_nsec as i64 / 1_000_000
        } else {
            0
        };
        let mut b = ByteWriter::new();
        crash_info::header(&mut b, signo, code, addr, time_ms, pc);
        unsafe {
            let bytes = b.as_bytes();
            let n = libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
            if n != bytes.len() as isize {
                // Out of space or the like: at best a part of the header is on disk.
                let _ = libc::close(fd);
                return -1;
            }
        }
        fd
    }

    /// The buffers [`dump_modules`] works in, static because it runs on a signal
    /// stack that may have little room left once the unwinder is done (the
    /// headroom check budgets for the unwinder, not for this). One dump at a time:
    /// the marker latch (unix) and the hooks' owner lock (Windows) already make it
    /// so, and a second caller that finds them taken skips the dump.
    #[cfg(any(unix, windows))]
    struct DumpBufs {
        dst: [PathChar; 1024],
        tmp: [PathChar; 1024],
        chunk: [u8; crate::modules::CHUNK],
    }

    #[cfg(any(unix, windows))]
    struct DumpSlot(core::cell::UnsafeCell<DumpBufs>);
    // SAFETY: handed out only through `take`, one holder at a time.
    #[cfg(any(unix, windows))]
    unsafe impl Sync for DumpSlot {}

    #[cfg(any(unix, windows))]
    static DUMP_BUFS: DumpSlot = DumpSlot(core::cell::UnsafeCell::new(DumpBufs {
        dst: [0; 1024],
        tmp: [0; 1024],
        chunk: [0; crate::modules::CHUNK],
    }));
    #[cfg(any(unix, windows))]
    static DUMP_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    #[cfg(any(unix, windows))]
    struct DumpGuard;

    #[cfg(any(unix, windows))]
    impl DumpBufs {
        /// The buffers, or `None` while another dump has them.
        fn take() -> Option<DumpGuard> {
            DUMP_BUSY
                .compare_exchange(
                    false,
                    true,
                    core::sync::atomic::Ordering::Acquire,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
                .then_some(DumpGuard)
        }
    }

    #[cfg(any(unix, windows))]
    impl DumpGuard {
        fn get(&mut self) -> &mut DumpBufs {
            // SAFETY: the guard is the only holder (see `DumpSlot`).
            unsafe { &mut *DUMP_BUFS.0.get() }
        }
    }

    #[cfg(any(unix, windows))]
    impl Drop for DumpGuard {
        fn drop(&mut self) {
            DUMP_BUSY.store(false, core::sync::atomic::Ordering::Release);
        }
    }

    /// Replace the module file next to the marker with the module table as it is
    /// now, so recovery can place a frame inside a library loaded after install.
    ///
    /// Async-signal-safe: the table is read without a lock (see `modules.rs`), the
    /// paths are built in stack buffers, and the file is written with raw `open`,
    /// `write` and `rename`. It goes to a temporary name first and is renamed over
    /// the old file only once complete, so a handler that is cut short (the
    /// watchdog, a second fault) leaves the previous whole list, not half of one.
    /// A table with nothing in it, or a path that does not fit, leaves the
    /// install-time file as it is.
    #[cfg(unix)]
    #[inline(never)]
    unsafe fn dump_modules(marker: &[PathChar]) {
        if !crate::modules::changed_since_written() {
            return;
        }
        let generation = crate::modules::generation_now();
        let Some(mut bufs) = DumpBufs::take() else {
            return;
        };
        let DumpBufs { dst, tmp, chunk } = bufs.get();
        if !crate::modules::sibling_path(marker, b"/", MODULES_NAME, "", dst)
            || !crate::modules::sibling_path(marker, b"/", MODULES_NAME, ".tmp", tmp)
        {
            return;
        }
        let fd = unsafe {
            libc::open(
                tmp.as_ptr() as *const libc::c_char,
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                0o600,
            )
        };
        if fd < 0 {
            return;
        }
        let mut wrote = 0usize;
        let mut ok = true;
        crate::modules::render_with(chunk, |piece| {
            let mut off = 0;
            while ok && off < piece.len() {
                let n = unsafe {
                    libc::write(
                        fd,
                        piece.as_ptr().add(off) as *const libc::c_void,
                        piece.len() - off,
                    )
                };
                if n <= 0 {
                    ok = false;
                } else {
                    off += n as usize;
                }
            }
            wrote += piece.len();
        });
        unsafe {
            libc::close(fd);
            if ok && wrote > 0 {
                if libc::rename(
                    tmp.as_ptr() as *const libc::c_char,
                    dst.as_ptr() as *const libc::c_char,
                ) == 0
                {
                    crate::modules::mark_written(generation);
                }
            } else {
                libc::unlink(tmp.as_ptr() as *const libc::c_char);
            }
        }
    }

    /// Append one `frame=0x<pc>` line per captured absolute PC to an already-written
    /// marker (opened `O_APPEND`). Kept separate from [`write_marker`] so the header
    /// survives even if the frame capture that produced `frames` faulted (F29). Each
    /// line is formatted in its own stack buffer and written immediately (no heap),
    /// so an arbitrary frame count never overruns a single fixed buffer.
    #[cfg(unix)]
    unsafe fn append_frames(path_cbytes: &[PathChar], frames: &[usize]) {
        if frames.is_empty() {
            return;
        }
        let fd = unsafe {
            libc::open(
                path_cbytes.as_ptr() as *const libc::c_char,
                libc::O_WRONLY | libc::O_APPEND,
                0o600,
            )
        };
        if fd < 0 {
            return;
        }
        for &pc in frames {
            let mut fb = ByteWriter::new();
            crash_info::frame(&mut fb, pc);
            unsafe {
                let bytes = fb.as_bytes();
                let _ = libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
            }
        }
        unsafe {
            let _ = libc::close(fd);
        }
    }

    /// The marker header of `ev`, then who crashed (the thread's id and name, the
    /// stack pointer) and, for an abort, the message that led to it. Each part is
    /// its own write, so a fault while reading one of the later ones leaves every
    /// earlier part on disk.
    ///
    /// One open of the file serves all of them (a host that recovers many faults a
    /// second pays for one `open` and one `close`). Out of line, and each part out
    /// of line again, so the stack of one is released before the next starts.
    ///
    /// Whether the header itself is on disk (the rest is best effort).
    #[cfg(unix)]
    #[inline(never)]
    unsafe fn write_header(path_cbytes: &[PathChar], ev: &CrashEvent) -> bool {
        unsafe {
            let fd = write_marker(path_cbytes, ev.signo, ev.code, ev.address, ev.pc);
            if fd < 0 {
                return false;
            }
            append_identity(fd, ev);
            append_abort_message(fd, ev);
            let _ = libc::close(fd);
            true
        }
    }

    /// The calling thread's name into `buf` (at least 16 bytes); the number of bytes
    /// written, `0` when it has none or cannot be read. Async-signal-safe:
    /// `PR_GET_NAME` is a plain syscall, and the Darwin `pthread_getname_np` of the
    /// calling thread copies a string out of the thread's own structure without
    /// locking.
    #[cfg(unix)]
    #[inline(never)]
    fn thread_name_into(buf: &mut [u8]) -> usize {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        // SAFETY: `PR_GET_NAME` writes at most 16 bytes (NUL included) to `buf`.
        let ok = unsafe {
            libc::prctl(
                libc::PR_GET_NAME,
                buf.as_mut_ptr() as libc::c_ulong,
                0,
                0,
                0,
            )
        } == 0;
        #[cfg(target_vendor = "apple")]
        // SAFETY: writes at most `buf.len()` bytes, NUL included.
        let ok = unsafe {
            libc::pthread_getname_np(
                libc::pthread_self(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        } == 0;
        if !ok {
            return 0;
        }
        buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
    }

    /// Append the crashing thread's identity to the marker open on `fd` (see
    /// [`write_header`]).
    #[cfg(unix)]
    #[inline(never)]
    unsafe fn append_identity(fd: libc::c_int, ev: &CrashEvent) {
        let mut b = ByteWriter::new();
        // `native_code` carries the real signal number where the marker records it
        // as another one (Apple), and is 0 otherwise.
        crash_info::identity(&mut b, ev.tid, ev.sp, 0, ev.native_code);
        // Where `si_code` cannot say (Apple), the handler's own proof that the signal
        // was sent. Elsewhere `si_code` is recorded and says it.
        #[cfg(all(target_vendor = "apple", target_arch = "aarch64"))]
        // SAFETY: `ctx` is the kernel's context for the signal being handled, valid
        // for the call that received the event (or null).
        if unsafe { apple_syscall_syndrome(ev.ctx) } {
            crash_info::sent(&mut b);
        }
        crash_info::thread_name_with(&mut b, thread_name_into);
        unsafe {
            let bytes = b.as_bytes();
            let _ = libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
        }
    }

    /// The address of glibc's `__abort_msg` pointer, resolved at install (`dlsym` is
    /// not async-signal-safe), or 0 where there is none (musl, Apple, Android).
    /// glibc keeps the text of a failed `assert` and of its own fatal errors
    /// ("free(): invalid pointer") there, as `struct { unsigned int size; char
    /// msg[]; }`.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    static ABORT_MSG_SLOT: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    /// Resolve [`ABORT_MSG_SLOT`]. Install time only.
    #[cfg(unix)]
    fn resolve_abort_message_slot() {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            // SAFETY: a lookup by a NUL-terminated name.
            let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"__abort_msg".as_ptr()) };
            ABORT_MSG_SLOT.store(p as usize, core::sync::atomic::Ordering::Release);
        }
    }

    /// Append the message that led to this `SIGABRT`, when the C library kept one
    /// (see [`ABORT_MSG_SLOT`]). Only for an abort: any other signal has no
    /// message, and the slot may hold the text of an earlier one.
    #[cfg(unix)]
    #[inline(never)]
    // A statically linked glibc may not expose `__abort_msg` to `dlsym`: then the lookup
    // finds nothing and the message is simply left out.
    unsafe fn append_abort_message(fd: libc::c_int, ev: &CrashEvent) {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            if ev.signo != libc::SIGABRT {
                return;
            }
            let slot = ABORT_MSG_SLOT.load(core::sync::atomic::Ordering::Acquire);
            if slot == 0 {
                return;
            }
            // SAFETY: `slot` is the address of glibc's own pointer; the message it
            // points to is NUL-terminated and `size` bytes long, which is checked
            // against a bound before it is trusted.
            let msg = unsafe { *(slot as *const *const u8) };
            if msg.is_null() {
                return;
            }
            // A message past 64 KiB is left out, as is one glibc unmaps under a
            // second fatal message on another thread (an accepted, rare race).
            let size = unsafe { *(msg as *const u32) } as usize;
            if size <= 4 || size > 64 * 1024 {
                return;
            }
            let raw = unsafe { core::slice::from_raw_parts(msg.add(4), size - 4) };
            let text = crash_info::abort_message_text(raw);
            // One small buffer, one piece at a time: the text can be long.
            let mut pieces = text.chunks(crash_info::ABORT_MESSAGE_PIECE);
            let mut piece = pieces.next().unwrap_or(&[]);
            let mut first = true;
            loop {
                let next = pieces.next();
                let mut b = ByteWriter::new();
                crash_info::abort_message_piece(&mut b, piece, first, false);
                unsafe {
                    let bytes = b.as_bytes();
                    let _ = libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
                }
                let Some(n) = next else { break };
                piece = n;
                first = false;
            }
            // The line's end in a write of its own: a failed piece must not leave
            // the line open for the frames appended after it.
            unsafe {
                let _ = libc::write(fd, b"\n".as_ptr() as *const libc::c_void, 1);
            }
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let _ = (fd, ev);
    }

    /// The stack pointer of the interrupted code, from the signal's saved register
    /// state; `0` where it cannot be read.
    #[cfg(unix)]
    unsafe fn context_sp(uc: *const libc::c_void) -> usize {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: `uc` is the kernel-provided `ucontext_t` of the fault.
            let mc = unsafe { &(*(uc as *const libc::ucontext_t)).uc_mcontext };
            #[cfg(target_arch = "x86_64")]
            return mc.gregs[15] as usize; // REG_RSP
            #[cfg(target_arch = "x86")]
            return mc.gregs[7] as usize; // REG_ESP
            #[cfg(target_arch = "aarch64")]
            return mc.sp as usize;
            #[cfg(target_arch = "arm")]
            return mc.arm_sp as usize;
            #[cfg(not(any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "aarch64",
                target_arch = "arm"
            )))]
            {
                let _ = mc;
                0
            }
        }
        #[cfg(target_vendor = "apple")]
        {
            // SAFETY: as above.
            unsafe { context_regs(uc as *const DarwinUcontext) }.2
        }
    }

    /// The faulting ADDRESS for an access violation or a page-in error, or 0.
    ///
    /// Deliberately not `ExceptionAddress`, which is the instruction that faulted:
    /// the unix `si_addr` this field mirrors is the address that was *accessed*,
    /// and for these two exceptions Windows puts that in `ExceptionInformation[1]`.
    /// Reporting the instruction pointer instead would look plausible and be wrong.
    #[cfg(windows)]
    unsafe fn fault_address(cc: &CrashContext) -> usize {
        unsafe { fault_address_of(cc.exception_pointers) }.unwrap_or(0)
    }

    /// The address an exception record names, or `None` when it names none: not an
    /// access violation or a page-in error, or one raised with too few parameters.
    #[cfg(windows)]
    unsafe fn fault_address_of(
        ptrs: *const crate::windows_hooks::ExceptionPointers,
    ) -> Option<usize> {
        const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const EXCEPTION_IN_PAGE_ERROR: u32 = 0xC000_0006;

        if ptrs.is_null() {
            return None;
        }
        let record = unsafe { (*ptrs).ExceptionRecord };
        if record.is_null() {
            return None;
        }
        let record = unsafe { &*record };
        if !matches!(
            record.ExceptionCode as u32,
            EXCEPTION_ACCESS_VIOLATION | EXCEPTION_IN_PAGE_ERROR
        ) {
            return None;
        }
        // [0] is the access type (read/write/execute), [1] the address touched. A
        // `RaiseException(0xC0000005, ..)` with fewer parameters leaves both slots
        // unset (whatever the record held), so trust them only when supplied. (An
        // in-page error also carries the NTSTATUS of the failed read in [2].)
        if record.NumberParameters < 2 {
            return None;
        }
        Some(record.ExceptionInformation[1])
    }

    /// How many of the innermost frames of the walk the sink set added. The walk
    /// keeps the handler's own frames for an event with no register context, and
    /// moving the writer behind the sink set must not add to them. The front-end
    /// callback now reaches the walk through the writer's `unwind` (a call through
    /// the sink trait, so a frame of its own, with the walk folded into it in an
    /// optimised build) where it used to call the walk directly (inlined into the
    /// callback), so an optimised build skips that one frame. A debug build keeps
    /// the walk as a separate function, which takes the place of the old one. Pinned
    /// by `crash_frames_windows.rs`, per profile (the default dev and release ones: the
    /// choice follows `debug_assertions` as the stand-in for the optimisation level).
    #[cfg(windows)]
    const SINK_FRAMES_TO_SKIP: u32 = if cfg!(debug_assertions) { 0 } else { 1 };

    /// Capture the crashing thread's PCs.
    ///
    /// The handler runs ON the faulting thread (SEH delivers it there), so the
    /// live stack IS the crash stack — the same property the Linux path relies on
    /// when it walks its own stack with `backtrace`.
    ///
    /// Frame 0 is taken from `ExceptionAddress` rather than from the walk: that is
    /// the instruction that faulted, and it is what the crash site must be. The
    /// walk alone would start inside this handler, which is precisely the
    /// misattribution that made every Rust panic group together before
    /// `is_internal_frame` existed.
    ///
    /// KNOWN LIMITATION: the frames after index 0 may still include a few of this
    /// handler's own, because `RtlCaptureStackBackTrace` starts where it is called
    /// and no reliable skip count exists across optimisation levels. They are
    /// deterministic, so grouping is unaffected (the dedup signature is built from
    /// module+offset pairs), but a displayed stack can carry them until a
    /// CONTEXT-based `RtlVirtualUnwind` replaces this.
    // Folded into `unwind` in an optimised build, as it was into `on_crash`.
    #[cfg(windows)]
    #[cfg_attr(debug_assertions, inline(never))]
    #[cfg_attr(not(debug_assertions), inline(always))]
    unsafe fn capture_frames(ev: &CrashEvent, out: &mut [usize; MAX_FRAMES]) -> usize {
        let mut n = 0;

        // The faulting instruction first, so the crash site is right even if the
        // walk below yields nothing (a stack overflow leaves almost no stack).
        if ev.pc != 0 {
            out[0] = ev.pc;
            n = 1;
        }

        let mut raw =
            [core::ptr::null_mut::<core::ffi::c_void>(); MAX_FRAMES + HANDLER_FRAME_SLACK];
        let got = unsafe {
            win32::RtlCaptureStackBackTrace(
                SINK_FRAMES_TO_SKIP,
                raw.len() as u32,
                raw.as_mut_ptr(),
                core::ptr::null_mut(),
            )
        } as usize;

        let mut pcs = [0usize; MAX_FRAMES + HANDLER_FRAME_SLACK];
        let mut m = 0;
        for &p in raw.iter().take(got) {
            if p.is_null() {
                break;
            }
            pcs[m] = p as usize;
            m += 1;
        }

        // The walk starts inside the handler. When it reaches the faulting
        // instruction, keep everything from there (callers included) and drop the
        // handler frames above it; otherwise keep the old behaviour — the PC
        // recorded above followed by whatever the walk produced.
        if n == 1 {
            if let Some(k) = select_crash_frames(&pcs[..m], Some(out[0]), out) {
                return k;
            }
        }
        for &p in pcs.iter().take(m.min(MAX_FRAMES - n)) {
            out[n] = p;
            n += 1;
        }

        n
    }

    /// Open the marker for writing, creating/truncating it. Returns the raw handle
    /// or `INVALID_HANDLE_VALUE`.
    ///
    /// `CreateFileW`/`WriteFile` are the analogue of the unix `open`/`write` used
    /// here: plain kernel calls that take no loader lock and allocate nothing, so
    /// they are usable from an exception handler.
    #[cfg(windows)]
    unsafe fn open_marker(path_cbytes: &[PathChar], append: bool) -> *mut core::ffi::c_void {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const FILE_APPEND_DATA: u32 = 0x0004;
        const CREATE_ALWAYS: u32 = 2;
        const OPEN_EXISTING: u32 = 3;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

        let (access, disposition) = if append {
            (FILE_APPEND_DATA, OPEN_EXISTING)
        } else {
            (GENERIC_WRITE, CREATE_ALWAYS)
        };

        unsafe {
            win32::CreateFileW(
                path_cbytes.as_ptr(),
                access,
                0,
                core::ptr::null_mut(),
                disposition,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        }
    }

    #[cfg(windows)]
    unsafe fn write_all(handle: *mut core::ffi::c_void, bytes: &[u8]) {
        let mut written: u32 = 0;
        unsafe {
            win32::WriteFile(
                handle,
                bytes.as_ptr(),
                bytes.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            );
        }
    }

    /// Write the crash-info marker. Byte-for-byte the same document the unix path
    /// writes, so recovery parses it with no platform knowledge at all.
    #[cfg(windows)]
    unsafe fn write_marker(
        path_cbytes: &[PathChar],
        signo: i32,
        code: i32,
        addr: usize,
        time_ms: i64,
    ) {
        const INVALID_HANDLE_VALUE: isize = -1;

        let handle = unsafe { open_marker(path_cbytes, false) };
        if handle as isize == INVALID_HANDLE_VALUE {
            return;
        }

        // Crash time (epoch ms), so next-launch recovery can bound panic<->crash
        // correlation by freshness exactly as it does on unix. The event carries 0
        // when the writer is to stamp it. FILETIME counts 100ns ticks from 1601; the
        // constant is the offset to the Unix epoch.
        let time_ms = if time_ms != 0 {
            time_ms
        } else {
            const TICKS_PER_MS: u64 = 10_000;
            const EPOCH_DELTA_MS: u64 = 11_644_473_600_000;
            let mut ft = win32::FileTime { low: 0, high: 0 };
            unsafe { win32::GetSystemTimeAsFileTime(&mut ft) };
            let ticks = ((ft.high as u64) << 32) | ft.low as u64;
            (ticks / TICKS_PER_MS).saturating_sub(EPOCH_DELTA_MS) as i64
        };

        let mut b = ByteWriter::new();
        crash_info::header(&mut b, signo, code, addr, time_ms, 0);
        unsafe {
            write_all(handle, b.as_bytes());
            win32::CloseHandle(handle);
        }
    }

    /// Append one `frame=0x<pc>` line per captured PC, mirroring the unix path:
    /// kept separate so the header survives even if frame capture faulted (F29),
    /// and each line formatted in its own stack buffer so an arbitrary frame count
    /// cannot overrun one fixed buffer.
    #[cfg(windows)]
    unsafe fn append_frames(path_cbytes: &[PathChar], frames: &[usize]) {
        const INVALID_HANDLE_VALUE: isize = -1;

        if frames.is_empty() {
            return;
        }
        let handle = unsafe { open_marker(path_cbytes, true) };
        if handle as isize == INVALID_HANDLE_VALUE {
            return;
        }
        for pc in frames {
            let mut fb = ByteWriter::new();
            crash_info::frame(&mut fb, *pc);
            unsafe { write_all(handle, fb.as_bytes()) };
        }
        unsafe { win32::CloseHandle(handle) };
    }

    /// The marker header of `ev`, then who crashed: its thread's id and name and
    /// the exception code (see the unix `write_header`).
    #[cfg(windows)]
    #[inline(never)]
    unsafe fn write_header(path_cbytes: &[PathChar], ev: &CrashEvent) {
        unsafe {
            write_marker(path_cbytes, ev.signo, ev.code, ev.address, ev.time_ms);
            append_identity(path_cbytes, ev);
        }
    }

    /// A `UNICODE_STRING` (`Length`, `MaximumLength`, `Buffer`) followed in the same
    /// allocation by the characters it points at: what `ThreadNameInformation`
    /// fills.
    #[cfg(windows)]
    #[repr(C)]
    struct ThreadName {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
        chars: [u16; 64],
    }

    /// Read the calling thread's name into `info`; the number of UTF-16 code units
    /// (`0` when it has none, or it does not fit).
    ///
    /// `NtQueryInformationThread` with `ThreadNameInformation` fills a caller
    /// buffer in one system call. `GetThreadDescription` is the documented route
    /// but hands back a `LocalAlloc`ed string, which a crash handler may not take.
    #[cfg(windows)]
    #[inline(never)]
    fn read_thread_name(info: &mut ThreadName) -> usize {
        /// `ThreadNameInformation`.
        const THREAD_NAME_INFORMATION: u32 = 38;
        let mut returned = 0u32;
        // SAFETY: a pseudo-handle of the calling thread, and a buffer of the size passed.
        let status = unsafe {
            win32::NtQueryInformationThread(
                -2isize as *mut core::ffi::c_void,
                THREAD_NAME_INFORMATION,
                info as *mut ThreadName as *mut core::ffi::c_void,
                core::mem::size_of::<ThreadName>() as u32,
                &mut returned,
            )
        };
        // The kernel points `buffer` at the characters it wrote, after the header
        // within `info`. Trust it only if it does.
        if status < 0 || info.buffer != info.chars.as_ptr() {
            return 0;
        }
        (info.length as usize / 2).min(info.chars.len())
    }

    /// Append the crashing thread's identity to the marker (see [`write_header`]).
    #[cfg(windows)]
    #[inline(never)]
    unsafe fn append_identity(path_cbytes: &[PathChar], ev: &CrashEvent) {
        const INVALID_HANDLE_VALUE: isize = -1;

        let handle = unsafe { open_marker(path_cbytes, true) };
        if handle as isize == INVALID_HANDLE_VALUE {
            return;
        }
        let mut b = ByteWriter::new();
        // The unix `sp=` has no counterpart here: the context is not read.
        crash_info::identity(&mut b, ev.tid, 0, ev.native_code as u32, 0);
        // An access violation or page-in error that names no address has recorded 0
        // in the header; say so, so that recovery does not read it as a null pointer.
        // (Only those two exceptions can name an address; `ev.address == 0` keeps this in
        // step with the header's value.)
        if matches!(ev.native_code as u32, 0xC000_0005 | 0xC000_0006)
            && ev.address == 0
            && unsafe { fault_address_of(ev.ctx.cast()) }.is_none()
        {
            crash_info::address_unknown(&mut b);
        }
        let mut name = ThreadName {
            length: 0,
            maximum_length: 0,
            buffer: core::ptr::null(),
            chars: [0; 64],
        };
        let n = read_thread_name(&mut name);
        if n > 0 {
            crash_info::thread_name_utf16(&mut b, &name.chars[..n]);
        }
        unsafe {
            write_all(handle, b.as_bytes());
            win32::CloseHandle(handle);
        }
    }

    #[cfg(not(any(unix, windows)))]
    unsafe fn write_marker(_path_cbytes: &[PathChar], _signo: i32, _code: i32, _addr: usize) {
        // Windows marker writing is added with the Windows exception path.
    }

    // NOTE: there is deliberately no `cfg(not(unix))` `append_frames`. The
    // non-unix `on_crash` captures no frames, so a stub would itself be dead code;
    // the Windows exception path adds both together.

    // ---------------------------------------------------------------------------
    // Module map (written at install, replaced by the handler) + crash-time frame capture.
    // ---------------------------------------------------------------------------

    /// Write the loaded-module map, one `<base_hex>\t<size_hex>\t<code_id>\t<name>`
    /// line per module, so recovery can:
    /// - turn crash-time frame PCs into ASLR-invariant `pc - base` module offsets,
    /// - using `size`, reject a PC that falls OUTSIDE the module's loaded range
    ///   instead of misattributing it to the nearest-below module (F25), and
    /// - report each module's **code id** — the Mach-O `LC_UUID` on Apple, the GNU
    ///   build-id (`.note.gnu.build-id`) on Linux/Android.
    ///
    /// The code id is what symbols are matched on (`symbolic` extracts the same
    /// value from uploaded symbols), so without it
    /// a native crash can never be symbolicated no matter what the user uploads.
    /// `code_id` is empty when the module carries none (e.g. an ELF linked without
    /// `-Wl,--build-id`); recovery then simply omits it.
    fn write_modules_file(path: &std::path::Path) {
        // Stale until this write succeeds: a failure must not leave the marker of
        // an earlier install's file standing for this one's.
        crate::modules::mark_written(u64::MAX);
        let generation = crate::modules::generation_now();
        let mut body = Vec::new();
        crate::modules::render(|piece| body.extend_from_slice(piece));
        if body.is_empty() {
            return;
        }
        if std::fs::write(path, body).is_ok() {
            crate::modules::mark_written(generation);
        }
    }

    /// Lowercase hex of raw id bytes (the form symbols are matched on).
    #[cfg(any(
        windows,
        test,
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android"
    ))]
    fn hex_lower(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
            s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
        }
        s
    }

    /// The trailing path component (module file name).
    #[cfg(target_vendor = "apple")]
    fn basename(path: &str) -> String {
        path.rsplit('/').next().unwrap_or(path).to_string()
    }

    /// Enumerate loaded modules as `(load_base, vm_size, code_id, name)`. NOT
    /// async-signal-safe — call only from `install` (normal context). `vm_size` is
    /// the module's loaded address extent, used by recovery to reject an
    /// out-of-module PC (F25); `code_id` is the Mach-O `LC_UUID` (empty if absent).
    #[cfg(target_vendor = "apple")]
    fn snapshot_modules() -> Vec<(usize, usize, String, String)> {
        use mach2::dyld::{_dyld_get_image_header, _dyld_get_image_name, _dyld_image_count};
        let mut modules = Vec::new();
        let count = unsafe { _dyld_image_count() };
        for i in 0..count {
            let header = unsafe { _dyld_get_image_header(i) } as usize;
            let name_ptr = unsafe { _dyld_get_image_name(i) };
            if header == 0 || name_ptr.is_null() {
                continue;
            }
            let name = unsafe { std::ffi::CStr::from_ptr(name_ptr) }.to_string_lossy();
            let (size, code_id) = image_info(header);
            modules.push((header, size, code_id, basename(&name)));
        }
        modules
    }

    // Minimal Mach-O structures needed to compute a loaded image's vm extent and read
    // its LC_UUID (mach2 only exposes the 32-bit `mach_header`). Layout matches
    // `<mach-o/loader.h>`.
    #[cfg(target_vendor = "apple")]
    const LC_SEGMENT_64: u32 = 0x19;
    #[cfg(target_vendor = "apple")]
    const LC_UUID: u32 = 0x1b;

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct MachHeader64 {
        magic: u32,
        cputype: i32,
        cpusubtype: i32,
        filetype: u32,
        ncmds: u32,
        sizeofcmds: u32,
        flags: u32,
        reserved: u32,
    }

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct LoadCommand {
        cmd: u32,
        cmdsize: u32,
    }

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct SegmentCommand64 {
        cmd: u32,
        cmdsize: u32,
        segname: [u8; 16],
        vmaddr: u64,
        vmsize: u64,
        fileoff: u64,
        filesize: u64,
        maxprot: i32,
        initprot: i32,
        nsects: u32,
        flags: u32,
    }

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct UuidCommand {
        cmd: u32,
        cmdsize: u32,
        uuid: [u8; 16],
    }

    /// One walk of the Mach-O load commands at `header`, returning
    /// `(vm_extent, code_id)`:
    /// - **vm_extent** — the span from the lowest to the highest `LC_SEGMENT_64` vm
    ///   address. `base + extent` bounds the module, so recovery can tell whether a
    ///   crash PC actually belongs to it.
    /// - **code_id** — the `LC_UUID` as lowercase hex (empty when the image has no
    ///   `LC_UUID`). This is the identity symbols are matched on; `symbolic`
    ///   reads the same value out of an uploaded dSYM/Mach-O.
    #[cfg(target_vendor = "apple")]
    fn image_info(header: usize) -> (usize, String) {
        if header == 0 {
            return (0, String::new());
        }
        // SAFETY: `header` is a valid loaded mach_header from dyld; we only read the
        // header and walk `ncmds` load commands, each bounded by its own `cmdsize`.
        unsafe {
            let mh = &*(header as *const MachHeader64);
            let mut lc = header + core::mem::size_of::<MachHeader64>();
            let mut min_vmaddr = u64::MAX;
            let mut max_vmend: u64 = 0;
            let mut code_id = String::new();
            for _ in 0..mh.ncmds {
                let cmd = &*(lc as *const LoadCommand);
                if cmd.cmdsize == 0 {
                    break; // malformed — avoid an infinite loop
                }
                if cmd.cmd == LC_SEGMENT_64 {
                    let seg = &*(lc as *const SegmentCommand64);
                    min_vmaddr = min_vmaddr.min(seg.vmaddr);
                    max_vmend = max_vmend.max(seg.vmaddr.saturating_add(seg.vmsize));
                } else if cmd.cmd == LC_UUID
                    && cmd.cmdsize as usize >= core::mem::size_of::<UuidCommand>()
                {
                    let uc = &*(lc as *const UuidCommand);
                    code_id = hex_lower(&uc.uuid);
                }
                lc += cmd.cmdsize as usize;
            }
            let extent = if max_vmend > min_vmaddr {
                (max_vmend - min_vmaddr) as usize
            } else {
                0
            };
            (extent, code_id)
        }
    }

    /// ELF note type for the GNU build-id (`NT_GNU_BUILD_ID`), in a `PT_NOTE`
    /// segment whose note name is `"GNU\0"`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const NT_GNU_BUILD_ID: u32 = 3;

    /// Scan a loaded `PT_NOTE` segment for the GNU build-id and return its bytes.
    /// Allocates nothing, so it can run inside a `dl_iterate_phdr` callback.
    ///
    /// Note layout (`Elf_Nhdr` + payloads, each 4-byte aligned):
    /// `n_namesz | n_descsz | n_type | name[n_namesz] | desc[n_descsz]`.
    ///
    /// # Safety
    /// `start` must point at `len` readable bytes of a loaded PT_NOTE segment, and
    /// they must stay mapped while the result is used.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe fn gnu_build_id_bytes<'a>(start: *const u8, len: usize) -> Option<&'a [u8]> {
        let align4 = |n: usize| n.div_ceil(4) * 4;
        let mut off = 0usize;
        // Each iteration consumes a full note; the header alone is 12 bytes.
        while off + 12 <= len {
            let hdr = unsafe { start.add(off) } as *const u32;
            let namesz = unsafe { *hdr } as usize;
            let descsz = unsafe { *hdr.add(1) } as usize;
            let ntype = unsafe { *hdr.add(2) };

            let name_off = off + 12;
            let desc_off = name_off + align4(namesz);
            let next = desc_off + align4(descsz);
            if next > len || desc_off > len {
                break; // malformed/truncated — stop rather than read out of bounds
            }

            if ntype == NT_GNU_BUILD_ID && namesz == 4 {
                let name = unsafe { std::slice::from_raw_parts(start.add(name_off), 4) };
                if name == b"GNU\0" && descsz > 0 {
                    return Some(unsafe {
                        std::slice::from_raw_parts(start.add(desc_off), descsz)
                    });
                }
            }
            off = next;
        }
        None
    }

    /// Longest build id kept, in bytes: what the module table keeps (a longer id
    /// is stored as absent there, so it is reported as absent here too).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const BUILD_ID_BYTES: usize = crate::modules::ID_MAX / 2;
    /// Bytes of a module's file name copied inside the walk: the table keeps
    /// `NAME_MAX`, and a few more so that a character the copy splits is one
    /// the cut drops anyway.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const NAME_COPY: usize = crate::modules::NAME_MAX + 4;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const _: () = assert!(NAME_COPY <= u8::MAX as usize);

    /// One module as the loader reports it, in fixed-size storage: copied inside
    /// the `dl_iterate_phdr` callback, turned into strings after the walk.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[derive(Clone, Copy)]
    struct RawModule {
        base: usize,
        extent: usize,
        /// The build id's length, or `0` when there is none (or it is too long).
        id_len: u8,
        id: [u8; BUILD_ID_BYTES],
        /// The loader reported no name (the main executable on Linux).
        unnamed: bool,
        name_len: u8,
        name: [u8; NAME_COPY],
    }

    /// What one `dl_iterate_phdr` pass collects. The callback never grows `out`:
    /// a module past its capacity is only counted.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    struct Walk {
        out: Vec<RawModule>,
        seen: usize,
    }

    /// Copy the loader's list into `walk.out` (reserved by the caller before this
    /// runs) with no allocation, no lock and nothing that can take the loader's
    /// lock again: a host allocator that holds its own lock while it walks the
    /// stack through `dl_iterate_phdr` would otherwise meet this thread holding
    /// the loader's lock and waiting for the allocator's, and deadlock.
    ///
    /// Everything read from the loader's memory is read here, while the loader's
    /// lock keeps the library mapped and its name alive.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn walk_modules(walk: &mut Walk) {
        // Widths of `p_vaddr`/`p_memsz` differ between Elf32/Elf64 phdrs, so the
        // `as u64` casts are needed for portability even where they are no-ops.
        #[allow(clippy::unnecessary_cast)]
        extern "C" fn collect(
            info: *mut libc::dl_phdr_info,
            _size: libc::size_t,
            data: *mut libc::c_void,
        ) -> libc::c_int {
            // SAFETY: `data` is the `Walk` passed below and `info` is valid for the
            // call; the phdrs, notes and name it points at are kept alive by the
            // loader's lock, which is held for the whole callback.
            unsafe {
                let walk = &mut *(data as *mut Walk);
                walk.seen += 1;
                if walk.out.len() == walk.out.capacity() {
                    return 0; // counted; the caller reserves more and walks again
                }
                let info = &*info;
                let base = info.dlpi_addr as usize;
                // One phdr walk yields both the module extent (highest
                // `p_vaddr + p_memsz` over PT_LOAD, so recovery can bound offsets)
                // and the GNU build-id from PT_NOTE — the identity symbols are
                // matched on.
                let mut extent: u64 = 0;
                let mut id_len = 0usize;
                let mut id = [0u8; BUILD_ID_BYTES];
                let mut found_id = false;
                if !info.dlpi_phdr.is_null() && info.dlpi_phnum > 0 {
                    let phdrs =
                        std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
                    for ph in phdrs {
                        if ph.p_type == libc::PT_LOAD {
                            let end = (ph.p_vaddr as u64).saturating_add(ph.p_memsz as u64);
                            extent = extent.max(end);
                        } else if ph.p_type == libc::PT_NOTE && !found_id {
                            // PT_NOTE p_vaddr is link-time; add the load bias.
                            let addr = base.wrapping_add(ph.p_vaddr as usize);
                            if addr != 0 {
                                if let Some(bytes) =
                                    gnu_build_id_bytes(addr as *const u8, ph.p_memsz as usize)
                                {
                                    found_id = true;
                                    if bytes.len() <= BUILD_ID_BYTES {
                                        id[..bytes.len()].copy_from_slice(bytes);
                                        id_len = bytes.len();
                                    }
                                }
                            }
                        }
                    }
                }
                let mut name = [0u8; NAME_COPY];
                let mut name_len = 0usize;
                let mut unnamed = true;
                if !info.dlpi_name.is_null() {
                    let full = std::ffi::CStr::from_ptr(info.dlpi_name).to_bytes();
                    if !full.is_empty() {
                        unnamed = false;
                        let tail = match full.iter().rposition(|&b| b == b'/') {
                            Some(i) => &full[i + 1..],
                            None => full,
                        };
                        name_len = tail.len().min(NAME_COPY);
                        name[..name_len].copy_from_slice(&tail[..name_len]);
                    }
                }
                // Within capacity (checked above), so this does not allocate.
                walk.out.push(RawModule {
                    base,
                    extent: extent as usize,
                    id_len: id_len as u8,
                    id,
                    unnamed,
                    name_len: name_len as u8,
                    name,
                });
            }
            0
        }
        // SAFETY: `collect` only touches `walk`.
        unsafe {
            libc::dl_iterate_phdr(Some(collect), walk as *mut Walk as *mut libc::c_void);
        }
    }

    /// How many modules the loader lists now, counted with no allocation.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn count_modules() -> usize {
        extern "C" fn count(
            _info: *mut libc::dl_phdr_info,
            _size: libc::size_t,
            data: *mut libc::c_void,
        ) -> libc::c_int {
            // SAFETY: `data` is the counter passed below.
            unsafe { *(data as *mut usize) += 1 };
            0
        }
        let mut n = 0usize;
        // SAFETY: `count` only touches `n`.
        unsafe {
            libc::dl_iterate_phdr(Some(count), &mut n as *mut usize as *mut libc::c_void);
        }
        n
    }

    /// How many walks `snapshot_modules` makes while the set keeps growing past
    /// what it reserved, before it keeps what the last one held.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const WALK_ATTEMPTS: usize = 4;
    /// Slots reserved beyond the count: libraries that load between the count and
    /// the walk.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const WALK_SLACK: usize = 16;

    /// Enumerate loaded modules as `(load_base, vm_size, code_id, name)`. NOT
    /// async-signal-safe — call only from ordinary context. Names are the file
    /// name (cut to the table's `NAME_MAX`), a build id longer than the table
    /// keeps is reported as absent.
    ///
    /// Storage is reserved before the walk; the strings and the main
    /// executable's name are built after it returns.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn snapshot_modules() -> Vec<(usize, usize, String, String)> {
        snapshot_modules_checked().0
    }

    /// `snapshot_modules`, and whether the list is complete. It is not when the
    /// loader's set kept outgrowing the storage for every one of the bounded
    /// walks, which takes more than `WALK_SLACK` libraries loading between each
    /// pair of walks: the list then holds the first modules the last walk met.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn snapshot_modules_checked() -> (Vec<(usize, usize, String, String)>, bool) {
        snapshot_modules_reserving(count_modules() + WALK_SLACK)
    }

    /// `snapshot_modules_checked` starting from `reserve` slots; a set that does
    /// not fit (or that grows between two walks) is walked again with room for
    /// what the last walk saw, up to `WALK_ATTEMPTS` walks. If the last one still
    /// overflowed, it stands, marked incomplete.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn snapshot_modules_reserving(
        mut reserve: usize,
    ) -> (Vec<(usize, usize, String, String)>, bool) {
        let mut walk = Walk {
            out: Vec::new(),
            seen: 0,
        };
        for attempt in 0..WALK_ATTEMPTS {
            walk.out = Vec::with_capacity(reserve);
            walk.seen = 0;
            walk_modules(&mut walk);
            if walk.seen <= walk.out.capacity() || attempt + 1 == WALK_ATTEMPTS {
                break;
            }
            reserve = walk.seen + WALK_SLACK;
        }
        let complete = walk.seen <= walk.out.capacity();
        let mut exe_name: Option<String> = None;
        let list = walk
            .out
            .iter()
            .map(|m| {
                let code_id = hex_lower(&m.id[..m.id_len as usize]);
                let name = if m.unnamed {
                    // The main executable reports an empty name; recover its real
                    // file name (as Apple and Windows do) so the module is
                    // identifiable.
                    exe_name
                        .get_or_insert_with(|| {
                            let name = std::env::current_exe().ok().and_then(|p| {
                                p.file_name().map(|n| n.to_string_lossy().into_owned())
                            });
                            let name = name.unwrap_or_else(|| "main".to_string());
                            let kept = crate::modules::cut(&name, crate::modules::NAME_MAX).len();
                            name[..kept].to_string()
                        })
                        .clone()
                } else {
                    let name = String::from_utf8_lossy(&m.name[..m.name_len as usize]);
                    let kept = crate::modules::cut(&name, crate::modules::NAME_MAX).len();
                    name[..kept].to_string()
                };
                (m.base, m.extent, code_id, name)
            })
            .collect();
        (list, complete)
    }

    // ---------------------------------------------------------------------------
    // Windows: loaded-module map with PE debug ids.
    //
    // Symbols are matched on the identity `symbolic` reads from an
    // uploaded PDB, so the SDK has to report the SAME string or an upload resolves
    // nothing — the exact failure that made Mach-O crashes unsymbolicatable before
    // `code_id` existed. For PE that identity is the CodeView record's GUID + age,
    // rendered the way the `debugid` crate renders it.
    //
    // The parsing is deliberately split from the Win32 enumeration and kept pure so
    // it can be unit-tested on ANY host: the byte-order transform below is the part
    // that is easy to get wrong and impossible to eyeball.
    // ---------------------------------------------------------------------------

    /// Read a little-endian `u16` at `off`, or `None` if it would run off the end.
    #[cfg(any(windows, test))]
    fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
        Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
    }

    /// Read a little-endian `u32` at `off`, or `None` if it would run off the end.
    #[cfg(any(windows, test))]
    fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
    }

    /// The debug id of a loaded PE image, in the canonical dashless-lowercase form.
    ///
    /// `image` is the module as MAPPED, so data-directory RVAs index straight into
    /// it (`AddressOfRawData`, not the file-offset `PointerToRawData`).
    ///
    /// Every field access is bounds-checked against the slice: this walks
    /// attacker-influenced-in-principle headers of arbitrary DLLs, and a malformed
    /// or truncated image must yield `None` rather than read out of bounds.
    ///
    /// Returns `None` when the image carries no CodeView record — a DLL built
    /// without debug info. Recovery then simply omits the id, exactly as it does
    /// for an ELF linked without `--build-id`.
    #[cfg(any(windows, test))]
    fn pe_debug_id(image: &[u8]) -> Option<String> {
        const DOS_MAGIC: u16 = 0x5A4D; // "MZ"
        const PE_SIG: u32 = 0x0000_4550; // "PE\0\0"
        const MAGIC_PE32: u16 = 0x010B;
        const MAGIC_PE32PLUS: u16 = 0x020B;
        const DIR_DEBUG: usize = 6;
        const DEBUG_TYPE_CODEVIEW: u32 = 2;
        const CV_SIG_RSDS: u32 = 0x5344_5352; // "RSDS", little-endian
                                              // A deterministic (Portable PDB) entry stores the id's second half in
                                              // TimeDateStamp instead of Age — see the PE-COFF spec's CodeView entry.
        const MINOR_DETERMINISTIC: u16 = 0x504D;

        if rd_u16(image, 0)? != DOS_MAGIC {
            return None;
        }
        let pe_off = rd_u32(image, 0x3C)? as usize;
        if rd_u32(image, pe_off)? != PE_SIG {
            return None;
        }

        // COFF header is 20 bytes; the optional header follows it.
        let opt_off = pe_off.checked_add(24)?;
        // The data directory sits after the magic-dependent tail of the optional
        // header: 96 bytes for PE32, 112 for PE32+ (the extra 16 come from the
        // 64-bit fields).
        let dir_off = match rd_u16(image, opt_off)? {
            MAGIC_PE32 => opt_off.checked_add(96)?,
            MAGIC_PE32PLUS => opt_off.checked_add(112)?,
            _ => return None,
        };

        let debug_rva = rd_u32(image, dir_off + DIR_DEBUG * 8)? as usize;
        let debug_size = rd_u32(image, dir_off + DIR_DEBUG * 8 + 4)? as usize;
        if debug_rva == 0 || debug_size == 0 {
            return None;
        }

        // Walk the IMAGE_DEBUG_DIRECTORY array (28 bytes per entry) for CodeView.
        let count = debug_size / 28;
        for i in 0..count {
            let e = debug_rva.checked_add(i * 28)?;
            if rd_u32(image, e + 12)? != DEBUG_TYPE_CODEVIEW {
                continue;
            }
            let minor = rd_u16(image, e + 10)?;
            let cv = rd_u32(image, e + 20)? as usize; // AddressOfRawData (an RVA here)
            if rd_u32(image, cv)? != CV_SIG_RSDS {
                continue;
            }

            let guid: &[u8] = image.get(cv + 4..cv + 20)?;
            let age = if minor == MINOR_DETERMINISTIC {
                rd_u32(image, e + 4)? // TimeDateStamp
            } else {
                rd_u32(image, cv + 20)? // Age
            };
            return Some(format_pe_debug_id(guid, age));
        }

        None
    }

    /// Render a CodeView GUID + age in the canonical form symbols are matched on.
    ///
    /// **The byte order is the whole point.** A CodeView GUID is stored
    /// mixed-endian — the first three fields little-endian, the last eight bytes
    /// as-is — so the printed id is NOT the raw bytes in order. Getting this wrong
    /// produces a plausible-looking id that matches no symbol file ever, which is
    /// invisible without an end-to-end upload.
    ///
    /// The age is appended as lowercase hex and **omitted entirely when zero**,
    /// matching how `debugid` renders it; always appending `0` would mismatch every
    /// module whose age is zero.
    #[cfg(any(windows, test))]
    fn format_pe_debug_id(guid: &[u8], age: u32) -> String {
        let swapped = [
            guid[3], guid[2], guid[1], guid[0], // Data1, LE
            guid[5], guid[4], // Data2, LE
            guid[7], guid[6], // Data3, LE
            guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15],
        ];
        let mut s = hex_lower(&swapped);
        if age != 0 {
            use std::fmt::Write as _;
            let _ = write!(s, "{age:x}");
        }
        s
    }

    /// Minimal Win32 bindings.
    ///
    /// Declared here rather than pulling a binding crate. The
    /// surface is a handful of stable, decades-old entry points; a whole crate to reach
    /// them would be a poor trade for a library that keeps its dependency list
    /// deliberately short. They live in `kernel32`, which Rust links by default
    /// on Windows targets — the `K32`-prefixed forms exist precisely so `psapi` is
    /// not needed.
    #[cfg(windows)]
    pub(crate) mod win32 {
        #[repr(C)]
        pub struct ModuleInfo {
            pub base_of_dll: *mut core::ffi::c_void,
            pub size_of_image: u32,
            pub entry_point: *mut core::ffi::c_void,
        }

        #[repr(C)]
        pub struct FileTime {
            pub low: u32,
            pub high: u32,
        }

        unsafe extern "system" {
            pub fn GetCurrentProcess() -> *mut core::ffi::c_void;
            pub fn GetCurrentThreadId() -> u32;
            pub fn TerminateProcess(process: *mut core::ffi::c_void, exit_code: u32) -> i32;
            pub fn CreateEventW(
                attrs: *mut core::ffi::c_void,
                manual_reset: i32,
                initial: i32,
                name: *const u16,
            ) -> *mut core::ffi::c_void;
            pub fn SetEvent(event: *mut core::ffi::c_void) -> i32;
            pub fn WaitForSingleObject(handle: *mut core::ffi::c_void, millis: u32) -> u32;
            pub fn CreateThread(
                attrs: *mut core::ffi::c_void,
                stack: usize,
                start: Option<unsafe extern "system" fn(*mut core::ffi::c_void) -> u32>,
                param: *mut core::ffi::c_void,
                flags: u32,
                thread_id: *mut u32,
            ) -> *mut core::ffi::c_void;
            pub fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                security: *mut core::ffi::c_void,
                disposition: u32,
                flags: u32,
                template: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
            pub fn WriteFile(
                handle: *mut core::ffi::c_void,
                buf: *const u8,
                len: u32,
                written: *mut u32,
                overlapped: *mut core::ffi::c_void,
            ) -> i32;
            pub fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
            pub fn DeleteFileW(name: *const u16) -> i32;
            pub fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
            pub fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
            pub fn GetProcAddress(
                module: *mut core::ffi::c_void,
                name: *const u8,
            ) -> *mut core::ffi::c_void;
            pub fn GetSystemTimeAsFileTime(ft: *mut FileTime);
            pub fn RtlCaptureStackBackTrace(
                skip: u32,
                capture: u32,
                frames: *mut *mut core::ffi::c_void,
                hash: *mut u32,
            ) -> u16;
            pub fn K32EnumProcessModules(
                process: *mut core::ffi::c_void,
                modules: *mut *mut core::ffi::c_void,
                cb: u32,
                needed: *mut u32,
            ) -> i32;
            pub fn K32GetModuleInformation(
                process: *mut core::ffi::c_void,
                module: *mut core::ffi::c_void,
                info: *mut ModuleInfo,
                cb: u32,
            ) -> i32;
            pub fn K32GetModuleFileNameExW(
                process: *mut core::ffi::c_void,
                module: *mut core::ffi::c_void,
                filename: *mut u16,
                size: u32,
            ) -> u32;
        }

        #[link(name = "ntdll")]
        unsafe extern "system" {
            pub fn NtQueryInformationThread(
                thread: *mut core::ffi::c_void,
                class: u32,
                info: *mut core::ffi::c_void,
                len: u32,
                returned: *mut u32,
            ) -> i32;
        }
    }

    /// Enumerate loaded modules as `(load_base, image_size, code_id, name)`.
    ///
    /// Runs from `install`, in normal context — NOT from the handler. That is what
    /// makes ordinary enumeration safe here: calling this on a crashing thread is
    /// the classic crash-reporter deadlock, because the module APIs can take the
    /// loader lock the faulting thread may already hold.
    ///
    /// This is the install-time list. What loads afterwards reaches the module
    /// table through the loader's DLL notification (see `track`).
    #[cfg(windows)]
    fn snapshot_modules() -> Vec<(usize, usize, String, String)> {
        // As many as the module table holds: a module that did not fit there could
        // not be recorded anyway.
        const MAX_MODULES: usize = crate::modules::CAPACITY;
        let mut out = Vec::new();

        unsafe {
            let process = win32::GetCurrentProcess();
            let mut handles: Vec<*mut core::ffi::c_void> = vec![core::ptr::null_mut(); MAX_MODULES];
            let mut needed: u32 = 0;
            let cb = (handles.len() * core::mem::size_of::<*mut core::ffi::c_void>()) as u32;
            if win32::K32EnumProcessModules(process, handles.as_mut_ptr(), cb, &mut needed) == 0 {
                return out;
            }
            // `needed` reports the bytes REQUIRED, which may exceed what was
            // written; clamp so a process with more modules than the cap truncates
            // instead of reading uninitialised handles.
            let count = (needed as usize / core::mem::size_of::<*mut core::ffi::c_void>())
                .min(handles.len());

            for &module in handles.iter().take(count) {
                if module.is_null() {
                    continue;
                }

                let mut info = win32::ModuleInfo {
                    base_of_dll: core::ptr::null_mut(),
                    size_of_image: 0,
                    entry_point: core::ptr::null_mut(),
                };
                if win32::K32GetModuleInformation(
                    process,
                    module,
                    &mut info,
                    core::mem::size_of::<win32::ModuleInfo>() as u32,
                ) == 0
                {
                    continue;
                }
                let base = info.base_of_dll as usize;
                let size = info.size_of_image as usize;
                if base == 0 || size == 0 {
                    continue;
                }

                let mut buf = [0u16; 260]; // MAX_PATH
                let n = win32::K32GetModuleFileNameExW(process, module, buf.as_mut_ptr(), 260);
                let path = String::from_utf16_lossy(&buf[..n as usize]);

                // The mapped image, read through the loaded pages: data-directory
                // RVAs index straight into this.
                let image = core::slice::from_raw_parts(base as *const u8, size);
                let code_id = pe_debug_id(image).unwrap_or_default();

                out.push((base, size, code_id, basename(&path)));
            }
        }

        out
    }

    /// Last path component. Windows separates with `\`, and accepts `/` too, so
    /// both are honoured — a module reported by its full path would never match the
    /// frame's module name, which is a bare file name.
    #[cfg(windows)]
    fn basename(path: &str) -> String {
        path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
    }

    #[cfg(not(any(
        windows,
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android"
    )))]
    fn snapshot_modules() -> Vec<(usize, usize, String, String)> {
        Vec::new()
    }

    /// How many installed handlers rely on the module table being kept current. A
    /// second install (a re-launch) takes its own hold before the first handler is
    /// dropped, so the tracking stops only when the last one goes. No lock covers
    /// a start or a stop (each reads from the loader, which a thread inside a
    /// library constructor holds while it may be installing or dropping a handler):
    /// both are idempotent, and each re-checks the count when it is done, so the
    /// last one to finish leaves tracking as the count says.
    #[cfg(any(unix, windows))]
    static TRACKING: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    #[cfg(any(unix, windows))]
    fn track_start() {
        TRACKING.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        track::start();
        // A stop that counted the last holder out while this ran has switched
        // tracking off under a handler that no longer exists; undo what this did.
        if TRACKING.load(core::sync::atomic::Ordering::Acquire) == 0 {
            track::stop();
        }
    }

    #[cfg(any(unix, windows))]
    fn track_stop() {
        if TRACKING.fetch_sub(1, core::sync::atomic::Ordering::AcqRel) == 1 {
            track::stop();
            // ... and a start that took a hold meanwhile found tracking on and
            // may have been undone by this stop.
            if TRACKING.load(core::sync::atomic::Ordering::Acquire) > 0 {
                track::start();
            }
        }
    }

    // ---------------------------------------------------------------------------
    // Keeping the module table current.
    //
    // `modules.rs` holds the table and why the handler only reads it. What feeds it
    // differs per platform, because the loaders differ in what they tell us:
    //
    // * Apple: dyld calls a registered function for every image already loaded and
    //   for every one added or removed later. Nothing to poll, and the cost of a
    //   load is the image's load commands read once.
    // * Windows: `LdrRegisterDllNotification` calls a function on every load and
    //   unload, under the loader lock, so the function does no loading, no waiting
    //   and nothing that takes the lock.
    // * Linux/Android: the dynamic linker offers no notification. A `dlopen` hook is
    //   not ours to install (the host or its runtime may own one), and a handler
    //   cannot walk the link map itself (it is mutated under the loader lock the
    //   crashing thread may hold). So a poller thread watches the loader's
    //   generation counters (`dlpi_adds`/`dlpi_subs`, mixed with the load
    //   addresses) every `POLL_INTERVAL`, and re-reads the list when they move. A
    //   host that loads a library and may crash inside it at once calls
    //   `refresh_modules` right after the load.
    // ---------------------------------------------------------------------------

    #[cfg(target_vendor = "apple")]
    mod track {
        use super::{image_info, snapshot_modules};
        use core::sync::atomic::{AtomicBool, Ordering};

        /// Whether a handler is installed; the add notice does nothing otherwise.
        static ACTIVE: AtomicBool = AtomicBool::new(false);
        /// dyld cannot unregister a function, so it is registered once, for good.
        static REGISTERED: std::sync::Once = std::sync::Once::new();

        unsafe extern "C" {
            fn _dyld_register_func_for_add_image(f: extern "C" fn(*const core::ffi::c_void, isize));
            fn _dyld_register_func_for_remove_image(
                f: extern "C" fn(*const core::ffi::c_void, isize),
            );
        }

        /// The path dyld loaded `header` from.
        fn image_path(header: usize) -> Option<String> {
            // SAFETY: `header` is an image dyld has loaded; the name pointer is only
            // read while the image is.
            unsafe {
                let mut info: libc::Dl_info = core::mem::zeroed();
                if libc::dladdr(header as *const core::ffi::c_void, &mut info) == 0
                    || info.dli_fname.is_null()
                {
                    return None;
                }
                Some(
                    std::ffi::CStr::from_ptr(info.dli_fname)
                        .to_string_lossy()
                        .into_owned(),
                )
            }
        }

        /// dyld calls this on the loading thread, holding its own lock, for each
        /// image that is loaded (first for every one that already is). It takes only
        /// the table's lock, which nothing holds while calling into dyld.
        extern "C" fn added(header: *const core::ffi::c_void, _slide: isize) {
            if !ACTIVE.load(Ordering::Acquire) {
                return;
            }
            let header = header as usize;
            let Some(path) = image_path(header) else {
                return;
            };
            let (size, code_id) = image_info(header);
            crate::modules::insert(header, size, &code_id, &super::basename(&path));
        }

        /// Never gated on `ACTIVE`: forgetting an image is always right, and one
        /// that unloads while no handler is installed must not come back stale.
        extern "C" fn removed(header: *const core::ffi::c_void, _slide: isize) {
            crate::modules::remove(header as usize);
        }

        pub(super) fn start() {
            crate::modules::open();
            ACTIVE.store(true, Ordering::Release);
            REGISTERED.call_once(|| {
                // SAFETY: both are plain `extern "C"` fns that live as long as the
                // process; the add notice replays every loaded image on the way in.
                unsafe {
                    _dyld_register_func_for_add_image(added);
                    _dyld_register_func_for_remove_image(removed);
                }
            });
            // The replay covers the first install; a later one (after a stop that
            // emptied the table) needs the list read again. Adding what is there
            // already changes nothing.
            for (base, size, code_id, name) in snapshot_modules() {
                crate::modules::insert(base, size, &code_id, &name);
            }
        }

        pub(super) fn stop() {
            ACTIVE.store(false, Ordering::Release);
            crate::modules::clear();
        }

        /// The loader tells us about every change, so there is nothing to catch up.
        pub(super) fn refresh() {}
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod track {
        use super::snapshot_modules_checked;
        use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
        use std::time::Duration;

        /// How often the poller checks whether the loader's list has changed. A
        /// check is one `dl_iterate_phdr` pass that reads two words per module and
        /// allocates nothing; only a change costs a full re-read. A library loaded
        /// inside this window before a crash is the one a frame can still miss.
        pub(super) const POLL_INTERVAL: Duration = Duration::from_millis(500);

        /// Whether a handler is installed (what `refresh` is for).
        static ACTIVE: AtomicBool = AtomicBool::new(false);
        /// The loader state the table was last read at.
        static SEEN: AtomicU64 = AtomicU64::new(0);
        /// Names the poller that may keep running. Starting or stopping bumps it, so
        /// an older poller leaves at its next wake without being joined (a join
        /// could wait on a thread that does not exist in a `fork` child; this
        /// touches no lock and no thread handle).
        static EPOCH: AtomicU64 = AtomicU64::new(0);

        /// Fold of the loader's generation counters and every module's load
        /// address. Moves when a library is added or removed, including a swap at
        /// the same address (the counters see that when the address cannot).
        pub(super) fn fingerprint() -> u64 {
            // The widths of these fields differ between 32- and 64-bit targets, so
            // the casts are needed for portability where they are no-ops here.
            #[allow(clippy::unnecessary_cast)]
            extern "C" fn visit(
                info: *mut libc::dl_phdr_info,
                size: libc::size_t,
                data: *mut libc::c_void,
            ) -> libc::c_int {
                // SAFETY: `info` is valid for `size` bytes for the call, `data` is
                // the accumulator passed below. The counters sit after the fields
                // every libc has, so they are read only when the struct is big
                // enough to hold them.
                unsafe {
                    let acc = &mut *(data as *mut u64);
                    let info = &*info;
                    let mut h = acc.wrapping_mul(0x0000_0100_0000_01b3) ^ info.dlpi_addr as u64;
                    if size
                        >= core::mem::offset_of!(libc::dl_phdr_info, dlpi_subs)
                            + core::mem::size_of::<u64>()
                    {
                        h = h.rotate_left(13) ^ info.dlpi_adds as u64;
                        h = h.rotate_left(29) ^ info.dlpi_subs as u64;
                    }
                    *acc = h;
                }
                0
            }
            let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
            // SAFETY: `visit` only touches `acc`.
            unsafe {
                libc::dl_iterate_phdr(Some(visit), &mut acc as *mut u64 as *mut libc::c_void);
            }
            acc
        }

        /// Re-read the loader's list into the table if the loader's state is not
        /// the one the table was read at (so a caller that asks "is it current?"
        /// repeatedly pays one `dl_iterate_phdr` pass, not a full read). The state
        /// is taken before the list, so a load that lands between them moves the
        /// next reading.
        ///
        /// The list is read with NO lock held (the read can wait on the loader,
        /// which a thread inside a library constructor holds), and applied only if
        /// no other writer changed the table meanwhile; otherwise it is read again.
        /// `live` is checked under the table's lock too: a poller that was stopped
        /// meanwhile must not refill a table that `stop` just emptied. A list the
        /// walks could not complete (see `snapshot_modules_checked`) is not applied,
        /// and the state is not recorded, so the next call reads again.
        fn sync(live: impl Fn() -> bool) {
            for _ in 0..8 {
                if !live() {
                    return;
                }
                let generation = crate::modules::generation();
                let now = fingerprint();
                if SEEN.load(Ordering::Acquire) == now {
                    return;
                }
                let (list, complete) = snapshot_modules_checked();
                if !complete {
                    // The loader's set outgrew every walk: applying the list would
                    // drop what it missed, and recording the state would stop the
                    // next poll from trying again.
                    continue;
                }
                if crate::modules::apply_if_unchanged(generation, &list, &live).is_some() {
                    SEEN.store(now, Ordering::Release);
                    return;
                }
            }
        }

        pub(super) fn refresh() {
            sync(|| ACTIVE.load(Ordering::Acquire));
        }

        /// Block every asynchronous signal on the calling thread: the poller is the
        /// SDK's own thread, and a host that delivers process-directed signals
        /// (a timer, a profiler, an interpreter's alarm) expects them on its own.
        /// The synchronous fault signals stay deliverable, so a fault in the poller
        /// is still reported rather than ending the process unreported.
        fn block_async_signals() {
            // SAFETY: plain libc calls on a local set.
            unsafe {
                let mut set: libc::sigset_t = core::mem::zeroed();
                libc::sigfillset(&mut set);
                for sig in [
                    libc::SIGSEGV,
                    libc::SIGBUS,
                    libc::SIGILL,
                    libc::SIGFPE,
                    libc::SIGTRAP,
                    libc::SIGABRT,
                    libc::SIGSYS,
                ] {
                    libc::sigdelset(&mut set, sig);
                }
                libc::pthread_sigmask(libc::SIG_BLOCK, &set, core::ptr::null_mut());
            }
        }

        /// How many pollers are running, so `stop` can wait for them to be gone
        /// before the SDK's code could be unloaded under them.
        static POLLERS: AtomicUsize = AtomicUsize::new(0);

        /// The latest poller's thread, so `stop` can wake it at once. A parked
        /// thread is woken with no lock involved, so there is nothing for a `fork`
        /// child to inherit held by a thread that no longer exists (a lock here
        /// would hang a child that stops tracking). The handle is leaked: one per
        /// start, which is rare.
        static POLLER_THREAD: core::sync::atomic::AtomicPtr<std::thread::Thread> =
            core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

        /// A `fork` child has none of the parent's threads.
        pub(super) fn fork_child() {
            POLLERS.store(0, Ordering::Release);
        }

        pub(super) fn start() {
            crate::modules::open();
            ACTIVE.store(true, Ordering::Release);
            let epoch = EPOCH.fetch_add(1, Ordering::AcqRel) + 1;
            // The first read forces itself: a table `stop` emptied has to be filled
            // again whatever state the loader is in.
            SEEN.store(0, Ordering::Release);
            sync(|| true);
            // Failing to start the poller (a host that forbids threads) leaves the
            // install-time list and `refresh_modules`; it is not an install failure.
            POLLERS.fetch_add(1, Ordering::AcqRel);
            // Through the SDK's helper, so the thread is prepared for crash capture
            // (an alternate signal stack) like every other thread the SDK starts.
            let spawned = bugsee_core::thread::spawn_sdk_thread("bugsee-modules", move || {
                block_async_signals();
                let live = || EPOCH.load(Ordering::Acquire) == epoch;
                // Published before the first check of `live`, so a `stop` that
                // lands from here on finds it; one that landed earlier is seen by
                // the check (and an unpark that comes before the park is not lost).
                let me = Box::into_raw(Box::new(std::thread::current()));
                POLLER_THREAD.store(me, Ordering::Release);
                while live() {
                    // Woken early by `stop`; a spurious wake only costs a look at
                    // the loader's counters.
                    std::thread::park_timeout(POLL_INTERVAL);
                    if !live() {
                        break;
                    }
                    sync(live);
                }
                POLLERS.fetch_sub(1, Ordering::AcqRel);
            });
            if spawned.is_err() {
                POLLERS.fetch_sub(1, Ordering::AcqRel);
            }
        }

        pub(super) fn stop() {
            ACTIVE.store(false, Ordering::Release);
            EPOCH.fetch_add(1, Ordering::AcqRel);
            let poller = POLLER_THREAD.load(Ordering::Acquire);
            if !poller.is_null() {
                // SAFETY: leaked by the poller, never freed.
                unsafe { (*poller).unpark() };
            }
            // The poller runs this library's code. A host that unloads the SDK
            // after stopping it must not find that code still running, so wait for
            // the pollers to leave: they wake at once (and look every `POLL_INTERVAL` at the latest), and the
            // wait is bounded for a poller stuck behind the loader.
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while POLLERS.load(Ordering::Acquire) != 0 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            crate::modules::clear();
        }
    }

    #[cfg(windows)]
    mod track {
        use super::{pe_debug_id, snapshot_modules, win32};
        use core::sync::atomic::{AtomicUsize, Ordering};

        /// What `LdrRegisterDllNotification` returned; `0` when not registered.
        static COOKIE: AtomicUsize = AtomicUsize::new(0);

        /// `COOKIE` while a start is calling `LdrRegisterDllNotification`.
        const REGISTERING: usize = usize::MAX;

        const REASON_LOADED: u32 = 1;
        const REASON_UNLOADED: u32 = 2;

        #[repr(C)]
        struct UnicodeString {
            length: u16,
            maximum_length: u16,
            buffer: *const u16,
        }

        /// `LDR_DLL_NOTIFICATION_DATA`; the loaded and unloaded forms are laid out
        /// the same.
        #[repr(C)]
        struct NotificationData {
            flags: u32,
            full_dll_name: *const UnicodeString,
            base_dll_name: *const UnicodeString,
            dll_base: *mut core::ffi::c_void,
            size_of_image: u32,
        }

        type Notify =
            unsafe extern "system" fn(u32, *const NotificationData, *mut core::ffi::c_void);

        /// Called by the loader on every load and unload, holding the loader lock.
        /// So: no loading, no waiting, no module query. It reads the image the
        /// loader has just mapped, allocates, and takes the table's lock (which
        /// nothing holds while calling into the loader).
        unsafe extern "system" fn notification(
            reason: u32,
            data: *const NotificationData,
            _context: *mut core::ffi::c_void,
        ) {
            // SAFETY: the loader passes a valid record for the call.
            let Some(d) = (unsafe { data.as_ref() }) else {
                return;
            };
            let base = d.dll_base as usize;
            match reason {
                REASON_LOADED => {
                    let size = d.size_of_image as usize;
                    if base == 0 || size == 0 {
                        return;
                    }
                    // SAFETY: the name record is valid for the call, and its buffer
                    // holds `length` bytes of UTF-16.
                    let name = unsafe {
                        d.base_dll_name
                            .as_ref()
                            .filter(|n| !n.buffer.is_null() && n.length >= 2)
                            .map_or(String::new(), |n| {
                                String::from_utf16_lossy(core::slice::from_raw_parts(
                                    n.buffer,
                                    n.length as usize / 2,
                                ))
                            })
                    };
                    // SAFETY: the image is mapped for `size_of_image` bytes.
                    let image = unsafe { core::slice::from_raw_parts(base as *const u8, size) };
                    let code_id = pe_debug_id(image).unwrap_or_default();
                    crate::modules::insert(base, size, &code_id, &name);
                }
                REASON_UNLOADED => crate::modules::remove(base),
                _ => {}
            }
        }

        fn ntdll_export(name: &[u8]) -> *mut core::ffi::c_void {
            let ntdll: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
            // SAFETY: NUL-terminated names; ntdll is always loaded.
            unsafe {
                let module = win32::GetModuleHandleW(ntdll.as_ptr());
                if module.is_null() {
                    return core::ptr::null_mut();
                }
                win32::GetProcAddress(module, name.as_ptr())
            }
        }

        fn unregister_cookie(cookie: usize) {
            let f = ntdll_export(b"LdrUnregisterDllNotification\0");
            if !f.is_null() {
                // SAFETY: the documented signature of the export.
                let unregister: unsafe extern "system" fn(usize) -> i32 =
                    unsafe { core::mem::transmute(f) };
                unsafe { unregister(cookie) };
            }
        }

        pub(super) fn start() {
            crate::modules::open();
            // Claim the registration so two starts running together register once.
            if COOKIE
                .compare_exchange(0, REGISTERING, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // Resolved at run time: the function is exported by ntdll on every
                // supported version, but is not part of the import libraries.
                let f = ntdll_export(b"LdrRegisterDllNotification\0");
                if !f.is_null() {
                    // SAFETY: the documented signature of the export.
                    let register: unsafe extern "system" fn(
                        u32,
                        Notify,
                        *mut core::ffi::c_void,
                        *mut usize,
                    ) -> i32 = unsafe { core::mem::transmute(f) };
                    let mut cookie = 0usize;
                    // SAFETY: `notification` lives as long as the process.
                    let registered =
                        unsafe { register(0, notification, core::ptr::null_mut(), &mut cookie) }
                            >= 0;
                    let mine = if registered { cookie } else { 0 };
                    // A stop that ran meanwhile cleared the claim; then this
                    // registration is not wanted, and is undone rather than leaked.
                    if COOKIE
                        .compare_exchange(REGISTERING, mine, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                        && mine != 0
                    {
                        unregister_cookie(mine);
                    }
                } else {
                    COOKIE.store(0, Ordering::Release);
                }
            }
            // After the registration, so nothing loaded in between is missed; a
            // module both see is recorded once.
            for (base, size, code_id, name) in snapshot_modules() {
                crate::modules::insert(base, size, &code_id, &name);
            }
        }

        pub(super) fn stop() {
            // (A registration still in progress stores its cookie after this; the
            // count check in `track_start` then stops it again.)
            let cookie = COOKIE.swap(0, Ordering::AcqRel);
            if cookie != 0 && cookie != REGISTERING {
                unregister_cookie(cookie);
            }
            crate::modules::clear();
        }

        /// The loader tells us about every change, so there is nothing to catch up.
        pub(super) fn refresh() {}
    }

    /// Bring the module list the crash handler writes up to date now, for a host
    /// that has just loaded a library and cannot wait for it to be noticed.
    ///
    /// Needed on Linux and Android only, where the loader gives no notice and the
    /// SDK checks for changes on a timer; there it re-reads the list on the calling
    /// thread. Apple and Windows are told of every load and unload, so it does
    /// nothing there. It does nothing either while no native handler is installed.
    /// Not async-signal-safe: call it from ordinary code.
    pub fn refresh_modules() {
        track::refresh();
    }

    /// Strip ARM pointer-authentication (PAC) bits from a return address read off the
    /// stack. On arm64e these are signed; leaving them in breaks `pc - base` module
    /// offsets and the dedup signature. `xpaci` exists on all Apple Silicon
    /// (armv8.3+) and is a no-op on an unsigned pointer, so it is safe for both plain
    /// arm64 and arm64e binaries. Async-signal-safe (a single register op, no memory
    /// access, no side effects).
    #[cfg(all(target_vendor = "apple", target_arch = "aarch64"))]
    #[inline]
    fn strip_pac(ptr: usize) -> usize {
        let mut p = ptr;
        // SAFETY: `xpaci` only transforms the register value in place.
        unsafe {
            core::arch::asm!("xpaci {p}", p = inout(reg) p, options(nomem, nostack, preserves_flags));
        }
        p
    }

    /// x86_64 has no pointer authentication — return addresses are already plain.
    #[cfg(all(target_vendor = "apple", target_arch = "x86_64"))]
    #[inline]
    fn strip_pac(ptr: usize) -> usize {
        ptr
    }

    /// Capture up to [`MAX_FRAMES`] absolute PCs of the crashing thread into `out`,
    /// returning the count. Must be async-signal-safe.
    ///
    /// Apple: start from the interrupted `pc`/`fp` in the signal's context and walk
    /// the frame-pointer chain with the fault-safe `mach_vm_read_overwrite`.
    #[cfg(target_vendor = "apple")]
    unsafe fn capture_frames(pc: usize, mut fp: usize, out: &mut [usize; MAX_FRAMES]) -> usize {
        let task = mach2::traps::mach_task_self();
        let mut n = 0;
        if pc != 0 {
            out[n] = strip_pac(pc);
            n += 1;
        }
        // Frame-pointer chain: [fp] = caller's fp, [fp + word] = return address
        // (same layout on arm64 and x86_64).
        while n < out.len() && fp >= 0x1000 {
            let mut slot = [0usize; 2];
            if !unsafe { read_task_mem(task, fp, &mut slot) } {
                break;
            }
            // On arm64e a return address on the stack is PAC-signed; strip the
            // authentication bits so `pc - base` module offsets (and the dedup
            // signature) are stable (F31). No-op for plain arm64 / x86_64.
            let (next_fp, ra) = (slot[0], strip_pac(slot[1]));
            if ra == 0 {
                break;
            }
            out[n] = ra;
            n += 1;
            // Stack grows down, so a valid caller frame is at a strictly higher
            // address; anything else means the chain is corrupt — stop.
            if next_fp <= fp {
                break;
            }
            fp = next_fp;
        }
        n
    }

    /// Does the saved exception state of an arm64 Apple context hold the
    /// syndrome of a supervisor call (class `0x15`)?
    ///
    /// # Safety
    /// `uc` is null or the kernel's context for the signal being handled.
    #[cfg(all(target_vendor = "apple", target_arch = "aarch64"))]
    #[inline(always)]
    unsafe fn apple_syscall_syndrome(uc: *const libc::c_void) -> bool {
        const EC_SVC64: u32 = 0x15;
        if uc.is_null() {
            return false;
        }
        // SAFETY: per the contract; the exception state is
        // `{__far: u64, __esr: u32, __exception: u32}`, the first 16 bytes of the
        // mcontext.
        unsafe {
            let mc = (*(uc as *const DarwinUcontext)).uc_mcontext;
            if mc.is_null() {
                return false;
            }
            let es = &(*mc).es;
            let esr = u32::from_ne_bytes([es[8], es[9], es[10], es[11]]);
            (esr >> 26) & 0x3f == EC_SVC64
        }
    }

    /// The interrupted `(pc, fp)` from the signal's saved register state.
    #[cfg(target_vendor = "apple")]
    unsafe fn context_regs(uc: *const DarwinUcontext) -> (usize, usize, usize) {
        // SAFETY: `uc` and its `uc_mcontext` come from the kernel for this signal.
        unsafe {
            let ss = &(*(*uc).uc_mcontext).ss;
            #[cfg(target_arch = "aarch64")]
            return (ss.__pc as usize, ss.__fp as usize, ss.__sp as usize);
            #[cfg(target_arch = "x86_64")]
            return (ss.__rip as usize, ss.__rbp as usize, ss.__rsp as usize);
        }
    }

    /// `ucontext_t` as laid out by Darwin (`libc` does not expose it): the mcontext
    /// is `{exception state (16 bytes on both arm64 and x86_64), thread state}`.
    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct DarwinUcontext {
        uc_onstack: i32,
        uc_sigmask: u32,
        uc_stack: libc::stack_t,
        uc_link: *mut DarwinUcontext,
        uc_mcsize: usize,
        uc_mcontext: *mut DarwinMcontext,
    }

    #[cfg(target_vendor = "apple")]
    #[repr(C)]
    struct DarwinMcontext {
        es: [u8; 16],
        #[cfg(target_arch = "aarch64")]
        ss: mach2::structs::arm_thread_state64_t,
        #[cfg(target_arch = "x86_64")]
        ss: mach2::structs::x86_thread_state64_t,
    }

    /// Fault-safe read of two words at `addr` from `task` (returns false on bad
    /// memory instead of faulting — critical on the crash path).
    #[cfg(target_vendor = "apple")]
    unsafe fn read_task_mem(
        task: mach2::mach_types::task_t,
        addr: usize,
        dst: &mut [usize; 2],
    ) -> bool {
        use mach2::vm::mach_vm_read_overwrite;
        let want = core::mem::size_of::<[usize; 2]>() as u64;
        let mut outsize: u64 = 0;
        let kr = unsafe {
            mach_vm_read_overwrite(
                task,
                addr as u64,
                want,
                dst.as_mut_ptr() as u64,
                &mut outsize,
            )
        };
        kr == mach2::kern_return::KERN_SUCCESS && outsize == want
    }

    /// Linux/Android: the handler runs on the crashing thread, so an unwind of the
    /// current stack captures the fault (handles x86_64 and aarch64).
    ///
    /// That unwind starts INSIDE the handler, so its first frames are our own
    /// (`capture_frames`, `on_crash`, the signal trampoline) and
    /// only then the interrupted code. Those frames are noise at best and, on a
    /// stack overflow, they spend the frame budget before the interesting part. The
    /// interrupted PC is known exactly from the signal's `ucontext`, so the walk is
    /// cut to start there; if the unwinder never reaches it, the PC alone is kept
    /// rather than a list of handler frames.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn capture_frames(
        pc: Option<usize>,
        out: &mut [usize; MAX_FRAMES],
        raw: &mut [usize; RAW_FRAMES],
    ) -> usize {
        let mut n = 0;
        unsafe {
            backtrace::trace_unsynchronized(|frame| {
                if n < raw.len() {
                    raw[n] = frame.ip() as usize;
                    n += 1;
                    true
                } else {
                    false
                }
            });
        }
        match select_crash_frames(&raw[..n], pc, out) {
            Some(k) => k,
            // The unwinder never reached the interrupted PC: keep the exact PC
            // first, then whatever the walk produced (as on Windows), so callers
            // are not lost from the report and the signature.
            None => match pc {
                Some(pc) => {
                    out[0] = pc;
                    let mut k = 1;
                    for &f in &raw[..n] {
                        if k == MAX_FRAMES {
                            break;
                        }
                        if f != pc && f != 0 {
                            out[k] = f;
                            k += 1;
                        }
                    }
                    k
                }
                None => {
                    let k = n.min(MAX_FRAMES);
                    out[..k].copy_from_slice(&raw[..k]);
                    k
                }
            },
        }
    }

    /// How many extra raw frames to unwind so that discarding the handler's own
    /// frames still leaves a full `MAX_FRAMES` of the interrupted stack.
    #[cfg(any(windows, unix))]
    const HANDLER_FRAME_SLACK: usize = 24;
    /// Raw unwinder output buffer length (the interrupted code plus the handler's own frames).
    #[cfg(unix)]
    const RAW_FRAMES: usize = MAX_FRAMES + HANDLER_FRAME_SLACK;

    /// Cut an unwind that began inside the handler down to the interrupted code:
    /// copy `raw` from the first frame equal (or within one byte) to `pc` (the
    /// faulting instruction).
    /// `None` when `pc` is unknown or never appears — the caller picks a fallback.
    #[cfg(any(windows, target_os = "linux", target_os = "android", test))]
    fn select_crash_frames(raw: &[usize], pc: Option<usize>, out: &mut [usize]) -> Option<usize> {
        let pc = pc.filter(|&p| p != 0)?;
        // Allow for the unwinder reporting the return-address-adjusted IP (pc - 1)
        // and for the Thumb/low bit, but prefer an exact hit.
        let start = raw.iter().position(|&f| f == pc).or_else(|| {
            raw.iter()
                .position(|&f| f.abs_diff(pc) <= 1 || (f & !1) == (pc & !1))
        })?;
        let n = (raw.len() - start).min(out.len());
        out[..n].copy_from_slice(&raw[start..start + n]);
        Some(n)
    }

    /// The interrupted instruction pointer from the signal's saved register state.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe fn context_pc(uc: *const libc::ucontext_t) -> Option<usize> {
        // SAFETY: `uc` is the kernel-provided `ucontext_t` of the fault.
        let mc = unsafe { &(*uc).uc_mcontext };
        #[cfg(target_arch = "x86_64")]
        let pc = mc.gregs[16] as usize; // REG_RIP
        #[cfg(target_arch = "x86")]
        let pc = mc.gregs[14] as usize; // REG_EIP
        #[cfg(target_arch = "aarch64")]
        let pc = mc.pc as usize;
        #[cfg(target_arch = "arm")]
        let pc = mc.arm_pc as usize;
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm"
        )))]
        let pc = {
            let _ = mc;
            0usize
        };
        (pc != 0).then_some(pc)
    }

    #[cfg(unix)]
    /// The Unix signal path (Linux, Android, macOS).
    ///
    /// Written here rather than taken from `crash-handler` because that crate's
    /// handler cannot coexist with a host that recovers from faults: after ONE
    /// signal it restores every previous disposition and returns, so (a) it never
    /// learns whether the host handled the fault, leaving a crash marker for a
    /// process that goes on living, and (b) the SDK is uninstalled for good after
    /// the first recoverable fault.
    ///
    /// # Chaining contract
    ///
    /// Our handler is installed *over* whatever was there (the host's runtime,
    /// another reporter, Rust's own `SIGSEGV` handler). On a fault it:
    ///
    /// 1. writes the marker HEADER (signal, code, address, time) — cheap and
    ///    async-signal-safe, with no unwinding, so a host that recovers hundreds of
    ///    faults a second (implicit null checks, guard pages) pays almost nothing;
    /// 2. calls the previous handler **itself**, with the real `siginfo`/`ucontext`
    ///    so the host can fix the interrupted context;
    /// 3. if that handler returned and did not restore the default action (or the
    ///    signal was only *sent*), the fault was recovered: the marker is deleted —
    ///    unless another thread has since written a marker of its own, which is
    ///    left alone — and our handler stays installed;
    /// 4. otherwise the process is going to die of the fault, and only now are the
    ///    stack frames unwound and appended.
    ///
    /// If the host handler itself ends the process (a reporter that writes its
    /// own dump and exits), the marker keeps its header and has no frames, except
    /// for the `abort()` that Rust's own stack-overflow handler ends with, which
    /// completes the report from the original fault's registers.
    ///
    /// Not covered: a host that leaves its handler by `siglongjmp` (the marker
    /// stays, and is only attributed to a later death if the session does not end
    /// cleanly), and `SIGABRT`, which is always treated as fatal because `abort()`
    /// terminates the process even when a handler returns.
    mod posix {
        use super::*;
        use core::cell::UnsafeCell;
        use core::mem::MaybeUninit;
        use core::sync::atomic::{
            AtomicI32, AtomicPtr, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
        };

        /// The signals the SDK can take over. The first six are the faults; the
        /// last three (`SYS`, `QUIT`, `PIPE`) are the optional ones, which are
        /// skipped under the rules of [`yields_to_owner`].
        const SIGNALS: [libc::c_int; 9] = [
            libc::SIGABRT,
            libc::SIGBUS,
            libc::SIGFPE,
            libc::SIGILL,
            libc::SIGSEGV,
            libc::SIGTRAP,
            libc::SIGSYS,
            libc::SIGQUIT,
            libc::SIGPIPE,
        ];
        /// The `CrashSignals` bit that selects each entry of [`SIGNALS`], in order.
        const SIGNAL_BITS: [u16; 9] = [
            CrashSignals::ABRT.bits(),
            CrashSignals::BUS.bits(),
            CrashSignals::FPE.bits(),
            CrashSignals::ILL.bits(),
            CrashSignals::SEGV.bits(),
            CrashSignals::TRAP.bits(),
            CrashSignals::SYS.bits(),
            CrashSignals::QUIT.bits(),
            CrashSignals::PIPE.bits(),
        ];
        /// Index of the first optional signal in [`SIGNALS`].
        const FIRST_OPTIONAL: usize = 6;

        /// Should the SDK leave signal `i` alone, given what owns it now?
        ///
        /// Only the optional signals ever yield; a fault signal is always taken
        /// over and chained to, whatever owns it.
        ///
        /// * `SIG_IGN` (any optional signal): the application or its runtime asked
        ///   for the signal to be ignored, which means the process survives it.
        ///   Installing a handler would turn that into a recorded, fatal death (Rust
        ///   sets `SIGPIPE` to `SIG_IGN` before `main` for exactly this reason).
        /// * `SIGSYS` with any handler other than the default: a sandbox or a
        ///   runtime owns it. A `seccomp` trap handler emulates or diagnoses the
        ///   blocked call and resumes, and it expects to run first, with its own
        ///   register edits intact; chaining through us would only add a recorded
        ///   "fault" that is retracted again. So it is skipped, not chained.
        ///   Android is the exception for ONE handler: from API 26 its system linker
        ///   puts the platform's crash dumper on `SIGSYS` (with the fault signals) in
        ///   every process, and `SIGSYS` is chained to that like the faults are (this is
        ///   also where the app `seccomp` policy raises `SIGSYS`, so skipping it
        ///   would defeat the bit). Any other handler, an app's own `seccomp` trap
        ///   handler included, is skipped as everywhere else.
        ///
        /// `SIGQUIT` and `SIGPIPE` with a handler are NOT skipped: they are chained
        /// to like the fault signals (the SDK records, calls the handler, and drops
        /// the record if the process lives), so a runtime's thread-dump or
        /// broken-pipe handler keeps working.
        fn yields_to_owner(i: usize, cur: &libc::sigaction) -> bool {
            if i < FIRST_OPTIONAL {
                return false;
            }
            let h = cur.sa_sigaction;
            h == libc::SIG_IGN
                || (SIGNALS[i] == libc::SIGSYS && h != libc::SIG_DFL && !is_platform_dumper(h))
        }

        /// Is `handler` the platform's own crash dumper rather than an app's?
        ///
        /// Only Android answers yes: from API 26 the system linker puts its dumper
        /// on `SIGSYS` (beside the fault signals) in every process, and the handler
        /// lives in the linker's own image (before API 26 nothing is installed for
        /// `SIGSYS`, so there is nothing to ask). `SIGSYS` is chained to that like
        /// the faults are (this is also where the app `seccomp` policy raises
        /// `SIGSYS`). A handler from anywhere else, an app's own `seccomp` trap
        /// handler included, is not the platform's and is left alone.
        ///
        /// The linker is identified by its load address (`AT_BASE`, the program
        /// interpreter's base) and the `PT_LOAD` ranges of the ELF image there, not
        /// by `dladdr`, which knows nothing about the linker's own image. If the
        /// image cannot be read the answer is no, which errs toward not touching the
        /// signal (the platform still writes its own report).
        fn is_platform_dumper(handler: usize) -> bool {
            #[cfg(target_os = "android")]
            {
                // The ELF header up to the program-header fields (libc does not export
                // it for Android).
                #[cfg(target_pointer_width = "64")]
                #[repr(C)]
                struct Ehdr {
                    e_ident: [u8; 16],
                    e_type: u16,
                    e_machine: u16,
                    e_version: u32,
                    e_entry: u64,
                    e_phoff: u64,
                    e_shoff: u64,
                    e_flags: u32,
                    e_ehsize: u16,
                    e_phentsize: u16,
                    e_phnum: u16,
                }
                #[cfg(target_pointer_width = "32")]
                #[repr(C)]
                struct Ehdr {
                    e_ident: [u8; 16],
                    e_type: u16,
                    e_machine: u16,
                    e_version: u32,
                    e_entry: u32,
                    e_phoff: u32,
                    e_shoff: u32,
                    e_flags: u32,
                    e_ehsize: u16,
                    e_phentsize: u16,
                    e_phnum: u16,
                }
                #[cfg(target_pointer_width = "64")]
                type Phdr = libc::Elf64_Phdr;
                #[cfg(target_pointer_width = "32")]
                type Phdr = libc::Elf32_Phdr;
                // SAFETY: `AT_BASE` is the address the kernel mapped the interpreter
                // at, whose first page holds its ELF header and program headers (the
                // first `PT_LOAD` maps the file from offset 0). Checked for the ELF
                // magic before anything else is read; runs at install only.
                unsafe {
                    let base = libc::getauxval(libc::AT_BASE) as usize;
                    if base == 0 {
                        return false;
                    }
                    let eh = &*(base as *const Ehdr);
                    if eh.e_ident[..4] != *b"\x7fELF"
                        || eh.e_phentsize as usize != core::mem::size_of::<Phdr>()
                    {
                        return false;
                    }
                    let ph = (base + eh.e_phoff as usize) as *const Phdr;
                    (0..eh.e_phnum as usize).any(|i| {
                        let p = &*ph.add(i);
                        let start = base.wrapping_add(p.p_vaddr as usize);
                        p.p_type == libc::PT_LOAD
                            && handler >= start
                            && handler - start < p.p_memsz as usize
                    })
                }
            }
            #[cfg(not(target_os = "android"))]
            {
                let _ = handler;
                false
            }
        }

        /// Which entries of [`SIGNALS`] the SDK has taken over and not handed back:
        /// `PREVIOUS` is valid for these. Written under `STATE`; read by the crash path.
        static ARMED_MASK: AtomicU16 = AtomicU16::new(0);
        /// Which entries are currently SELECTED (a subset of `ARMED_MASK`). A signal
        /// that was deselected by a relaunch while a host's handler sat on top of
        /// ours cannot be handed back; it stays armed (reachable through the host's
        /// chain) but unselected, and the handler only passes it on.
        static SELECTED_MASK: AtomicU16 = AtomicU16::new(0);
        /// Which signals' hosts are one-shot (`SA_RESETHAND`) ones that have run: the
        /// process's own disposition is the default from then on, so a fault of that
        /// signal that reaches us while our handler stands over it (see
        /// `HostOutcome::RetryGivenUp`) is not given to the host again. The high half
        /// is the installation (`INSTALL_GEN`) the bits are of: a word of another one
        /// says nothing, so a stop (which gives the signal and its host back) clears
        /// it, and a handler still inside its host from before the stop can only mark
        /// its own installation. Cleared per signal when it is armed afresh.
        static SPENT: AtomicU64 = AtomicU64::new(0);

        /// Mark `bit` spent for installation `epoch`, unless a newer installation has
        /// the word already.
        fn spent_set(epoch: u32, bit: u16) {
            let mut w = SPENT.load(Ordering::Acquire);
            loop {
                let theirs = (w >> 32) as u32;
                if (theirs.wrapping_sub(epoch) as i32) > 0 {
                    return;
                }
                let new = if theirs == epoch {
                    w | bit as u64
                } else {
                    ((epoch as u64) << 32) | bit as u64
                };
                match SPENT.compare_exchange(w, new, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return,
                    Err(cur) => w = cur,
                }
            }
        }

        fn spent_is(epoch: u32, bit: u16) -> bool {
            let w = SPENT.load(Ordering::Acquire);
            (w >> 32) as u32 == epoch && w & bit as u64 != 0
        }

        /// A signal is armed afresh (under `STATE`): its host is not spent.
        fn spent_clear(bit: u16) {
            let epoch = INSTALL_GEN.load(Ordering::Acquire);
            let mut w = SPENT.load(Ordering::Acquire);
            while (w >> 32) as u32 == epoch && w & bit as u64 != 0 {
                match SPENT.compare_exchange(
                    w,
                    w & !(bit as u64),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return,
                    Err(cur) => w = cur,
                }
            }
        }
        /// Which `PREVIOUS` entries have been filled at least once. Written under
        /// `STATE`. A filled entry may still be read by a handler running on another
        /// thread, so it is only rewritten when the saved disposition really changed.
        static FILLED_MASK: AtomicU16 = AtomicU16::new(0);

        /// Whether the SDK's handler is installed for `sig`.
        fn owns(sig: libc::c_int) -> bool {
            SIGNALS
                .iter()
                .position(|&s| s == sig)
                .is_some_and(|i| ARMED_MASK.load(Ordering::Acquire) & SIGNAL_BITS[i] != 0)
        }
        /// Size of the alternate stack we provide when the thread's own is missing
        /// or too small to unwind on (Rust sizes its threads' for its own tiny
        /// handler, and a modern CPU's signal frame alone can be several KiB).
        const ALT_STACK_BYTES: usize = 128 * 1024;
        /// An existing alternate stack at least this big is kept.
        const ALT_STACK_MIN_KEEP: usize = 64 * 1024;
        /// How far below a chaining frame a nested fault is still "inside the host
        /// handler we called" rather than a fresh signal on a reused stack.
        const NESTED_WINDOW: usize = 1 << 20;

        struct Previous(UnsafeCell<MaybeUninit<[libc::sigaction; SIGNALS.len()]>>);
        // SAFETY: each entry is written by `install` (read with `sigaction(NULL)`
        // and stored before the handler is installed for its signal, and rewritten
        // only when the saved disposition really changed), and only read by the
        // handler.
        unsafe impl Sync for Previous {}
        static PREVIOUS: Previous = Previous(UnsafeCell::new(MaybeUninit::zeroed()));

        /// Number of live `NativeHandler`s; the handlers are armed while non-zero.
        static STATE: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
        /// Mirror of the above for the handler (which must not lock).
        static ARMED: AtomicUsize = AtomicUsize::new(0);
        /// What the handler drives when no set is published (a fork child, until it
        /// installs its own): the in-process writer alone, which records nothing
        /// while there is no marker path. The fault is still handed to the host.
        static NO_SINKS: SinkSet = SinkSet::new(&WRITER, flush_inflight_events);
        /// One slot per thread currently inside a host handler we called: the stack
        /// address of the frame that called it, the original fault's registers, the
        /// sink set the fault began with and its whole ticket — so a fault *inside*
        /// that handler can be told apart from a fresh one and the original report
        /// completed, by the set (and with the tickets) it began with, however
        /// many installs have happened since. Several
        /// threads can be chaining at once (a host recovering faults on many
        /// threads), so this is a small table, not one global slot.
        struct ChainSlot {
            tid: AtomicI32,
            sp: AtomicUsize,
            pc: AtomicUsize,
            fp: AtomicUsize,
            /// The set the fault entered, which stays counted in flight (so its
            /// sinks stay open) until the handler that called the host returns.
            set: AtomicPtr<SinkSet>,
            /// One ticket per sink of that set.
            tickets: [AtomicU64; SetTicket::LEN],
            /// The fault itself (as recorded in a marker), for a report that has
            /// to be written from here if it was not the first in flight.
            sig: AtomicI32,
            code: AtomicI32,
            addr: AtomicUsize,
            /// The real signal where `sig` records it as another (Apple), else 0.
            native: AtomicI32,
            /// The stack pointer of the interrupted code (`sp` is the handler's).
            fault_sp: AtomicUsize,
        }
        const CHAIN_SLOTS: usize = 16;
        static CHAIN: [ChainSlot; CHAIN_SLOTS] = [const {
            ChainSlot {
                tid: AtomicI32::new(0),
                sp: AtomicUsize::new(0),
                pc: AtomicUsize::new(0),
                fp: AtomicUsize::new(0),
                set: AtomicPtr::new(core::ptr::null_mut()),
                tickets: [const { AtomicU64::new(0) }; SetTicket::LEN],
                sig: AtomicI32::new(0),
                code: AtomicI32::new(0),
                addr: AtomicUsize::new(0),
                native: AtomicI32::new(0),
                fault_sp: AtomicUsize::new(0),
            }
        }; CHAIN_SLOTS];

        /// Claim a slot for `tid` (all busy: no chain info, which only degrades the
        /// nested-abort completion).
        fn claim_chain(tid: i32) -> Option<&'static ChainSlot> {
            let start = (tid as usize) % CHAIN_SLOTS;
            for i in 0..CHAIN_SLOTS {
                let slot = &CHAIN[(start + i) % CHAIN_SLOTS];
                if slot
                    .tid
                    .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    // A slot's old state must not read as live (see `call_host`).
                    slot.sp.store(0, Ordering::Release);
                    return Some(slot);
                }
            }
            None
        }

        impl ChainSlot {
            /// Remember the fault's own state, `sp` last: it is what says the rest
            /// is valid. Out of line, so that its frame is gone before the host runs.
            #[inline(never)]
            #[allow(clippy::too_many_arguments)]
            unsafe fn record(
                &self,
                sig: libc::c_int,
                info: *const libc::siginfo_t,
                uc: *const libc::c_void,
                regs: Regs,
                sinks: &'static SinkSet,
                t: &SetTicket,
                sp: usize,
            ) {
                // SAFETY: kernel-provided siginfo and context.
                unsafe {
                    self.native.store(native_signal_of(sig), Ordering::Release);
                    self.fault_sp.store(context_sp(uc), Ordering::Release);
                    self.sig.store(recorded_signal(sig), Ordering::Release);
                    self.code.store((*info).si_code, Ordering::Release);
                    self.addr.store(fault_address(info, sig), Ordering::Release);
                }
                self.pc.store(regs.pc, Ordering::Release);
                self.fp.store(regs.fp, Ordering::Release);
                self.set
                    .store(sinks as *const SinkSet as *mut SinkSet, Ordering::Release);
                for (i, cell) in self.tickets.iter().enumerate() {
                    cell.store(t.get(i).raw(), Ordering::Release);
                }
                self.sp.store(sp, Ordering::Release);
            }

            /// The whole ticket of the fault that called the host.
            #[inline(never)]
            fn ticket(&self) -> SetTicket {
                let mut t = SetTicket::NONE;
                for (i, cell) in self.tickets.iter().enumerate() {
                    t.set(i, Ticket::from_raw(cell.load(Ordering::Acquire)));
                }
                t
            }
        }

        fn find_chain(tid: i32) -> Option<&'static ChainSlot> {
            CHAIN.iter().find(|s| s.tid.load(Ordering::Acquire) == tid)
        }
        /// Per thread: the PC of the last fault a host returned from without doing
        /// anything, and how many times in a row that has happened. One such return
        /// is normal (a swallowed `raise`, which Apple x86_64, or arm64 when the
        /// exception state cannot prove it, delivers looking exactly like a fault);
        /// the same fault coming straight back is a loop. Per thread, so a recovery
        /// elsewhere cannot cancel another thread's count.
        struct NoopSlot {
            tid: AtomicI32,
            pc: AtomicUsize,
            addr: AtomicUsize,
            run: AtomicUsize,
            /// When the handler last returned from a fault of this run, with our
            /// handler the installed one (`LEFT` set, the monotonic milliseconds
            /// in the low half); 0 when that is not known.
            left: AtomicU64,
        }
        const LEFT: u64 = 1 << 32;
        const NOOP_SLOTS: usize = 16;
        static NOOP: [NoopSlot; NOOP_SLOTS] = [const {
            NoopSlot {
                tid: AtomicI32::new(0),
                pc: AtomicUsize::new(0),
                addr: AtomicUsize::new(0),
                run: AtomicUsize::new(0),
                left: AtomicU64::new(0),
            }
        }; NOOP_SLOTS];
        /// Consecutive identical faults (same thread, PC and address) after which the
        /// process is ended: when the host demonstrably did nothing...
        const NOOP_LIMIT: usize = 3;
        /// ...and when it may have fixed a permission (a mapped page that stays
        /// readable), which a write-barrier GC does at one PC across many pages, and
        /// at one address again and again, but with its program running between
        /// (see `REPEAT_GAP_MS`).
        const RETRY_LIMIT: usize = 16;
        /// A run is broken by a pause: an identical fault that enters the handler
        /// more than this long after the handler last returned from one starts the
        /// count again. A host that repairs such a fault and meets it again later
        /// (a write barrier that protects the page in every cycle) is then not
        /// taken for a loop. The retry of a loop follows the return within
        /// microseconds, however long its host took: the time in the handler is not
        /// part of the gap. On Linux and Android the clock does not count a
        /// suspend; on Apple it does, and one then restarts the count once.
        const REPEAT_GAP_MS: u32 = 1000;
        fn repeat_gap_ms() -> u32 {
            match test_seams::REPEAT_GAP_MS.load(Ordering::Relaxed) {
                0 => REPEAT_GAP_MS,
                ms => ms,
            }
        }

        /// Was there a pause between the return recorded in `left` and this entry?
        /// Not known (no record, no clock) is no pause, so that a loop is ended even
        /// then.
        fn run_is_broken(left: u64, entered: Option<u32>, gap: u32) -> bool {
            left != 0 && entered.is_some_and(|now| now.wrapping_sub(left as u32) > gap)
        }

        /// A fault on a readable page that its host returned from with the default
        /// action put back (see `HostOutcome::RetryGivenUp`), per thread: the same
        /// fault coming straight back is the fault the host gave up. Only a record
        /// younger than [`GIVEN_UP_WINDOW_MS`] counts, so a fault the host did fix
        /// is not taken for a repeat when the same page is protected again later than the
        /// window, and only one of the installation that is live: a record made
        /// before a stop (or by a handler still running from before it) is never read
        /// by the next installation.
        /// `owner` packs the thread id (high half) and the time the record was made
        /// (low half); it is `GIVEN_UP_WRITING` while the fields are being written,
        /// and is stored last, so that a slot is never read, or taken over, half
        /// written.
        struct GivenUpSlot {
            owner: AtomicU64,
            pc: AtomicUsize,
            addr: AtomicUsize,
            epoch: AtomicU32,
        }
        const GIVEN_UP_SLOTS: usize = 16;
        /// `owner` of a slot that has been claimed and is not yet written (no thread
        /// has this id).
        const GIVEN_UP_WRITING: u64 = u64::MAX;
        /// The retry of an instruction follows the return of the handler within
        /// microseconds (the record is dated at the very end of the handler, and read
        /// at the very start of the next). A repeat that is later than this (a
        /// debugger stopping on each fault, a machine that does not schedule the
        /// thread) is not recognised, and the run of identical faults is bounded
        /// by `RETRY_LIMIT` instead (unless it is later than `REPEAT_GAP_MS` too,
        /// which starts that run again).
        const GIVEN_UP_WINDOW_MS: u32 = 100;
        fn given_up_window_ms() -> u32 {
            match test_seams::GIVEN_UP_WINDOW_MS.load(Ordering::Relaxed) {
                0 => GIVEN_UP_WINDOW_MS,
                ms => ms - 1,
            }
        }
        static GIVEN_UP: [GivenUpSlot; GIVEN_UP_SLOTS] = [const {
            GivenUpSlot {
                owner: AtomicU64::new(0),
                pc: AtomicUsize::new(0),
                addr: AtomicUsize::new(0),
                epoch: AtomicU32::new(0),
            }
        }; GIVEN_UP_SLOTS];
        /// Which installation is live: it changes with every install from nothing and
        /// every stop, and a handler keeps the one it was entered under.
        static INSTALL_GEN: AtomicU32 = AtomicU32::new(0);

        /// Is this fault the retry of one whose host gave it up a moment ago (same
        /// thread, instruction and address, same installation)? The record is
        /// taken: it counts once.
        fn given_up_take(epoch: u32, tid: i32, pc: usize, addr: usize) -> bool {
            writer::monotonic_ms().is_some_and(|now| given_up_take_at(now, epoch, tid, pc, addr))
        }

        fn given_up_take_at(now: u32, epoch: u32, tid: i32, pc: usize, addr: usize) -> bool {
            for i in 0..GIVEN_UP_SLOTS {
                let s = &GIVEN_UP[(tid as usize).wrapping_add(i) % GIVEN_UP_SLOTS];
                let owner = s.owner.load(Ordering::Acquire);
                if owner == GIVEN_UP_WRITING || (owner >> 32) as i32 != tid {
                    continue;
                }
                let (rpc, raddr, repoch) = (
                    s.pc.load(Ordering::Acquire),
                    s.addr.load(Ordering::Acquire),
                    s.epoch.load(Ordering::Acquire),
                );
                // Cleared by compare-and-swap: a hit only if the record was still this
                // one after its fields were read (another thread may have taken over a
                // slot it found old).
                let ours = s
                    .owner
                    .compare_exchange(owner, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok();
                return ours
                    && repoch == epoch
                    && rpc == pc
                    && raddr == addr
                    && now.wrapping_sub(owner as u32) < given_up_window_ms();
            }
            false
        }

        /// Is there a record of ANOTHER thread's given-up fault, made by this
        /// installation, that is still waiting for its retry? The default action must
        /// not be put under that retry. (A record still being written is not counted:
        /// its writer puts our handler back once it is published, which is what
        /// repairs an undo that came before.)
        fn given_up_live_other(epoch: u32, tid: i32) -> bool {
            let Some(now) = writer::monotonic_ms() else {
                return false;
            };
            // Both sides of the exchange (a record, then the disposition read; the
            // disposition, then the record read) are store-then-load: ordered here, as
            // the other side orders them after the record is published.
            core::sync::atomic::fence(Ordering::SeqCst);
            GIVEN_UP.iter().any(|s| {
                let owner = s.owner.load(Ordering::Acquire);
                owner != GIVEN_UP_WRITING
                    && (owner != 0
                        && (owner >> 32) as i32 != tid
                        && s.epoch.load(Ordering::Acquire) == epoch
                        && now.wrapping_sub(owner as u32) < given_up_window_ms())
            })
        }

        /// Record that the host gave this fault up. Nothing is recorded when there is
        /// no room (every slot holds a record of another thread that is still young):
        /// the fault is then judged only by the run of identical faults.
        fn given_up_note(epoch: u32, tid: i32, pc: usize, addr: usize) {
            if let Some(now) = writer::monotonic_ms() {
                if let Some(slot) = given_up_claim_at(now, tid) {
                    // Dated when it is complete, not when it was claimed.
                    let done = writer::monotonic_ms().unwrap_or(now);
                    given_up_publish(slot, done, epoch, tid, pc, addr);
                }
            }
        }

        #[cfg(test)]
        fn given_up_note_at(now: u32, epoch: u32, tid: i32, pc: usize, addr: usize) -> bool {
            given_up_claim_at(now, tid)
                .map(|s| given_up_publish(s, now, epoch, tid, pc, addr))
                .is_some()
        }

        /// Claim a slot for this thread's record: its own stale one first, then a free
        /// or an old one. The claim is one compare-and-swap to `GIVEN_UP_WRITING`,
        /// which nothing reads or takes over until [`given_up_publish`].
        fn given_up_claim_at(now: u32, tid: i32) -> Option<&'static GivenUpSlot> {
            let slot = |i: usize| &GIVEN_UP[(tid as usize).wrapping_add(i) % GIVEN_UP_SLOTS];
            for pass in 0..2 {
                for i in 0..GIVEN_UP_SLOTS {
                    let s = slot(i);
                    let cur = s.owner.load(Ordering::Acquire);
                    let usable = cur != GIVEN_UP_WRITING
                        && if pass == 0 {
                            (cur >> 32) as i32 == tid
                        } else {
                            cur == 0 || {
                                // (A record newer than this thread's clock reading, made while it
                                // was delayed, wraps to a huge age: not old.)
                                let age = now.wrapping_sub(cur as u32);
                                age >= given_up_window_ms() && age < u32::MAX / 2
                            }
                        };
                    if usable
                        && s.owner
                            .compare_exchange(
                                cur,
                                GIVEN_UP_WRITING,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            )
                            .is_ok()
                    {
                        return Some(s);
                    }
                }
            }
            None
        }

        /// Write the claimed slot's fields, then make it a record (the owner last).
        fn given_up_publish(
            s: &GivenUpSlot,
            now: u32,
            epoch: u32,
            tid: i32,
            pc: usize,
            addr: usize,
        ) {
            s.pc.store(pc, Ordering::Release);
            s.addr.store(addr, Ordering::Release);
            s.epoch.store(epoch, Ordering::Release);
            s.owner
                .store(((tid as u32 as u64) << 32) | now as u64, Ordering::Release);
        }

        /// The alternate stack we installed (if any), to put the old one back.
        struct AltSave {
            had_old: bool,
            old_sp: usize,
            old_size: usize,
            new_sp: usize,
        }
        static ALT: std::sync::Mutex<Option<AltSave>> = std::sync::Mutex::new(None);

        /// Whether the signal was *sent* (`kill`, `raise`, ...) rather than raised by
        /// a fault. `si_code <= 0` says so on Linux.
        ///
        /// Darwin does not: it delivers a sent `SIGSEGV`, `SIGBUS` or `SIGILL` with a
        /// fault-like code (`SEGV_ACCERR`) and no sender (`si_pid` is 0), the same
        /// siginfo a real fault has, and a hardware trap, `abort()` and an external
        /// `kill` of `SIGABRT`, `SIGTRAP` or `SIGFPE` all carry the code 0. So `si_code` alone
        /// cannot tell. On arm64 the saved exception state can: a signal sent from
        /// user code is taken on the way out of the system call that sent it (or of
        /// the one the target thread was blocked in), whose syndrome is the
        /// supervisor call, and no fault ever leaves that one behind.
        /// The converse does not hold (a signal that lands while the thread runs user
        /// code keeps whatever syndrome the thread last took, possibly a stale fault),
        /// so an arm64 Apple signal can be proven sent but never proven raised; on
        /// Apple x86_64 nothing is known. There a sent signal that the host swallows
        /// by resetting the default action keeps its marker (it is discarded if the
        /// session ends cleanly).
        ///
        /// # Safety
        /// `info` and `uc` are the kernel's for the signal being handled (`uc` may be
        /// null).
        #[inline(always)]
        unsafe fn is_sent(info: *const libc::siginfo_t, uc: *const libc::c_void) -> bool {
            // SAFETY: per the contract.
            let code = unsafe { (*info).si_code };
            // `SIGQUIT` and `SIGPIPE` are never a fault of the interrupted
            // instruction: a terminal's Ctrl-\ arrives with a kernel code (`SI_KERNEL`
            // on Linux) and a broken pipe with whatever the kernel gives it, so the
            // code says nothing. They count as sent: the host's handler returning
            // is the end of them, never a retry that faults again.
            // SAFETY: per the contract.
            if matches!(unsafe { (*info).si_signo }, libc::SIGQUIT | libc::SIGPIPE) {
                return true;
            }
            #[cfg(all(target_vendor = "apple", target_arch = "aarch64"))]
            {
                // SAFETY: per the contract.
                if unsafe { apple_syscall_syndrome(uc) } {
                    return true;
                }
            }
            #[cfg(not(all(target_vendor = "apple", target_arch = "aarch64")))]
            let _ = uc;
            // Apple without the proof above (every x86_64, and an arm64 signal that
            // did not leave a system call): Darwin gives `abort()`, `raise`, `kill` and
            // a trap the code 0, so this is a guess there, not a proof.
            code <= 0
        }

        fn gettid() -> i32 {
            // SAFETY: plain syscall / libc call.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            unsafe {
                libc::syscall(libc::SYS_gettid) as i32
            }
            #[cfg(target_vendor = "apple")]
            unsafe {
                let mut id = 0u64;
                libc::pthread_threadid_np(0, &mut id);
                id as i32
            }
        }

        /// Map a fresh alternate stack (`ALT_STACK_BYTES` of read/write memory above
        /// a `PROT_NONE` guard page) and return its lowest usable address.
        ///
        /// # Safety
        /// The caller owns the mapping.
        unsafe fn map_alt_stack() -> Option<*mut libc::c_void> {
            // SAFETY: mmap/mprotect with filled arguments, unmapped again on failure.
            unsafe {
                let page = libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize;
                let map = libc::mmap(
                    core::ptr::null_mut(),
                    page + ALT_STACK_BYTES,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                );
                if map == libc::MAP_FAILED {
                    return None;
                }
                let sp = (map as usize + page) as *mut libc::c_void;
                if libc::mprotect(sp, ALT_STACK_BYTES, libc::PROT_READ | libc::PROT_WRITE) != 0 {
                    libc::munmap(map, page + ALT_STACK_BYTES);
                    return None;
                }
                Some(sp)
            }
        }

        /// Release a mapping made by [`map_alt_stack`].
        ///
        /// # Safety
        /// `sp` came from `map_alt_stack` and no thread is running on it.
        unsafe fn unmap_alt_stack(sp: *mut libc::c_void) {
            // SAFETY: the guard page sits one page below `sp`, in the same mapping.
            unsafe {
                let page = libc::sysconf(libc::_SC_PAGESIZE).max(4096) as usize;
                libc::munmap(
                    (sp as usize - page) as *mut libc::c_void,
                    page + ALT_STACK_BYTES,
                );
            }
        }

        /// An alternate stack made by [`prepare_current_thread`]; the thread's exit
        /// gives it back.
        struct ThreadAltStack(*mut libc::c_void);
        impl Drop for ThreadAltStack {
            fn drop(&mut self) {
                // SAFETY: sigaltstack query/disable on this thread, then the unmap of
                // a mapping only this thread was using.
                unsafe {
                    let mut cur: libc::stack_t = core::mem::zeroed();
                    if libc::sigaltstack(core::ptr::null(), &mut cur) != 0 {
                        return; // cannot tell whether it is live: leak it
                    }
                    // Overlap, not equality: a host may have registered a sub-range of
                    // our mapping.
                    let (lo, hi) = (cur.ss_sp as usize, cur.ss_sp as usize + cur.ss_size);
                    let ours = self.0 as usize;
                    if cur.ss_flags & libc::SS_DISABLE == 0
                        && lo < ours + ALT_STACK_BYTES
                        && ours < hi
                    {
                        let mut off: libc::stack_t = core::mem::zeroed();
                        off.ss_flags = libc::SS_DISABLE;
                        // Some macOS releases reject a disable request below the minimum size.
                        off.ss_size = ALT_STACK_BYTES;
                        if libc::sigaltstack(&off, core::ptr::null_mut()) != 0 {
                            return; // still in use: leak it rather than unmap it
                        }
                    }
                    // Not current any more (the thread switched to a stack elsewhere):
                    // ours is unused either way.
                    unmap_alt_stack(self.0);
                }
            }
        }

        thread_local! {
            static THREAD_ALT: core::cell::Cell<Option<ThreadAltStack>> =
                const { core::cell::Cell::new(None) };
        }

        /// Give the calling thread an alternate signal stack if it has none, so a
        /// stack overflow on it can still run the handler (see the public
        /// `prepare_current_thread`).
        pub(super) fn prepare_current_thread() -> bool {
            // SAFETY: sigaltstack query/install with filled structs; the mapping is
            // owned by this thread's `THREAD_ALT` slot.
            unsafe {
                let mut cur: libc::stack_t = core::mem::zeroed();
                if libc::sigaltstack(core::ptr::null(), &mut cur) != 0 {
                    return false;
                }
                // Any enabled stack is kept: a stack that is not ours is never
                // replaced (on Linux and Android the handler's own pivot covers a
                // small one at crash time).
                if cur.ss_flags & libc::SS_DISABLE == 0 && !cur.ss_sp.is_null() {
                    return true;
                }
                let Some(sp) = map_alt_stack() else {
                    return false;
                };
                let st = libc::stack_t {
                    ss_sp: sp,
                    ss_flags: 0,
                    ss_size: ALT_STACK_BYTES,
                };
                if libc::sigaltstack(&st, core::ptr::null_mut()) != 0 {
                    unmap_alt_stack(sp);
                    return false;
                }
                // During this thread's own TLS teardown the slot is gone; the stack
                // then stays mapped (nothing else frees it) rather than dangling.
                let _ = THREAD_ALT.try_with(|slot| slot.set(Some(ThreadAltStack(sp))));
                true
            }
        }

        /// A handler needs somewhere to run when the faulting thread's own stack is
        /// the problem (stack overflow), and room to unwind. Keep the installing
        /// thread's alternate stack if it is big enough; otherwise give it ours.
        fn ensure_alt_stack() {
            // SAFETY: sigaltstack/mmap/mprotect with filled structs; the mapping is
            // leaked on purpose (a thread may still be running on it).
            unsafe {
                let mut cur: libc::stack_t = core::mem::zeroed();
                if libc::sigaltstack(core::ptr::null(), &mut cur) != 0 {
                    return;
                }
                let has_old = cur.ss_flags & libc::SS_DISABLE == 0 && !cur.ss_sp.is_null();
                if has_old && cur.ss_size >= ALT_STACK_MIN_KEEP {
                    return;
                }
                let Some(sp) = map_alt_stack() else {
                    return;
                };
                let st = libc::stack_t {
                    ss_sp: sp,
                    ss_flags: 0,
                    ss_size: ALT_STACK_BYTES,
                };
                if libc::sigaltstack(&st, core::ptr::null_mut()) == 0 {
                    *ALT.lock().unwrap_or_else(|e| e.into_inner()) = Some(AltSave {
                        had_old: has_old,
                        old_sp: cur.ss_sp as usize,
                        old_size: cur.ss_size,
                        new_sp: sp as usize,
                    });
                }
            }
        }

        /// Put the thread's previous alternate stack back, if ours is still active.
        fn restore_alt_stack() {
            let Some(save) = ALT.lock().unwrap_or_else(|e| e.into_inner()).take() else {
                return;
            };
            // SAFETY: sigaltstack with a filled/zeroed `stack_t`.
            unsafe {
                let mut cur: libc::stack_t = core::mem::zeroed();
                if libc::sigaltstack(core::ptr::null(), &mut cur) != 0
                    || cur.ss_sp as usize != save.new_sp
                {
                    return;
                }
                let st = if save.had_old {
                    libc::stack_t {
                        ss_sp: save.old_sp as *mut libc::c_void,
                        ss_flags: 0,
                        ss_size: save.old_size,
                    }
                } else {
                    let mut off: libc::stack_t = core::mem::zeroed();
                    off.ss_flags = libc::SS_DISABLE;
                    off
                };
                libc::sigaltstack(&st, core::ptr::null_mut());
            }
        }

        /// Arm the handler for the signals in `mask` (a resolved `CrashSignals`
        /// value); a signal whose bit is clear is never passed to `sigaction`, so
        /// its previous owner keeps it untouched.
        ///
        /// A second install while one is live (a relaunch installs the new handler
        /// before the old guard drops) makes `mask` the active set: signals newly
        /// selected are armed, ones no longer selected are given back.
        pub(super) fn install(mask: u16, sinks: &'static SinkSet) -> std::io::Result<()> {
            let mut count = STATE.lock().unwrap_or_else(|e| e.into_inner());
            if *count > 0 {
                // SAFETY: `STATE` is held, the only writer of `PREVIOUS` and the mask.
                if let Err(err) = unsafe { rearm(mask) } {
                    // Never published: the running handler keeps its own set.
                    sinks.release_owned();
                    return Err(err);
                }
                // Replaces the running set, which is retired (see `sinks::publish`):
                // its sinks stay open for as long as a handler is using it.
                crate::sinks::publish(sinks);
                *count += 1;
                return Ok(());
            }
            // Published before any signal can be armed.
            crate::sinks::publish(sinks);
            INSTALL_GEN.fetch_add(1, Ordering::AcqRel);
            ensure_alt_stack();
            #[cfg(any(target_os = "linux", target_os = "android"))]
            super::pivot::ensure();
            // SAFETY: `STATE` is held; `ARMED` goes up first so a signal arriving
            // mid-install is handled.
            unsafe {
                ARMED.store(1, Ordering::Release);
                if let Err(err) = rearm(mask) {
                    ARMED.store(0, Ordering::Release);
                    restore_alt_stack();
                    crate::sinks::unpublish();
                    return Err(err);
                }
            }
            *count = 1;
            Ok(())
        }

        /// Make `mask` the selected set, saving each newly armed signal's previous
        /// disposition just before the call that arms it. Arming comes first and is
        /// all-or-nothing (a failure puts back what this call armed and changes
        /// nothing else); only then are deselected signals given back.
        ///
        /// # Safety
        /// `STATE` must be held.
        unsafe fn rearm(mask: u16) -> std::io::Result<()> {
            // SAFETY: sigaction with zeroed + filled structs.
            unsafe {
                let prev = (*PREVIOUS.0.get()).as_mut_ptr().cast::<libc::sigaction>();
                let mut sa: libc::sigaction = core::mem::zeroed();
                // Nothing is added to the mask: the kernel blocks the delivered
                // signal itself, and that is all. Whatever else the thread had
                // blocked stays blocked, and nothing more does. The host handler we
                // chain to then runs under the mask it would have had if it had
                // been called directly, so a host that `abort()`s from inside its
                // handler delivers SIGABRT to us (glibc 2.41 no longer unblocks it
                // for the caller). A fault while we write the marker is caught by
                // the `WRITING` latch, not by the mask.
                libc::sigemptyset(&mut sa.sa_mask);
                sa.sa_sigaction = handler as *const () as usize;
                sa.sa_flags = libc::SA_ONSTACK | libc::SA_SIGINFO;
                let base_flags = sa.sa_flags;
                let before = ARMED_MASK.load(Ordering::Acquire);
                let selected_before = SELECTED_MASK.load(Ordering::Acquire);
                let mut now = before;
                // What THIS call installed (and so may undo on failure).
                let mut installed = 0u16;
                for (i, sig) in SIGNALS.iter().enumerate() {
                    let bit = SIGNAL_BITS[i];
                    // Still armed (selected before, or left behind under a host's
                    // handler): nothing to take over, its `PREVIOUS` stays valid.
                    if mask & bit == 0 || before & bit != 0 {
                        continue;
                    }
                    spent_clear(bit);
                    // Save the disposition to chain to BEFORE installing ours: the
                    // kernel installs the new handler before it copies the old one
                    // out, so letting `sigaction` fill the slot leaves a window in
                    // which a fault on another thread reads it unset. The slot is
                    // rewritten only if it differs (a handler still running from an
                    // earlier selection may be reading it), and it is read again
                    // after the call in case the disposition changed in between.
                    let mut cur: libc::sigaction = core::mem::zeroed();
                    libc::sigaction(*sig, core::ptr::null(), &mut cur);
                    let filled = FILLED_MASK.load(Ordering::Acquire) & bit != 0;
                    let ours = cur.sa_sigaction == handler as *const () as usize && filled;
                    // An optional signal something else already owns is not ours to
                    // take: never selected, never armed, never touched.
                    if !ours && yields_to_owner(i, &cur) {
                        continue;
                    }
                    // Selected before it is armed: the handler cannot run for this
                    // signal until the call below installs it, and from then on a
                    // fault must be recorded, not passed on. (Rolled back on failure.)
                    SELECTED_MASK.fetch_or(bit, Ordering::AcqRel);
                    // The optional signals arrive asynchronously and interrupt
                    // blocking calls, so the chained host's `SA_RESTART` is kept:
                    // without it a `read` or `accept` its handler would have
                    // restarted fails with `EINTR` once we sit in front of it.
                    sa.sa_flags = base_flags
                        | if i >= FIRST_OPTIONAL {
                            cur.sa_flags & libc::SA_RESTART
                        } else {
                            0
                        };
                    if ours {
                        // Already ours (a host that sat on top put it back): keep
                        // the saved disposition, or the handler would chain to
                        // itself.
                    } else {
                        if !filled || !same_disposition(&cur, &*prev.add(i)) {
                            *prev.add(i) = cur;
                            FILLED_MASK.fetch_or(bit, Ordering::AcqRel);
                        }
                        let mut old: libc::sigaction = core::mem::zeroed();
                        if libc::sigaction(*sig, &sa, &mut old) == 0 {
                            // Something took the signal between the read above and
                            // this call (a sandbox starting on another thread):
                            // put it back, and stay out of it. The slot is pointed at the
                            // owner before the restore, which narrows the window in
                            // which a signal that reaches us is judged against the stale
                            // default; `sigaction` cannot close it entirely.
                            if !same_disposition(&old, &cur) && yields_to_owner(i, &old) {
                                *prev.add(i) = old;
                                libc::sigaction(*sig, &old, core::ptr::null_mut());
                                SELECTED_MASK.fetch_and(!bit, Ordering::AcqRel);
                                continue;
                            }
                            installed |= bit;
                            if !same_disposition(&old, &*prev.add(i)) {
                                *prev.add(i) = old;
                            }
                        } else {
                            let err = std::io::Error::last_os_error();
                            // Roll back what this call took over.
                            for (j, done) in SIGNALS.iter().enumerate().take(i) {
                                if installed & SIGNAL_BITS[j] != 0 {
                                    libc::sigaction(*done, prev.add(j), core::ptr::null_mut());
                                }
                            }
                            ARMED_MASK.store(before, Ordering::Release);
                            SELECTED_MASK.store(selected_before, Ordering::Release);
                            return Err(err);
                        }
                    }
                    now |= bit;
                    ARMED_MASK.store(now, Ordering::Release);
                }
                SELECTED_MASK.store(mask & now, Ordering::Release);
                for (i, bit) in SIGNAL_BITS.iter().enumerate() {
                    if mask & bit == 0 && now & bit != 0 && give_back(i, prev) {
                        now &= !bit;
                        ARMED_MASK.store(now, Ordering::Release);
                    }
                }
            }
            Ok(())
        }

        /// Whether two saved dispositions describe the same handler, flags and mask.
        fn same_disposition(a: &libc::sigaction, b: &libc::sigaction) -> bool {
            // SAFETY: `sigset_t` is plain data; compared as bytes.
            let mask_eq = unsafe {
                libc::memcmp(
                    (&a.sa_mask as *const libc::sigset_t).cast(),
                    (&b.sa_mask as *const libc::sigset_t).cast(),
                    core::mem::size_of::<libc::sigset_t>(),
                ) == 0
            };
            a.sa_sigaction == b.sa_sigaction && a.sa_flags == b.sa_flags && mask_eq
        }

        /// Put back signal `i`'s saved disposition, but only if it is still ours: a
        /// host that installed its own handler on top since must not be clobbered.
        /// Reports whether it was handed back.
        ///
        /// # Safety
        /// `prev` is the `PREVIOUS` array, and signal `i` was armed.
        unsafe fn give_back(i: usize, prev: *const libc::sigaction) -> bool {
            // SAFETY: per the contract.
            unsafe {
                let mut cur: libc::sigaction = core::mem::zeroed();
                if libc::sigaction(SIGNALS[i], core::ptr::null(), &mut cur) == 0
                    && cur.sa_sigaction == handler as *const () as usize
                {
                    libc::sigaction(SIGNALS[i], prev.add(i), core::ptr::null_mut());
                    return true;
                }
                false
            }
        }

        pub(super) fn uninstall() {
            let mut count = STATE.lock().unwrap_or_else(|e| e.into_inner());
            *count = count.saturating_sub(1);
            if *count > 0 {
                return;
            }
            ARMED.store(0, Ordering::Release);
            GATE.store(0, Ordering::Release);
            // Whatever was recorded of given-up faults belongs to this installation.
            INSTALL_GEN.fetch_add(1, Ordering::AcqRel);
            // Nothing can be handed to the sinks any more; they are released as
            // soon as no handler that is already running is using them.
            crate::sinks::unpublish();
            // SAFETY: restores the dispositions saved by `install`.
            unsafe {
                let prev = (*PREVIOUS.0.get()).as_ptr().cast::<libc::sigaction>();
                let armed = ARMED_MASK.load(Ordering::Acquire);
                for (i, bit) in SIGNAL_BITS.iter().enumerate() {
                    if armed & bit != 0 {
                        let _ = give_back(i, prev);
                    }
                }
                ARMED_MASK.store(0, Ordering::Release);
                SELECTED_MASK.store(0, Ordering::Release);
            }
            restore_alt_stack();
        }

        /// Put the default action back for `sig`, and for the fault signal that may
        /// stand in for it, so that the retry of a fault finds no handler of ours.
        unsafe fn reset_to_default(sig: libc::c_int) {
            // SAFETY: async-signal-safe calls only.
            unsafe {
                let mut dfl: libc::sigaction = core::mem::zeroed();
                dfl.sa_sigaction = libc::SIG_DFL;
                libc::sigemptyset(&mut dfl.sa_mask);
                libc::sigaction(sig, &dfl, core::ptr::null_mut());
                // A protection fault is SIGBUS on some platforms and SIGSEGV on
                // others: whichever way the retry would go, it must not find us.
                // A signal we never took over is left to its owner.
                for other in [libc::SIGSEGV, libc::SIGBUS] {
                    if owns(other) {
                        libc::sigaction(other, &dfl, core::ptr::null_mut());
                    }
                }
            }
        }

        /// Put the default action back for `sig` alone.
        unsafe fn reset_one(sig: libc::c_int) {
            // SAFETY: async-signal-safe.
            unsafe {
                let mut dfl: libc::sigaction = core::mem::zeroed();
                dfl.sa_sigaction = libc::SIG_DFL;
                libc::sigemptyset(&mut dfl.sa_mask);
                libc::sigaction(sig, &dfl, core::ptr::null_mut());
            }
        }

        /// How long a thread that faults while another's fatal report is being written
        /// is held, from the moment that report began: a second past the handler's own
        /// budget ([`bugsee_native_api::HANDLER_BUDGET_SECS`] bounds each phase of the
        /// first thread's, and its watchdog ends the process when one overruns), so a
        /// first thread that hangs in a write is normally ended by that watchdog and
        /// not by this wait (a slow acknowledgement from a secondary sink ahead of the
        /// write is not under the watchdog, and may let the wait run out first), and
        /// the same as the Windows handler's wait for a second thread.
        const GATE_WAIT_MS: u32 = (bugsee_native_api::HANDLER_BUDGET_SECS + 1) * 1000;

        /// The first-wins gate: `tid << 32 | start`, the monotonic clock in ms (low 32
        /// bits) when the thread `tid` decided that the process dies of its fault and
        /// began to report it; 0 = open. The holder lets it go by aging it
        /// ([`gate_release`], a grace after its report), or it dies of the fault, or the
        /// hold goes stale after [`GATE_WAIT_MS`]; a stale one is cleared where it is
        /// seen, so that the 32-bit clock coming round cannot make it fresh again.
        static GATE: AtomicU64 = AtomicU64::new(0);

        fn gate_wait_ms() -> u32 {
            match test_seams::GATE_WAIT_MS.load(Ordering::Relaxed) {
                0 => GATE_WAIT_MS,
                ms => ms,
            }
        }

        /// Forget the gate: its holder is in another process (a fork child).
        pub(super) fn fork_child() {
            GATE.store(0, Ordering::Release);
        }

        /// Hold a thread that faults while another thread's fatal report is being
        /// written, until the process dies of that one (it is the dying process's
        /// first fault that is reported, whole). Bounded: it also ends when the
        /// holder's hold is older than [`GATE_WAIT_MS`], and when the SDK is
        /// stopped. Atomics, the clock and `nanosleep` only. A thread that itself
        /// holds the gate (a nested fault in its own handler) does not wait.
        #[inline(never)]
        fn gate_wait(tid: i32) -> bool {
            let mut told = false;
            loop {
                let g = GATE.load(Ordering::Acquire);
                if g == 0 || (g >> 32) as i32 == tid || ARMED.load(Ordering::Acquire) == 0 {
                    return told;
                }
                let Some(now) = writer::monotonic_ms() else {
                    return told;
                };
                if now.wrapping_sub(g as u32) >= gate_wait_ms() {
                    let _ = GATE.compare_exchange(g, 0, Ordering::AcqRel, Ordering::Acquire);
                    return told;
                }
                if !told {
                    told = true;
                    test_seams::gate_waiting();
                }
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000,
                };
                // SAFETY: async-signal-safe.
                unsafe { libc::nanosleep(&ts, core::ptr::null_mut()) };
            }
        }

        /// This thread has decided that the process dies of its fault and is about to
        /// report it: take the gate, so that a fault on another thread waits for that
        /// (see [`gate_wait`]). When another thread holds it already this one waits
        /// for that one (it takes the gate itself if the hold lapses). Reports whether
        /// this thread holds the gate.
        #[inline(never)]
        fn gate_close(tid: i32) -> bool {
            loop {
                let g = GATE.load(Ordering::Acquire);
                // Read after the gate, so that a hold taken a moment ago is never
                // newer than the clock (which would make it look stale).
                let Some(now) = writer::monotonic_ms() else {
                    return false;
                };
                let mine = ((tid as u32 as u64) << 32) | now as u64;
                if g != 0 && (g >> 32) as i32 != tid && now.wrapping_sub(g as u32) < gate_wait_ms()
                {
                    // The holder dies of its fault, or its hold lapses and this thread
                    // takes it, unless the SDK was stopped meanwhile.
                    gate_wait(tid);
                    if ARMED.load(Ordering::Acquire) == 0 {
                        return false;
                    }
                    continue;
                }
                if GATE
                    .compare_exchange(g, mine, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return true;
                }
            }
        }

        /// The report is whole and the thread is about to put the default action back
        /// and return: the process normally dies within microseconds, and a fault on
        /// another thread keeps waiting for that for a short grace only, so that a
        /// thread that lives on (the page was fixed by someone else) does not hold
        /// the others for the whole bound.
        fn gate_release(tid: i32) {
            const GRACE_MS: u32 = 100;
            let g = GATE.load(Ordering::Acquire);
            let wait = gate_wait_ms();
            if g == 0 || (g >> 32) as i32 != tid || wait <= GRACE_MS {
                return;
            }
            let Some(now) = writer::monotonic_ms() else {
                return;
            };
            let _ = GATE.compare_exchange(
                g,
                gate_aged(g, now, wait - GRACE_MS),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }

        /// The gate `g`, made to look as old as it is `grace` ms before it goes stale
        /// at `now`: the grace runs from now, the end of the report, not from the
        /// moment the gate was taken.
        fn gate_aged(g: u64, now: u32, wait_less_grace: u32) -> u64 {
            (g & !0xFFFF_FFFF) | now.wrapping_sub(wait_less_grace) as u64
        }

        #[cfg(test)]
        mod gate_tests {
            use super::*;

            /// A hold released at the end of a long report still lasts the grace, and
            /// then lapses; across the 32-bit wrap as well.
            #[test]
            fn a_released_hold_lapses_a_grace_after_the_release() {
                let wait = 6_000;
                for now in [1_000_000u32, 5, u32::MAX - 20] {
                    // Taken `wait - 10` ms ago: nearly stale when the report ends.
                    let g = (7u64 << 32) | now.wrapping_sub(wait - 10) as u64;
                    let aged = gate_aged(g, now, wait - 100);
                    assert_eq!(aged >> 32, 7);
                    let fresh = |at: u32| at.wrapping_sub(aged as u32) < wait;
                    assert!(fresh(now), "held at the release");
                    assert!(fresh(now.wrapping_add(50)), "held within the grace");
                    assert!(!fresh(now.wrapping_add(150)), "lapsed after it");
                }
            }
        }

        /// Does another thread hold a fresh gate?
        fn gate_held_by_other(tid: i32) -> bool {
            let g = GATE.load(Ordering::Acquire);
            g != 0
                && (g >> 32) as i32 != tid
                && writer::monotonic_ms()
                    .is_some_and(|now| now.wrapping_sub(g as u32) < gate_wait_ms())
        }

        /// A host's handler returned with the default action put back, for a fault it
        /// did nothing about: the process dies of it as soon as the faulting
        /// instruction runs again. Put OUR handler straight back, so that a fault on
        /// another thread during the report reaches the gate and not the default
        /// action. Reports whether it is back (not when another handler was put
        /// there in the meantime: that one is left alone).
        #[inline(never)]
        unsafe fn reinstall(sig: libc::c_int) -> bool {
            // SAFETY: sigaction with zeroed + filled structs.
            unsafe {
                let mut sa: libc::sigaction = core::mem::zeroed();
                libc::sigemptyset(&mut sa.sa_mask);
                sa.sa_sigaction = handler as *const () as usize;
                sa.sa_flags = libc::SA_ONSTACK | libc::SA_SIGINFO;
                let mut old: libc::sigaction = core::mem::zeroed();
                if libc::sigaction(sig, &sa, &mut old) != 0 {
                    return false;
                }
                if old.sa_sigaction != libc::SIG_DFL {
                    libc::sigaction(sig, &old, core::ptr::null_mut());
                    return false;
                }
                // Stopped meanwhile (the disposition was handed back to the host a
                // moment ago, and this put ours over it): nothing of ours stays.
                if ARMED.load(Ordering::Acquire) == 0 {
                    reset_one(sig);
                    return false;
                }
                true
            }
        }

        /// [`reinstall`] for a host that has just returned, when the default action is
        /// back: one query, and nothing is touched unless it is.
        #[inline(never)]
        unsafe fn reinstall_over_default(sig: libc::c_int) -> bool {
            // SAFETY: sigaction with zeroed + filled structs.
            unsafe {
                let mut cur: libc::sigaction = core::mem::zeroed();
                if libc::sigaction(sig, core::ptr::null(), &mut cur) != 0
                    || cur.sa_sigaction != libc::SIG_DFL
                {
                    return false;
                }
                reinstall(sig)
            }
        }

        /// Our handler is in place for `sig` (put there early, or now): asked again
        /// after the gate was taken, since a holder that lived on may have put the
        /// default action back while this thread waited for it.
        #[inline(never)]
        unsafe fn ensure_ours(sig: libc::c_int) -> bool {
            // SAFETY: sigaction with zeroed structs.
            unsafe {
                let mut cur: libc::sigaction = core::mem::zeroed();
                if libc::sigaction(sig, core::ptr::null(), &mut cur) != 0 {
                    return false;
                }
                if cur.sa_sigaction == handler as *const () as usize {
                    return ARMED.load(Ordering::Acquire) != 0;
                }
                // Over the default only: any other handler is another component's
                // and is not touched, not even for a moment.
                if cur.sa_sigaction == libc::SIG_DFL {
                    reinstall(sig)
                } else {
                    false
                }
            }
        }

        /// Take our handler off again, putting the default action back (what the
        /// host left), unless something else has been put there since.
        #[inline(never)]
        unsafe fn undo_reinstall(sig: libc::c_int) {
            // SAFETY: sigaction with zeroed + filled structs.
            unsafe {
                // Asked first and written only if it is still ours, so that a handler
                // another component put there beforehand is not replaced.
                let mut cur: libc::sigaction = core::mem::zeroed();
                if libc::sigaction(sig, core::ptr::null(), &mut cur) == 0
                    && cur.sa_sigaction == handler as *const () as usize
                {
                    reset_one(sig);
                }
            }
        }

        /// End the process with `sig`: reset the disposition and deliver the signal
        /// to ourselves. This does not rely on the faulting instruction being
        /// retried, which is not dependable everywhere (macOS goes through a Mach
        /// exception first, and a retry can land back in a still-installed handler).
        unsafe fn die_of(sig: libc::c_int, _info: *const libc::siginfo_t) {
            // SAFETY: async-signal-safe calls only.
            unsafe {
                reset_to_default(sig);
                #[cfg(any(target_os = "linux", target_os = "android"))]
                let failed = {
                    let tid = libc::syscall(libc::SYS_gettid) as i32;
                    libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, sig) < 0
                };
                #[cfg(target_vendor = "apple")]
                let failed = libc::pthread_kill(libc::pthread_self(), sig) != 0;
                if failed {
                    libc::_exit(1);
                }
                // The signal is blocked while we are in its handler, so it is
                // delivered when this returns: nothing else may run until then.
            }
        }

        /// The signal number recorded for `sig`. Apple reports a stack overflow (and
        /// other protection faults) as SIGBUS; the Mach path this replaced called
        /// every EXC_BAD_ACCESS SIGSEGV and consumers rely on that.
        fn recorded_signal(sig: libc::c_int) -> libc::c_int {
            #[cfg(target_vendor = "apple")]
            {
                if sig == libc::SIGBUS {
                    return libc::SIGSEGV;
                }
            }
            sig
        }

        /// The real signal number where [`recorded_signal`] records it as another
        /// one (Apple's `SIGBUS`), else 0.
        fn native_signal_of(sig: libc::c_int) -> libc::c_int {
            if recorded_signal(sig) == sig {
                0
            } else {
                sig
            }
        }

        /// Record whether the host did nothing about this fault; `true` once the same
        /// fault on this thread has come back `NOOP_LIMIT` times with the host doing
        /// nothing (`RETRY_LIMIT` times where it may have repaired a permission),
        /// without a pause between them (see `REPEAT_GAP_MS`). (Two threads whose
        /// ids collide in the table only restart each other's count, which delays
        /// the end of a loop, never causes one.)
        fn is_noop_loop(
            tid: i32,
            pc: usize,
            addr: usize,
            outcome: HostOutcome,
            entered: Option<u32>,
        ) -> bool {
            let limit = match outcome {
                HostOutcome::DidNothing => NOOP_LIMIT,
                HostOutcome::Retry | HostOutcome::RetryOneShot | HostOutcome::RetryGivenUp => {
                    RETRY_LIMIT
                }
                _ => {
                    // The host did something: whatever came before is not a loop.
                    let slot = &NOOP[(tid as usize) % NOOP_SLOTS];
                    if slot.tid.load(Ordering::Acquire) == tid {
                        slot.run.store(0, Ordering::Release);
                    }
                    return false;
                }
            };
            let slot = &NOOP[(tid as usize) % NOOP_SLOTS];
            if slot.tid.load(Ordering::Acquire) == tid
                && slot.pc.load(Ordering::Acquire) == pc
                && slot.addr.load(Ordering::Acquire) == addr
                && slot.run.load(Ordering::Acquire) > 0
                && !run_is_broken(slot.left.load(Ordering::Acquire), entered, repeat_gap_ms())
            {
                slot.run.fetch_add(1, Ordering::AcqRel) + 1 >= limit
            } else {
                slot.tid.store(tid, Ordering::Release);
                slot.pc.store(pc, Ordering::Release);
                slot.addr.store(addr, Ordering::Release);
                slot.run.store(1, Ordering::Release);
                slot.left.store(0, Ordering::Release);
                false
            }
        }

        /// The handler is about to return: date this thread's run, so that the next
        /// entry can tell how long the process ran in between. Only while our handler
        /// is the installed one, as far as `sigaction` says. With another above it
        /// (installed after the SDK, and passing faults down to us) that time holds
        /// that handler's work too, which may take any length of time in a real loop:
        /// no date, and the count has no age. (A runtime that interposes `sigaction`
        /// can be above us and not be seen.)
        #[inline(never)]
        fn noop_left(tid: i32, sig: libc::c_int) {
            let slot = &NOOP[(tid as usize) % NOOP_SLOTS];
            if slot.tid.load(Ordering::Acquire) != tid {
                return;
            }
            // SAFETY: sigaction with a zeroed struct, query only.
            let ours = unsafe {
                let mut cur: libc::sigaction = core::mem::zeroed();
                libc::sigaction(sig, core::ptr::null(), &mut cur) == 0
                    && cur.sa_sigaction == handler as *const () as usize
            };
            let left = match writer::monotonic_ms() {
                Some(now) if ours => LEFT | u64::from(now),
                _ => 0,
            };
            slot.left.store(left, Ordering::Release);
        }

        /// The marker state machine and the in-process writer that drives it.
        mod writer {
            use super::*;
            use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

            /// The marker path the header now in `crash_info.bgsfile` was written to,
            /// stored (under `WRITING`) just before `OWNER`: whoever finds `OWNER` equal
            /// to its generation, under the latch, extends or deletes that file.
            static HEADER_PATH: AtomicPtr<Vec<PathChar>> = AtomicPtr::new(core::ptr::null_mut());
            /// Thread currently writing (or deleting) the marker (0 = none).
            static WRITING: AtomicI32 = AtomicI32::new(0);
            /// Bumped by every marker header written, under `WRITING`: whoever deletes
            /// or extends a marker must still be the one who wrote it.
            static GEN: AtomicU64 = AtomicU64::new(0);
            /// The marker generation whose frames are already on disk, so completing a
            /// report twice (eagerly on a small alternate stack, then again from the
            /// `abort()` that follows it) appends them once.
            static FRAMED: AtomicU64 = AtomicU64::new(0);
            /// The marker generation completed BEFORE its host handler ran, on a small
            /// alternate stack. Until the host declines, that fault is only possibly
            /// fatal, so a report of a fault that surely is (a nested `abort()`) may
            /// replace it. Cleared once the process is known to die of it.
            static EARLY: AtomicU64 = AtomicU64::new(0);
            /// How many faults are between "header written" and "outcome known". Only
            /// the first writes `crash_info.bgsfile` up front (see `record_header`).
            static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
            /// The generation of the header currently in `crash_info.bgsfile` (0 = none): a
            /// handler may delete or extend the marker only while it is still its own.
            static OWNER: AtomicU64 = AtomicU64::new(0);
            /// The thread that last decided a fault fatal that the process cannot
            /// survive (0 = none), until its flight ends (see `FATAL_ENDED`).
            static DECIDED_BY: AtomicI32 = AtomicI32::new(0);
            /// The thread (high half) and the time in milliseconds on the monotonic
            /// clock (low half, wrapping) at which the last flight ended that its
            /// thread had decided fatal, with a complete report: the process is then
            /// only dying of it, which takes microseconds (see `dying_of_another`).
            /// 0 = never.
            static FATAL_ENDED: AtomicU64 = AtomicU64::new(0);
            /// How long after that the process still counts as dying. A fault decided
            /// fatal that the process then survived (a host that swallowed a sent
            /// `SIGABRT`) must not stop the next real crash from being recorded.
            const DYING_WINDOW_MS: u32 = 1000;

            /// Milliseconds on the monotonic clock, wrapping at 32 bits; `None` when it
            /// cannot be read.
            pub(super) fn monotonic_ms() -> Option<u32> {
                let mut ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                };
                // SAFETY: async-signal-safe.
                if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
                    return None;
                }
                #[allow(clippy::unnecessary_cast)]
                Some((ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000) as u32)
            }

            /// Is the process on its way out of a fatal fault of ANOTHER thread than
            /// `tid`, whose flight has ended with its report complete? Such a report is
            /// not to be truncated for a header of a fault that enters now (and could
            /// not be completed before the process is gone). A fault on the thread that
            /// decided, or one long after, proves the process survived.
            fn dying_of_another(tid: i32) -> bool {
                let ended = FATAL_ENDED.load(Ordering::Acquire);
                if ended == 0 || (ended >> 32) as i32 == tid {
                    return false;
                }
                monotonic_ms().is_some_and(|now| {
                    now.wrapping_sub(ended as u32) < DYING_WINDOW_MS && report_is_complete()
                })
            }

            /// Take the marker latch (one thread writes or deletes at a time; another
            /// crashing thread waits, bounded by the watchdog on the holder).
            fn lock_writing(tid: i32) {
                while WRITING
                    .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    let ts = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 1_000_000,
                    };
                    // SAFETY: nanosleep is async-signal-safe.
                    unsafe { libc::nanosleep(&ts, core::ptr::null_mut()) };
                }
            }

            /// Append the unwound frames to the marker THIS handler wrote (generation
            /// `generation`) — unless something else owns `crash_info.bgsfile` by now.
            unsafe fn complete_report(tid: i32, regs: Regs, generation: u64) {
                lock_writing(tid);
                if OWNER.load(Ordering::Acquire) == generation
                    && FRAMED.load(Ordering::Acquire) != generation
                {
                    FRAMED.store(generation, Ordering::Release);
                    let watchdog = Watchdog::arm();
                    // SAFETY: stored (a leaked box) before `OWNER` took this generation.
                    if let Some(path) = unsafe { HEADER_PATH.load(Ordering::Acquire).as_ref() } {
                        on_crash_frames(path, regs);
                    }
                    watchdog.disarm();
                }
                WRITING.store(0, Ordering::Release);
            }

            /// Register this fault as in flight and, if it is the only one, write its
            /// marker header. Returns the header's generation; 0 means no header was
            /// written.
            ///
            /// Only the FIRST in-flight fault writes up front. A second one would
            /// overwrite the first's header, and if the second is the one the host
            /// recovers from, deleting it afterwards would destroy the first's report
            /// too. A later fault writes only if it turns out to be fatal.
            ///
            /// Kept out of line, like the other phases below, so the stack it needs is
            /// released before unwinding starts.
            #[inline(never)]
            unsafe fn record_header(tid: i32, path: *mut Vec<PathChar>, ev: &CrashEvent) -> u64 {
                lock_writing(tid);
                let first = IN_FLIGHT.fetch_add(1, Ordering::AcqRel) == 0;
                let mut generation = 0;
                // A fault that was decided fatal has ended its flight with its report
                // complete, and the process is only now dying of it: a fault that
                // enters in that window must not truncate it for a header of its own.
                if first && !path.is_null() && !dying_of_another(tid) {
                    let watchdog = Watchdog::arm();
                    // SAFETY: the path is a leaked box.
                    unsafe { write_header(&*path, ev) };
                    watchdog.disarm();
                    generation = GEN.fetch_add(1, Ordering::AcqRel) + 1;
                    HEADER_PATH.store(path, Ordering::Release);
                    OWNER.store(generation, Ordering::Release);
                    // The report the window protected is replaced: it protects nothing.
                    FATAL_ENDED.store(0, Ordering::Release);
                }
                WRITING.store(0, Ordering::Release);
                generation
            }

            /// Does `crash_info.bgsfile` already hold a COMPLETE report of a fatal fault? Nothing
            /// may replace it: the process is dying of that one.
            fn report_is_complete() -> bool {
                let owner = OWNER.load(Ordering::Acquire);
                owner != 0
                    && FRAMED.load(Ordering::Acquire) == owner
                    && EARLY.load(Ordering::Acquire) != owner
            }

            /// Room for `<marker>.tmp`, the name a replacement report is built under.
            /// A static, not a stack buffer: the handler may be on a small stack.
            struct ReplaceBuf(core::cell::UnsafeCell<[PathChar; 4096 + 8]>);
            // SAFETY: only touched under the marker latch.
            unsafe impl Sync for ReplaceBuf {}
            static REPLACE_BUF: ReplaceBuf = ReplaceBuf(core::cell::UnsafeCell::new([0; 4096 + 8]));

            /// `<marker>.tmp`, NUL-terminated, or `None` when it does not fit (the
            /// report is then written in place, as it always was).
            ///
            /// # Safety
            /// The marker latch is held, which makes the buffer exclusive.
            unsafe fn replacement_path(marker: &[PathChar]) -> Option<&'static [PathChar]> {
                // SAFETY: exclusive under the latch (see `ReplaceBuf`).
                let buf = unsafe { &mut *REPLACE_BUF.0.get() };
                let len = marker.iter().position(|&c| c == 0).unwrap_or(marker.len());
                let suffix = b".tmp";
                if len + suffix.len() + 1 > buf.len() {
                    return None;
                }
                buf[..len].copy_from_slice(&marker[..len]);
                buf[len..len + suffix.len()].copy_from_slice(suffix);
                buf[len + suffix.len()] = 0;
                Some(&buf[..len + suffix.len() + 1])
            }

            /// A fault that has no header of its own on disk and is now known fatal:
            /// write its report now (the header alone for a sent `SIGABRT`, which asks
            /// for nothing more: the unwind is not async-signal-safe and that one runs
            /// nested inside a host handler, possibly on a small alternate stack where a
            /// re-fault would end the process of `SIGSEGV` instead). Nothing is written
            /// when `crash_info.bgsfile` already holds a complete report.
            #[inline(never)]
            unsafe fn report_unrecorded(ev: &CrashEvent) {
                let path = MARKER_PATH.load(Ordering::Acquire);
                if path.is_null() {
                    return;
                }
                lock_writing(ev.tid as i32);
                if report_is_complete() {
                    WRITING.store(0, Ordering::Release);
                    return;
                }
                let watchdog = Watchdog::arm();
                // SAFETY: the path is a leaked box.
                let marker: &[PathChar] = unsafe { &*path };
                let regs = Regs {
                    pc: ev.pc,
                    fp: ev.fp,
                };
                // A report already on disk (a provisional one, complete or not) is
                // not truncated: the replacement is built BESIDE the marker and
                // swapped in whole, so a process that dies while it is half written
                // (the first fault's host returned with the default action back)
                // still has the one it had. When that cannot be done (no room or
                // no right to make the file, the swap refused) or nothing is on
                // disk yet, the marker is written in place: a re-fault while
                // unwinding then keeps the header, and a full disk still gets one.
                let mut swapped = false;
                if OWNER.load(Ordering::Acquire) != 0 {
                    // SAFETY: the marker latch is held.
                    if let Some(tmp) = unsafe { replacement_path(marker) } {
                        // SAFETY: as above.
                        if unsafe { write_header(tmp, ev) } {
                            test_seams::header_written();
                            if ev.frames == FrameDemand::Full {
                                on_crash_frames(tmp, regs);
                            }
                            // SAFETY: both are NUL-terminated paths. (The unwind may
                            // run again below if this is refused, within the same
                            // watchdog budget.)
                            swapped = unsafe {
                                libc::rename(
                                    tmp.as_ptr() as *const libc::c_char,
                                    marker.as_ptr() as *const libc::c_char,
                                )
                            } == 0;
                        }
                        if !swapped {
                            // SAFETY: as above.
                            unsafe { libc::unlink(tmp.as_ptr() as *const libc::c_char) };
                        }
                    }
                }
                // The first fault may have been decided fatal meanwhile (that does not
                // take the latch): its complete report is not truncated.
                if !swapped && report_is_complete() {
                    watchdog.disarm();
                    WRITING.store(0, Ordering::Release);
                    return;
                }
                if !swapped {
                    // SAFETY: as above.
                    if unsafe { write_header(marker, ev) } {
                        test_seams::header_written();
                    }
                    if ev.frames == FrameDemand::Full {
                        on_crash_frames(marker, regs);
                    }
                }
                let generation = GEN.fetch_add(1, Ordering::AcqRel) + 1;
                HEADER_PATH.store(path, Ordering::Release);
                OWNER.store(generation, Ordering::Release);
                FRAMED.store(generation, Ordering::Release);
                watchdog.disarm();
                WRITING.store(0, Ordering::Release);
            }

            /// The in-process writer behind [`EvidenceSink`]. It owns the marker state
            /// machine (`WRITING`, `OWNER`, `FRAMED`, `EARLY`, `GEN`, `IN_FLIGHT`,
            /// `HEADER_PATH`): nothing outside this module touches those, and the
            /// front-end drives it only through the sink set (and
            /// [`holds_latch`](Self::holds_latch)). A ticket is the generation of the
            /// header `begin` wrote (0, `NONE`, when this fault was not the first in
            /// flight or had no marker path).
            ///
            /// The front-end still owns the chain slots and the host call; it calls
            /// [`end`](EvidenceSink::end) on exactly the paths that decide a fault.
            pub(crate) struct InProcessWriter;

            pub(crate) static WRITER: InProcessWriter = InProcessWriter;

            impl InProcessWriter {
                /// Whether `tid` is the thread that holds the marker latch: a fault on
                /// the thread that is writing (or deleting) the marker cannot be
                /// recorded, and the front-end ends the process on it.
                #[inline(never)]
                pub(crate) fn holds_latch(&self, tid: i32) -> bool {
                    WRITING.load(Ordering::Acquire) == tid
                }
            }

            // SAFETY: class S. Every method is signal-safe (raw `open`, `write`,
            // `unlink` on fixed buffers, atomics and the marker latch); `unwind`, and a
            // `commit` under `Ticket::NONE`, walk the stack, best effort.
            unsafe impl EvidenceSink for InProcessWriter {
                #[inline(never)]
                fn begin(&self, ev: &CrashEvent) -> Ticket {
                    let path = MARKER_PATH.load(Ordering::Acquire);
                    // SAFETY: the path is a leaked box or null.
                    Ticket::from_raw(unsafe { record_header(ev.tid as i32, path, ev) })
                }

                #[inline(never)]
                fn unwind(&self, ev: &CrashEvent, t: Ticket) {
                    // `NONE`: there is no header of this event to extend.
                    if !t.is_none() {
                        if ev.may_recover {
                            // Ahead of the host handler (small alternate stack): the
                            // fault is only possibly fatal until the host declines, so
                            // a report of one that surely is may replace this one.
                            EARLY.store(t.raw(), Ordering::Release);
                        }
                        let regs = Regs {
                            pc: ev.pc,
                            fp: ev.fp,
                        };
                        // SAFETY: `t` is a generation `begin` returned.
                        unsafe { complete_report(ev.tid as i32, regs, t.raw()) };
                    }
                }

                #[inline(never)]
                fn commit(&self, ev: &CrashEvent, t: Ticket) -> Outcome {
                    // A fault of the interrupted instruction that the host declined to
                    // fix is retried by the kernel and ends the process (unless the
                    // page is made good before the retry, by another thread, say: the
                    // time bound and the thread exemption of `dying_of_another` are
                    // for that). Anything else
                    // decided fatal (a sent signal, an abort, a breakpoint, a trapped
                    // call) may be survived: that one is no proof of dying.
                    if matches!(
                        ev.signo,
                        libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE
                    ) && ev.code > 0
                    {
                        DECIDED_BY.store(gettid(), Ordering::Release);
                    }
                    // Under a ticket the header is on disk and `unwind` completed it.
                    // With none, the whole report is written here.
                    if t.is_none() {
                        // SAFETY: `ev` is a fault's own event.
                        unsafe { report_unrecorded(ev) };
                    }
                    Outcome::Done
                }

                #[inline(never)]
                fn fatal_decided(&self, t: Ticket) {
                    if !t.is_none() {
                        // The process is dying of this very fault now: it is no longer
                        // "possibly recovered", so a later report may not replace it.
                        let generation = t.raw();
                        let _ = EARLY.compare_exchange(
                            generation,
                            0,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                }

                #[inline(never)]
                fn end(&self) {
                    // Only a flight whose own fault was decided fatal, on this thread,
                    // starts the dying window: the end of a recovered fault says
                    // nothing about the process.
                    let tid = gettid();
                    if DECIDED_BY
                        .compare_exchange(tid, 0, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                        && report_is_complete()
                    {
                        if let Some(now) = monotonic_ms() {
                            FATAL_ENDED
                                .store(((tid as u32 as u64) << 32) | now as u64, Ordering::Release);
                        }
                    }
                    // The fault is decided (recovered or about to be fatal): it is no
                    // longer in flight. Every fault `begin` counted is ended exactly
                    // once, with or without a ticket. (`fetch_update` is deprecated on
                    // newer toolchains and its replacement is newer than the MSRV, so
                    // the loop is spelled out.)
                    let mut n = IN_FLIGHT.load(Ordering::Acquire);
                    while n > 0 {
                        match IN_FLIGHT.compare_exchange_weak(
                            n,
                            n - 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => break,
                            Err(now) => n = now,
                        }
                    }
                }

                #[inline(never)]
                fn retract(&self, _tid: u32, t: Ticket) {
                    if !t.is_none() {
                        // The marker is one file, and the ticket's generation says
                        // whether it is still ours, so the faulting thread's id adds
                        // nothing here. The latch is taken under the id of the thread
                        // that runs this (it records who is writing, for
                        // `holds_latch`).
                        // SAFETY: `t` is a generation `begin` returned.
                        unsafe { drop_marker(gettid(), t.raw()) };
                    }
                }
            }

            /// The host recovered: drop the marker — if it is still the one we wrote.
            #[inline(never)]
            unsafe fn drop_marker(tid: i32, generation: u64) {
                lock_writing(tid);
                if OWNER.load(Ordering::Acquire) == generation {
                    // SAFETY: unlink of the leaked, NUL-terminated path the header
                    // went to (stored before `OWNER` took this generation).
                    unsafe {
                        let path = HEADER_PATH.load(Ordering::Acquire);
                        if !path.is_null() {
                            libc::unlink((*path).as_ptr() as *const libc::c_char);
                        }
                    }
                    OWNER.store(0, Ordering::Release);
                }
                WRITING.store(0, Ordering::Release);
            }
        }

        pub(crate) use self::writer::WRITER;

        /// The recorded event of a fault signal, built from what the handler has.
        /// A fixed-size value on the caller's frame; nothing here allocates.
        ///
        /// `time_ms` is 0 (the writer stamps the header itself, as it always did)
        /// and `fault_seq` is 0 (no sink needs a request identity yet).
        ///
        /// # Safety
        /// `info` is the kernel's siginfo for `sig`.
        #[inline(always)]
        unsafe fn fault_event(
            tid: i32,
            sig: libc::c_int,
            info: *const libc::siginfo_t,
            uc: *const libc::c_void,
            regs: Regs,
            frames: FrameDemand,
            may_recover: bool,
        ) -> CrashEvent {
            // SAFETY: per the contract.
            let (code, address) = unsafe { ((*info).si_code, fault_address(info, sig)) };
            CrashEvent {
                kind: EventKind::Signal,
                origin: if unsafe { is_sent(info, uc) } {
                    Origin::SentSignal
                } else {
                    Origin::Fault
                },
                may_recover,
                frames,
                signo: recorded_signal(sig),
                code,
                // The real signal where it is recorded as another one (Apple).
                native_code: native_signal_of(sig),
                address,
                pc: regs.pc,
                fp: regs.fp,
                // SAFETY: `uc` is the kernel's context for `sig`.
                sp: unsafe { context_sp(uc) },
                tid: tid as u32,
                fault_seq: 0,
                time_ms: 0,
                saved: core::ptr::null(),
                ctx: uc,
            }
        }

        /// `begin` on the sink set: the header, if this is the first fault in
        /// flight. The event is built here, not in `handler`, so its frame is gone
        /// before the host handler is called.
        #[inline(never)]
        unsafe fn begin_phase(
            sinks: &SinkSet,
            tid: i32,
            sig: libc::c_int,
            info: *const libc::siginfo_t,
            uc: *const libc::c_void,
            regs: Regs,
        ) -> SetTicket {
            // SAFETY: kernel-provided siginfo.
            let ev = unsafe { fault_event(tid, sig, info, uc, regs, FrameDemand::Full, true) };
            sinks.begin(&ev)
        }

        /// The primary's `unwind`, ahead of the host handler (small alternate
        /// stack).
        #[inline(never)]
        unsafe fn unwind_phase(
            sinks: &SinkSet,
            t: &SetTicket,
            tid: i32,
            sig: libc::c_int,
            info: *const libc::siginfo_t,
            uc: *const libc::c_void,
            regs: Regs,
        ) {
            // SAFETY: kernel-provided siginfo.
            let ev = unsafe { fault_event(tid, sig, info, uc, regs, FrameDemand::Full, true) };
            sinks.unwind(&ev, t);
        }

        /// The process is going to die of this fault: make sure `crash_info.bgsfile`
        /// has a complete report of it, then run the in-flight flush. Only called
        /// when there is a marker path or a header already written. `unwound` says
        /// the frames were already written ahead of the host handler.
        // One argument over clippy's limit: the fault's own identity (tid, signal,
        // siginfo, context, registers), the ticket and the early-unwind flag.
        #[allow(clippy::too_many_arguments)]
        #[inline(never)]
        unsafe fn finish_fatal(
            sinks: &SinkSet,
            tid: i32,
            sig: libc::c_int,
            info: *const libc::siginfo_t,
            uc: *const libc::c_void,
            regs: Regs,
            t: &SetTicket,
            unwound: bool,
        ) {
            // SAFETY: kernel-provided siginfo.
            let ev = unsafe { fault_event(tid, sig, info, uc, regs, FrameDemand::Full, false) };
            sinks.fatal(&ev, t, unwound, true);
        }

        /// The interrupted registers, to tell whether a host changed anything.
        #[derive(Clone, Copy)]
        struct Snapshot {
            words: [usize; 34],
            len: usize,
        }

        #[inline(never)]
        unsafe fn snapshot(uc: *const libc::c_void) -> Snapshot {
            let mut s = Snapshot {
                words: [0; 34],
                len: 0,
            };
            // SAFETY: `uc` is the kernel-provided context of the fault.
            unsafe {
                #[cfg(all(
                    any(target_os = "linux", target_os = "android"),
                    target_arch = "x86_64"
                ))]
                {
                    let mc = &(*(uc as *const libc::ucontext_t)).uc_mcontext;
                    for (i, g) in mc.gregs.iter().enumerate().take(34) {
                        s.words[i] = *g as usize;
                        s.len = i + 1;
                    }
                }
                #[cfg(all(
                    any(target_os = "linux", target_os = "android"),
                    target_arch = "aarch64"
                ))]
                {
                    let mc = &(*(uc as *const libc::ucontext_t)).uc_mcontext;
                    for (i, r) in mc.regs.iter().enumerate() {
                        s.words[i] = *r as usize;
                    }
                    s.words[31] = mc.sp as usize;
                    s.words[32] = mc.pc as usize;
                    s.len = 33;
                }
                #[cfg(target_vendor = "apple")]
                {
                    let ss = &(*(*(uc as *const DarwinUcontext)).uc_mcontext).ss;
                    let n = (core::mem::size_of_val(ss) / core::mem::size_of::<usize>()).min(34);
                    core::ptr::copy_nonoverlapping(
                        ss as *const _ as *const usize,
                        s.words.as_mut_ptr(),
                        n,
                    );
                    s.len = n;
                }
                #[cfg(not(any(
                    all(
                        any(target_os = "linux", target_os = "android"),
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ),
                    target_vendor = "apple"
                )))]
                let _ = uc;
            }
            s
        }

        /// Is `addr` unreadable right now? (A host that fixes a fault by mapping or
        /// unprotecting memory makes the retry succeed; one that did nothing leaves
        /// it unreadable.)
        #[inline(never)]
        unsafe fn unreadable(addr: usize) -> bool {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            // SAFETY: `access` only reads the "path" at `addr`; an unreadable
            // pointer is reported as `EFAULT` instead of faulting (and needs no
            // ptrace permission, unlike `process_vm_readv`).
            unsafe {
                libc::access(addr as *const libc::c_char, libc::F_OK) < 0
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::EFAULT)
            }
            #[cfg(target_vendor = "apple")]
            // SAFETY: fault-safe read through the kernel.
            unsafe {
                let mut byte = 0u8;
                let mut out = 0u64;
                mach2::vm::mach_vm_read_overwrite(
                    mach2::traps::mach_task_self(),
                    addr as u64,
                    1,
                    core::ptr::addr_of_mut!(byte) as u64,
                    &mut out,
                ) != mach2::kern_return::KERN_SUCCESS
            }
        }

        /// What the host did about a fault, judged from THIS call (never from the
        /// process-wide disposition, which another thread's host may have changed).
        #[derive(PartialEq, Eq, Clone, Copy)]
        enum HostOutcome {
            /// It demonstrably did nothing: the retry would fault identically.
            DidNothing,
            /// It changed the registers, or made an unreadable address readable.
            Changed,
            /// Registers unchanged and the address was readable before and still is
            /// (a permission fault on a mapped page): it may have fixed the
            /// permission, or done nothing. Only a long run of the very same fault
            /// tells.
            Retry,
            /// As `Retry`, but this call reset a one-shot (`SA_RESETHAND`) host, so
            /// the default being back says nothing about its intent: judged as
            /// `RetryGivenUp` when it is back, by the retry.
            RetryOneShot,
            /// As `Retry`, but the default action was found back right after the host
            /// returned (and our handler has gone over it): the host gave the fault up
            /// (Rust's own handler does, for a write to read-only memory), or it fixed
            /// the page and left the default, or another thread's host put the default
            /// back meanwhile. Nothing here tells which, but the retry does: it faults
            /// the very same way again when the page was not fixed. Judged by that
            /// (see `GivenUpSlot`), not at once.
            RetryGivenUp,
            /// Cannot tell (a sent signal, a breakpoint, an unsupported arch).
            Unknown,
        }

        /// Hand a signal this SDK no longer wants to the handler it replaced: the
        /// default action ends the process, an ignored signal is dropped.
        #[inline(never)]
        unsafe fn pass_through(
            idx: usize,
            sig: libc::c_int,
            info: *mut libc::siginfo_t,
            uc: *mut libc::c_void,
        ) {
            // SAFETY: `PREVIOUS[idx]` is initialised while the signal is armed; the
            // handler is of the recorded kind.
            unsafe {
                let prev = &*(*PREVIOUS.0.get())
                    .as_ptr()
                    .cast::<libc::sigaction>()
                    .add(idx);
                let h = prev.sa_sigaction;
                if h == libc::SIG_IGN && is_sent(info, uc) {
                    // An ignored signal that was only sent is dropped; a real fault
                    // cannot be ignored (the retry would fault forever).
                    return;
                }
                if h == libc::SIG_IGN || h == libc::SIG_DFL {
                    die_of(sig, info);
                    return;
                }
                // The handler's own mask is blocked while it runs, as the kernel
                // would have. Its `SA_RESETHAND` is deliberately not emulated: the
                // live disposition here is the host's (it sits on top of ours), and
                // resetting it would take the host's handler away.
                let mut saved: libc::sigset_t = core::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, &prev.sa_mask, &mut saved);
                if prev.sa_flags & libc::SA_SIGINFO != 0 {
                    let f: unsafe extern "C" fn(
                        libc::c_int,
                        *mut libc::siginfo_t,
                        *mut libc::c_void,
                    ) = core::mem::transmute(h);
                    f(sig, info, uc);
                } else {
                    let f: unsafe extern "C" fn(libc::c_int) = core::mem::transmute(h);
                    f(sig);
                }
                libc::pthread_sigmask(libc::SIG_SETMASK, &saved, core::ptr::null_mut());
            }
        }

        /// One entry per thread that is inside a host handler called for `SIGQUIT` or
        /// `SIGPIPE`: who, which signal, and where a token lives on that call's
        /// stack frame. The token is how a stale entry (a host that left its handler
        /// by `siglongjmp`, so the entry was never cleared) is told from a live one:
        /// the frame it names has been reused, so the token is gone.
        struct AsyncHostSlot {
            tid: AtomicI32,
            sig: AtomicI32,
            frame: AtomicUsize,
            token: AtomicU64,
        }
        const ASYNC_HOST_SLOTS: usize = 16;
        static ASYNC_HOST: [AsyncHostSlot; ASYNC_HOST_SLOTS] = [const {
            AsyncHostSlot {
                tid: AtomicI32::new(0),
                sig: AtomicI32::new(0),
                frame: AtomicUsize::new(0),
                token: AtomicU64::new(0),
            }
        }; ASYNC_HOST_SLOTS];
        static ASYNC_TOKENS: AtomicU64 = AtomicU64::new(1);

        /// Is this `SIGQUIT`/`SIGPIPE` delivered while this thread is inside the
        /// host handler that [`call_async_host`] is running for the same signal,
        /// above the current stack pointer, with its token intact? That happens when
        /// the host asked for `SA_NODEFER` (or unblocked it) and raised it again from
        /// its own handler: the nested entry belongs to the host.
        #[inline(never)]
        fn async_reentered(tid: i32, sig: libc::c_int, sp: usize) -> bool {
            ASYNC_HOST.iter().any(|slot| {
                if slot.tid.load(Ordering::Acquire) != tid
                    || slot.sig.load(Ordering::Acquire) != sig
                {
                    return false;
                }
                let frame = slot.frame.load(Ordering::Acquire);
                // SAFETY: the address is probed with the kernel before it is read
                // (a stale entry's stack may be gone: its thread exited), so the read
                // cannot fault. It is a best-effort test, not a proof: a stale entry (a host that left
                // by `siglongjmp`) is excluded by position when the next signal runs
                // at the same depth or shallower, and by its token when the stack
                // has been reused; one left untouched far above a much deeper later
                // signal can still read as live (a thread with no alternate stack).
                // That is the existing `siglongjmp` limit: such a signal goes to the
                // host without being recorded, as it already was.
                frame != 0
                    && sp < frame
                    && frame - sp < NESTED_WINDOW
                    && unsafe { !unreadable(frame) && !unreadable(frame + 7) }
                    && unsafe { core::ptr::read_volatile(frame as *const u64) }
                        == slot.token.load(Ordering::Acquire)
            })
        }

        /// Run a saved `SIGQUIT`/`SIGPIPE` handler as the kernel would have: its
        /// `sa_mask` blocked, the signal itself let through again when it asked for
        /// `SA_NODEFER`, and the mask put back afterwards. (The fault signals keep
        /// the plain `call_host` path.)
        #[inline(never)]
        unsafe fn run_async_host(
            prev: &libc::sigaction,
            sig: libc::c_int,
            info: *mut libc::siginfo_t,
            uc: *mut libc::c_void,
        ) {
            // SAFETY: `prev.sa_sigaction` was a valid handler of the recorded kind
            // when saved; the other calls are async-signal-safe.
            unsafe {
                let mut saved: libc::sigset_t = core::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, &prev.sa_mask, &mut saved);
                if prev.sa_flags & libc::SA_NODEFER != 0
                    && libc::sigismember(&prev.sa_mask, sig) != 1
                {
                    let mut unblock: libc::sigset_t = core::mem::zeroed();
                    libc::sigemptyset(&mut unblock);
                    libc::sigaddset(&mut unblock, sig);
                    libc::pthread_sigmask(libc::SIG_UNBLOCK, &unblock, core::ptr::null_mut());
                }
                if prev.sa_flags & libc::SA_SIGINFO != 0 {
                    let f: unsafe extern "C" fn(
                        libc::c_int,
                        *mut libc::siginfo_t,
                        *mut libc::c_void,
                    ) = core::mem::transmute(prev.sa_sigaction);
                    f(sig, info, uc);
                } else {
                    let f: unsafe extern "C" fn(libc::c_int) =
                        core::mem::transmute(prev.sa_sigaction);
                    f(sig);
                }
                libc::pthread_sigmask(libc::SIG_SETMASK, &saved, core::ptr::null_mut());
            }
        }

        /// The `SIGQUIT`/`SIGPIPE` counterpart of [`call_host`]: they are never a
        /// fault (the outcome is always `Unknown`), so there is nothing to record
        /// for a nested abort and no register state to compare; what it adds is the
        /// registration that lets [`async_reentered`] recognise a re-entry.
        #[inline(never)]
        unsafe fn call_async_host(
            prev: &libc::sigaction,
            tid: i32,
            sig: libc::c_int,
            info: *mut libc::siginfo_t,
            uc: *mut libc::c_void,
        ) -> HostOutcome {
            // The frame token this call's entry points at.
            let token = ASYNC_TOKENS.fetch_add(1, Ordering::Relaxed);
            let frame = token;
            let frame_addr = core::ptr::addr_of!(frame) as usize;
            // An entry of this thread for this signal is stale (a host that left by
            // `siglongjmp`; a live one never gets here, it is re-entered): reuse it.
            let slot = ASYNC_HOST
                .iter()
                .find(|s| {
                    s.tid.load(Ordering::Acquire) == tid && s.sig.load(Ordering::Acquire) == sig
                })
                .or_else(|| {
                    ASYNC_HOST.iter().find(|s| {
                        s.tid
                            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    })
                });
            if let Some(slot) = slot {
                slot.sig.store(sig, Ordering::Release);
                slot.token.store(token, Ordering::Release);
                slot.frame.store(frame_addr, Ordering::Release);
            }
            // SAFETY: see `run_async_host`.
            unsafe {
                if prev.sa_flags & libc::SA_RESETHAND != 0 {
                    let mut dfl: libc::sigaction = core::mem::zeroed();
                    dfl.sa_sigaction = libc::SIG_DFL;
                    libc::sigemptyset(&mut dfl.sa_mask);
                    libc::sigaction(sig, &dfl, core::ptr::null_mut());
                }
                run_async_host(prev, sig, info, uc);
            }
            // Keep `frame` alive to here.
            let _ = core::hint::black_box(&frame);
            if let Some(slot) = slot {
                slot.frame.store(0, Ordering::Release);
                slot.sig.store(0, Ordering::Release);
                slot.tid.store(0, Ordering::Release);
            }
            HostOutcome::Unknown
        }

        /// Call the previous handler the way the kernel would have. Reports whether
        /// it demonstrably did NOTHING about the fault — the saved registers
        /// are unchanged and the faulting address is still unreadable — so the
        /// retry would fault identically forever (a logging-only handler; macOS does
        /// not even report `SA_RESETHAND`, so a one-shot one cannot be recognised
        /// by its flags).
        // One argument over clippy's limit: the fault's own identity (tid, signal,
        // siginfo, context, registers) and the set and ticket the chain slot keeps.
        #[allow(clippy::too_many_arguments)]
        #[inline(never)]
        unsafe fn call_host(
            prev: &libc::sigaction,
            tid: i32,
            sig: libc::c_int,
            info: *mut libc::siginfo_t,
            uc: *mut libc::c_void,
            regs: Regs,
            sinks: &'static SinkSet,
            t: &SetTicket,
            back: &mut bool,
        ) -> HostOutcome {
            let here = 0u8;
            let slot = claim_chain(tid);
            if let Some(slot) = slot {
                // SAFETY: kernel-provided siginfo.
                unsafe {
                    slot.record(
                        sig,
                        info,
                        uc,
                        regs,
                        sinks,
                        t,
                        host_stack_ref(core::ptr::addr_of!(here) as usize),
                    )
                };
            }
            // SAFETY: `prev.sa_sigaction` was a valid handler of the recorded kind
            // when saved; the other calls are async-signal-safe.
            unsafe {
                let before = snapshot(uc);
                let was_unreadable = matches!(sig, libc::SIGSEGV | libc::SIGBUS)
                    && unreadable(fault_address(info, sig));
                if prev.sa_flags & libc::SA_RESETHAND != 0 {
                    let mut dfl: libc::sigaction = core::mem::zeroed();
                    dfl.sa_sigaction = libc::SIG_DFL;
                    libc::sigemptyset(&mut dfl.sa_mask);
                    libc::sigaction(sig, &dfl, core::ptr::null_mut());
                }
                // Only the call itself runs on the host's own stack (the rest of this
                // function is the SDK's, and the frame it takes is not the host's to
                // spare on a small alternate stack).
                on_host_stack(|| {
                    let mut saved: libc::sigset_t = core::mem::zeroed();
                    libc::pthread_sigmask(libc::SIG_BLOCK, &prev.sa_mask, &mut saved);
                    if prev.sa_flags & libc::SA_SIGINFO != 0 {
                        let f: unsafe extern "C" fn(
                            libc::c_int,
                            *mut libc::siginfo_t,
                            *mut libc::c_void,
                        ) = core::mem::transmute(prev.sa_sigaction);
                        f(sig, info, uc);
                    } else {
                        let f: unsafe extern "C" fn(libc::c_int) =
                            core::mem::transmute(prev.sa_sigaction);
                        f(sig);
                    }
                    libc::pthread_sigmask(libc::SIG_SETMASK, &saved, core::ptr::null_mut());
                });
                // As soon as the host is back, and before anything else is judged: a
                // host that left the default action in place with the registers as
                // they were has given the fault up, and our handler goes back at
                // once, so that the window in which a fault on another thread finds
                // the default action is as short as it can be. (Undone by the caller
                // when the fault turns out not to be one the process dies of, except a
                // fault the host gave up but may have fixed, `RetryGivenUp`: its retry
                // must find our handler there.)
                let after = snapshot(uc);
                let sent = is_sent(info, uc);
                let unchanged =
                    before.len != 0 && before.words[..before.len] == after.words[..after.len];
                if unchanged
                    && !sent
                    && matches!(
                        sig,
                        libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE
                    )
                {
                    *back = reinstall_over_default(sig);
                }
                if let Some(slot) = slot {
                    // Cleared before the slot is given up: a stale set pointer must
                    // never be read by a later nested abort on this thread.
                    slot.sp.store(0, Ordering::Release);
                    slot.set.store(core::ptr::null_mut(), Ordering::Release);
                    slot.tid.store(0, Ordering::Release);
                }
                // A signal that was only sent is swallowed by doing nothing, and a
                // breakpoint resumes after itself: neither refaults.
                // A trapped system call is not retried either: the call just returns.
                if sent || matches!(sig, libc::SIGTRAP | libc::SIGSYS) || before.len == 0 {
                    return HostOutcome::Unknown;
                }
                if !unchanged {
                    return HostOutcome::Changed;
                }
                match sig {
                    libc::SIGSEGV | libc::SIGBUS => {
                        if unreadable(fault_address(info, sig)) {
                            HostOutcome::DidNothing
                        } else if was_unreadable {
                            // Made readable by the host: that is a fix.
                            HostOutcome::Changed
                        } else {
                            if prev.sa_flags & libc::SA_RESETHAND != 0 {
                                HostOutcome::RetryOneShot
                            } else {
                                HostOutcome::Retry
                            }
                        }
                    }
                    _ => HostOutcome::DidNothing,
                }
            }
        }

        /// Is `sig` pending for this thread (blocked while its handler runs)?
        #[inline(never)]
        unsafe fn signal_pending(sig: libc::c_int) -> bool {
            // SAFETY: async-signal-safe.
            unsafe {
                let mut pending: libc::sigset_t = core::mem::zeroed();
                libc::sigpending(&mut pending) == 0 && libc::sigismember(&pending, sig) == 1
            }
        }

        /// Did the host decline? A returned handler that put the default back is
        /// declining (the fault retriggers and kills the process); anything else —
        /// or a signal that was only sent, unless the host put the default back and
        /// sent it again — means the process lives.
        #[inline(never)]
        unsafe fn host_declined(
            sig: libc::c_int,
            info: *const libc::siginfo_t,
            uc: *const libc::c_void,
        ) -> bool {
            if sig == libc::SIGABRT {
                return true;
            }
            // SAFETY: reads the current disposition and the kernel's siginfo.
            unsafe {
                let mut cur: libc::sigaction = core::mem::zeroed();
                let ok = libc::sigaction(sig, core::ptr::null(), &mut cur) == 0;
                if !ok || cur.sa_sigaction != libc::SIG_DFL {
                    return false;
                }
                // A sent signal the host merely swallowed is over. One it put the
                // default back for and sent again to this thread (`raise`,
                // `pthread_kill`) is pending (blocked while this handler runs) and
                // ends the process as soon as the handler returns.
                if !is_sent(info, uc) {
                    return true;
                }
                let mut pending: libc::sigset_t = core::mem::zeroed();
                libc::sigpending(&mut pending) == 0 && libc::sigismember(&pending, sig) == 1
            }
        }

        /// The `abort()` that ends Rust's own stack-overflow handler (or any host
        /// handler that aborts): the process is dying of the ORIGINAL fault, whose
        /// report is still missing its frames. `set` is the sink set that fault
        /// began with (still in flight, because its handler is inside the host).
        #[inline(never)]
        unsafe fn finish_original_report(
            set: &SinkSet,
            slot: &ChainSlot,
            tid: i32,
            path: *mut Vec<PathChar>,
        ) {
            let t = slot.ticket();
            // The primary's ticket is the generation of the header the original
            // fault wrote, 0 when it was not first in flight, in which case the
            // report is written whole under `NONE`.
            if path.is_null() && t.get(0).is_none() {
                return;
            }
            // Built from what the chain slot keeps: no saved registers.
            let ev = CrashEvent {
                kind: EventKind::Signal,
                origin: Origin::NestedAbort,
                may_recover: false,
                frames: FrameDemand::Full,
                signo: slot.sig.load(Ordering::Acquire),
                code: slot.code.load(Ordering::Acquire),
                native_code: slot.native.load(Ordering::Acquire),
                address: slot.addr.load(Ordering::Acquire),
                pc: slot.pc.load(Ordering::Acquire),
                fp: slot.fp.load(Ordering::Acquire),
                sp: slot.fault_sp.load(Ordering::Acquire),
                tid: tid as u32,
                fault_seq: 0,
                time_ms: 0,
                saved: core::ptr::null(),
                ctx: core::ptr::null(),
            };
            set.fatal(&ev, &t, false, true);
        }

        /// Was this signal sent with `kill` (`SI_USER`)? Only Linux says so reliably:
        /// `abort()` and `pthread_kill` raise at their own thread (`SI_TKILL`).
        #[inline(never)]
        unsafe fn sent_by_kill(info: *const libc::siginfo_t) -> bool {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                // SAFETY: kernel-provided siginfo of the signal being handled.
                unsafe { (*info).si_code == libc::SI_USER }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let _ = info;
                false
            }
        }

        /// A SIGABRT that was sent (not the host's `abort()`) is ending the process:
        /// report it as itself. Header only (see `commit` under `NONE`). No `begin`
        /// ran for it, so it is committed under `NONE`.
        #[inline(never)]
        unsafe fn report_sent_abort(
            sinks: &SinkSet,
            tid: i32,
            path: *mut Vec<PathChar>,
            sig: libc::c_int,
            info: *const libc::siginfo_t,
            uc: *const libc::c_void,
            regs: Regs,
        ) {
            if path.is_null() {
                return;
            }
            // SAFETY: kernel-provided siginfo.
            let ev =
                unsafe { fault_event(tid, sig, info, uc, regs, FrameDemand::HeaderOnly, false) };
            sinks.fatal(&ev, &SetTicket::NONE, false, true);
        }

        /// Is this `SIGABRT` raised from inside the host handler we called? Returns
        /// the chain slot of the fault that called it.
        #[inline(never)]
        fn aborting_inside_host(
            tid: i32,
            sig: libc::c_int,
            sp: usize,
        ) -> Option<&'static ChainSlot> {
            if sig != libc::SIGABRT {
                return None;
            }
            let slot = find_chain(tid)?;
            let chain_sp = slot.sp.load(Ordering::Acquire);
            (chain_sp != 0 && sp < chain_sp && chain_sp - sp < NESTED_WINDOW).then_some(slot)
        }

        /// Report a `SIGABRT` inside the host handler we called (see the call in
        /// `handler`), through the set that fault began with (not the newest one,
        /// which a relaunch inside the host handler may have published).
        ///
        /// It can also be a SIGABRT merely SENT to this thread while it is in the
        /// host (`kill` by a supervisor or another thread, which only happens to
        /// land here; `pthread_kill`, which looks exactly like `abort()`'s own
        /// raise). Linux says when it was `kill`: that is a crash of its own, and the
        /// recovering fault's report must not stand in for it. Either way the process
        /// ends of SIGABRT right here, as `abort()` would a moment later, so nothing
        /// is swallowed.
        #[inline(never)]
        unsafe fn report_nested(
            slot: &ChainSlot,
            tid: i32,
            sig: libc::c_int,
            info: *const libc::siginfo_t,
            uc: *const libc::c_void,
        ) {
            // Stored before `sp`, which `aborting_inside_host` has just seen set.
            // SAFETY: a published set is leaked and never freed, and this one is
            // counted in flight by the handler that is inside the host.
            let Some(set) = (unsafe { slot.set.load(Ordering::Acquire).as_ref() }) else {
                return;
            };
            let path = MARKER_PATH.load(Ordering::Acquire);
            // SAFETY (the calls below): kernel-provided `info`/`uc`.
            if unsafe { sent_by_kill(info) } {
                // A crash of its own, not the recovering fault's: it goes through
                // the set installed now, like the marker path it is written to (the
                // process ends right after, so the count taken is never given back).
                let current = crate::sinks::enter_or(&NO_SINKS);
                let regs = unsafe { regs_of(uc) };
                unsafe { report_sent_abort(current, tid, path, sig, info, uc, regs) };
            } else {
                unsafe { finish_original_report(set, slot, tid, path) };
            }
        }

        /// Is this handler running on an alternate stack with under 32 KiB left?
        #[inline(never)]
        fn on_small_alt_stack() -> bool {
            let here = 0u8;
            let sp = core::ptr::addr_of!(here) as usize;
            // SAFETY: sigaltstack query into a zeroed struct.
            unsafe {
                let mut cur: libc::stack_t = core::mem::zeroed();
                if libc::sigaltstack(core::ptr::null(), &mut cur) != 0 {
                    return false;
                }
                let base = cur.ss_sp as usize;
                if sp < base || sp >= base + cur.ss_size {
                    // Not on the alternate stack: the thread's own stack has room.
                    return false;
                }
                sp - base < 32 * 1024
            }
        }

        /// Must the report be completed BEFORE the host handler runs?
        ///
        /// A host that ends the process with `abort()` from inside its handler (Rust's
        /// own stack-overflow handler, or any host that aborts on a fault it does not
        /// recover) raises a second signal on the alternate stack the handler is
        /// already running on. On a SMALL alternate stack (the one Rust gives a
        /// spawned thread; the SDK only replaces the installing thread's) the unwind
        /// that the nested handler would then run for the report does not fit, and the
        /// process dies of `SIGSEGV` with the report missing its frames. So there the
        /// report is completed first, for a real fault (not a signal merely sent, and
        /// not a breakpoint, which a host resumes from).
        ///
        /// The cost: a fault the host would have recovered also pays an unwind and a
        /// marker append on such a thread (it is deleted again afterwards). On a big
        /// alternate stack, or the thread's own stack, it pays nothing extra.
        ///
        /// Known limits: when too little of the alternate stack is left to unwind
        /// (see `MIN_UNWIND_HEADROOM`) nothing is completed early, and a host that
        /// then aborts yields a report with the interrupted PC but no frames (the
        /// process still dies of the right signal). And only the first fault in flight is
        /// completed early; a nested abort of a later one still unwinds inside the
        /// nested handler.
        #[inline(never)]
        fn must_complete_before_host(
            sig: libc::c_int,
            info: *const libc::siginfo_t,
            uc: *const libc::c_void,
        ) -> bool {
            // SAFETY: kernel-provided siginfo and context.
            if sig == libc::SIGTRAP || unsafe { is_sent(info, uc) } {
                return false;
            }
            // On a pivot the entry stack was too small for the phases, and the
            // pivot has all the room the unwind needs: the host that then aborts
            // from its handler, or a second thread whose fault ends the process
            // first, finds the report complete. The price is that a fault the host
            // recovers on such a thread also pays an unwind and a marker append
            // (deleted again afterwards), as it already did on a larger alternate
            // stack; a thread whose stack was too small even for that used to skip
            // it, and with it the report.
            if on_pivot() {
                return true;
            }
            // Only when the unwind will fit: with less left it would overflow
            // here, ahead of the host, and turn a fault the host recovers into a
            // crash. Those faults keep the old behaviour (the report is completed
            // afterwards, or header-only if even that does not fit).
            on_small_alt_stack()
                && alt_stack_headroom().is_some_and(|left| left >= MIN_UNWIND_HEADROOM)
        }

        /// The signal handler. It does one thing before anything else: when the
        /// stack it was entered on is too small to run the SDK's phases (a spawned
        /// thread's 8 KiB alternate stack), it moves the whole body onto a stack of
        /// the SDK's (see `pivot`). Its own frame is a few words and it stays that
        /// way: nothing is inlined into it, so no large frame comes before the
        /// check, in a debug build either.
        #[inline(never)]
        unsafe extern "C" fn handler(
            sig: libc::c_int,
            info: *mut libc::siginfo_t,
            uc: *mut libc::c_void,
        ) {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let slot = super::pivot::enter();
                if slot != super::pivot::NONE {
                    // SAFETY: `slot` was just claimed for this thread; the arguments
                    // are the kernel's.
                    unsafe { super::pivot::run_on_slot(slot, handler_body, sig, info, uc) };
                    return;
                }
            }
            // SAFETY: the kernel's arguments, run where the handler was entered.
            unsafe { handler_body(sig, info, uc, 0) };
        }

        /// What runs on a host's handler's stack: `f` where the handler was entered
        /// (a no-op unless the body was moved to a pivot).
        #[inline(always)]
        fn on_host_stack<R>(f: impl FnOnce() -> R) -> R {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                super::pivot::on_host_stack(f)
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                f()
            }
        }

        /// Is the body running on a pivot stack?
        #[inline(always)]
        fn on_pivot() -> bool {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                super::pivot::on_pivot()
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                false
            }
        }

        /// Where the host's frames of this fault will be, as a stack address: `here`
        /// itself, or the original stack's position when the body runs on a pivot
        /// (nested signals of the host land below it).
        #[inline(always)]
        fn host_stack_ref(here: usize) -> usize {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                super::pivot::host_stack_ref(here)
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                here
            }
        }

        /// The handler proper. `entry_sp` is where the handler was entered when it
        /// runs on a pivot (an address on the original stack, which is where nested
        /// signals of a host handler land), else 0 and the body's own frame stands in.
        #[inline(never)]
        unsafe extern "C" fn handler_body(
            sig: libc::c_int,
            info: *mut libc::siginfo_t,
            uc: *mut libc::c_void,
            entry_sp: usize,
        ) {
            let tid = gettid();
            // The installation this handler was entered under (read before anything
            // else is asked of the state): what it records, reads and marks is only of
            // that one.
            let epoch = INSTALL_GEN.load(Ordering::Acquire);
            // The reference point for telling a nested signal from a fresh one.
            let ref_sp = if entry_sp != 0 {
                entry_sp
            } else {
                core::ptr::addr_of!(tid) as usize
            };
            let Some(idx) = SIGNALS.iter().position(|&s| s == sig) else {
                return;
            };
            // SAFETY (the calls below): async-signal-safe, on kernel-provided
            // `info`/`uc` and leaked, process-lifetime statics.
            // `SIGQUIT` and `SIGPIPE` are not faults of this thread: a host may
            // handle them, so wherever we cannot record one they are passed on to
            // whoever owned them, which ends the process only if that was the
            // default action.
            let async_sig = matches!(sig, libc::SIGQUIT | libc::SIGPIPE);
            if ARMED.load(Ordering::Acquire) == 0 {
                // Uninstalled while a signal was in flight.
                if async_sig {
                    on_host_stack(|| unsafe { pass_through(idx, sig, info, uc) });
                } else {
                    unsafe { die_of(sig, info) };
                }
                return;
            }
            if SELECTED_MASK.load(Ordering::Acquire) & SIGNAL_BITS[idx] == 0 {
                // Reached through a host's handler after a relaunch deselected it
                // (we could not hand it back from under that host): not ours to
                // record, so give it to whoever owned it before us.
                on_host_stack(|| unsafe { pass_through(idx, sig, info, uc) });
                return;
            }
            // The host's handler (called with the signal let through again when it
            // asked for `SA_NODEFER`) raised the same signal again from inside: that
            // is the host's own business, so it goes straight back to it.
            // The handler's own frame is the reference point: a live entry's frame is
            // always above it, while one left at the same depth by a host that left
            // by `siglongjmp` is below it, and so excluded by position alone.
            if async_sig && async_reentered(tid, sig, ref_sp) {
                let prev = unsafe {
                    &*(*PREVIOUS.0.get())
                        .as_ptr()
                        .cast::<libc::sigaction>()
                        .add(idx)
                };
                if prev.sa_sigaction != libc::SIG_DFL && prev.sa_sigaction != libc::SIG_IGN {
                    on_host_stack(|| unsafe { run_async_host(prev, sig, info, uc) });
                } else {
                    on_host_stack(|| unsafe { pass_through(idx, sig, info, uc) });
                }
                return;
            }
            // A fault while WE are writing the marker: nothing more can be done.
            if WRITER.holds_latch(tid) {
                if async_sig {
                    on_host_stack(|| unsafe { pass_through(idx, sig, info, uc) });
                } else {
                    unsafe { die_of(sig, info) };
                }
                return;
            }
            // When this fault arrived, before anything that can take time (see
            // `REPEAT_GAP_MS`).
            let entered = writer::monotonic_ms();
            // The retry of a fault whose host gave it up a moment ago: the host has
            // said no to this one and is not asked again (see `RetryGivenUp`). Asked
            // before anything can take time (the gate below may hold this thread for
            // seconds), so that the time it measures is the retry's alone.
            let regs = unsafe { regs_of(uc) };
            let repeat = !async_sig
                && matches!(sig, libc::SIGSEGV | libc::SIGBUS)
                && !unsafe { is_sent(info, uc) }
                && given_up_take(epoch, tid, regs.pc, unsafe { fault_address(info, sig) });
            // Another thread has decided that the process dies of its fault and is
            // writing the report of it: this fault waits for that (bounded), instead
            // of ending the process by its own default action under it.
            if !async_sig && gate_wait(tid) && ARMED.load(Ordering::Acquire) == 0 {
                // Stopped while this thread waited.
                unsafe { die_of(sig, info) };
                return;
            }
            // A SIGABRT inside the host handler we called is, nearly always, that
            // host's own `abort()`: the process is dying of the fault it was
            // recovering, whose report is still missing its frames. It ends of
            // SIGABRT right here, as `abort()` would a moment later, so nothing is
            // swallowed.
            if let Some(slot) = aborting_inside_host(tid, sig, ref_sp) {
                gate_close(tid);
                unsafe { report_nested(slot, tid, sig, info, uc) };
                unsafe { die_of(sig, info) };
                return;
            }
            // The installed set, counted in flight until this handler is done with
            // it so that a relaunch cannot close its sinks underneath it. No set
            // (a fork child, until it installs its own): the writer alone.
            let sinks = crate::sinks::enter_or(&NO_SINKS);
            // Whether a marker path was published when the fault arrived. The
            // sinks read the path themselves (the same box unless a relaunch or a
            // fork child's install swaps it mid-fault, in which case a report is
            // written to the file its own header went to, or to the newest one
            // when it has none).
            let path = MARKER_PATH.load(Ordering::Acquire);

            let t = unsafe { begin_phase(sinks, tid, sig, info, uc, regs) };
            let generation = t.get(0).raw();
            let early = generation != 0 && must_complete_before_host(sig, info, uc);
            if early {
                unsafe { unwind_phase(sinks, &t, tid, sig, info, uc, regs) };
            }

            // `PREVIOUS[idx]` is initialised before its handler can run.
            let prev = unsafe {
                &*(*PREVIOUS.0.get())
                    .as_ptr()
                    .cast::<libc::sigaction>()
                    .add(idx)
            };
            let h = prev.sa_sigaction;
            // A one-shot host that has run is gone, as it is for the process: what is
            // left is the default action.
            let spent = !async_sig && spent_is(epoch, SIGNAL_BITS[idx]);
            if h == libc::SIG_DFL || spent || (h == libc::SIG_IGN && !unsafe { is_sent(info, uc) })
            {
                // Nobody else handles it: the process dies of this fault.
                gate_close(tid);
                if !path.is_null() || generation != 0 {
                    unsafe { finish_fatal(sinks, tid, sig, info, uc, regs, &t, early) };
                }
                sinks.end();
                unsafe { die_of(sig, info) };
                return;
            }
            // Our handler is back already: the host gave the fault up (see `call_host`).
            let mut back_early = false;
            // Whether the host about to be called is a one-shot one (asked now: the
            // slot may be rewritten by a stop and a start while it runs).
            let one_shot = prev.sa_flags & libc::SA_RESETHAND != 0;
            // It is spent from the moment it is called (the default action is in place
            // for it, as the kernel would leave it): a fault of this signal that reaches
            // us meanwhile, or after, is not given to it again. Only of the installation
            // that called it: a stop and a start while it ran gave the signal to
            // whatever was there meanwhile.
            if one_shot && !repeat && !async_sig && h != libc::SIG_IGN {
                spent_set(epoch, SIGNAL_BITS[idx]);
            }
            let outcome = if repeat && h != libc::SIG_IGN {
                HostOutcome::RetryGivenUp
            } else if h != libc::SIG_IGN && async_sig {
                on_host_stack(|| unsafe { call_async_host(prev, tid, sig, info, uc) })
            } else if h != libc::SIG_IGN {
                unsafe { call_host(prev, tid, sig, info, uc, regs, sinks, &t, &mut back_early) }
            } else {
                HostOutcome::Unknown
            };
            // A readable page, the registers as they were, and the default action
            // found back at once (our handler is over it again): see `RetryGivenUp`.
            // (`back_early` says as much only for a fault the registers of which are
            // unchanged and which was not sent: what `Retry` is.)
            // (A one-shot host reset the default itself for the call, so for it the
            // default being back says nothing about its intent either.)
            let outcome = if matches!(outcome, HostOutcome::Retry | HostOutcome::RetryOneShot)
                && back_early
            {
                // A host that put the default back and raised the signal again (the
                // raise is pending while this handler runs) has given the fault up
                // for certain: the pending signal ends the process when we return,
                // so it is not waited for.
                if unsafe { signal_pending(sig) } {
                    HostOutcome::DidNothing
                } else {
                    HostOutcome::RetryGivenUp
                }
            } else {
                outcome
            };
            let did_nothing = repeat
                || is_noop_loop(
                    tid,
                    regs.pc,
                    unsafe { fault_address(info, sig) },
                    outcome,
                    entered,
                );
            // Judge THIS fault by what its own host did. The disposition is shared
            // by every thread: another thread's host (or `die_of`) may have put the
            // default back while this one's host was fixing its page.
            //
            //
            // `Retry` (a mapped page the host may have just made writable, a write
            // barrier) says nothing by itself: the shared default may have been put
            // back by another thread's host. It is fatal only once the same fault
            // has repeated (`did_nothing`). A one-shot host (`RetryOneShot`) with the
            // default back is that same `Retry` (it was reset for the call), and the
            // retry decides.
            let fatal = did_nothing
                || match outcome {
                    // (`RetryGivenUp` is fatal only as a repeat: the first time the page
                    // may have been fixed, and our handler stays over the default
                    // action for the retry to find if it was not.)
                    HostOutcome::Changed | HostOutcome::Retry | HostOutcome::RetryGivenUp => false,
                    // (The default action put back, with our handler already over it
                    // again: nothing to ask.)
                    HostOutcome::DidNothing | HostOutcome::Unknown => {
                        back_early || unsafe { host_declined(sig, info, uc) }
                    }
                    // (A one-shot host with the default back is `RetryGivenUp` above;
                    // one whose default is not back was replaced by another handler.)
                    HostOutcome::RetryOneShot => unsafe { host_declined(sig, info, uc) },
                };
            if fatal {
                // The process is about to die of this fault: finish the report.
                //
                // A host that returned with the default action back, having done
                // nothing about a fault of this thread (the registers are as they
                // were), has given it up: it dies of it when this handler returns,
                // and until then our handler must be in place again, or a fault on
                // another thread would end the process under the report (Rust's own
                // handler does exactly this). The gate holds that thread.
                // A sent signal and `SIGABRT` (which `abort()` ends itself) are left as
                // they were.
                // A repeated fault the host gave up (`RetryGivenUp`) is the one that
                // does die of it: the retry meets the default action.
                let eligible = sig != libc::SIGABRT
                    && ((!did_nothing && outcome == HostOutcome::DidNothing)
                        || outcome == HostOutcome::RetryGivenUp);
                let gated = eligible && gate_close(tid);
                let back = gated && unsafe { ensure_ours(sig) };
                if back_early && !back && !gate_held_by_other(tid) {
                    // Judged fatal after all, but not by what the host did: the
                    // host's state is put back as it was. (While another thread holds
                    // the gate, ours stays: that thread takes it off.)
                    unsafe { undo_reinstall(sig) };
                }
                if back {
                    test_seams::reinstalled();
                }
                if !path.is_null() || generation != 0 {
                    unsafe { finish_fatal(sinks, tid, sig, info, uc, regs, &t, early) };
                }
                sinks.end();
                if back {
                    // Reported: the retry meets the default action, as the host left it
                    // (this signal alone: the process lives if the page was fixed), or
                    // a handler another component put there meanwhile.
                    unsafe { undo_reinstall(sig) };
                }
                if gated {
                    gate_release(tid);
                }
                if did_nothing {
                    // The retry would fault the same way forever: let it die.
                    unsafe { die_of(sig, info) };
                }
            } else {
                // (Not for a fault the host gave up but may have fixed: the retry is
                // what tells, and it must find our handler there.)
                if back_early && outcome != HostOutcome::RetryGivenUp && !gate_held_by_other(tid) {
                    // Not under the retry of another thread's given-up fault, which
                    // must find our handler: skipped while one waits, and asked again
                    // after, since that thread may have recorded it meanwhile.
                    if !given_up_live_other(epoch, tid) {
                        test_seams::before_undo();
                        unsafe { undo_reinstall(sig) };
                        core::sync::atomic::fence(Ordering::SeqCst);
                        // (Not while another thread is dying of its fault: the default
                        // action it put back is for its own retry.)
                        if given_up_live_other(epoch, tid) && !gate_held_by_other(tid) {
                            unsafe { ensure_ours(sig) };
                        }
                    }
                }
                // Every sink that has a ticket of its own gets its `retract`; the
                // primary's is `NONE` for a fault that was not first in flight,
                // which its `retract` ignores.
                sinks.retract(tid as u32, &t);
                sinks.end();
                if outcome == HostOutcome::RetryGivenUp {
                    // Dated last, so that the window measures the retry alone.
                    given_up_note(epoch, tid, regs.pc, unsafe { fault_address(info, sig) });
                    core::sync::atomic::fence(Ordering::SeqCst);
                    test_seams::given_up_noted();
                    // Another thread's undo may have put the default back since this
                    // host returned; asked after the record is there, which is what
                    // keeps that thread from doing it from now on. (Not while another
                    // thread holds the gate: it is dying of its fault and the default
                    // action it put back is for its own retry; this one's costs a
                    // report that thread's whole one stands for.)
                    if !gate_held_by_other(tid) {
                        unsafe { ensure_ours(sig) };
                    }
                }
            }
            // Returning means the process lives, or dies of the retried fault (or of
            // `die_of`, whose signal is delivered when this handler returns): the
            // set is no longer in use. The exits that call `die_of` and return
            // early do not leave it: the process is ending.
            // A host that leaves its handler by `siglongjmp` never gets here: it
            // pins the one set this fault entered (a bounded, documented limit; the
            // design note allows at most one retained endpoint per such fault).
            sinks.leave();
            // Dated last: the time this handler took is not part of the pause.
            noop_left(tid, sig);
        }

        #[cfg(test)]
        mod run_tests {
            use super::*;

            #[test]
            fn what_breaks_a_run_of_identical_faults() {
                let left = LEFT | 5000;
                assert!(!run_is_broken(left, Some(5000), 1000));
                assert!(!run_is_broken(left, Some(6000), 1000), "at the edge");
                assert!(run_is_broken(left, Some(6001), 1000));
                // Across the wrap of the millisecond clock.
                let left = LEFT | u64::from(u32::MAX - 100);
                assert!(!run_is_broken(left, Some(100), 1000));
                assert!(run_is_broken(left, Some(2000), 1000));
                // A time of zero is a time.
                assert!(run_is_broken(LEFT, Some(1001), 1000));
                // Not known: the run goes on, and a loop is still ended.
                assert!(!run_is_broken(0, Some(u32::MAX), 1000), "no record");
                assert!(!run_is_broken(LEFT | 5000, None, 1000), "no clock");
            }
        }

        #[cfg(test)]
        mod given_up_tests {
            use super::*;

            const W: u32 = GIVEN_UP_WINDOW_MS;
            const E: u32 = 7;

            /// One test, because the table is process-wide and the clocks given here
            /// are made up: two tests at once would take each other's slots over.
            #[test]
            fn the_records_of_given_up_faults() {
                // A record is the retry of the fault it was made for, once: not of
                // another instruction or address, not of another thread, not twice.
                let tid = 900_001;
                assert!(
                    !given_up_take_at(10, E, tid, 0x10, 0x20),
                    "nothing recorded"
                );
                assert!(given_up_note_at(10, E, tid, 0x10, 0x20));
                assert!(
                    !given_up_take_at(11, E, tid + 1, 0x10, 0x20),
                    "another thread"
                );
                assert!(
                    !given_up_take_at(11, E, tid, 0x11, 0x20),
                    "another instruction"
                );
                // (A miss takes the record too: the fault it was for did not come back.)
                assert!(
                    !given_up_take_at(11, E, tid, 0x10, 0x20),
                    "taken by the miss"
                );
                assert!(given_up_note_at(10, E, tid, 0x10, 0x20));
                assert!(!given_up_take_at(11, E, tid, 0x10, 0x21), "another address");
                assert!(given_up_note_at(10, E, tid, 0x10, 0x20));
                assert!(given_up_take_at(11, E, tid, 0x10, 0x20), "the retry");
                assert!(!given_up_take_at(11, E, tid, 0x10, 0x20), "counted once");

                // The window: a record older than it is no repeat, also when the
                // 32-bit clock has gone round between the two.
                assert!(given_up_note_at(1000, E, tid, 1, 2));
                assert!(!given_up_take_at(1000 + W, E, tid, 1, 2), "at the edge");
                assert!(given_up_note_at(1000, E, tid, 1, 2));
                assert!(given_up_take_at(1000 + W - 1, E, tid, 1, 2), "just inside");
                assert!(given_up_note_at(u32::MAX - 5, E, tid, 1, 2));
                assert!(
                    given_up_take_at(10, E, tid, 1, 2),
                    "across the wrap, inside"
                );
                assert!(given_up_note_at(u32::MAX - 5, E, tid, 1, 2));
                assert!(
                    !given_up_take_at(W + 20, E, tid, 1, 2),
                    "across the wrap, old"
                );

                // A new record of a thread replaces its old one.
                assert!(given_up_note_at(50, E, tid, 1, 2));
                assert!(given_up_note_at(51, E, tid, 3, 4));
                assert!(given_up_take_at(52, E, tid, 3, 4), "the new record");
                assert!(!given_up_take_at(52, E, tid, 1, 2), "the old one is gone");

                // With every slot young there is no room; an old slot is taken over.
                let base = 900_100;
                let now = 5_000;
                for i in 0..GIVEN_UP_SLOTS as i32 {
                    assert!(given_up_note_at(now, E, base + i, 1, 2), "slot {i}");
                }
                let extra = base + GIVEN_UP_SLOTS as i32;
                assert!(!given_up_note_at(now + 1, E, extra, 1, 2), "no room");
                assert!(
                    !given_up_note_at(now - 1, E, extra, 1, 2),
                    "a newer record is not old"
                );
                assert!(
                    given_up_note_at(now + W, E, extra, 1, 2),
                    "an old slot is taken over"
                );
                assert!(
                    given_up_take_at(now + W + 1, E, extra, 1, 2),
                    "the new record"
                );

                // A slot claimed by a thread that is slow to write it is not an old
                // record: another thread, finding the table full, takes none over,
                // and the claimed one is a whole record once written.
                clear();
                let t0 = 30_000;
                let slow = given_up_claim_at(t0, 900_200).expect("a free slot");
                for i in 0..GIVEN_UP_SLOTS as i32 - 1 {
                    assert!(
                        given_up_note_at(t0 + W + 1, E, 900_300 + i, 3, 4),
                        "slot {i}"
                    );
                }
                assert!(
                    !given_up_note_at(t0 + W + 1, E, 900_400, 5, 6),
                    "a claimed slot is not taken over"
                );
                given_up_publish(slow, t0 + W + 1, E, 900_200, 1, 2);
                assert!(
                    given_up_take_at(t0 + W + 2, E, 900_200, 1, 2),
                    "the slow one"
                );
                assert!(
                    given_up_take_at(t0 + W + 2, E, 900_300, 3, 4),
                    "a neighbour"
                );

                // A record is of the installation that made it.
                clear();
                assert!(given_up_note_at(60_000, E, tid, 1, 2));
                assert!(
                    !given_up_take_at(60_001, E + 1, tid, 1, 2),
                    "a later installation"
                );
                assert!(given_up_note_at(60_000, E, tid, 1, 2));
                assert!(given_up_take_at(60_001, E, tid, 1, 2), "the same one");

                // Another thread's record that waits for its retry is known, its own
                // and an old one are not.
                clear();
                given_up_note(E, tid, 1, 2);
                assert!(given_up_live_other(E, tid + 1), "waiting for its retry");
                assert!(!given_up_live_other(E, tid), "its own");
                assert!(!given_up_live_other(E + 1, tid + 1), "another installation");
                assert!(given_up_take(E, tid, 1, 2));
                assert!(!given_up_live_other(E, tid + 1), "taken");
            }

            fn clear() {
                for s in GIVEN_UP.iter() {
                    s.owner.store(0, Ordering::SeqCst);
                }
            }
        }

        #[cfg(test)]
        mod async_host_tests {
            use super::*;

            /// A live entry (its frame still holds the token) is a re-entry; one the
            /// stack has since reused (a host that left by `siglongjmp`) is not, so
            /// a later real signal on the thread is recorded as usual.
            #[test]
            fn a_stale_entry_is_not_a_reentry() {
                let tid = gettid();
                let slot = &ASYNC_HOST[ASYNC_HOST_SLOTS - 1];
                let mut frame = 0xABCD_u64;
                let addr = core::ptr::addr_of_mut!(frame) as usize;
                let here = 0u8;
                // The checker's own frame is below this one, as in the handler.
                let sp = (core::ptr::addr_of!(here) as usize).min(addr) - 64;
                // The entry must sit above the checker's stack pointer: the test's
                // own frame is, being further up the stack.
                slot.sig.store(libc::SIGQUIT, Ordering::Release);
                slot.token.store(0xABCD, Ordering::Release);
                slot.frame.store(addr, Ordering::Release);
                slot.tid.store(tid, Ordering::Release);
                assert!(async_reentered(tid, libc::SIGQUIT, sp), "live entry");
                assert!(!async_reentered(tid, libc::SIGPIPE, sp), "another signal");
                assert!(
                    !async_reentered(tid + 1, libc::SIGQUIT, sp),
                    "another thread"
                );
                // The frame is reused: the token is gone.
                // SAFETY: `frame` is a live local.
                unsafe { core::ptr::write_volatile(&mut frame, 0x1234) };
                assert!(!async_reentered(tid, libc::SIGQUIT, sp), "stale entry");
                slot.tid.store(0, Ordering::Release);
                slot.frame.store(0, Ordering::Release);
            }
        }
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    mod snapshot_walk_tests {
        use super::*;

        /// A walk that finds more modules than were reserved for is repeated with
        /// room for them, and reports the same list as one that had enough.
        #[test]
        fn a_short_reserve_is_retried_and_reports_the_same_modules() {
            let full = snapshot_modules();
            assert!(!full.is_empty());
            // A zero reserve overflows whatever the process holds (a static
            // executable lists only itself).
            for reserve in [0, full.len() / 2] {
                let (got, complete) = snapshot_modules_reserving(reserve);
                assert!(complete, "reserve {reserve}");
                assert_eq!(got.len(), full.len(), "reserve {reserve}");
                assert_eq!(got, full, "reserve {reserve}");
            }
        }

        /// The callback never grows the storage it was given: a module past it is
        /// counted, which is what the retry reads.
        #[test]
        fn the_callback_never_grows_its_storage() {
            let mut walk = Walk {
                out: Vec::new(),
                seen: 0,
            };
            walk_modules(&mut walk);
            assert_eq!(walk.out.len(), 0);
            assert_eq!(walk.out.capacity(), 0);
            assert!(walk.seen > 0);
        }

        #[test]
        fn names_are_file_names_cut_like_the_table() {
            for (_, _, id, name) in snapshot_modules() {
                assert!(!name.contains('/'));
                assert!(name.len() <= crate::modules::NAME_MAX);
                assert!(id.len() <= crate::modules::ID_MAX);
            }
        }
    }

    #[cfg(test)]
    mod pe_tests {
        use super::*;

        /// Build a minimal mapped PE32+ image carrying one CodeView record.
        ///
        /// Synthetic on purpose: the real check is the byte-order transform, and a
        /// hand-built image lets it be asserted on every host rather than only on a
        /// Windows runner — where a wrong id would still *look* like a plausible id.
        fn image_with_codeview(guid: &[u8; 16], age: u32, minor: u16) -> Vec<u8> {
            let mut img = vec![0u8; 0x800];
            img[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes()); // "MZ"
            let pe = 0x100usize;
            img[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
            img[pe..pe + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes()); // "PE\0\0"

            let opt = pe + 24;
            img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
            let dir = opt + 112; // data directory for PE32+

            // DataDirectory[6] = DEBUG -> one 28-byte entry at RVA 0x400.
            let dbg_rva = 0x400usize;
            img[dir + 6 * 8..dir + 6 * 8 + 4].copy_from_slice(&(dbg_rva as u32).to_le_bytes());
            img[dir + 6 * 8 + 4..dir + 6 * 8 + 8].copy_from_slice(&28u32.to_le_bytes());

            let cv_rva = 0x500usize;
            img[dbg_rva + 4..dbg_rva + 8].copy_from_slice(&age.to_le_bytes()); // TimeDateStamp
            img[dbg_rva + 10..dbg_rva + 12].copy_from_slice(&minor.to_le_bytes());
            img[dbg_rva + 12..dbg_rva + 16].copy_from_slice(&2u32.to_le_bytes()); // CODEVIEW
            img[dbg_rva + 20..dbg_rva + 24].copy_from_slice(&(cv_rva as u32).to_le_bytes());

            img[cv_rva..cv_rva + 4].copy_from_slice(&0x5344_5352u32.to_le_bytes()); // "RSDS"
            img[cv_rva + 4..cv_rva + 20].copy_from_slice(guid);
            img[cv_rva + 20..cv_rva + 24].copy_from_slice(&age.to_le_bytes()); // Age
            img
        }

        /// The GUID bytes as a CodeView record stores them, and the id the symbol
        /// store holds for them. Mixed-endian: first three fields byte-swapped,
        /// last eight verbatim.
        const GUID: [u8; 16] = [
            0x3A, 0xE4, 0xB8, 0xDF, // Data1 LE -> dfb8e43a
            0x42, 0xF2, // Data2 LE -> f242
            0x73, 0x3D, // Data3 LE -> 3d73
            0xA4, 0x53, 0xAE, 0xB6, 0xA7, 0x77, 0xEF, 0x75, // Data4 verbatim
        ];
        const UUID_HEX: &str = "dfb8e43af2423d73a453aeb6a777ef75";

        #[test]
        fn guid_is_byte_swapped_not_copied_in_order() {
            // The regression that matters: a straight hex dump of the raw bytes
            // yields `3ae4b8df...`, which matches no symbol file ever uploaded.
            let id = format_pe_debug_id(&GUID, 1);
            assert_eq!(id, format!("{UUID_HEX}1"));
            assert!(!id.starts_with("3ae4b8df"), "raw byte order leaked: {id}");
        }

        #[test]
        fn a_zero_age_is_omitted_entirely() {
            // `debugid` renders the age only when non-zero. Appending a literal
            // "0" would mismatch every module built with age 0.
            assert_eq!(format_pe_debug_id(&GUID, 0), UUID_HEX);
        }

        #[test]
        fn a_multi_digit_age_is_lowercase_hex_not_decimal() {
            assert_eq!(format_pe_debug_id(&GUID, 26), format!("{UUID_HEX}1a"));
        }

        #[test]
        fn parses_a_mapped_image_end_to_end() {
            let img = image_with_codeview(&GUID, 1, 0);
            assert_eq!(pe_debug_id(&img).as_deref(), Some(&*format!("{UUID_HEX}1")));
        }

        #[test]
        fn a_deterministic_entry_takes_its_age_from_the_timestamp() {
            // Portable-PDB / deterministic builds (MinorVersion 0x504d) carry the
            // second half of the id in TimeDateStamp instead of Age.
            let img = image_with_codeview(&GUID, 0x2A, 0x504D);
            assert_eq!(
                pe_debug_id(&img).as_deref(),
                Some(&*format!("{UUID_HEX}2a"))
            );
        }

        #[test]
        fn malformed_or_debugless_images_yield_none_rather_than_reading_wild() {
            // This walks the headers of arbitrary third-party DLLs, so anything
            // unexpected must return None, never index out of bounds.
            assert_eq!(pe_debug_id(&[]), None);
            assert_eq!(pe_debug_id(&[0u8; 64]), None, "no MZ");

            let mut no_debug = image_with_codeview(&GUID, 1, 0);
            let pe = 0x100usize;
            let dir = pe + 24 + 112;
            no_debug[dir + 48..dir + 56].fill(0); // clear the DEBUG directory
            assert_eq!(pe_debug_id(&no_debug), None);

            let truncated = &image_with_codeview(&GUID, 1, 0)[..0x420];
            assert_eq!(pe_debug_id(truncated), None, "CodeView record off the end");

            let mut bad_pe = image_with_codeview(&GUID, 1, 0);
            bad_pe[0x3C..0x40].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            assert_eq!(pe_debug_id(&bad_pe), None, "e_lfanew past the image");
        }
    }

    #[cfg(test)]
    mod frame_selection_tests {
        use super::*;

        #[test]
        fn drops_handler_frames_above_the_interrupted_pc() {
            let raw = [0x10, 0x11, 0x12, 0xAAA, 0xBBB, 0xCCC];
            let mut out = [0usize; 8];
            let n = select_crash_frames(&raw, Some(0xAAA), &mut out).unwrap();
            assert_eq!(&out[..n], &[0xAAA, 0xBBB, 0xCCC]);
        }

        #[test]
        fn output_is_capped_to_the_destination() {
            let raw = [1, 2, 3, 4, 5];
            let mut out = [0usize; 2];
            let n = select_crash_frames(&raw, Some(2), &mut out).unwrap();
            assert_eq!(&out[..n], &[2, 3]);
        }

        #[test]
        fn unknown_or_unreached_pc_selects_nothing() {
            let mut out = [0usize; 4];
            assert!(select_crash_frames(&[1, 2, 3], None, &mut out).is_none());
            assert!(select_crash_frames(&[1, 2, 3], Some(0), &mut out).is_none());
            assert!(select_crash_frames(&[1, 2, 3], Some(9), &mut out).is_none());
            assert!(select_crash_frames(&[], Some(9), &mut out).is_none());
        }

        #[test]
        fn off_by_one_pc_still_selects() {
            let raw = [0x10, 0x11, 0xAAB, 0xBBB];
            let mut out = [0usize; 8];
            let n = select_crash_frames(&raw, Some(0xAAA), &mut out).unwrap();
            assert_eq!(&out[..n], &[0xAAB, 0xBBB]);
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
pub use imp::*;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
mod unsupported {
    use bugsee_native_api::{BackendConfig, BackendGuard, CrashBackend};

    /// The backend for a target that has none: installing always fails with
    /// `Unsupported`, which the facade treats as "no native capture".
    pub struct InProcessBackend;

    impl CrashBackend for InProcessBackend {
        fn name(&self) -> &'static str {
            "unsupported"
        }

        fn install(&self, _config: &BackendConfig) -> std::io::Result<Box<dyn BackendGuard>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "native crash capture is not implemented for this target",
            ))
        }
    }

    /// Whether [`prepare_current_thread`] does anything: never on this target.
    pub const THREAD_PREPARE_SUPPORTED: bool = false;

    /// No native capture on this target: nothing to prepare.
    pub fn prepare_current_thread() -> bool {
        false
    }

    /// Nothing to register on an unsupported target.
    pub fn prepare_fork_hook() {}

    /// No native capture on this target: no module list to refresh.
    pub fn refresh_modules() {}

    /// No modules are tracked on an unsupported target.
    #[doc(hidden)]
    pub fn tracked_modules_for_test() -> Vec<(usize, usize, String, String)> {
        Vec::new()
    }

    /// No modules are enumerated on an unsupported target.
    #[doc(hidden)]
    pub fn snapshot_modules_for_test() -> Vec<(usize, usize, String, String)> {
        Vec::new()
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
pub use unsupported::*;

pub use bugsee_native_api::{
    BackendConfig, BackendGuard, CrashBackend, CrashSignals, HANDLER_BUDGET_SECS,
};

use std::path::PathBuf;

/// The part of a resolved selection that means something on this target.
///
/// `SYS`, `QUIT` and `PIPE` are POSIX signals: on Windows they are dropped (the
/// six fault kinds keep their meaning). `QUIT` is dropped on Android too, where
/// the runtime (ART) owns `SIGQUIT` for thread dumps and a handler of ours would
/// compete with it. A selection that is left with nothing installs nothing, as
/// `NONE` does; it is not widened to every kind the way a value with no
/// supported bit is. The facade uses this to warn about such a selection.
pub fn effective_signals(resolved: CrashSignals) -> CrashSignals {
    #[cfg(windows)]
    let bits = resolved.bits() & 0x3F;
    #[cfg(target_os = "android")]
    let bits = resolved.bits() & !CrashSignals::QUIT.bits();
    #[cfg(not(any(windows, target_os = "android")))]
    let bits = resolved.bits();
    CrashSignals::from_bits(bits)
}

/// Keeps the native crash handler installed for its lifetime.
pub struct NativeHandler {
    _guard: Box<dyn BackendGuard>,
}

/// The backend used when none is chosen explicitly.
///
/// Today that is the in-process Rust handler everywhere it exists (and a stub
/// that reports `Unsupported` elsewhere). This is the one place a platform's
/// default changes when it gains a better engine — PLCrashReporter on Apple
/// mobile, Crashpad on Android.
pub fn default_backend() -> Box<dyn CrashBackend> {
    Box::new(InProcessBackend)
}

/// Install the default backend, writing the marker to `crash_info_path` on a
/// fatal crash. Keep the returned guard alive for the handler to stay active.
pub fn install(crash_info_path: PathBuf) -> std::io::Result<NativeHandler> {
    install_with(&*default_backend(), BackendConfig::new(crash_info_path))
}

/// Install a specific backend. This is what lets a host (or a test) pick an
/// engine other than the platform default.
pub fn install_with(
    backend: &dyn CrashBackend,
    config: BackendConfig,
) -> std::io::Result<NativeHandler> {
    Ok(NativeHandler {
        _guard: backend.install(&config)?,
    })
}

#[cfg(test)]
mod backend_plumbing_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// What a resolved selection means on this target: the POSIX-only kinds vanish
    /// on Windows (a selection of only those is empty, like `NONE`), `QUIT` on
    /// Android, and nothing is dropped elsewhere.
    #[test]
    fn effective_signals_follow_the_target() {
        let default = CrashSignals::DEFAULT.resolve();
        let all_kinds = CrashSignals::from_bits(0xFFFF).resolve();
        for only in [CrashSignals::SYS, CrashSignals::QUIT, CrashSignals::PIPE] {
            let e = effective_signals(only.resolve());
            if cfg!(windows) || (cfg!(target_os = "android") && only == CrashSignals::QUIT) {
                assert_eq!(e, CrashSignals::NONE, "{only:?}");
            } else {
                assert_eq!(e, only, "{only:?}");
            }
        }
        if cfg!(windows) {
            assert_eq!(effective_signals(default).bits(), 0x3F);
            assert_eq!(effective_signals(all_kinds).bits(), 0x3F);
        } else {
            assert_eq!(effective_signals(default), default);
        }
        assert_eq!(
            effective_signals(all_kinds).contains(CrashSignals::QUIT),
            !cfg!(any(windows, target_os = "android"))
        );
        assert_eq!(effective_signals(CrashSignals::NONE), CrashSignals::NONE);
    }

    struct Recorded(Arc<AtomicBool>);
    impl BackendGuard for Recorded {}
    impl Drop for Recorded {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct Fake {
        dropped: Arc<AtomicBool>,
        seen: std::sync::Mutex<Option<PathBuf>>,
    }
    impl CrashBackend for Fake {
        fn name(&self) -> &'static str {
            "fake"
        }
        fn install(&self, config: &BackendConfig) -> std::io::Result<Box<dyn BackendGuard>> {
            *self.seen.lock().unwrap() = Some(config.crash_info_path.clone());
            Ok(Box::new(Recorded(self.dropped.clone())))
        }
    }

    struct Refusing;
    impl CrashBackend for Refusing {
        fn name(&self) -> &'static str {
            "refusing"
        }
        fn install(&self, _: &BackendConfig) -> std::io::Result<Box<dyn BackendGuard>> {
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }

    #[test]
    fn a_chosen_backend_gets_the_session_config_and_is_uninstalled_on_drop() {
        let dropped = Arc::new(AtomicBool::new(false));
        let fake = Fake {
            dropped: dropped.clone(),
            seen: Default::default(),
        };
        let handler =
            install_with(&fake, BackendConfig::new("/tmp/sess/crash_info.bgsfile")).unwrap();
        assert_eq!(
            fake.seen.lock().unwrap().as_deref(),
            Some(std::path::Path::new("/tmp/sess/crash_info.bgsfile"))
        );
        assert!(!dropped.load(Ordering::SeqCst), "installed while held");
        drop(handler);
        assert!(dropped.load(Ordering::SeqCst), "dropping uninstalls");
    }

    #[test]
    fn a_backend_that_refuses_surfaces_its_error_rather_than_a_handler() {
        let err = install_with(&Refusing, BackendConfig::new("/tmp/x"))
            .err()
            .unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn the_crash_dir_is_the_markers_parent() {
        let c = BackendConfig::new("/data/gen-3/crash/crash_info.bgsfile");
        assert_eq!(
            c.crash_dir(),
            Some(std::path::Path::new("/data/gen-3/crash"))
        );
    }

    #[test]
    fn the_default_backend_is_named() {
        assert!(!default_backend().name().is_empty());
    }
}
