//! The crash handler's time budget: the per-platform `Watchdog` that ends the
//! process when the handler overruns [`HANDLER_BUDGET_SECS`].

#[cfg(windows)]
use crate::imp::win32;
use bugsee_native_api::HANDLER_BUDGET_SECS;

/// `ITIMER_REAL` is 0 on every unix we target (the `libc` crate does not export
/// it for Android).
#[cfg(unix)]
const ITIMER_REAL: libc::c_int = 0;

/// A `SIGALRM`-based deadline for the crash handler. Only async-signal-safe
/// calls (`sigaction`, `pthread_sigmask`, `sigpending`, `sigwait`, `setitimer`) are
/// used.
///
/// The host's own `SIGALRM` disposition, whether `SIGALRM` was blocked on the thread
/// and the remaining `ITIMER_REAL` time are saved and restored by
/// [`Watchdog::disarm`] (the rest of the mask is left as it is then), because the
/// handler can return and the process can go on living (a signal that was
/// *sent* rather than faulted, swallowed by a previous handler) — the host's
/// timers must survive that.
#[cfg(unix)]
pub(crate) struct Watchdog {
    previous: libc::sigaction,
    old_mask: libc::sigset_t,
    /// The host's `ITIMER_REAL` (remaining time AND interval) as it was.
    timer: libc::itimerval,
    /// A host `SIGALRM` that was already pending and had to be consumed.
    consumed: bool,
}

#[cfg(unix)]
impl Watchdog {
    pub(crate) fn arm() -> Self {
        // SAFETY: plain async-signal-safe libc calls on stack data.
        unsafe {
            let mut previous: libc::sigaction = core::mem::zeroed();
            let mut dfl: libc::sigaction = core::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut dfl.sa_mask);
            let mut set: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGALRM);
            let mut old_mask: libc::sigset_t = core::mem::zeroed();
            // Block SIGALRM first so nothing can be delivered while the
            // disposition is switched to the default (terminate) action.
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old_mask);
            libc::sigaction(libc::SIGALRM, &dfl, &mut previous);
            // A host SIGALRM that already expired is pending: consume it, or
            // unblocking below would kill the process before the marker is
            // written.
            let mut consumed = false;
            loop {
                let mut pending: libc::sigset_t = core::mem::zeroed();
                libc::sigemptyset(&mut pending);
                if libc::sigpending(&mut pending) != 0
                    || libc::sigismember(&pending, libc::SIGALRM) != 1
                {
                    break;
                }
                let mut sig: libc::c_int = 0;
                if libc::sigwait(&set, &mut sig) != 0 {
                    break;
                }
                consumed = true;
            }
            // Start the deadline, then let it be delivered (the default
            // action only fires if some thread can take it).
            // `setitimer` hands back the host's previous timer whole (remaining
            // time to the microsecond, and its repeat interval), which `alarm`
            // cannot.
            let budget = libc::itimerval {
                it_interval: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                it_value: libc::timeval {
                    tv_sec: HANDLER_BUDGET_SECS as _,
                    tv_usec: 0,
                },
            };
            let mut timer: libc::itimerval = core::mem::zeroed();
            libc::setitimer(ITIMER_REAL as _, &budget, &mut timer);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, core::ptr::null_mut());
            Watchdog {
                previous,
                old_mask,
                timer,
                consumed,
            }
        }
    }

    pub(crate) fn disarm(self) {
        // SAFETY: as in `arm`.
        unsafe {
            // `arm` left SIGALRM unblocked (so the deadline can fire): block it again
            // before the host's disposition comes back, so that a host tick that
            // expires in these few calls waits for the mask restored below rather
            // than running the host's handler right here.
            let mut alarm: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&mut alarm);
            libc::sigaddset(&mut alarm, libc::SIGALRM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &alarm, core::ptr::null_mut());
            // Our deadline is cancelled first. It may have expired already, and then
            // it is pending (blocked now): it is OURS, the host's timer having been
            // replaced by it while we were armed, and the handler overran its budget.
            // So it ends the process now, as it would have a moment earlier, instead
            // of being handed to the host's handler below. (A `SIGALRM`
            // pending here is taken for ours: one raised from outside while we were
            // armed would have ended the process as well, unless every thread had it
            // blocked, and then the few calls before this are all that is left of
            // that chance.)
            let off: libc::itimerval = core::mem::zeroed();
            libc::setitimer(ITIMER_REAL as _, &off, core::ptr::null_mut());
            let mut pending: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&mut pending);
            if libc::sigpending(&mut pending) == 0
                && libc::sigismember(&pending, libc::SIGALRM) == 1
            {
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &alarm, core::ptr::null_mut());
            }
            // The host's disposition first, then its timer back exactly: a timer
            // with little time left must not fire while the default is in place.
            libc::sigaction(libc::SIGALRM, &self.previous, core::ptr::null_mut());
            libc::setitimer(ITIMER_REAL as _, &self.timer, core::ptr::null_mut());
            if self.consumed {
                // SIGALRM is still blocked here, so this stays pending and is
                // delivered to the host's handler once the mask is restored:
                // the tick we swallowed is not lost.
                libc::raise(libc::SIGALRM);
            }
            // Only SIGALRM's own state goes back: the mask as a whole may be someone
            // else's to keep (on a pivot, everything is blocked, and a signal chain
            // such as Android's would drop the claimed signals from a whole-mask
            // request).
            if libc::sigismember(&self.old_mask, libc::SIGALRM) != 1 {
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &alarm, core::ptr::null_mut());
            }
        }
    }
}

/// Windows counterpart of the unix `SIGALRM` watchdog. There is no async-signal
/// equivalent of `alarm`, so a dedicated thread is created at install time and
/// parked on an event; the handler signals it on entry and again on exit. If the
/// exit signal does not arrive within the budget the thread ends the process
/// with `TerminateProcess` — which, unlike anything the wedged thread could do,
/// does not depend on the state the handler is stuck in.
#[cfg(windows)]
pub(crate) struct Watchdog(u32);

#[cfg(windows)]
static WD_ARM: core::sync::atomic::AtomicPtr<core::ffi::c_void> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
#[cfg(windows)]
static WD_DONE: core::sync::atomic::AtomicPtr<core::ffi::c_void> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
/// Generation of the latest arm, and of the latest finished event. The events
/// only WAKE the watchdog thread; these say which handler run a wake-up is
/// about, so a signal left over from an earlier run (events coalesce, and a
/// host that recovers many of them makes many runs) is never paired with a
/// later one and cannot end a healthy process.
#[cfg(windows)]
static WD_ARMED_GEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(windows)]
static WD_DONE_GEN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Exit status the watchdog ends a wedged process with ("BUGS").
#[cfg(windows)]
#[doc(hidden)]
pub const WATCHDOG_EXIT_CODE: u32 = 0x4255_4753;

/// Test hook: when set, the handler wedges itself, standing in for a blocked
/// filesystem or a deadlock so the watchdog can be exercised on Windows (which
/// has no FIFO to block an `open` on).
#[cfg(windows)]
pub(crate) static TEST_WEDGE_HANDLER: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Make the next crash handler wedge itself. Tests only.
#[cfg(windows)]
#[doc(hidden)]
pub fn wedge_handler_for_test() {
    TEST_WEDGE_HANDLER.store(true, core::sync::atomic::Ordering::SeqCst);
}

#[cfg(windows)]
unsafe extern "system" fn watchdog_thread(_: *mut core::ffi::c_void) -> u32 {
    use core::sync::atomic::Ordering::SeqCst;
    const WAIT_TIMEOUT: u32 = 0x102;
    let finished = |gen: u32| WD_DONE_GEN.load(SeqCst).wrapping_sub(gen) as i32 >= 0;
    loop {
        let arm = WD_ARM.load(SeqCst);
        let done = WD_DONE.load(SeqCst);
        unsafe { win32::WaitForSingleObject(arm, u32::MAX) };
        // The run this wake-up is for: the latest one (an older one whose
        // signal was coalesced is already finished).
        let gen = WD_ARMED_GEN.load(SeqCst);
        let started = std::time::Instant::now();
        let budget = std::time::Duration::from_secs(HANDLER_BUDGET_SECS as u64);
        while !finished(gen) {
            let left = budget.saturating_sub(started.elapsed());
            // A wake-up by a stale "done" just re-checks the generation.
            let timed_out = left.is_zero()
                || unsafe { win32::WaitForSingleObject(done, left.as_millis() as u32) }
                    == WAIT_TIMEOUT;
            if timed_out && !finished(gen) {
                unsafe { win32::TerminateProcess(win32::GetCurrentProcess(), WATCHDOG_EXIT_CODE) };
                break;
            }
        }
    }
}

#[cfg(windows)]
impl Watchdog {
    /// Create the events and the parked thread. Idempotent; on any failure the
    /// watchdog is simply absent (the handler still works, just unbounded).
    pub(crate) fn start() {
        use core::sync::atomic::Ordering::SeqCst;
        if !WD_ARM.load(SeqCst).is_null() {
            return;
        }
        unsafe {
            let null = core::ptr::null_mut();
            let arm = win32::CreateEventW(null, 0, 0, core::ptr::null());
            let done = win32::CreateEventW(null, 0, 0, core::ptr::null());
            if arm.is_null() || done.is_null() {
                return;
            }
            WD_DONE.store(done, SeqCst);
            WD_ARM.store(arm, SeqCst);
            let th = win32::CreateThread(null, 0, Some(watchdog_thread), null, 0, null.cast());
            if th.is_null() {
                WD_ARM.store(core::ptr::null_mut(), SeqCst);
                return;
            }
            win32::CloseHandle(th);
        }
    }

    pub(crate) fn arm() -> Self {
        use core::sync::atomic::Ordering::SeqCst;
        let gen = WD_ARMED_GEN.fetch_add(1, SeqCst).wrapping_add(1);
        let arm = WD_ARM.load(SeqCst);
        if !arm.is_null() {
            unsafe { win32::SetEvent(arm) };
        }
        Watchdog(gen)
    }

    pub(crate) fn disarm(self) {
        use core::sync::atomic::Ordering::SeqCst;
        WD_DONE_GEN.store(self.0, SeqCst);
        let done = WD_DONE.load(SeqCst);
        if !done.is_null() {
            unsafe { win32::SetEvent(done) };
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::*;

    /// `disarm` gives back SIGALRM's own state and leaves the rest of the mask as
    /// the code between `arm` and `disarm` made it (on a pivot, everything blocked):
    /// putting the whole mask back would reopen what that code closed.
    #[cfg(unix)]
    #[test]
    fn disarm_restores_sigalrm_alone() {
        std::thread::spawn(|| {
            // SAFETY: signal-mask calls on this thread, which is not handling any.
            unsafe {
                let mask = |sig| {
                    let mut set: libc::sigset_t = core::mem::zeroed();
                    libc::sigemptyset(&mut set);
                    libc::sigaddset(&mut set, sig);
                    set
                };
                let blocked = |sig| {
                    let mut now: libc::sigset_t = core::mem::zeroed();
                    libc::pthread_sigmask(libc::SIG_BLOCK, core::ptr::null(), &mut now);
                    libc::sigismember(&now, sig) == 1
                };
                libc::pthread_sigmask(libc::SIG_BLOCK, &mask(libc::SIGUSR2), core::ptr::null_mut());
                libc::pthread_sigmask(
                    libc::SIG_UNBLOCK,
                    &mask(libc::SIGALRM),
                    core::ptr::null_mut(),
                );
                let wd = Watchdog::arm();
                assert!(!blocked(libc::SIGALRM), "armed: the deadline can fire");
                // What the code in between did to the mask.
                libc::pthread_sigmask(libc::SIG_BLOCK, &mask(libc::SIGUSR1), core::ptr::null_mut());
                wd.disarm();
                assert!(blocked(libc::SIGUSR1), "not reopened by the disarm");
                assert!(blocked(libc::SIGUSR2));
                assert!(!blocked(libc::SIGALRM), "back as it was");
            }
        })
        .join()
        .unwrap();
    }
}
