//
//  lifecycle.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The lifecycle state of the facade: one word that says where the SDK is, and
//! the rules for moving it.
//!
//! The slots that hold the resources (the recorder, the early session, the native
//! handler) stay where they are, in `api.rs`; this module decides who may change
//! them and when. Every transition is claimed here first, under one small lock
//! that is never held while another lock is taken or while any work is done, and
//! the thread that claimed it does the work and then publishes the end state:
//!
//! ```text
//!   STOPPED --start_early--> LAUNCHING --> EARLY --launch--> LAUNCHING --> LAUNCHED
//!   STOPPED ------------launch-----------^                       ENDED --launch--^
//!   LAUNCHED, EARLY --shutdown--> STOPPING --> ENDED      (handlers stay installed)
//!   LAUNCHED, EARLY, ENDED --stop--> STOPPING --> STOPPED (the call that disarms)
//! ```
//!
//! A launch or an early start that overlaps another is told so: it waits for the one
//! in progress (bounded), then goes by what that one left. A stop that arrives while
//! a launch is in progress is noted and acted on by the launch itself, at its
//! `LAUNCHING` to `LAUNCHED` transition.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bugsee_core::fork::ForkMutex;

/// Where the SDK is, as [`Bugsee::state`](crate::Bugsee::state) reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LifecycleState {
    /// Nothing is armed or running.
    Stopped,
    /// A launch or an early start is in progress on some thread.
    Launching,
    /// The SDK is running.
    Launched,
    /// A stop or a shutdown is in progress on some thread.
    Stopping,
    /// [`Bugsee::start_early`](crate::Bugsee::start_early) armed crash capture and no
    /// launch has followed.
    Early,
    /// [`Bugsee::shutdown`](crate::Bugsee::shutdown) (or one of the SDK's own exit
    /// hooks) ended the session cleanly. Nothing runs, but the crash handlers stay
    /// installed until the process is gone or [`Bugsee::stop`](crate::Bugsee::stop)
    /// takes them out.
    Ended,
}

/// Why a launch or an early start was refused. Carried inside the [`io::Error`]
/// those calls return: see [`LifecycleError::of`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LifecycleError {
    /// The SDK is launched already. Nothing was changed and the options of this
    /// call were not applied: whoever launched it owns its end.
    AlreadyLaunched,
    /// The call cannot be honoured in the state the SDK is in or went through
    /// meanwhile: a stop is in progress, a launch it waited for failed or was
    /// stopped, or the wait for it ran out. Nothing else was changed (a stop that a
    /// launch had noted was acted on); the caller may try again.
    InvalidState,
}

impl LifecycleError {
    /// The refusal an error from [`Bugsee::launch_with`](crate::Bugsee::launch_with)
    /// or [`Bugsee::start_early`](crate::Bugsee::start_early) carries, if it is one.
    pub fn of(error: &io::Error) -> Option<LifecycleError> {
        error.get_ref()?.downcast_ref::<LifecycleError>().copied()
    }

    pub(crate) fn into_io(self) -> io::Error {
        let kind = match self {
            LifecycleError::AlreadyLaunched => io::ErrorKind::AlreadyExists,
            LifecycleError::InvalidState => io::ErrorKind::Other,
        };
        io::Error::new(kind, self)
    }
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LifecycleError::AlreadyLaunched => {
                "the SDK is already launched; the options of this call were not applied"
            }
            LifecycleError::InvalidState => {
                "the SDK is changing state (a stop is in progress, or the launch waited for did not complete), or a stop took this call down"
            }
        })
    }
}

impl std::error::Error for LifecycleError {}

/// How a launch or an early start ended, for the others waiting behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// It reached `LAUNCHED`.
    Launched,
    /// It reached `EARLY`.
    Early,
    /// It failed (the state was put back as it was).
    Failed,
    /// An early start failed.
    EarlyFailed,
    /// A stop was noted and acted on: the SDK is `STOPPED`.
    Stopped,
}

/// How long a call waits for a launch or an early start on another thread, or for
/// a stop in progress, before it gives up: the SDK's own time on a stalled disk.
const LAUNCH_WAIT: Duration = Duration::from_secs(10);
const STOP_WAIT: Duration = Duration::from_secs(30);
/// Replaces both bounds when nonzero (milliseconds), for tests.
static WAIT_OVERRIDE_MS: AtomicU64 = AtomicU64::new(0);

fn bound(default: Duration) -> Duration {
    match WAIT_OVERRIDE_MS.load(Ordering::Relaxed) {
        0 => default,
        ms => Duration::from_millis(ms),
    }
}

/// How many finished launches are remembered for those waiting on one.
const OUTCOMES_KEPT: usize = 64;

struct Life {
    state: LifecycleState,
    /// The number of the latest launch or early start begun.
    seq: u64,
    /// The number of the launch (or early start) whose session is current.
    session: u64,
    /// A stop arrived while the launch in progress was `LAUNCHING`.
    stop_noted: bool,
    /// The guard of the current session was dropped while a launch was in progress:
    /// the stop is owed only if that launch fails and leaves the session current
    /// (only a launch from `Ended` does; one that succeeds replaced the session).
    guard_stop: bool,
    /// What a `STOPPING` is going to: `Ended` or `Stopped`.
    stopping_to: LifecycleState,
    outcomes: VecDeque<(u64, Outcome)>,
}

impl Life {
    fn new() -> Life {
        Life {
            state: LifecycleState::Stopped,
            seq: 0,
            session: 0,
            stop_noted: false,
            guard_stop: false,
            stopping_to: LifecycleState::Stopped,
            outcomes: VecDeque::new(),
        }
    }

    fn record(&mut self, seq: u64, outcome: Outcome) {
        if self.outcomes.len() >= OUTCOMES_KEPT {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back((seq, outcome));
    }

    fn outcome_of(&self, seq: u64) -> Option<Outcome> {
        self.outcomes
            .iter()
            .rev()
            .find(|(s, _)| *s == seq)
            .map(|(_, o)| *o)
    }
}

// A leaf in the fork lock order: held for a few assignments, never while another
// lock is taken or work is done (the lock of the early slot may be held when this one
// is taken, never the other way round).
static LIFE: ForkMutex<Life> = ForkMutex::new(Life::new);

pub(crate) fn register() {
    LIFE.ensure_registered();
}

/// Whether the session numbered `seq` is the current one and not stopped.
pub(crate) fn owns(seq: u64) -> bool {
    let life = LIFE.lock();
    life.session == seq
        && matches!(
            life.state,
            LifecycleState::Launched | LifecycleState::Ended | LifecycleState::Stopping
        )
}

pub(crate) fn state() -> LifecycleState {
    LIFE.lock().state
}

/// The wait for another thread's work: sleeps a millisecond at a time and gives up
/// at the bound. The lock has no condition variable (fork protocol), and waits here
/// are for rare overlaps and last as long as the SDK's own bounded work.
fn wait_until<T>(limit: Duration, mut check: impl FnMut(&mut Life) -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + limit;
    let mut counted = false;
    loop {
        if let Some(found) = check(&mut LIFE.lock()) {
            return Some(found);
        }
        if !counted {
            // For the tests: a call that has found something to wait for.
            testing::WAITERS.fetch_add(1, Ordering::SeqCst);
            counted = true;
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A launch or an early start that has claimed the transition out of
/// `STOPPED`, `EARLY` or `ENDED`. The state is `LAUNCHING` until the ticket
/// reaches its target or is finished; a ticket dropped otherwise (a panic) puts the
/// state back as it was (see `finish_failed` for the exceptions).
pub(crate) struct Ticket {
    seq: u64,
    from: LifecycleState,
    /// `Early` for an early start, `Launched` for a launch.
    target: LifecycleState,
    done: bool,
    /// A stop was noted during this launch (as opposed to only the guard of the
    /// session it found being dropped): the caller is then told it was stopped.
    noted_stop: bool,
}

impl Ticket {
    /// The `LAUNCHING` to `LAUNCHED` (or `EARLY`) transition. Returns `false`, and
    /// changes nothing, when a stop was noted: the caller undoes what it did and
    /// finishes with [`Ticket::finish`].
    pub(crate) fn reach(&mut self) -> bool {
        let mut life = LIFE.lock();
        if life.stop_noted {
            return false;
        }
        life.guard_stop = false;
        life.state = self.target;
        life.session = self.seq;
        let outcome = if self.target == LifecycleState::Early {
            Outcome::Early
        } else {
            Outcome::Launched
        };
        life.record(self.seq, outcome);
        self.done = true;
        true
    }

    /// Whether a stop was noted during the launch (see the field).
    pub(crate) fn noted_stop(&self) -> bool {
        self.noted_stop
    }

    pub(crate) fn seq(&self) -> u64 {
        self.seq
    }

    /// Leave `LAUNCHING` for `state`: the end of a launch that failed or was stopped.
    /// Refuses (returns `false`, state unchanged) when a stop has been noted since
    /// the last look: the flag is consumed, and the caller takes everything down
    /// and tries again, so a stop that returned is never lost to this call.
    pub(crate) fn finish_unless_noted(&mut self, state: LifecycleState, stopped: bool) -> bool {
        let mut life = LIFE.lock();
        if life.stop_noted {
            life.stop_noted = false;
            self.noted_stop = true;
            return false;
        }
        if life.guard_stop {
            life.guard_stop = false;
            if state == LifecycleState::Ended {
                // The session the launch found is current again and its guard is gone.
                return false;
            }
        }
        life.state = state;
        life.record(
            self.seq,
            if stopped {
                Outcome::Stopped
            } else {
                if self.target == LifecycleState::Early {
                    Outcome::EarlyFailed
                } else {
                    Outcome::Failed
                }
            },
        );
        self.done = true;
        true
    }

    /// The state a failed launch leaves: what it found, except that an early start
    /// that is no longer armed is `STOPPED`, and so is an ended session whose
    /// handler the launch replaced (`swapped`): nothing is left that names it.
    pub(crate) fn restored(&self, early_armed: bool, swapped: bool) -> LifecycleState {
        match self.from {
            LifecycleState::Early if early_armed => LifecycleState::Early,
            LifecycleState::Ended if !swapped => LifecycleState::Ended,
            _ => LifecycleState::Stopped,
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if !self.done {
            crate::api::finish_failed(self);
        }
    }
}

enum Claim {
    Go(Ticket),
    Refused(LifecycleError),
    /// An early start that finds the SDK running or armed already.
    Noop,
    /// Another thread's launch was in progress: its number, to wait on.
    Wait(u64),
}

fn claim(early_start: bool) -> Claim {
    let mut life = LIFE.lock();
    match life.state {
        LifecycleState::Launched | LifecycleState::Early | LifecycleState::Ended if early_start => {
            Claim::Noop
        }
        LifecycleState::Launched => Claim::Refused(LifecycleError::AlreadyLaunched),
        LifecycleState::Stopping => Claim::Refused(LifecycleError::InvalidState),
        LifecycleState::Launching => Claim::Wait(life.seq),
        from @ (LifecycleState::Stopped | LifecycleState::Early | LifecycleState::Ended) => {
            life.seq += 1;
            life.stop_noted = false;
            life.guard_stop = false;
            life.state = LifecycleState::Launching;
            Claim::Go(Ticket {
                seq: life.seq,
                from,
                target: if early_start {
                    LifecycleState::Early
                } else {
                    LifecycleState::Launched
                },
                done: false,
                noted_stop: false,
            })
        }
    }
}

/// Claim the transition for a launch. `Err` is the refusal to return to the caller.
pub(crate) fn begin_launch() -> Result<Ticket, LifecycleError> {
    begin(false).map(|t| t.expect("a launch is never a no-op"))
}

/// Claim the transition for an early start; `Ok(None)` is its `NOOP`.
pub(crate) fn begin_early() -> Result<Option<Ticket>, LifecycleError> {
    begin(true)
}

fn begin(early_start: bool) -> Result<Option<Ticket>, LifecycleError> {
    loop {
        match claim(early_start) {
            Claim::Go(ticket) => {
                testing::pause(testing::Where::Launching);
                return Ok(Some(ticket));
            }
            Claim::Refused(e) => return Err(e),
            Claim::Noop => return Ok(None),
            Claim::Wait(seq) => {
                // Read the outcome of the launch waited on, never the state value:
                // a third thread may have begun another since.
                let outcome = wait_until(bound(LAUNCH_WAIT), |life| life.outcome_of(seq));
                match (outcome, early_start) {
                    // Whoever waits goes by what the launch left.
                    (Some(Outcome::Launched), false) => {
                        return Err(LifecycleError::AlreadyLaunched)
                    }
                    (Some(Outcome::Launched | Outcome::Early), true) => return Ok(None),
                    (Some(Outcome::Early), false) => continue,
                    (Some(Outcome::Failed | Outcome::EarlyFailed), true) => continue,
                    // A launch does not share the early start's need for a writable
                    // directory: it goes on.
                    (Some(Outcome::EarlyFailed), false) => continue,
                    (Some(Outcome::Failed | Outcome::Stopped), false)
                    | (Some(Outcome::Stopped), true)
                    | (None, _) => return Err(LifecycleError::InvalidState),
                }
            }
        }
    }
}

/// What a stop found.
pub(crate) enum StopStart {
    /// Nothing for this call to do: stopped already, or another stop did it.
    Done,
    /// A launch in progress was told to stop when it gets there.
    Noted,
    /// A shutdown in progress was made a stop, and it has finished.
    Converted,
    /// The stop or shutdown waited for did not finish in time.
    TimedOut,
    /// The state is now `STOPPING`: the caller disarms and ends with
    /// [`finish_stop`].
    Teardown,
}

/// The first half of a stop. With `only`, for the guard of the session with that
/// number: decided under the same lock as the claim, so a session that is not that
/// one is left alone (a launch in progress is never a returned guard's session).
pub(crate) fn begin_stop_of(only: Option<u64>) -> StopStart {
    let mut converted = false;
    loop {
        let mut life = LIFE.lock();
        if only.is_some_and(|seq| life.session != seq) {
            return StopStart::Done;
        }
        match life.state {
            LifecycleState::Stopped if converted => return StopStart::Converted,
            LifecycleState::Stopped => return StopStart::Done,
            LifecycleState::Launching => {
                if only.is_some() {
                    life.guard_stop = true;
                    return StopStart::Done;
                }
                // The launch acts on it at its transition, before its first callback.
                life.stop_noted = true;
                return StopStart::Noted;
            }
            LifecycleState::Stopping => {
                // A shutdown in progress becomes a stop: the call that disarms always
                // disarms.
                converted |= life.stopping_to == LifecycleState::Ended;
                life.stopping_to = LifecycleState::Stopped;
                drop(life);
                let settled = wait_until(bound(STOP_WAIT), |life| {
                    (life.state != LifecycleState::Stopping).then_some(())
                });
                if settled.is_none() {
                    return StopStart::TimedOut;
                }
                // Whatever the transition left is looked at again: a state that
                // still has something to disarm is this call's to stop.
            }
            LifecycleState::Launched | LifecycleState::Early | LifecycleState::Ended => {
                life.state = LifecycleState::Stopping;
                life.stopping_to = LifecycleState::Stopped;
                drop(life);
                testing::pause(testing::Where::Stopping);
                return StopStart::Teardown;
            }
        }
    }
}

/// Claim a stop of an early start that no launch has taken over: `STOPPING`
/// towards `STOPPED`, only from `EARLY`. Called with the early slot locked.
pub(crate) fn begin_stop_early() -> bool {
    let mut life = LIFE.lock();
    if life.state != LifecycleState::Early {
        return false;
    }
    life.state = LifecycleState::Stopping;
    life.stopping_to = LifecycleState::Stopped;
    true
}

/// The end of a stop (or the disarming half of a shutdown that became one).
pub(crate) fn finish_stop() {
    LIFE.lock().state = LifecycleState::Stopped;
}

/// The state a shutdown has to deal with once the transitions around it are over:
/// waits for a launch or a stop in progress.
/// `Err` with the state seen when the bound ran out: nothing is changed then.
pub(crate) fn settle_for_end() -> Result<LifecycleState, LifecycleState> {
    wait_until(bound(LAUNCH_WAIT), |life| match life.state {
        LifecycleState::Launching | LifecycleState::Stopping => None,
        state => Some(state),
    })
    .ok_or_else(state)
}

/// Claim the end of a launched or early session: `STOPPING` towards `ENDED`.
/// `None` if the state is no longer one that can end.
pub(crate) fn begin_end() -> Option<LifecycleState> {
    let mut life = LIFE.lock();
    match life.state {
        from @ (LifecycleState::Launched | LifecycleState::Early) => {
            life.state = LifecycleState::Stopping;
            life.stopping_to = LifecycleState::Ended;
            drop(life);
            testing::pause(testing::Where::Stopping);
            Some(from)
        }
        _ => None,
    }
}

/// The end of a shutdown: `ENDED`, unless a stop changed its target meanwhile, in
/// which case the handlers it left armed are taken out by `disarm` first and the
/// state is `STOPPED`.
pub(crate) fn finish_end(disarm: impl FnOnce()) {
    // Decided and written under one lock: a stop that arrives later finds `ENDED`
    // and disarms it in the ordinary way; one that came earlier is seen here.
    let mut life = LIFE.lock();
    if life.stopping_to == LifecycleState::Stopped {
        drop(life);
        disarm();
        LIFE.lock().state = LifecycleState::Stopped;
    } else {
        life.state = LifecycleState::Ended;
    }
}

/// An exit hook ended the session: record it where the lock is free (the process is
/// ending; a held lock is left, as the hooks leave an exit abnormal then).
pub(crate) fn try_mark_ended() {
    if let Some(mut life) = LIFE.try_lock() {
        if matches!(life.state, LifecycleState::Launched | LifecycleState::Early) {
            life.state = LifecycleState::Ended;
        }
    }
}

/// A `fork` child has settled what it inherited: it is `LAUNCHED` if it holds a
/// recorder (revived, or kept for a retry) and `STOPPED` otherwise (what the parent
/// was doing on other threads does not exist here).
pub(crate) fn settle_after_fork(launched: bool) {
    let mut life = LIFE.lock();
    life.seq += 1;
    if !launched {
        life.session = life.seq;
    }
    // (A revived child keeps the session number: the guard it inherited still owns it.)
    life.stop_noted = false;
    life.stopping_to = LifecycleState::Stopped;
    life.outcomes.clear();
    life.state = if launched {
        LifecycleState::Launched
    } else {
        LifecycleState::Stopped
    };
}

/// Hooks for tests of the state machine: not part of the API.
#[doc(hidden)]
pub mod testing {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Condvar, Mutex};

    /// Where a transition can be held.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Where {
        /// A launch or an early start, claimed and in `LAUNCHING`, before any work.
        Launching,
        /// A stop or shutdown, claimed and in `STOPPING`, before any work.
        Stopping,
    }

    struct Gate {
        at: Where,
        // (open, number of threads held)
        state: Mutex<(bool, usize)>,
        changed: Condvar,
    }

    static ARMED: AtomicBool = AtomicBool::new(false);
    static GATE: Mutex<Option<Arc<Gate>>> = Mutex::new(None);

    pub(super) fn pause(at: Where) {
        if !ARMED.load(Ordering::SeqCst) {
            return;
        }
        let Some(gate) = GATE.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return;
        };
        if gate.at != at {
            return;
        }
        let mut state = gate.state.lock().unwrap_or_else(|e| e.into_inner());
        state.1 += 1;
        gate.changed.notify_all();
        // A hard limit: a test that failed before it released the hold must not
        // hang the suite.
        let until = Instant::now() + Duration::from_secs(60);
        while !state.0 {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            state = gate
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// While it lives, every transition that reaches `at` stops there until it is
    /// released or dropped. One at a time: tests that use it are serialised.
    pub struct Hold(Arc<Gate>);

    /// Hold transitions at `at`.
    pub fn hold(at: Where) -> Hold {
        let gate = Arc::new(Gate {
            at,
            state: Mutex::new((false, 0)),
            changed: Condvar::new(),
        });
        *GATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(gate.clone());
        ARMED.store(true, Ordering::SeqCst);
        Hold(gate)
    }

    impl Hold {
        /// Wait until `n` threads are held; `false` if they are not in time.
        pub fn wait_held(&self, n: usize, limit: Duration) -> bool {
            let deadline = Instant::now() + limit;
            let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            while state.1 < n {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                state = self
                    .0
                    .changed
                    .wait_timeout(state, deadline - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            true
        }

        /// Let the held threads go.
        pub fn release(&self) {
            let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            state.0 = true;
            self.0.changed.notify_all();
        }
    }

    impl Drop for Hold {
        fn drop(&mut self) {
            self.release();
            ARMED.store(false, Ordering::SeqCst);
            *GATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    thread_local! {
        static PANIC_AFTER_SWAP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The next launch on this thread panics right after it replaced the native
    /// handler (a failure no error path covers).
    pub fn panic_after_handler_swap_on_this_thread() {
        PANIC_AFTER_SWAP.with(|f| f.set(true));
    }

    #[cfg(feature = "native")]
    pub(crate) fn maybe_panic_after_swap() {
        if PANIC_AFTER_SWAP.with(|f| f.replace(false)) {
            panic!("injected panic after the handler swap");
        }
    }

    /// How many launches have begun to wait for another one, ever.
    pub static WAITERS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// [`WAITERS`], read.
    pub fn waiters() -> u64 {
        WAITERS.load(Ordering::SeqCst)
    }

    /// Make the waits of a launch and of a stop for another thread end after `limit`
    /// (`None` restores the defaults).
    pub fn set_wait_bound(limit: Option<Duration>) {
        WAIT_OVERRIDE_MS.store(
            limit.map_or(0, |d| d.as_millis().max(1) as u64),
            Ordering::SeqCst,
        );
    }
}
