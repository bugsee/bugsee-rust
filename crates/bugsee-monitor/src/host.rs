//
//  host.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The host's handle on its monitor: start it, connect, publish the sender sink,
//! keep it alive within a budget, and say goodbye.
//!
//! [`MonitorHost::start`] is spawn plus connect. Everything after that is driven by
//! the host's own periodic thread (the facade's `bugsee-monitor` thread in `bugsee/src/oop.rs`): it calls
//! [`MonitorHost::heartbeat`] and [`MonitorHost::tick`]. `tick` notices a monitor
//! that died and restarts it, once immediately and then within
//! [`RespawnBudget`]; past the budget the sender simply fails and the in-process
//! evidence stands.
//!
//! A host that forks gets a copy of this value in the child. Every method does
//! nothing there: the child is another process, and the monitor belongs to its
//! parent.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bugsee_native_api::BackendConfig;

use crate::budget::RespawnBudget;
use crate::link::{Link, LinkOptions, MonitorSink};
use crate::proto::Heartbeat;
use crate::spawn::{spawn_monitor, MonitorProcess, SpawnError, SpawnOptions};

/// Why a monitor could not be started and connected.
#[derive(Debug)]
#[non_exhaustive]
pub enum StartError {
    /// Spawning it failed.
    Spawn(SpawnError),
    /// It started but its endpoint could not be reached or refused the host.
    Connect(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Spawn(e) => write!(f, "{e}"),
            StartError::Connect(e) => write!(f, "monitor endpoint: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// What [`tick`](MonitorHost::tick) did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Tick {
    /// The monitor is up and connected.
    Healthy,
    /// The monitor had died and a new one is running.
    Restarted,
    /// The monitor is down: the budget is spent, or the restart failed (a failed
    /// restart is tried again on the next tick while budget remains).
    Down,
    /// This is not the process that started the monitor (a fork child).
    NotOwner,
}

/// A started monitor and the host's connection to it.
pub struct MonitorHost {
    spawn: SpawnOptions,
    link_opts: LinkOptions,
    sink: Arc<MonitorSink>,
    process: Mutex<Option<MonitorProcess>>,
    budget: Mutex<RespawnBudget>,
    /// Held for the whole of a restart, so two threads calling `tick` cannot both
    /// start a monitor.
    respawning: Mutex<()>,
    /// A monitor that survived a kill is still held: waited for briefly from then
    /// on, so that a tick does not block its caller for the full wait every time.
    stuck: AtomicBool,
    /// [`shutdown`](MonitorHost::shutdown) was called: no restart is begun, and one
    /// that finishes after it is ended at once.
    closing: AtomicBool,
    owner_pid: u32,
}

impl fmt::Debug for MonitorHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorHost")
            .field("owner_pid", &self.owner_pid)
            .finish_non_exhaustive()
    }
}

/// Wait, a little, until nobody holds the session's `monitor.bgslock`.
fn wait_for_monitor_lock(crash_dir: &std::path::Path) {
    use bugsee_evidence::lock::{probe, Probe};
    let lock = crash_dir.join(bugsee_evidence::layout::MONITOR_LOCK_NAME);
    let end = Instant::now() + Duration::from_secs(2);
    while probe(&lock) == Probe::Held && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn start_one(
    spawn: &SpawnOptions,
    link_opts: &LinkOptions,
) -> Result<(MonitorProcess, Link), StartError> {
    // A dead monitor's session lock goes with its process, on Windows a moment
    // later: a monitor that starts before that finds the lock held and refuses to
    // run, which would waste a restart. Every start waits for it, whichever path
    // ended the monitor before.
    wait_for_monitor_lock(&spawn.crash_dir);
    let mut process = spawn_monitor(spawn).map_err(StartError::Spawn)?;
    match Link::open(
        process.session(),
        process.token(),
        process.endpoint(),
        process.pid(),
        link_opts,
    ) {
        Ok(link) => Ok((process, link)),
        Err(e) => {
            process.kill();
            process.wait_timeout(Duration::from_secs(2));
            crate::sys::remove_endpoint(process.endpoint());
            bugsee_evidence::store::remove_monitor_start(&spawn.crash_dir);
            Err(StartError::Connect(e))
        }
    }
}

impl Drop for MonitorHost {
    fn drop(&mut self) {
        // A fork child's copy of the process handle holds descriptor numbers the
        // application may have reused: leak it rather than close them.
        if !self.owner() {
            let taken = self
                .process
                .get_mut()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            std::mem::forget(taken);
        }
    }
}

impl MonitorHost {
    /// Start a monitor and connect to it.
    pub fn start(spawn: SpawnOptions, link_opts: LinkOptions) -> Result<MonitorHost, StartError> {
        let sink = Self::new_sink(&link_opts);
        Self::start_with_sink(sink, spawn, link_opts)
    }

    /// An empty sender sink for [`start_with_sink`](Self::start_with_sink). A
    /// crash handler may be installed with it first (`BackendConfig::with_sink`),
    /// so that a monitor that takes a while to start does not leave the process
    /// without one; until a link is published the sink answers "failed" at once and
    /// the handler's own evidence stands alone.
    pub fn new_sink(link_opts: &LinkOptions) -> Arc<MonitorSink> {
        Arc::new(MonitorSink::new(link_opts.clamped_ack()))
    }

    /// Start a monitor, connect to it and publish the connection into `sink` (made
    /// by [`new_sink`](Self::new_sink) with the same `link_opts`).
    pub fn start_with_sink(
        sink: Arc<MonitorSink>,
        spawn: SpawnOptions,
        link_opts: LinkOptions,
    ) -> Result<MonitorHost, StartError> {
        let (process, link) = start_one(&spawn, &link_opts)?;
        if sink.publish(link).is_err() {
            // Cannot happen with a fresh sink; fail closed if it does.
            let mut process = process;
            process.kill();
            process.wait_timeout(Duration::from_secs(2));
            crate::sys::remove_endpoint(process.endpoint());
            bugsee_evidence::store::remove_monitor_start(&spawn.crash_dir);
            return Err(StartError::Connect(io::Error::other("no sender slot")));
        }
        Ok(MonitorHost {
            spawn,
            link_opts,
            sink,
            process: Mutex::new(Some(process)),
            budget: Mutex::new(RespawnBudget::new()),
            respawning: Mutex::new(()),
            stuck: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            owner_pid: std::process::id(),
        })
    }

    fn owner(&self) -> bool {
        std::process::id() == self.owner_pid
    }

    /// The sender sink. Install it with [`attach`](Self::attach), or hand it to
    /// `BackendConfig::with_sink` yourself.
    pub fn sink(&self) -> Arc<MonitorSink> {
        self.sink.clone()
    }

    /// `config` with the sender sink added.
    pub fn attach(&self, config: BackendConfig) -> BackendConfig {
        config.with_sink(self.sink.clone())
    }

    /// The monitor's process id, while there is one.
    pub fn monitor_pid(&self) -> Option<u32> {
        if !self.owner() {
            return None;
        }
        self.process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|p| p.pid())
    }

    /// End the monitor without telling it (tests: a monitor that was killed).
    #[doc(hidden)]
    pub fn kill_monitor(&self) {
        if !self.owner() {
            return;
        }
        if let Some(p) = self
            .process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            p.kill();
            // Killing is asynchronous on Windows; wait so that nothing is acked after.
            p.wait_timeout(Duration::from_secs(5));
        }
    }

    /// The endpoint path of the current monitor.
    #[doc(hidden)]
    pub fn endpoint(&self) -> Option<std::path::PathBuf> {
        if !self.owner() {
            return None;
        }
        self.process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|p| p.endpoint().to_owned())
    }

    /// The session id of the current monitor.
    #[doc(hidden)]
    pub fn session(&self) -> Option<String> {
        if !self.owner() {
            return None;
        }
        self.process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|p| p.session().to_owned())
    }

    /// Send one heartbeat. `rss_kb` and `threads` are 0 when unknown.
    pub fn heartbeat(&self, rss_kb: u64, threads: u32, app_state: u8) -> bool {
        if !self.owner() {
            return false;
        }
        self.sink.current().is_some_and(|l| {
            l.heartbeat(&Heartbeat {
                pid: 0,
                seq: 0,
                rss_kb,
                threads,
                app_state,
            })
        })
    }

    /// Check the monitor and restart it if it died.
    pub fn tick(&self) -> Tick {
        if !self.owner() {
            return Tick::NotOwner;
        }
        if self.closing.load(Ordering::Acquire) {
            return Tick::Down;
        }
        let running = self
            .process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .is_some_and(|p| p.is_running());
        if running && self.sink.current().is_some_and(Link::is_healthy) {
            return Tick::Healthy;
        }
        let _one_at_a_time = self.respawning.lock().unwrap_or_else(|e| e.into_inner());
        // Another thread may have restarted it while this one waited.
        let up = self
            .process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .is_some_and(|p| p.is_running());
        if up && self.sink.current().is_some_and(Link::is_healthy) {
            return Tick::Healthy;
        }
        self.respawn()
    }

    fn respawn(&self) -> Tick {
        // End what is left of the old one first, whatever the budget says: two
        // monitors for one session would each write evidence, and a monitor that
        // will not be replaced must still be reaped.
        let old = self
            .process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut old) = old {
            old.kill();
            // Wait for it to be gone (it was just killed, so this is brief): it is
            // reaped, no zombie is left, and its endpoint can be removed, which a
            // killed monitor cannot do itself.
            let wait = if self.stuck.load(Ordering::Acquire) {
                Duration::from_millis(100)
            } else {
                Duration::from_secs(5)
            };
            if old.wait_timeout(wait).is_none() {
                self.stuck.store(true, Ordering::Release);
                // Still there after the kill (uninterruptible I/O): another monitor
                // now would be a second one on the session, which on a filesystem
                // without locks nothing else prevents. It is kept, killed again and
                // waited for on the next tick; no budget is spent.
                *self.process.lock().unwrap_or_else(|e| e.into_inner()) = Some(old);
                return Tick::Down;
            }
            self.stuck.store(false, Ordering::Release);
            crate::sys::remove_endpoint(old.endpoint());
        }
        if self.closing.load(Ordering::Acquire) {
            return Tick::Down;
        }
        if !self
            .budget
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_acquire(Instant::now())
        {
            return Tick::Down;
        }
        match start_one(&self.spawn, &self.link_opts) {
            Ok((process, link)) => {
                // The host began to stop while this one was starting: it was not
                // told, and must not outlive the stop.
                if self.closing.load(Ordering::Acquire) || self.sink.publish(link).is_err() {
                    let mut p = process;
                    p.kill();
                    p.wait_timeout(Duration::from_secs(2));
                    crate::sys::remove_endpoint(p.endpoint());
                    bugsee_evidence::store::remove_monitor_start(&self.spawn.crash_dir);
                    return Tick::Down;
                }
                *self.process.lock().unwrap_or_else(|e| e.into_inner()) = Some(process);
                // `shutdown` may have looked for a process between the check above
                // and the store: one of the two sees the other, so none is left.
                if self.closing.load(Ordering::Acquire) {
                    let taken = self
                        .process
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take();
                    if let Some(mut p) = taken {
                        p.kill();
                        p.wait_timeout(Duration::from_secs(2));
                        crate::sys::remove_endpoint(p.endpoint());
                    }
                    bugsee_evidence::store::remove_monitor_start(&self.spawn.crash_dir);
                    return Tick::Down;
                }
                Tick::Restarted
            }
            Err(_) => Tick::Down,
        }
    }

    /// The host is ending normally: say goodbye, then let the monitor finish.
    /// Returns whether the monitor was told. Does nothing in a fork child. From
    /// the first call no restart is begun (another thread's `tick` may still be
    /// finishing one; what it started is ended when it completes), and the call
    /// may be made while that `tick` runs.
    pub fn shutdown(&self, grace: Duration) -> bool {
        if !self.owner() {
            return false;
        }
        self.closing.store(true, Ordering::Release);
        let told = self.sink.current().is_some_and(Link::goodbye);
        if let Some(p) = self
            .process
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let endpoint = p.endpoint().to_path_buf();
            p.shutdown(grace);
            // A monitor killed at the end of the grace cannot remove its own endpoint.
            crate::sys::remove_endpoint(&endpoint);
        }
        told
    }
}
