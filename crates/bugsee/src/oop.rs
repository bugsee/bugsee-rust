//
//  oop.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The facade's side of the out-of-process monitor: choosing it, starting it,
//! keeping it alive and ending it, and saying honestly which crash handler a
//! launch ended up with.
//!
//! The monitor is never the only handler. The in-process handler is installed
//! whatever happens here, and the monitor joins it as a secondary evidence sink
//! (`BackendConfig::with_sink`), so any failure in this file leaves the host with
//! exactly the capture it has without the feature.
//!
//! Without the cargo feature `out-of-process` this file only holds the status types
//! and a no-op `arm`, so the rest of the facade has no `cfg` around it.

// Without native capture there is no handler to attach a monitor to and none of
// the arming code is reached; the status types stay for the public API.
#![cfg_attr(not(feature = "native"), allow(dead_code))]

use std::path::PathBuf;

use bugsee_native_api::{BackendConfig, DumpLevel};

use crate::options::{LaunchOptions, MonitorMode};

/// Which crash handler is running, as reported by
/// [`Bugsee::crash_backend`](crate::Bugsee::crash_backend).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrashBackend {
    /// The SDK's own signal handlers or Windows exception hooks only.
    InProcess,
    /// The in-process handler plus a monitor process that this launch started.
    OutOfProcess,
    /// No native crash handler is installed: native capture is off for this launch
    /// (no crash kinds apply on this platform, or there is no data directory to
    /// write a marker to), or it could not be installed. Panics and handled errors
    /// are still reported; [`CrashBackendStatus::fallback_reason`] says why.
    NotInstalled,
}

/// The crash handler a launch ended up with, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrashBackendStatus {
    /// What runs now. [`CrashBackend::OutOfProcess`] means a monitor was started
    /// for this launch; the in-process handler is installed in either case.
    pub backend: CrashBackend,
    /// The monitor's process id: the last one started, until the keeping thread
    /// notices (within a second) that it died and restarts it or gives up. `None` for
    /// [`CrashBackend::InProcess`], and for an out-of-process launch whose monitor
    /// has died and is not (or not yet) restarted: crashes are then recorded by
    /// the in-process handler alone.
    pub monitor_pid: Option<u32>,
    /// Why no monitor runs, when one was asked for or would have been chosen and
    /// none was started. `None` when the monitor runs and when the mode is
    /// [`MonitorMode::InProcess`], with three exceptions that say what the process
    /// has instead: a launch with no native crash handler at all, a forked child,
    /// which always uses the in-process handler alone, and a relaunch whose
    /// handler could not be installed (on Unix the earlier one stays, without a
    /// monitor; on Windows, where it was taken out for the install, there is
    /// none). Meant for logs and diagnostics, not for display to users.
    pub fallback_reason: Option<String>,
}

/// What a launch asks of the monitor, copied out of the options so a fork child
/// and a relaunch decide from the same values.
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "out-of-process"), allow(dead_code))]
pub(crate) struct MonitorRequest {
    mode: MonitorMode,
    path: Option<PathBuf>,
    dir: Option<PathBuf>,
    dump_level: DumpLevel,
    dump_cap: Option<u64>,
    auto_without_engine: bool,
    /// The launch ends its session cleanly at process exit (`flush_at_exit`).
    flush_at_exit: bool,
}

impl MonitorRequest {
    pub(crate) fn from_options(o: &LaunchOptions) -> Self {
        MonitorRequest {
            mode: o.monitor_mode,
            path: o.monitor_path.clone(),
            dir: o.monitor_dir.clone(),
            dump_level: o.dump_level,
            dump_cap: o.dump_size_cap,
            auto_without_engine: o.monitor_auto_without_engine,
            flush_at_exit: o.flush_at_exit.is_some(),
        }
    }
}

/// The outcome of [`arm`].
pub(crate) struct Armed {
    /// The configuration to install the native handler with (the monitor's sink
    /// added when one runs).
    pub(crate) config: BackendConfig,
    /// A monitor still to be started, once the handler is installed (see
    /// [`start`]): the handler goes in first, so that a monitor that is slow to
    /// start does not leave the process without one.
    pub(crate) pending: Option<Pending>,
    /// Why there is none, for [`CrashBackendStatus::fallback_reason`].
    pub(crate) reason: Option<String>,
}

#[cfg(not(feature = "out-of-process"))]
#[allow(unused_imports)]
pub(crate) use off::{arm, start, MonitorGuard, Pending};
#[cfg(feature = "out-of-process")]
pub(crate) use on::{arm, start, MonitorGuard, Pending};

#[cfg(not(feature = "out-of-process"))]
mod off {
    use super::*;

    /// Nothing runs a monitor in this build.
    pub(crate) struct MonitorGuard(());

    /// Nothing is ever pending in this build.
    pub(crate) struct Pending(());

    pub(crate) fn start(_pending: Option<Pending>) -> (Option<MonitorGuard>, Option<String>) {
        (None, None)
    }

    impl MonitorGuard {
        pub(crate) fn pid(&self) -> Option<u32> {
            None
        }

        pub(crate) fn is_owner(&self) -> bool {
            true
        }
    }

    pub(crate) fn arm(req: Option<&MonitorRequest>, config: BackendConfig) -> Armed {
        let explicit = req
            .is_some_and(|r| matches!(r.mode, MonitorMode::SeparateBinary | MonitorMode::ReExec));
        Armed {
            config,
            pending: None,
            reason: explicit.then(|| {
                "this build has no out-of-process monitor (feature `out-of-process`)".into()
            }),
        }
    }
}

#[cfg(feature = "out-of-process")]
pub(super) mod on {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use bugsee_monitor::{LaunchModel, LinkOptions, MonitorHost, SpawnOptions, Tick};

    use super::*;

    /// How long the crash path waits for the monitor's acknowledgement while the
    /// monitor has only the no-op engine, which answers at once. The sinks run the
    /// monitor's before the in-process handler completes its frames, so a monitor
    /// that is stopped or wedged delays them by this long; keep it small. A real
    /// engine needs a longer wait and the engine step sets it.
    const NOOP_ENGINE_ACK: Duration = Duration::from_millis(250);

    /// How often the monitor is checked, and a heartbeat sent.
    const TICK: Duration = Duration::from_secs(1);

    /// How long a clean stop gives the monitor to finish after the goodbye, and
    /// how long it waits for the keeping thread (which may be in the middle of a
    /// restart) before leaving it to end by itself.
    const STOP_GRACE: Duration = Duration::from_secs(1);

    /// A running monitor and the thread that keeps it alive. Dropping it says
    /// goodbye and waits for the monitor to end, so it must be dropped before
    /// the session's directory is removed (the monitor holds a lock file in it).
    pub(crate) struct MonitorGuard {
        host: Option<Arc<MonitorHost>>,
        stop: Option<Arc<(Mutex<bool>, Condvar)>>,
        ticker: Option<JoinHandle<()>>,
        owner_pid: u32,
    }

    impl MonitorGuard {
        pub(crate) fn pid(&self) -> Option<u32> {
            self.host.as_ref().and_then(|h| h.monitor_pid())
        }

        /// Whether this is the process that started the monitor: a fork child
        /// holds a copy of its parent's guard, which is not its monitor.
        pub(crate) fn is_owner(&self) -> bool {
            std::process::id() == self.owner_pid
        }
    }

    impl Drop for MonitorGuard {
        fn drop(&mut self) {
            if std::process::id() != self.owner_pid {
                // A fork child holds a copy of its parent's guard: the monitor, its
                // connection and the thread belong to the parent. Say nothing to
                // the monitor, join nothing (the thread does not exist here) and
                // close or destroy nothing (descriptors may have been reused, and
                // the parent's thread may have been waiting on the condition
                // variable at the moment of the fork).
                std::mem::forget(self.host.take());
                std::mem::forget(self.stop.take());
                std::mem::forget(self.ticker.take());
                return;
            }
            if let Some(stop) = &self.stop {
                let (flag, cv) = &**stop;
                *flag.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cv.notify_all();
            }
            // The goodbye and the wait for the monitor come first and do not wait
            // for the keeping thread: it may be inside a restart that takes seconds,
            // and `shutdown` stops it beginning another and ends one it finishes.
            if let Some(host) = &self.host {
                host.shutdown(STOP_GRACE);
            }
            if let Some(t) = self.ticker.take() {
                let end = std::time::Instant::now() + STOP_GRACE;
                while !t.is_finished() && std::time::Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(5));
                }
                // One still busy is detached: it holds its own handle on the host
                // and ends when its restart returns.
                if t.is_finished() {
                    bugsee_core::thread::join_within(t, STOP_GRACE);
                }
            }
        }
    }

    fn explicit_mode(mode: MonitorMode) -> bool {
        matches!(mode, MonitorMode::SeparateBinary | MonitorMode::ReExec)
    }

    pub(crate) fn arm(req: Option<&MonitorRequest>, config: BackendConfig) -> Armed {
        let Some(req) = req else {
            return Armed {
                config,
                pending: None,
                reason: None,
            };
        };
        let mut config = config.with_dump_level(req.dump_level);
        let fell_back = |config: BackendConfig, why: String| Armed {
            config,
            pending: None,
            reason: Some(say(req.mode, why)),
        };

        if req.mode == MonitorMode::InProcess {
            return Armed {
                config,
                pending: None,
                reason: None,
            };
        }
        if let bugsee_monitor::Support::Unsupported(why) = bugsee_monitor::support() {
            return fell_back(config, why.to_string());
        }
        let model = match req.mode {
            MonitorMode::ReExec => LaunchModel::ReExec,
            _ => LaunchModel::SeparateBinary {
                helper: req.path.clone(),
            },
        };
        if req.mode == MonitorMode::Auto {
            // Auto starts a monitor only when it can be expected to help, and
            // otherwise costs nothing: no probe of the disk beyond the lookup, no
            // process. Each reason is a plain fact for the status.
            if !bugsee_monitor::dump_engine_available() && !req.auto_without_engine {
                return fell_back(config, "the monitor has no dump engine yet".into());
            }
            if req.dump_level == DumpLevel::Off {
                return fell_back(config, "dump level is Off".into());
            }
            if bugsee_monitor::locate::locate_helper(req.path.as_deref(), req.dir.as_deref())
                .is_none()
            {
                return fell_back(config, "the monitor executable was not found".into());
            }
        }
        let Some(spawn) = spawn_options(req, &config, model) else {
            return fell_back(
                config,
                "no crash directory to hold the monitor's session".into(),
            );
        };
        let mut link = LinkOptions::default();
        if !bugsee_monitor::dump_engine_available() {
            link.ack_timeout = NOOP_ENGINE_ACK;
        }
        // The sink goes into the handler's configuration now; the monitor is
        // started after the handler is installed (see `start`).
        let sink = MonitorHost::new_sink(&link);
        config = config.with_sink(sink.clone());
        Armed {
            config,
            pending: Some(Pending {
                sink,
                spawn,
                link,
                mode: req.mode,
            }),
            reason: None,
        }
    }

    /// Start the monitor `arm` prepared, now that the handler is installed. The
    /// guard (and no reason) when it runs; otherwise no guard and why not. A monitor
    /// that fails to start leaves its sink in the handler without a link, which
    /// answers "failed" at once: the in-process handler alone, as for a monitor
    /// that died.
    pub(crate) fn start(pending: Option<Pending>) -> (Option<MonitorGuard>, Option<String>) {
        let Some(p) = pending else {
            return (None, None);
        };
        let host = match MonitorHost::start_with_sink(p.sink, p.spawn, p.link) {
            Ok(h) => Arc::new(h),
            Err(e) => return (None, Some(say(p.mode, e.to_string()))),
        };
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let ticker = {
            let host = host.clone();
            let stop = stop.clone();
            bugsee_core::thread::spawn_sdk_thread("bugsee-monitor", move || tick_loop(&host, &stop))
        };
        let ticker = match ticker {
            Ok(t) => t,
            Err(e) => {
                // Nothing would restart the monitor or send it a heartbeat: not a
                // monitor to rely on. It is ended (a guard made only to do that,
                // with no thread to stop) and the handler stands alone.
                drop(MonitorGuard {
                    host: Some(host),
                    stop: None,
                    ticker: None,
                    owner_pid: std::process::id(),
                });
                return (
                    None,
                    Some(say(
                        p.mode,
                        format!("could not start the thread that keeps the monitor: {e}"),
                    )),
                );
            }
        };
        (
            Some(MonitorGuard {
                host: Some(host),
                stop: Some(stop),
                ticker: Some(ticker),
                owner_pid: std::process::id(),
            }),
            None,
        )
    }

    /// Why no monitor runs, said once and only when the host asked for one by name.
    fn say(mode: MonitorMode, why: String) -> String {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if explicit_mode(mode) {
            bugsee_core::util::warn_once(
                &WARNED,
                &format!(
                    "out-of-process monitor not started ({why}); using the in-process handler"
                ),
            );
        }
        why
    }

    /// What `arm` decided to start, kept until the handler is installed.
    pub(crate) struct Pending {
        sink: Arc<bugsee_monitor::MonitorSink>,
        spawn: SpawnOptions,
        link: LinkOptions,
        mode: MonitorMode,
    }

    /// What the monitor is started with: the session's crash directory, the dump
    /// level and cap the host chose, and where to look for the executable.
    pub(super) fn spawn_options(
        req: &MonitorRequest,
        config: &BackendConfig,
        model: LaunchModel,
    ) -> Option<SpawnOptions> {
        let mut spawn = SpawnOptions::from_config(config, model)?;
        spawn.dump_level = req.dump_level;
        if let Some(cap) = req.dump_cap {
            spawn.dump_cap = bugsee_monitor::DumpSizeCap::new(cap);
        }
        spawn.search_dir = req.dir.clone();
        // With the exit hook on, an unserved console Ctrl+C is a deliberate exit
        // (the Windows exit observer records it so).
        spawn.deliberate_ctrl_c = req.flush_at_exit;
        Some(spawn)
    }

    /// Check the monitor and send a heartbeat every [`TICK`] until told to stop.
    /// A monitor that died is restarted by `tick` within its budget; past the
    /// budget the sender fails at once and the in-process handler alone records.
    fn tick_loop(host: &MonitorHost, stop: &(Mutex<bool>, Condvar)) {
        let (flag, cv) = stop;
        let mut stopped = flag.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let (guard, _) = cv
                .wait_timeout_while(stopped, TICK, |s| !*s)
                .unwrap_or_else(|e| e.into_inner());
            stopped = guard;
            if *stopped {
                return;
            }
            drop(stopped);
            let down = host.tick() == Tick::Down;
            // A stop that began during the tick makes it report `Down`: not news.
            let ending = *flag.lock().unwrap_or_else(|e| e.into_inner());
            if down && !ending {
                static WARNED: AtomicBool = AtomicBool::new(false);
                bugsee_core::util::warn_once(
                    &WARNED,
                    "the out-of-process monitor is not running (it is restarted within a budget); \
                     until it is, crashes are recorded by the in-process handler alone",
                );
            } else if !down {
                host.heartbeat(0, 0, 0);
            }
            stopped = flag.lock().unwrap_or_else(|e| e.into_inner());
        }
    }
}

#[cfg(all(test, feature = "out-of-process"))]
mod tests {
    use super::on::spawn_options;
    use super::*;
    use bugsee_monitor::LaunchModel;

    fn request(f: impl FnOnce(&mut MonitorRequest)) -> MonitorRequest {
        let mut r = MonitorRequest::from_options(&LaunchOptions::new("t"));
        f(&mut r);
        r
    }

    fn model() -> LaunchModel {
        LaunchModel::SeparateBinary { helper: None }
    }

    #[test]
    fn the_exit_hook_makes_ctrl_c_deliberate_for_the_monitor() {
        let config = BackendConfig::new("/data/capture/generations/1-2/crash/crash_info.bgsfile");
        let off = spawn_options(&request(|_| {}), &config, model()).unwrap();
        assert!(!off.deliberate_ctrl_c);
        let on = spawn_options(&request(|r| r.flush_at_exit = true), &config, model()).unwrap();
        assert!(on.deliberate_ctrl_c);
        let launched = MonitorRequest::from_options(
            &LaunchOptions::new("t").flush_at_exit(std::time::Duration::from_secs(1)),
        );
        assert!(launched.flush_at_exit);
    }

    #[test]
    fn the_real_level_cap_and_directories_reach_the_spawn_options() {
        let config = BackendConfig::new("/data/capture/generations/1-2/crash/crash_info.bgsfile");
        let r = request(|r| {
            r.dump_level = DumpLevel::Stacks;
            r.dump_cap = Some(12345);
            r.dir = Some(PathBuf::from("/opt/lib"));
        });
        let s = spawn_options(&r, &config, model()).unwrap();
        assert_eq!(s.dump_level, DumpLevel::Stacks);
        assert_eq!(s.dump_cap.bytes(), 12345);
        assert_eq!(
            s.search_dir.as_deref(),
            Some(std::path::Path::new("/opt/lib"))
        );
        assert_eq!(
            s.crash_dir,
            PathBuf::from("/data/capture/generations/1-2/crash")
        );
    }

    #[test]
    fn the_defaults_are_minimal_and_two_mebibytes() {
        let config = BackendConfig::new("/d/crash/crash_info.bgsfile");
        let s = spawn_options(&request(|_| {}), &config, model()).unwrap();
        assert_eq!(s.dump_level, DumpLevel::Minimal);
        assert_eq!(s.dump_cap.bytes(), 2 * 1024 * 1024);
        assert_eq!(s.search_dir, None);
    }

    #[test]
    fn a_marker_path_with_no_directory_gives_no_monitor() {
        let config = BackendConfig::new("crash_info.bgsfile");
        assert!(spawn_options(&request(|_| {}), &config, model()).is_none());
    }

    #[test]
    fn in_process_mode_and_no_request_never_start_anything() {
        let config = BackendConfig::new("/d/crash/crash_info.bgsfile");
        let a = on::arm(None, config.clone());
        assert!(a.pending.is_none() && a.reason.is_none());
        let r = request(|r| r.mode = MonitorMode::InProcess);
        let a = on::arm(Some(&r), config);
        assert!(a.pending.is_none() && a.reason.is_none());
    }

    #[test]
    fn auto_is_in_process_until_a_dump_engine_exists() {
        // The engine gate: Auto costs nothing now. (When an engine ships this test
        // is the one to change: it must then start a monitor.)
        let config = BackendConfig::new("/d/crash/crash_info.bgsfile");
        let a = on::arm(Some(&request(|_| {})), config);
        assert!(a.pending.is_none());
        assert!(a.reason.unwrap().contains("no dump engine"));
    }
}
