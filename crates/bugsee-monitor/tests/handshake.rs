//
//  handshake.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The monitor's half of the handshake with next-launch recovery, tested against
//! recovery's own code: a real monitor process (this test binary re-executed in the
//! monitor role, with a dump engine of the test's choosing) on one side, and
//! `bugsee-core`'s `Recorder::launch`, `find_pending` and `writer_state` on the
//! other, over one generation's `crash/` directory.
//!
//! The binary is its own monitor and has its own `main` (`harness = false`): the
//! re-executed child must reach `run_if_monitor_with_engine` before anything else,
//! and the tests take turns because they set the engine and the gate in the
//! environment the monitor inherits.
//!
//! Engines (chosen by the config file the path of which is in `BGS_HS_CONFIG`,
//! set once when the test binary starts and so inherited by every monitor; each
//! test rewrites the file before it starts one):
//!
//! * `noop`: writes nothing;
//! * `dump`: writes a small dump at once;
//! * `progress`: writes a first chunk, then waits for the gate file (the path in
//!   config file) ticking the progress stamp as it waits, then finishes;
//! * `wedge`: writes a first chunk, then waits for the gate file without ticking
//!   (a dump call that is blocked).
//!
//! Each engine creates `<gate>.started` when it is mid-dump, so a test knows what
//! step the monitor is at.

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn main() {}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn main() {
    imp::main();
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod imp {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use bugsee_core::capture::record;
    use bugsee_core::layout::{self, GenerationId};
    use bugsee_core::recovery::{self, WriterState};
    use bugsee_core::{MockTransport, Recorder, RecorderConfig};
    use bugsee_evidence::bootclock::Stamp;
    use bugsee_evidence::lock::{probe, Probe};
    use bugsee_evidence::parse::{self, MonitorStart, StallRecord};
    use bugsee_evidence::store;
    use bugsee_monitor::{
        run_if_monitor_with_engine, spawn_monitor, DumpDest, DumpRequest, EngineError, LaunchModel,
        LinkOptions, MonitorHost, OopEngine, SpawnError, SpawnOptions, Tick,
    };
    use bugsee_native_api::{
        CrashEvent, DumpLevel, EventKind, EvidenceSink, FrameDemand, Origin, Outcome, Ticket,
    };

    const CONFIG: &str = "BGS_HS_CONFIG";

    /// The engine mode and the gate path of the test that is running: two lines in
    /// the file `BGS_HS_CONFIG` names.
    fn config() -> (String, PathBuf) {
        let path = std::env::var_os(CONFIG).expect("a config path");
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let mut lines = text.lines();
        let mode = lines.next().unwrap_or("noop").to_owned();
        (mode, PathBuf::from(lines.next().unwrap_or("")))
    }

    /// Several times the monitor's progress write interval.
    const PROGRESS_QUIET: Duration = Duration::from_millis(
        3 * bugsee_monitor::handshake::PROGRESS_WRITE_INTERVAL.as_millis() as u64,
    );

    /// A hang guard, not an expectation (see the other process-level tests): every
    /// wait returns as soon as its condition holds.
    const PATIENT: Duration = Duration::from_secs(120);

    // ------------------------------------------------------------------------
    // The monitor side: the engines.
    // ------------------------------------------------------------------------

    struct TestEngine {
        mode: String,
    }

    impl TestEngine {
        fn gate() -> PathBuf {
            config().1
        }
    }

    impl OopEngine for TestEngine {
        fn name(&self) -> &'static str {
            "test"
        }

        fn write_dump(
            &mut self,
            _req: &DumpRequest,
            dest: &mut DumpDest<'_>,
        ) -> Result<(), EngineError> {
            let progress = dest.progress();
            let mut out = dest.writer();
            match self.mode.as_str() {
                "noop" => Ok(()),
                "dump" => Ok(out.write_all(b"MDMP small")?),
                mode => {
                    out.write_all(b"MDMP first chunk")?;
                    let gate = Self::gate();
                    let started = gate.with_extension("started");
                    std::fs::write(&started, b"")?;
                    let end = Instant::now() + PATIENT;
                    while !gate.exists() && Instant::now() < end {
                        if mode == "progress" {
                            progress.tick();
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    match out.write_all(b" last chunk") {
                        Ok(()) => Ok(()),
                        Err(e) => {
                            // The dump was refused its last write: say so, for the
                            // test that collects the session under it.
                            std::fs::write(gate.with_extension("aborted"), b"").ok();
                            Err(e.into())
                        }
                    }
                }
            }
        }
    }

    fn engine_from_env() -> Box<dyn OopEngine> {
        Box::new(TestEngine { mode: config().0 })
    }

    // ------------------------------------------------------------------------
    // The host side: fixtures.
    // ------------------------------------------------------------------------

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> TempDir {
            let p = std::env::temp_dir().join(format!(
                "bgs-hs-{tag}-{}-{}",
                std::process::id(),
                bugsee_core::util::random_hex(4)
            ));
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn gid() -> GenerationId {
        GenerationId::new(1_001, 4242)
    }

    /// The data directory of a crashed generation: a capture window and a marker
    /// naming a dead owner, so that recovery takes it for the session of a process
    /// that crashed.
    struct Fixture {
        _tmp: TempDir,
        data: PathBuf,
        crash: PathBuf,
        gate: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Fixture {
            let tmp = TempDir::new(tag);
            let data = tmp.0.join("data");
            let generation = layout::generation_dir(&data, gid());
            let crash = layout::crash_dir(&generation);
            let part = layout::part_dir(&generation, 0);
            std::fs::create_dir_all(&crash).unwrap();
            std::fs::create_dir_all(&part).unwrap();
            let mut bytes = Vec::new();
            record::frame(
                100,
                br#"{"timestamp":100,"level":1,"source":2,"message":"before the end"}"#,
                &mut bytes,
            );
            std::fs::write(part.join("log.bgsfile"), &bytes).unwrap();
            std::fs::write(crash.join(layout::ALIVE_NAME), "0").unwrap();
            // The header evidence the in-process handler writes at a fault.
            store::write_crash_info(
                &crash,
                &store::CrashInfo {
                    signo: 11,
                    pc: 0x1000,
                    ..Default::default()
                },
            )
            .unwrap();
            let gate = tmp.0.join("gate");
            Fixture {
                _tmp: tmp,
                data,
                crash,
                gate,
            }
        }

        fn generation(&self) -> PathBuf {
            layout::generation_dir(&self.data, gid())
        }

        fn marker(&self) -> PathBuf {
            self.crash.join(layout::ALIVE_NAME)
        }

        fn pending(&self) -> recovery::PendingSession {
            recovery::find_pending(&self.data, None)
                .into_iter()
                .find(|p| p.generation == gid())
                .expect("the fixture session is pending")
        }

        fn open_gate(&self) {
            std::fs::write(&self.gate, b"").unwrap();
        }

        fn started(&self) -> PathBuf {
            self.gate.with_extension("started")
        }

        fn lock(&self) -> Probe {
            probe(&self.crash.join(layout::MONITOR_LOCK_NAME))
        }

        fn counter(&self) -> Option<u64> {
            parse::read_progress(&self.crash.join(layout::MONITOR_PROGRESS_NAME))
        }

        fn done(&self) -> bool {
            self.crash.join(layout::MONITOR_DONE_NAME).is_file()
        }

        fn dump_dir(&self) -> PathBuf {
            layout::dump_dir(&self.crash, layout::MONITOR_CLAIMANT)
        }

        /// A monitor for this session, running `engine` (a mode of [`TestEngine`]).
        fn start(&self, engine: &str) -> MonitorHost {
            self.start_with(engine, |_| {})
        }

        /// [`Fixture::start`] with the spawn options changed first.
        fn start_with(&self, engine: &str, change: impl FnOnce(&mut SpawnOptions)) -> MonitorHost {
            std::fs::write(
                std::env::var_os(CONFIG).expect("a config path"),
                format!("{engine}\n{}\n", self.gate.display()),
            )
            .unwrap();
            let mut spawn = SpawnOptions::new(&self.crash, LaunchModel::ReExec);
            spawn.handshake_deadline = PATIENT;
            change(&mut spawn);
            let link = LinkOptions {
                connect_timeout: bugsee_monitor::link::MAX_CONNECT_TIMEOUT,
                // The longest the host waits: a test that holds the dump behind its
                // gate for a while still has the acknowledgement, usually. A test
                // that does hold it longer does not assert it (the dump and its
                // files are what the monitor guarantees; see `acked_or_late`).
                ack_timeout: bugsee_monitor::link::MAX_ACK_TIMEOUT,
                ..LinkOptions::default()
            };
            MonitorHost::start(spawn, link).expect("the monitor starts")
        }
    }

    /// Make the generation look untouched for an hour, so the orphan sweep (which
    /// leaves young directories alone) considers it.
    fn age_generation(f: &Fixture) {
        let when = std::time::SystemTime::now() - Duration::from_secs(3600);
        for dir in [&f.crash, &f.generation()] {
            #[cfg(windows)]
            let handle = {
                use std::os::windows::fs::OpenOptionsExt;
                // A directory needs backup semantics, and writing attributes.
                std::fs::OpenOptions::new()
                    .access_mode(0x100)
                    .custom_flags(0x0200_0000)
                    .open(dir)
                    .unwrap()
            };
            #[cfg(not(windows))]
            let handle = std::fs::File::open(dir).unwrap();
            handle.set_modified(when).unwrap();
        }
    }

    fn wait_for(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        done()
    }

    fn event(seq: u64) -> CrashEvent {
        CrashEvent {
            kind: EventKind::Signal,
            origin: Origin::Fault,
            may_recover: false,
            frames: FrameDemand::Full,
            signo: 11,
            code: 1,
            native_code: 0,
            address: 0,
            pc: 0,
            fp: 0,
            sp: 0,
            tid: 1,
            fault_seq: seq,
            time_ms: 0,
            saved: std::ptr::null(),
            ctx: std::ptr::null(),
        }
    }

    /// Send the fatal record from another thread (the host blocks until the
    /// monitor answers).
    fn commit_in_background(host: &MonitorHost, seq: u64) -> std::thread::JoinHandle<Outcome> {
        let sink = host.sink();
        std::thread::spawn(move || sink.commit(&event(seq), Ticket::NONE))
    }

    /// The outcome of a record that a gate held up: the monitor answers when the dump
    /// is done, and the host stops waiting after its acknowledgement timeout (at most
    /// three seconds), which a loaded machine can exceed while the test is busy. Both
    /// are correct; the files are what is asserted.
    fn acked_or_late(outcome: Outcome) {
        assert!(
            matches!(outcome, Outcome::Done | Outcome::TimedOut),
            "{outcome:?}"
        );
    }

    fn launch(data: &Path, transport: &Arc<MockTransport>) -> Recorder {
        Recorder::launch(RecorderConfig::new(data, "T"), transport.clone()).unwrap()
    }

    /// A launch whose recovery attaches a dump the monitor made at level `Stacks`.
    fn launch_attaching(data: &Path, transport: &Arc<MockTransport>) -> Recorder {
        let mut config = RecorderConfig::new(data, "T");
        config.dump_level = recovery::DumpLevel::Stacks;
        Recorder::launch(config, transport.clone()).unwrap()
    }

    /// The `type` of every file in an uploaded bundle's manifest.
    fn bundle_types(bundle: &[u8]) -> Vec<String> {
        use std::io::Read;
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bundle.to_vec())).unwrap();
        let mut bytes = Vec::new();
        zip.by_name("manifest.json")
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["type"].as_str().unwrap().to_owned())
            .collect()
    }

    fn uploads(t: &MockTransport) -> usize {
        t.uploaded_bundles.lock().unwrap().len()
    }

    /// A clock reading `ms` after now, on the reader's own clock.
    fn clock() -> impl Fn(u64) -> Stamp {
        let now = Stamp::now();
        move |ms| Stamp {
            ms: now.ms + ms,
            ..now.clone()
        }
    }

    /// Make the reservation look old, as if the monitor had started long ago.
    fn age_reservation(crash: &Path) {
        let mut then = Stamp::now();
        then.ms = then.ms.saturating_sub(60_000);
        store::write_monitor_start_record(
            crash,
            &MonitorStart {
                stamp: then,
                wall_ms: 0,
            },
        )
        .unwrap();
    }

    fn age_observation(crash: &Path, ago_ms: u64) {
        let mut then = Stamp::now();
        then.ms = then.ms.saturating_sub(ago_ms);
        store::write_stall(
            crash,
            &StallRecord {
                first: then.clone(),
                progress: None,
                changed: then,
            },
        )
        .unwrap();
    }

    // ------------------------------------------------------------------------
    // The tests.
    // ------------------------------------------------------------------------

    /// The monitor takes its lock before it says it is ready, holds it for as long
    /// as it runs, and writes the done marker last: after `shutdown`, never before.
    fn the_lock_is_held_while_the_monitor_runs_and_done_comes_last() {
        let f = Fixture::new("lifecycle");
        assert_eq!(f.lock(), Probe::Vanished);
        let host = f.start("noop");
        // `start` returns once the monitor confirmed: the lock was taken before that.
        assert_eq!(f.lock(), Probe::Held);
        assert!(!f.done());
        // Heartbeats and a record that makes no dump do not finish it.
        assert!(host.heartbeat(1, 1, 0));
        assert_eq!(
            host.sink().commit(&event(1), Ticket::NONE),
            Outcome::Done,
            "no dump is not a failure"
        );
        assert_eq!(f.lock(), Probe::Held);
        assert!(!f.done());
        // Recovery sees a live writer, and not a stalled one.
        assert_eq!(recovery::writer_state(&f.pending()), WriterState::Active);

        assert!(host.shutdown(PATIENT));
        assert!(wait_for(PATIENT, || f.lock() == Probe::Free));
        assert!(f.done(), "the done marker is there once the lock is free");
        assert!(
            !f.dump_dir().exists(),
            "an engine that wrote nothing publishes nothing"
        );
        assert_eq!(recovery::writer_state(&f.pending()), WriterState::Gone);
    }

    /// A relaunch that starts while the monitor is working does not deliver the
    /// session, does not delete anything, and delivers it once, with the dump the
    /// monitor made, after the monitor ended. Both sides are the real code.
    fn a_relaunch_waits_for_a_monitor_that_is_alive_and_progressing() {
        let f = Fixture::new("relaunch");
        let host = f.start_with("progress", |s| s.dump_level = DumpLevel::Stacks);
        let commit = commit_in_background(&host, 1);
        assert!(wait_for(PATIENT, || f.started().exists()));

        // The counter moves while the engine waits: the monitor shows progress.
        assert!(wait_for(PATIENT, || f.counter().is_some()));
        let first = f.counter().unwrap();
        assert!(
            wait_for(PATIENT, || f.counter().unwrap() > first),
            "the counter keeps moving while the monitor works"
        );

        // Recovery's own clock, moved ten seconds on: a counter that moved since the
        // last look restarts the quiet interval, so a working monitor is never given
        // up on. (Before any relaunch, which would take its own looks.)
        let p = f.pending();
        let at = clock();
        assert_eq!(recovery::writer_state_at(&p, &at(0)), WriterState::Active);
        let seen = f.counter().unwrap();
        assert!(wait_for(PATIENT, || f.counter().unwrap() > seen));
        assert_eq!(
            recovery::writer_state_at(&p, &at(10_500)),
            WriterState::Active,
            "a counter that moved restarts the quiet interval"
        );

        // The host is gone (this fixture's marker names a dead owner); a relaunch
        // finds the session, and the monitor is waited for.
        let transport = Arc::new(MockTransport::default());
        let recorder = launch_attaching(&f.data, &transport);
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(uploads(&transport), 0, "a live monitor is waited for");
        assert!(f.marker().exists(), "nothing was released or deleted");
        assert!(f.crash.join(layout::CRASH_INFO_NAME).exists());
        assert_eq!(recovery::writer_state(&f.pending()), WriterState::Active);

        // The dump finishes, the monitor acknowledges, and the host ends.
        f.open_gate();
        acked_or_late(commit.join().unwrap());
        assert!(wait_for(PATIENT, || f
            .dump_dir()
            .join(layout::CRASH_DONE_NAME)
            .is_file()));
        assert!(f.dump_dir().join(layout::MINIDUMP_NAME).is_file());
        assert!(host.shutdown(PATIENT));
        assert!(wait_for(PATIENT, || f.done() && f.lock() == Probe::Free));

        assert!(wait_for(PATIENT, || uploads(&transport) == 1));
        // The report carries the dump the monitor made while recovery waited for it,
        // not only the header evidence a recovery that gave up would have used.
        let types = bundle_types(&transport.uploaded_bundles.lock().unwrap()[0]);
        assert!(types.iter().any(|t| t == "minidump"), "{types:?}");
        drop(recorder);
        assert!(!f.marker().exists(), "delivered once, then released");
        // A second launch does not deliver it again.
        let again = Arc::new(MockTransport::default());
        let recorder = launch(&f.data, &again);
        assert!(recorder.flush(Duration::from_secs(5)));
        assert_eq!(uploads(&again), 0);
        drop(recorder);
    }

    /// A monitor whose dump call is blocked stops advancing the stamp, so recovery
    /// stops waiting for it after the quiet interval, releases the session (never
    /// deletes it), and the monitor, resuming later, writes into a released session
    /// without anything being deleted under it.
    fn a_wedged_monitor_is_given_up_on_and_its_late_dump_lands_in_a_released_session() {
        let f = Fixture::new("wedged");
        let host = f.start("wedge");
        let commit = commit_in_background(&host, 1);
        assert!(wait_for(PATIENT, || f.started().exists()));
        assert!(wait_for(PATIENT, || f.counter().is_some()));
        // Long enough for a timer-driven stamp, if there were one, to have moved
        // the counter several times over.
        std::thread::sleep(PROGRESS_QUIET);
        let frozen = f.counter();

        let p = f.pending();
        let at = clock();
        assert_eq!(recovery::writer_state_at(&p, &at(0)), WriterState::Active);
        assert_eq!(
            recovery::writer_state_at(&p, &at(9_000)),
            WriterState::Active
        );
        assert_eq!(
            recovery::writer_state_at(&p, &at(10_500)),
            WriterState::Stalled,
            "no tick, no progress: the stamp is not driven by a timer"
        );
        std::thread::sleep(PROGRESS_QUIET);
        assert_eq!(f.counter(), frozen, "the stamp did not move on its own");

        // Recovery gives up: reports from the header evidence and releases.
        age_observation(&f.crash, 31_000);
        let transport = Arc::new(MockTransport::default());
        let recorder = launch(&f.data, &transport);
        assert!(wait_for(PATIENT, || uploads(&transport) == 1));
        assert!(wait_for(PATIENT, || !f.marker().exists()));
        assert!(recorder.flush(Duration::from_secs(5)));
        assert!(f.generation().exists(), "released, never deleted");
        // The sweep leaves it alone while the monitor holds its lock.
        age_generation(&f);
        recovery::gc_orphans(&f.data, None);
        assert!(f.generation().exists());
        assert_eq!(f.lock(), Probe::Held);

        // The monitor resumes (the blocked call returns) and finishes its dump.
        f.open_gate();
        let _ = commit.join().unwrap();
        assert!(wait_for(PATIENT, || f
            .dump_dir()
            .join(layout::CRASH_DONE_NAME)
            .is_file()));
        assert!(!f.marker().exists(), "the session is still released");
        assert!(f.generation().exists(), "nothing was deleted under it");
        // The report was already made from what existed at the cap: nothing more is
        // delivered for the late dump.
        drop(recorder);
        let again = Arc::new(MockTransport::default());
        let recorder = launch(&f.data, &again);
        assert!(recorder.flush(Duration::from_secs(5)));
        assert_eq!(uploads(&again), 0);
        drop(recorder);

        assert!(host.shutdown(PATIENT));
        assert!(wait_for(PATIENT, || f.lock() == Probe::Free));
        // Only now may the sweep take the directory.
        assert!(wait_for(PATIENT, || {
            age_generation(&f);
            recovery::gc_orphans(&f.data, None);
            !f.generation().exists()
        }));
    }

    /// A monitor that is stopped (not wedged in a call: the whole process) shows no
    /// progress either, and is given up on the same way. Unix only: there is no
    /// portable way to stop a process.
    #[cfg(unix)]
    fn a_stopped_monitor_is_given_up_on() {
        let f = Fixture::new("stopped");
        let host = f.start("progress");
        let commit = commit_in_background(&host, 1);
        assert!(wait_for(PATIENT, || f.started().exists()));
        // It is working: the counter moves.
        assert!(wait_for(PATIENT, || f.counter().is_some()));
        let seen = f.counter().unwrap();
        assert!(wait_for(PATIENT, || f.counter().unwrap() > seen));

        let pid = host.monitor_pid().unwrap() as libc::pid_t;
        /// Lets the monitor run again however the test ends, so a failed assertion
        /// does not leave it stopped.
        struct Resume(libc::pid_t);
        impl Drop for Resume {
            fn drop(&mut self) {
                // SAFETY: signals the monitor this test started.
                unsafe { libc::kill(self.0, libc::SIGCONT) };
            }
        }
        let _resume = Resume(pid);
        // SAFETY: signals the monitor this test started.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        // What it had written before it stopped is all it will write.
        std::thread::sleep(PROGRESS_QUIET);
        let frozen = f.counter();
        let p = f.pending();
        let at = clock();
        assert_eq!(recovery::writer_state_at(&p, &at(0)), WriterState::Active);
        assert_eq!(
            recovery::writer_state_at(&p, &at(10_500)),
            WriterState::Stalled
        );
        std::thread::sleep(PROGRESS_QUIET);
        assert_eq!(f.counter(), frozen);
        drop(_resume);
        f.open_gate();
        acked_or_late(commit.join().unwrap());
        assert!(host.shutdown(PATIENT));
        assert!(wait_for(PATIENT, || f.lock() == Probe::Free));
    }

    /// A monitor killed at each step leaves what recovery can read, and never a
    /// done marker it did not write.
    fn a_monitor_killed_at_each_step_leaves_recovery_what_it_needs() {
        // Idle, never handled anything: the reservation (left young by the start)
        // is what recovery sees at first; once it is old, no writer remains and the
        // header evidence is reported.
        {
            let f = Fixture::new("kill-idle");
            let host = f.start("noop");
            host.kill_monitor();
            assert!(wait_for(PATIENT, || f.lock() == Probe::Free));
            assert!(!f.done());
            age_reservation(&f.crash);
            assert_eq!(recovery::writer_state(&f.pending()), WriterState::Gone);
            let transport = Arc::new(MockTransport::default());
            let recorder = launch(&f.data, &transport);
            assert!(wait_for(PATIENT, || uploads(&transport) == 1));
            drop(recorder);
            drop(host);
        }
        // Mid-dump: the claim is abandoned and a staging directory stands, which
        // nothing reads; the header evidence is reported at once.
        {
            let f = Fixture::new("kill-mid");
            let host = f.start("wedge");
            let commit = commit_in_background(&host, 1);
            assert!(wait_for(PATIENT, || f.started().exists()));
            host.kill_monitor();
            let _ = commit.join().unwrap();
            assert!(wait_for(PATIENT, || f.lock() == Probe::Free));
            assert!(!f.done());
            assert!(layout::dump_tmp(&f.crash, layout::MONITOR_CLAIMANT).is_dir());
            assert!(!f.dump_dir().exists());
            age_reservation(&f.crash);
            assert_eq!(recovery::writer_state(&f.pending()), WriterState::Gone);
            let transport = Arc::new(MockTransport::default());
            let recorder = launch(&f.data, &transport);
            assert!(wait_for(PATIENT, || uploads(&transport) == 1));
            drop(recorder);
            drop(host);
        }
        // After the dump was published but before the done marker: the dump is
        // complete (its own marker is inside it) and is used.
        {
            let f = Fixture::new("kill-after-dump");
            let host = f.start("dump");
            assert_eq!(host.sink().commit(&event(1), Ticket::NONE), Outcome::Done);
            assert!(f.dump_dir().join(layout::CRASH_DONE_NAME).is_file());
            host.kill_monitor();
            assert!(wait_for(PATIENT, || f.lock() == Probe::Free));
            assert!(!f.done(), "killed before its last write");
            age_reservation(&f.crash);
            assert_eq!(recovery::writer_state(&f.pending()), WriterState::Gone);
            assert!(f.pending().minidump.is_some(), "the dump overlay is found");
            let transport = Arc::new(MockTransport::default());
            let recorder = launch(&f.data, &transport);
            assert!(wait_for(PATIENT, || uploads(&transport) == 1));
            drop(recorder);
            drop(host);
        }
        // After the done marker: a finished monitor.
        {
            let f = Fixture::new("kill-after-done");
            let host = f.start("dump");
            assert_eq!(host.sink().commit(&event(1), Ticket::NONE), Outcome::Done);
            assert!(host.shutdown(PATIENT));
            assert!(wait_for(PATIENT, || f.done() && f.lock() == Probe::Free));
            assert_eq!(recovery::writer_state(&f.pending()), WriterState::Gone);
            let transport = Arc::new(MockTransport::default());
            let recorder = launch(&f.data, &transport);
            assert!(wait_for(PATIENT, || uploads(&transport) == 1));
            drop(recorder);
        }
    }

    /// Two monitors never serve one session: a second start for a session whose
    /// monitor is alive is refused before it touches anything of the first one's
    /// files. (Two starts that raced: `a_raced_second_monitor_refuses_itself`.)
    fn a_second_monitor_for_one_session_is_refused() {
        let f = Fixture::new("two");
        let host = f.start("progress");
        let commit = commit_in_background(&host, 1);
        assert!(wait_for(PATIENT, || f.started().exists()));
        let before = f.counter();
        let reservation = std::fs::read(f.crash.join(layout::MONITOR_START_NAME)).unwrap();
        // A sentinel the refused start would remove if it touched the files (the
        // done marker of a dead predecessor is removed by a start that proceeds).
        std::fs::write(f.crash.join(layout::MONITOR_DONE_NAME), b"sentinel").unwrap();
        let mut opts = SpawnOptions::new(&f.crash, LaunchModel::ReExec);
        opts.handshake_deadline = PATIENT;
        match spawn_monitor(&opts) {
            Err(SpawnError::Busy) => {}
            other => panic!("a second monitor must be refused: {other:?}"),
        }
        // The first is untouched: still holding the lock, its reservation as it
        // was, not marked done, still working, and finishes its dump.
        assert_eq!(f.lock(), Probe::Held);
        assert_eq!(
            std::fs::read(f.crash.join(layout::MONITOR_START_NAME)).unwrap(),
            reservation
        );
        assert!(
            f.crash.join(layout::MONITOR_DONE_NAME).is_file(),
            "the refused start left the files alone"
        );
        std::fs::remove_file(f.crash.join(layout::MONITOR_DONE_NAME)).unwrap();
        assert!(
            wait_for(PATIENT, || f.counter() > before),
            "the first monitor is still working"
        );
        f.open_gate();
        acked_or_late(commit.join().unwrap());
        assert!(wait_for(PATIENT, || f
            .dump_dir()
            .join(layout::CRASH_DONE_NAME)
            .is_file()));
        assert!(host.shutdown(PATIENT));
    }

    /// Two starts that raced: the second monitor process finds the lock held,
    /// exits with its own code, and the host side reports `Busy` and leaves the
    /// first monitor's reservation and work alone.
    fn a_raced_second_monitor_refuses_itself() {
        let f = Fixture::new("raced");
        let host = f.start("progress");
        let commit = commit_in_background(&host, 1);
        assert!(wait_for(PATIENT, || f.started().exists()));
        let before = f.counter();
        let mut opts = SpawnOptions::new(&f.crash, LaunchModel::ReExec);
        opts.handshake_deadline = PATIENT;
        opts.skip_busy_probe = true;
        match spawn_monitor(&opts) {
            Err(SpawnError::Busy) => {}
            other => panic!("the raced monitor must refuse itself: {other:?}"),
        }
        assert_eq!(f.lock(), Probe::Held);
        assert!(
            f.crash.join(layout::MONITOR_START_NAME).is_file(),
            "the live monitor's reservation stays"
        );
        assert!(wait_for(PATIENT, || f.counter() > before));
        f.open_gate();
        acked_or_late(commit.join().unwrap());
        assert!(host.shutdown(PATIENT));
    }

    /// A replacement monitor reuses the session: it takes the lock the dead one
    /// left, drops the dead one's done marker, and carries the counter on past the
    /// value recovery may have last read.
    fn a_replacement_monitor_reuses_the_lock_and_the_counter() {
        let f = Fixture::new("reuse");
        let host = f.start("dump");
        host.kill_monitor();
        // (No wait for the lock to read free: the host's replacement does that
        // itself, which is the path under test.)
        // What a predecessor that got further could have left.
        store::write_monitor_done(&f.crash).unwrap();
        store::write_monitor_progress(&f.crash, 7).unwrap();
        // Recovery saw 7 on an earlier pass.
        age_observation(&f.crash, 0);
        let mut rec = parse::read_stall(
            &f.crash
                .join(layout::recover_stall_name(Stamp::now().kind.as_str())),
        )
        .unwrap();
        rec.progress = Some(7);
        store::write_stall(&f.crash, &rec).unwrap();

        // The first tick that sees the monitor gone replaces it: a replacement that
        // met its predecessor's lock still held would have been refused, and the
        // tick would say `Down`.
        assert_eq!(
            tick_until(&host, |t| t != Tick::Healthy),
            Tick::Restarted,
            "the host replaces the killed monitor"
        );
        assert_eq!(f.lock(), Probe::Held);
        // (Removed by the host on its way to the spawn, and again by the monitor as
        // soon as it holds the lock; the second is the unit test of `Session::open`.)
        assert!(!f.done(), "the dead monitor's done marker is gone");
        assert_eq!(f.counter(), Some(7), "starting writes no counter");
        assert_eq!(host.sink().commit(&event(1), Ticket::NONE), Outcome::Done);
        assert!(f.counter().unwrap() > 7, "the counter carried on");
        // Recovery's stored 7 differs from the file now: the quiet interval restarts.
        let p = f.pending();
        let at = clock();
        assert_eq!(
            recovery::writer_state_at(&p, &at(10_500)),
            WriterState::Active
        );
        assert!(host.shutdown(PATIENT));
        assert!(wait_for(PATIENT, || f.done() && f.lock() == Probe::Free));
    }

    /// The dump level and the size cap the host chose reach the monitor: at `Off`
    /// the engine does not run at all (and the lock and the done marker are still
    /// the monitor's), and an over-cap dump publishes nothing.
    fn the_dump_level_and_cap_of_the_host_reach_the_monitor() {
        use bugsee_monitor::DumpSizeCap;
        let f = Fixture::new("level");
        let host = f.start_with("progress", |s| s.dump_level = DumpLevel::Off);
        assert_eq!(host.sink().commit(&event(1), Ticket::NONE), Outcome::Done);
        assert!(
            !f.started().exists(),
            "at level off the engine is never started"
        );
        assert!(!f.dump_dir().exists());
        assert!(!f.crash.join(layout::DUMP_CLAIM_NAME).exists());
        assert!(host.shutdown(PATIENT));
        assert!(wait_for(PATIENT, || f.done() && f.lock() == Probe::Free));

        let f = Fixture::new("cap");
        // The engine writes 10 bytes; the cap is 4.
        let host = f.start_with("dump", |s| s.dump_cap = DumpSizeCap::new(4));
        assert_eq!(host.sink().commit(&event(1), Ticket::NONE), Outcome::Done);
        assert!(!f.dump_dir().exists(), "an over-cap dump is dropped");
        assert!(!layout::dump_tmp(&f.crash, layout::MONITOR_CLAIMANT).exists());
        // The header evidence is untouched.
        assert!(f.crash.join(layout::CRASH_INFO_NAME).is_file());
        assert!(host.shutdown(PATIENT));
        assert!(wait_for(PATIENT, || f.done() && f.lock() == Probe::Free));

        // Under the cap, with the level the host chose recorded in the dump's own
        // marker (recovery's attach gate reads it).
        let f = Fixture::new("level-stacks");
        let host = f.start_with("dump", |s| s.dump_level = DumpLevel::Stacks);
        assert_eq!(host.sink().commit(&event(1), Ticket::NONE), Outcome::Done);
        let done = std::fs::read_to_string(f.dump_dir().join(layout::CRASH_DONE_NAME)).unwrap();
        assert!(done.contains("level=stacks"), "{done}");
        assert!(host.shutdown(PATIENT));
    }

    /// The session directory is collected while the monitor is in its dump: the
    /// monitor writes nothing into the place, brings nothing back, and writes no
    /// done marker.
    fn a_session_collected_mid_dump_gets_nothing_back() {
        let f = Fixture::new("collected");
        let host = f.start("wedge");
        let commit = commit_in_background(&host, 1);
        assert!(wait_for(PATIENT, || f.started().exists()));
        std::fs::remove_dir_all(&f.crash).unwrap();
        // Longer than the interval at which the monitor looks for its directory.
        std::thread::sleep(Duration::from_millis(200));
        f.open_gate();
        let _ = commit.join().unwrap();
        assert!(host.shutdown(PATIENT));
        // The dump's last write was refused (it ended there), not merely never
        // published.
        assert!(
            f.gate.with_extension("aborted").exists(),
            "the dump kept writing into a collected session"
        );
        // The monitor ended; nothing of it exists where the session was.
        assert!(!f.crash.exists(), "nothing was brought back");
    }

    fn tick_until(host: &MonitorHost, ok: impl Fn(Tick) -> bool) -> Tick {
        let end = Instant::now() + PATIENT;
        loop {
            let t = host.tick();
            if ok(t) || Instant::now() > end {
                return t;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A clock that stepped (or a different boot) between observations starts a
    /// new observation instead of reading the monitor as stalled, and the monitor's
    /// stamp holds no time that a step could make stale.
    fn a_clock_change_cannot_make_a_working_monitor_look_stalled() {
        let f = Fixture::new("clock");
        let host = f.start("progress");
        let commit = commit_in_background(&host, 1);
        assert!(wait_for(PATIENT, || f.started().exists()));
        assert!(wait_for(PATIENT, || f.counter().is_some()));
        // The stamp is a plain counter.
        let raw = std::fs::read_to_string(f.crash.join(layout::MONITOR_PROGRESS_NAME)).unwrap();
        assert!(raw.trim().chars().all(|c| c.is_ascii_digit()), "{raw:?}");

        let p = f.pending();
        let now = Stamp::now();
        // A first observation stamped in the future (the clock stepped back) and
        // one from another boot are both started afresh. (On the Windows tick clock
        // a lower reading is a reboot, which recovery reads as the monitor being
        // gone: that case belongs to the recovery tests, not to a live monitor.)
        let mut stamps = vec![Stamp {
            boot_id: "another-boot".into(),
            ..now.clone()
        }];
        if now.kind != bugsee_evidence::bootclock::ClockKind::Tick {
            stamps.push(Stamp {
                ms: now.ms + 3_600_000,
                ..now.clone()
            });
        }
        for first in stamps {
            store::write_stall(
                &f.crash,
                &StallRecord {
                    first: first.clone(),
                    progress: Some(0),
                    changed: first.clone(),
                },
            )
            .unwrap();
            assert_eq!(
                recovery::writer_state_at(&p, &Stamp::now()),
                WriterState::Active,
                "first observation {first:?}"
            );
        }
        f.open_gate();
        acked_or_late(commit.join().unwrap());
        assert!(host.shutdown(PATIENT));
    }

    /// A forked child of the host holds copies of the descriptors. Its attempt to
    /// send a record is stopped on the host side (the link is the parent's, and the
    /// child is another pid); a record that did reach the monitor under another pid
    /// is refused by the monitor too (a unit test of the server, which also shows
    /// the handler is never called for it). Either way the monitor writes no claim,
    /// no counter and no dump for the child, and the host's own record still works.
    #[cfg(unix)]
    fn a_fork_child_causes_no_monitor_writes() {
        let f = Fixture::new("fork");
        let host = f.start("dump");
        // SAFETY: the child only sends one record and `_exit`s.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = match host.sink().commit(&event(9), Ticket::NONE) {
                Outcome::Done => 9,
                _ => 0,
            };
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: waits for the child just created.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        assert!(!f.crash.join(layout::DUMP_CLAIM_NAME).exists());
        assert!(!f.dump_dir().exists());
        assert_eq!(f.counter(), None);
        assert_eq!(f.lock(), Probe::Held);
        // The host's own record still gets its dump.
        assert_eq!(host.sink().commit(&event(1), Ticket::NONE), Outcome::Done);
        assert!(f.dump_dir().join(layout::CRASH_DONE_NAME).is_file());
        assert!(host.shutdown(PATIENT));
    }

    pub fn main() {
        // The one place the environment is written: before any thread exists, and
        // inherited by every monitor the tests start (the child finds it set).
        let made_config = std::env::var_os(CONFIG).is_none();
        if made_config {
            let path = std::env::temp_dir().join(format!("bgs-hs-config-{}", std::process::id()));
            std::env::set_var(CONFIG, path);
        }
        // The re-executed child: become the monitor, with the engine the host chose.
        run_if_monitor_with_engine(engine_from_env);
        // Still here with the role variable set: a monitor that was not one (its
        // claim failed). It must not run the suite again.
        if std::env::var_os(bugsee_monitor::ROLE_ENV).is_some() {
            std::process::exit(2);
        }

        #[allow(unused_mut)]
        let mut tests: Vec<(&str, fn())> = vec![
            (
                "the_lock_is_held_while_the_monitor_runs_and_done_comes_last",
                the_lock_is_held_while_the_monitor_runs_and_done_comes_last,
            ),
            (
                "a_relaunch_waits_for_a_monitor_that_is_alive_and_progressing",
                a_relaunch_waits_for_a_monitor_that_is_alive_and_progressing,
            ),
            (
                "a_wedged_monitor_is_given_up_on_and_its_late_dump_lands_in_a_released_session",
                a_wedged_monitor_is_given_up_on_and_its_late_dump_lands_in_a_released_session,
            ),
            (
                "a_monitor_killed_at_each_step_leaves_recovery_what_it_needs",
                a_monitor_killed_at_each_step_leaves_recovery_what_it_needs,
            ),
            (
                "a_second_monitor_for_one_session_is_refused",
                a_second_monitor_for_one_session_is_refused,
            ),
            (
                "a_raced_second_monitor_refuses_itself",
                a_raced_second_monitor_refuses_itself,
            ),
            (
                "a_replacement_monitor_reuses_the_lock_and_the_counter",
                a_replacement_monitor_reuses_the_lock_and_the_counter,
            ),
            (
                "the_dump_level_and_cap_of_the_host_reach_the_monitor",
                the_dump_level_and_cap_of_the_host_reach_the_monitor,
            ),
            (
                "a_clock_change_cannot_make_a_working_monitor_look_stalled",
                a_clock_change_cannot_make_a_working_monitor_look_stalled,
            ),
        ];
        tests.push((
            "a_session_collected_mid_dump_gets_nothing_back",
            a_session_collected_mid_dump_gets_nothing_back,
        ));
        #[cfg(unix)]
        {
            tests.push((
                "a_stopped_monitor_is_given_up_on",
                a_stopped_monitor_is_given_up_on,
            ));
            tests.push((
                "a_fork_child_causes_no_monitor_writes",
                a_fork_child_causes_no_monitor_writes,
            ));
        }

        let filter: Vec<String> = std::env::args()
            .skip(1)
            .filter(|a| !a.starts_with('-'))
            .collect();
        let failed = Mutex::new(Vec::new());
        for (name, test) in tests {
            if !filter.is_empty() && !filter.iter().any(|f| name.contains(f.as_str())) {
                continue;
            }
            let started = Instant::now();
            let result = std::panic::catch_unwind(test);
            match result {
                Ok(()) => println!(
                    "test {name} ... ok ({:.1}s)",
                    started.elapsed().as_secs_f32()
                ),
                Err(_) => {
                    println!("test {name} ... FAILED");
                    failed.lock().unwrap().push(name);
                }
            }
        }
        let failed = failed.into_inner().unwrap();
        if made_config {
            if let Some(path) = std::env::var_os(CONFIG) {
                let _ = std::fs::remove_file(path);
            }
        }
        if !failed.is_empty() {
            eprintln!("failed: {failed:?}");
            std::process::exit(1);
        }
    }
}
