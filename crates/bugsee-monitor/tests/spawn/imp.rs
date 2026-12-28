//
//  spawn.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Process-level tests of spawn and reap.
//!
//! This test binary is its own helper: started with the hidden role argument it
//! acts as a monitor, a monitor that never diverts, a stuck one, a probe that
//! reports its inherited state, or a host that spawns a monitor and reports the
//! pid. The behaviour comes from `BGS_TEST_MODE`, which a test sets in its own
//! environment before spawning (the monitor inherits the host's environment).
//!
//! It has its own `main` (`harness = false`) because the tests change the
//! process-wide signal state and must run one at a time on the main thread.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use bugsee_monitor::{
    run_if_monitor, spawn_monitor, ExitStatus, LaunchModel, MonitorProcess, SpawnError,
    SpawnOptions, SpawnPath, ROLE_ARG, ROLE_ENV,
};

const MONITOR_BIN: &str = env!("CARGO_BIN_EXE_bugsee-monitor");

/// The longest a test waits for a monitor it expects to start (or to finish). It
/// is a hang guard, not an expectation: a healthy start takes a fraction of a
/// second and every wait here returns as soon as its condition holds, so the value
/// costs nothing unless something is broken. It is long because a busy machine can
/// hold a monitor back for tens of seconds: the Windows spawn creates the process
/// below normal priority, so on a saturated host its first instruction can wait
/// behind every other busy process (measured with eight busy threads on eight cores:
/// 22 s for one start, and some starts not done after 30 s).
/// A deadline shorter than that fails a test of a working monitor, and says
/// nothing about the code.
const PATIENT: Duration = Duration::from_secs(120);

/// How long a helper process that is meant to be ended by the code under test
/// stays alive on its own. It is well over [`PATIENT`], so that a wait for it to
/// end can only be satisfied by it being ended, never by it giving up first.
const HELPER_LIFETIME_SECS: &str = "300";
const HELPER_LIFETIME: Duration = Duration::from_secs(300);

// ----------------------------------------------------------------------------
// Before `main`: report the state this process was started in.
//
// The Rust runtime changes signal dispositions and opens nothing, but it does run
// before `main`, so the report is taken from a constructor, which sees exactly what
// the spawner handed over.
// ----------------------------------------------------------------------------

#[cfg(unix)]
mod startup_probe {
    use std::ffi::c_int;

    extern "C" fn init() {
        let Ok(path) = std::env::var("BGS_TEST_REPORT") else {
            return;
        };
        if std::env::var("BGS_TEST_MODE").as_deref() != Ok("probe") {
            return;
        }
        let mut out = String::new();
        // SAFETY: plain queries on this process's own state, with valid
        // out-parameters.
        unsafe {
            let mut cur: libc::sigset_t = std::mem::zeroed();
            libc::sigprocmask(libc::SIG_BLOCK, std::ptr::null(), &mut cur);
            let mut blocked = Vec::new();
            let mut nondefault = Vec::new();
            for sig in 1..32 as c_int {
                if sig == libc::SIGKILL || sig == libc::SIGSTOP {
                    continue;
                }
                if libc::sigismember(&cur, sig) == 1 {
                    blocked.push(sig);
                }
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, std::ptr::null(), &mut old) == 0
                    && old.sa_sigaction != libc::SIG_DFL
                {
                    nondefault.push(sig);
                }
            }
            out.push_str(&format!("blocked={blocked:?}\nnondefault={nondefault:?}\n"));

            let mut nul: libc::stat = std::mem::zeroed();
            libc::stat(c"/dev/null".as_ptr(), &mut nul);
            let mut fds = Vec::new();
            for fd in 0..1024 {
                if libc::fcntl(fd, libc::F_GETFD) < 0 {
                    continue;
                }
                let mut st: libc::stat = std::mem::zeroed();
                libc::fstat(fd, &mut st);
                let kind = if (st.st_mode & libc::S_IFMT) == libc::S_IFIFO {
                    "pipe"
                } else if (st.st_mode & libc::S_IFMT) == libc::S_IFCHR && st.st_rdev == nul.st_rdev
                {
                    "null"
                } else {
                    "other"
                };
                fds.push(format!("{fd}:{kind}"));
            }
            out.push_str(&format!("fds={}\n", fds.join(",")));
            out.push_str(&format!(
                "session_leader={}\n",
                libc::getsid(0) == libc::getpid()
            ));
        }
        let _ = std::fs::write(path, out);
    }

    #[cfg_attr(target_os = "linux", link_section = ".init_array")]
    #[cfg_attr(target_os = "macos", link_section = "__DATA,__mod_init_func")]
    #[used]
    static INIT: extern "C" fn() = init;
}

// ----------------------------------------------------------------------------
// Helper roles
// ----------------------------------------------------------------------------

fn write_marker_text(text: &str) {
    if let Ok(p) = std::env::var("BGS_TEST_MARKER") {
        let _ = fs::write(p, text);
    }
}

/// Start a long-lived worker of this process and return its pid. On Unix a `sleep`;
/// on Windows this binary again, as a helper that only sleeps.
#[allow(clippy::zombie_processes)]
fn start_worker() -> u32 {
    #[cfg(unix)]
    {
        Command::new("sleep")
            .arg(HELPER_LIFETIME_SECS)
            .spawn()
            .expect("sleep")
            .id()
    }
    #[cfg(windows)]
    {
        // The role argument sends it to `helper_main`; the mode says what to do.
        let role = std::env::args()
            .find(|a| a.starts_with(ROLE_ARG))
            .expect("the role argument");
        Command::new(std::env::current_exe().unwrap())
            .arg(role)
            .env("BGS_TEST_MODE", "sleeper")
            .spawn()
            .expect("worker")
            .id()
    }
}

fn helper_main() {
    let mode = std::env::var("BGS_TEST_MODE").unwrap_or_default();
    let write_marker = || {
        if let Ok(p) = std::env::var("BGS_TEST_MARKER") {
            let _ = fs::write(p, std::process::id().to_string());
        }
    };
    match mode.as_str() {
        // Does not call `run_if_monitor`: an application that carries on.
        "nodivert" => {
            write_marker();
            std::thread::sleep(HELPER_LIFETIME);
        }
        "stop" => {
            write_marker();
            #[cfg(unix)]
            // SAFETY: stops this process.
            unsafe {
                libc::raise(libc::SIGSTOP)
            };
            std::thread::sleep(HELPER_LIFETIME);
        }
        "exit" => std::process::exit(7),
        // A monitor that is slow to start.
        "slow" => {
            let ms = std::env::var("BGS_TEST_SLOW_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1500);
            std::thread::sleep(Duration::from_millis(ms));
            run_if_monitor();
        }
        // A non-diverting application whose main process leaves at once, with a
        // worker of its own still running (and holding the inherited descriptors).
        "leader_exits" => {
            #[allow(clippy::zombie_processes)]
            let worker = Command::new("sleep")
                .arg(HELPER_LIFETIME_SECS)
                .spawn()
                .expect("sleep");
            write_marker_text(&worker.id().to_string());
            std::process::exit(0);
        }
        // A non-diverting application that has started a worker of its own.
        "workers" => {
            let worker = start_worker();
            write_marker_text(&format!("{} {}", std::process::id(), worker));
            std::thread::sleep(HELPER_LIFETIME);
        }
        // The worker of the case above, on Windows (which has no `sleep`).
        "sleeper" => std::thread::sleep(HELPER_LIFETIME),
        // A re-exec child that did not divert and runs the host's start-up again,
        // which reaches `spawn_monitor`: it must refuse, never start a grandchild.
        "nested" => {
            let dir = PathBuf::from(std::env::var("BGS_TEST_DIR").unwrap());
            let r = spawn_monitor(&reexec_opts(&dir, Duration::from_secs(5)));
            write_marker_text(&format!("{r:?}"));
            std::thread::sleep(HELPER_LIFETIME);
        }
        "app" => {
            run_if_monitor();
            println!("app ran");
        }
        _ => run_if_monitor(),
    }
}

/// A process that is a host: spawns a monitor, prints its pid, then waits for the
/// test to end it or tell it to drop the monitor.
fn host_main() {
    let dir = PathBuf::from(std::env::var("BGS_HOST_DIR").unwrap());
    let drop_it = std::env::var("BGS_HOST_DROP").is_ok();
    // A host that is first put into a job by its parent waits to be told so.
    if let Ok(gate) = std::env::var("BGS_HOST_GATE") {
        let end = Instant::now() + PATIENT;
        while !Path::new(&gate).exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let mut opts = SpawnOptions::new(
        &dir,
        LaunchModel::SeparateBinary {
            helper: Some(MONITOR_BIN.into()),
        },
    );
    opts.handshake_deadline = PATIENT;
    match spawn_monitor(&opts) {
        Ok(m) => {
            println!("PID {}", m.pid());
            #[cfg(unix)]
            if std::env::var("BGS_HOST_FORK").is_ok() {
                // A forked child inherits the lifeline and keeps it open.
                // SAFETY: the host is single-threaded here; the child only sleeps
                // and exits.
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    std::thread::sleep(HELPER_LIFETIME);
                    // SAFETY: leaves without running the parent's destructors.
                    unsafe { libc::_exit(0) };
                }
                println!("CHILD {pid}");
            }
            if drop_it {
                drop(m);
            }
            let _keep = if drop_it { None } else { Some(()) };
            std::thread::sleep(HELPER_LIFETIME);
        }
        Err(e) => println!("ERR {e}"),
    }
}

// ----------------------------------------------------------------------------
// Utilities
// ----------------------------------------------------------------------------

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bgs-spawn-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn start_file(dir: &Path) -> PathBuf {
    dir.join("monitor_start.bgsmeta")
}

/// Start a second instance that is expected never to confirm the monitor role (a
/// host that does not divert), and make sure the scenario really took place.
///
/// The tests of that hazard read what the second instance wrote to `marker`, which
/// is only there if it got to run before the deadline killed it. On a machine so
/// busy that the process never ran in time there is nothing to check, and that is a
/// slow machine, not a defect: the attempt is repeated with a deadline ten and
/// fifty times as long, and the marker is then required to exist. A product that
/// never starts the second instance still fails, after the last attempt. Returns
/// the last attempt's result, the deadline it used and how long it took.
fn spawn_second_instance(
    dir: &Path,
    marker: &Path,
    deadline: Duration,
) -> (Result<MonitorProcess, SpawnError>, Duration, Duration) {
    std::env::set_var("BGS_TEST_MARKER", marker);
    let mut last = None;
    for factor in [1, 10, 50] {
        let used = deadline * factor;
        let started = Instant::now();
        let r = spawn_monitor(&reexec_opts(dir, used));
        let took = started.elapsed();
        // The file is created before its text is written, so it counts only once
        // it has some.
        let ran = fs::read_to_string(marker).is_ok_and(|t| !t.trim().is_empty());
        // Only a timeout says the instance may not have got to run.
        let timed_out = matches!(r, Err(SpawnError::HandshakeTimeout));
        last = Some((r, used, took));
        if ran || !timed_out {
            break;
        }
        println!("    the second instance did not run within {used:?}; retrying");
    }
    std::env::remove_var("BGS_TEST_MARKER");
    last.expect("at least one attempt")
}

fn set_mode(mode: &str) {
    std::env::set_var("BGS_TEST_MODE", mode);
}

fn reexec_opts(dir: &Path, deadline: Duration) -> SpawnOptions {
    let mut o = SpawnOptions::new(dir, LaunchModel::ReExec);
    o.handshake_deadline = deadline;
    o
}

fn binary_opts(dir: &Path) -> SpawnOptions {
    let mut o = SpawnOptions::new(
        dir,
        LaunchModel::SeparateBinary {
            helper: Some(MONITOR_BIN.into()),
        },
    );
    o.handshake_deadline = PATIENT;
    o
}

/// Whether this kernel and its seccomp profile let `clone3` through (a container
/// with an old profile does not, and the spawn then correctly falls back).
#[cfg(target_os = "linux")]
fn clone3_allowed() -> bool {
    // SAFETY: `clone3` with a null argument block is rejected by the kernel with
    // `EFAULT` or `EINVAL` before it does anything, when it is allowed at all.
    let r = unsafe { libc::syscall(435, std::ptr::null::<u8>(), 0usize) };
    r < 0
        && !matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOSYS) | Some(libc::EPERM)
        )
}

/// The default spawn must use the preferred mechanism wherever it is available,
/// otherwise a broken raw spawn would hide behind the fallback.
fn assert_preferred(path: SpawnPath) {
    #[cfg(target_os = "macos")]
    assert_eq!(path, SpawnPath::PosixSpawn);
    #[cfg(target_os = "linux")]
    if clone3_allowed() {
        assert_eq!(path, SpawnPath::PidfdClone);
    }
    #[cfg(windows)]
    assert_eq!(path, SpawnPath::CreateProcess);
    println!("    spawn path: {path:?}");
}

fn wait_until(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for {what}");
}

/// That the process the spawn just ended is gone. On Unix the kill and the reap are
/// done when `spawn_monitor` returns, so it is checked at once. On Windows ending a
/// process is asynchronous, and a starved one takes a while to be torn down, so the
/// end is waited for.
fn assert_ended(pid: u32, what: &str) {
    #[cfg(unix)]
    assert!(!process_alive(pid), "{what} still running");
    #[cfg(windows)]
    wait_until(&format!("the {what} to end"), PATIENT, || {
        !process_alive(pid)
    });
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    // SAFETY: signal 0 only probes.
    if unsafe { libc::kill(pid as i32, 0) } != 0 {
        return false;
    }
    // A zombie nobody reaped (a container without an init, or the host's own child
    // that it has not waited for) is not alive.
    #[cfg(target_os = "linux")]
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if stat
            .rsplit(')')
            .next()
            .map(|r| r.trim_start().starts_with('Z'))
            == Some(true)
        {
            return false;
        }
    }
    #[cfg(not(target_os = "linux"))]
    if let Ok(out) = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
    {
        if String::from_utf8_lossy(&out.stdout)
            .trim_start()
            .starts_with('Z')
        {
            return false;
        }
    }
    true
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};
    // SAFETY: opens, waits on and closes a handle.
    unsafe {
        let h = OpenProcess(0x0010_0000, 0, pid);
        if h.is_null() {
            return false;
        }
        let alive = WaitForSingleObject(h, 0) != 0;
        CloseHandle(h);
        alive
    }
}

// ----------------------------------------------------------------------------
// Tests
// ----------------------------------------------------------------------------

fn separate_binary_confirms_and_ends_with_the_host() {
    let dir = tmp("binary");
    let mut m = spawn_monitor(&binary_opts(&dir)).expect("spawn");
    assert!(
        start_file(&dir).exists(),
        "reservation written before spawn"
    );
    assert!(m.is_running());
    assert!(process_alive(m.pid()));
    assert_preferred(m.spawn_path());
    // The host is done: the monitor finishes by itself, cleanly.
    let status = m.shutdown(PATIENT);
    assert_eq!(status, Some(ExitStatus::Code(0)));
    assert!(
        start_file(&dir).exists(),
        "the monitor's own files are not removed here"
    );
}

fn reexec_with_a_host_that_diverts_works() {
    let dir = tmp("reexec");
    set_mode("divert");
    let m = spawn_monitor(&reexec_opts(&dir, PATIENT)).expect("spawn");
    assert_eq!(m.shutdown(PATIENT), Some(ExitStatus::Code(0)));
}

fn reexec_host_that_does_not_divert_is_killed_at_the_deadline() {
    let dir = tmp("nodivert");
    let marker = dir.join("second-instance");
    set_mode("nodivert");
    let (r, used, took) = spawn_second_instance(&dir, &marker, Duration::from_secs(2));
    assert!(matches!(r, Err(SpawnError::HandshakeTimeout)), "{r:?}");
    assert!(took >= used, "given up before the deadline: {took:?}");
    assert!(took < used + Duration::from_secs(8), "took {took:?}");
    // The second copy of the application did start (that is the hazard) ...
    let pid: u32 = fs::read_to_string(&marker)
        .expect("child ran")
        .parse()
        .unwrap();
    // ... and none survives the attempt.
    assert_ended(pid, "second instance");
    assert!(!start_file(&dir).exists(), "reservation given back");
}

fn a_non_diverting_child_cannot_start_a_grandchild() {
    let dir = tmp("nested");
    let marker = dir.join("result");
    set_mode("nested");
    std::env::set_var("BGS_TEST_DIR", &dir);
    let (r, _, _) = spawn_second_instance(&dir, &marker, Duration::from_secs(3));
    std::env::remove_var("BGS_TEST_DIR");
    assert!(matches!(r, Err(SpawnError::HandshakeTimeout)), "{r:?}");
    let text = fs::read_to_string(&marker).expect("child ran");
    assert!(text.contains("NestedMonitor"), "the child spawned: {text}");
}

/// The deadline ends the whole second instance, workers included.
fn the_deadline_also_ends_what_the_second_instance_started() {
    let dir = tmp("workers");
    let marker = dir.join("pids");
    set_mode("workers");
    let (r, _, _) = spawn_second_instance(&dir, &marker, Duration::from_secs(2));
    assert!(matches!(r, Err(SpawnError::HandshakeTimeout)), "{r:?}");
    let text = fs::read_to_string(&marker).expect("child ran");
    for pid in text.split_whitespace() {
        let pid: u32 = pid.parse().unwrap();
        wait_until("the second instance's process to end", PATIENT, || {
            !process_alive(pid)
        });
    }
}

/// Even when the second instance's main process is already gone, a worker it left
/// behind in the same group is ended.
#[cfg(unix)]
fn a_worker_left_by_an_exited_second_instance_is_ended() {
    let dir = tmp("leader-exits");
    let marker = dir.join("pid");
    set_mode("leader_exits");
    let (r, _, _) = spawn_second_instance(&dir, &marker, Duration::from_secs(2));
    assert!(
        matches!(
            r,
            Err(SpawnError::HandshakeTimeout) | Err(SpawnError::ExitedEarly(_))
        ),
        "{r:?}"
    );
    let pid: u32 = fs::read_to_string(&marker)
        .expect("child ran")
        .trim()
        .parse()
        .unwrap();
    wait_until("the left-behind worker to end", PATIENT, || {
        !process_alive(pid)
    });
}

/// Recovery reads the reservation as a live writer only while it is young, so a
/// slow start (or a long deadline) must not let it age past the start-up grace
/// before the monitor exists.
fn the_reservation_is_renewed_while_the_monitor_starts() {
    let dir = tmp("renew");
    set_mode("slow");
    let wall = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let before = wall();
    let m = spawn_monitor(&reexec_opts(&dir, PATIENT)).expect("spawn");
    let text = fs::read_to_string(start_file(&dir)).unwrap();
    let stamped: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix("time="))
        .expect("a wall-clock line")
        .parse()
        .unwrap();
    assert!(
        stamped >= before + 1400,
        "reservation not renewed: stamped {stamped}, spawn began {before}"
    );
    assert!(m.shutdown(PATIENT).is_some());
}

/// While the monitor is still starting (not only after it confirms), the
/// reservation keeps being renewed.
fn the_reservation_is_renewed_during_a_slow_start() {
    let dir = tmp("renew-during");
    set_mode("slow");
    std::env::set_var("BGS_TEST_SLOW_MS", "3500");
    let o = reexec_opts(&dir, PATIENT);
    let worker = std::thread::spawn(move || spawn_monitor(&o));
    let stamp = |dir: &Path| -> Option<u64> {
        fs::read_to_string(start_file(dir))
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("time=")?.parse().ok())
    };
    let mut first = None;
    wait_until("the first reservation", PATIENT, || {
        first = stamp(&dir);
        first.is_some()
    });
    std::thread::sleep(Duration::from_millis(1800));
    let later = stamp(&dir).expect("still reserved");
    std::env::remove_var("BGS_TEST_SLOW_MS");
    let m = worker.join().unwrap().expect("spawn");
    assert!(
        later >= first.unwrap() + 1000,
        "not renewed while waiting: {} then {later}",
        first.unwrap()
    );
    assert!(m.shutdown(PATIENT).is_some());
}

/// `Duration::MAX` as "no limit" must not panic the host.
fn an_unbounded_deadline_is_clamped_not_a_panic() {
    let dir = tmp("maxdeadline");
    let mut o = binary_opts(&dir);
    o.handshake_deadline = Duration::MAX;
    let mut m = spawn_monitor(&o).expect("spawn");
    // Ended first, so a regression cannot hang the run, then waited for with an
    // unbounded timeout.
    m.kill();
    assert!(m.wait_timeout(Duration::MAX).is_some());
}

fn a_stopped_monitor_is_killed_at_the_deadline() {
    let dir = tmp("stopped");
    let marker = dir.join("pid");
    set_mode("stop");
    let (r, _, _) = spawn_second_instance(&dir, &marker, Duration::from_secs(2));
    assert!(matches!(r, Err(SpawnError::HandshakeTimeout)), "{r:?}");
    let pid: u32 = fs::read_to_string(&marker)
        .expect("child ran")
        .parse()
        .unwrap();
    assert_ended(pid, "stopped monitor");
    assert!(!start_file(&dir).exists());
}

fn a_monitor_that_exits_early_is_reported_and_reservation_removed() {
    let dir = tmp("exit");
    set_mode("exit");
    let r = spawn_monitor(&reexec_opts(&dir, PATIENT));
    assert!(matches!(r, Err(SpawnError::ExitedEarly(_))), "{r:?}");
    assert!(!start_file(&dir).exists());
}

fn a_missing_helper_fails_without_spawning_or_reserving() {
    let dir = tmp("missing");
    let o = SpawnOptions::new(
        &dir,
        LaunchModel::SeparateBinary {
            helper: Some(dir.join("no-such-monitor")),
        },
    );
    assert!(matches!(spawn_monitor(&o), Err(SpawnError::HelperNotFound)));
    assert!(!start_file(&dir).exists());
}

fn an_unusable_helper_fails_and_gives_the_reservation_back() {
    let dir = tmp("broken");
    let bad = dir.join(if cfg!(windows) { "bad.exe" } else { "bad" });
    fs::write(&bad, b"not an executable").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for force in [false, true] {
        let mut o = SpawnOptions::new(
            &dir,
            LaunchModel::SeparateBinary {
                helper: Some(bad.clone()),
            },
        );
        o.force_fallback = force;
        let r = spawn_monitor(&o);
        assert!(
            matches!(
                r,
                Err(SpawnError::Spawn(_)) | Err(SpawnError::ExitedEarly(_))
            ),
            "{r:?}"
        );
        assert!(!start_file(&dir).exists());
    }
}

fn no_reservation_means_nothing_is_started() {
    let dir = tmp("noreserve").join("does-not-exist");
    let r = spawn_monitor(&binary_opts(&dir));
    assert!(matches!(r, Err(SpawnError::Reservation(_))), "{r:?}");
}

fn a_killed_monitor_is_reaped_and_reported() {
    let dir = tmp("killed");
    let mut m = spawn_monitor(&binary_opts(&dir)).expect("spawn");
    m.kill();
    let s = m.wait_timeout(PATIENT).expect("ended");
    #[cfg(unix)]
    assert_eq!(s, ExitStatus::Signal(9));
    #[cfg(windows)]
    assert_eq!(s, ExitStatus::Code(1));
    assert!(!m.is_running());
    // Killing again, after it was reaped, touches nothing.
    m.kill();
    assert!(!process_alive(m.pid()));
}

fn a_spoofed_role_never_diverts() {
    // The variable alone, in this very process: `run_if_monitor` returns.
    let v = "v1:0123456789abcdef0123456789abcdef:3:4:0";
    std::env::set_var(ROLE_ENV, v);
    run_if_monitor();
    std::env::remove_var(ROLE_ENV);

    // The variable and the argument, but no valid descriptor: the process carries
    // on as the application it is, and exits normally.
    for (fd_env, label) in [
        (v, "valid-looking, descriptor 3 not a pipe"),
        (
            "v1:0123456789abcdef0123456789abcdef:0:0:0",
            "stdin as the token",
        ),
        (
            "v1:0123456789abcdef0123456789abcdef:999999:4:0",
            "no such descriptor",
        ),
    ] {
        let out = Command::new(std::env::current_exe().unwrap())
            .arg(format!("{ROLE_ARG}=0123456789abcdef0123456789abcdef"))
            .env("BGS_TEST_MODE", "app")
            .env(ROLE_ENV, fd_env)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "{label}: {:?}", out.status);
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("app ran"),
            "{label}: diverted"
        );
    }
    // A real descriptor 3 that is not a pipe (here /dev/null), with everything else
    // valid: never read as a token, so the process carries on.
    #[cfg(unix)]
    {
        let out = Command::new("sh")
            .arg("-c")
            .arg("exec \"$0\" \"$1\" 3</dev/null")
            .arg(std::env::current_exe().unwrap())
            .arg(format!("{ROLE_ARG}=0123456789abcdef0123456789abcdef"))
            .env("BGS_TEST_MODE", "app")
            .env(ROLE_ENV, v)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("app ran"),
            "fd 3 /dev/null"
        );
    }
    // Another session's argument with the right variable: no divert either.
    let out = Command::new(std::env::current_exe().unwrap())
        .arg(format!("{ROLE_ARG}=ffffffffffffffffffffffffffffffff"))
        .env("BGS_TEST_MODE", "app")
        .env(ROLE_ENV, v)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("app ran"));
}

fn the_binary_run_by_hand_explains_and_exits() {
    let out = Command::new(MONITOR_BIN)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not meant to be run by hand"));
}

fn a_host_that_dies_takes_the_monitor_with_it() {
    host_scenario(false);
}

fn a_host_that_drops_the_monitor_ends_it_cleanly() {
    host_scenario(true);
}

/// The host dies while a forked child of it still holds the lifeline: the monitor
/// must still notice the host is gone and finish.
#[cfg(unix)]
fn a_lifeline_kept_open_by_a_forked_child_does_not_keep_the_monitor() {
    host_scenario_with(false, true);
}

fn host_scenario(drop_it: bool) {
    host_scenario_with(drop_it, false);
}

fn host_scenario_with(drop_it: bool, fork: bool) {
    use std::io::{BufRead, BufReader};
    let dir = tmp(if drop_it { "hostdrop" } else { "hostdie" });
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.arg("--bgs-host")
        .env("BGS_HOST_DIR", &dir)
        .stdout(Stdio::piped())
        .stdin(Stdio::null());
    if drop_it {
        cmd.env("BGS_HOST_DROP", "1");
    }
    if fork {
        cmd.env("BGS_HOST_FORK", "1");
    }
    let mut host = cmd.spawn().unwrap();
    let mut line = String::new();
    let mut reader = BufReader::new(host.stdout.take().unwrap());
    reader.read_line(&mut line).unwrap();
    let mut forked: Option<u32> = None;
    if fork {
        let mut l = String::new();
        reader.read_line(&mut l).unwrap();
        forked = l.strip_prefix("CHILD ").and_then(|p| p.trim().parse().ok());
        assert!(forked.is_some(), "host said {l:?}");
    }
    let pid: u32 = line
        .strip_prefix("PID ")
        .unwrap_or_else(|| panic!("host said {line:?}"))
        .trim()
        .parse()
        .unwrap();
    if !drop_it {
        // (A dropped monitor may already be gone by now.)
        assert!(process_alive(pid));
        host.kill().unwrap();
        let _ = host.wait();
    }
    wait_until("the monitor to finish", PATIENT, || !process_alive(pid));
    #[cfg(windows)]
    if !drop_it {
        assert!(dir.join("crash_exit.bgsfile").exists(), "no exit record");
    }
    if drop_it {
        // The host never died: the monitor saw its lifeline break, found the host
        // still running, and finished cleanly (done marker, no exit record: the
        // host was not the one that died).
        assert!(dir.join("monitor_done.bgsmeta").exists(), "no done marker");
        assert!(!dir.join("crash_exit.bgsfile").exists(), "an exit record");
    }
    let _ = host.kill();
    let _ = host.wait();
    #[cfg(unix)]
    if let Some(pid) = forked {
        // SAFETY: ends the helper's forked child.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    }
    let _ = forked;
}

/// A pipe whose write end this process holds inheritable: the model of a host's
/// redirected output. After the spawn the host closes its write end; a reader of
/// the other end must see end of file while the monitor is still running, which it
/// does only if the monitor did not inherit the write end.
fn the_monitor_does_not_hold_the_hosts_inheritable_pipe() {
    #[cfg(unix)]
    {
        for force in [false, true] {
            let mut fds = [0; 2];
            // SAFETY: a plain pipe, without close-on-exec.
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let dir = tmp("inherit");
            let mut o = binary_opts(&dir);
            o.force_fallback = force;
            let m = spawn_monitor(&o).expect("spawn");
            // SAFETY: closing our own write end.
            unsafe { libc::close(fds[1]) };
            let mut p = libc::pollfd {
                fd: fds[0],
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid `pollfd`, then a one-byte read.
            let (n, got) = unsafe {
                let n = libc::poll(&mut p, 1, 5000);
                let mut b = [0u8; 1];
                (n, libc::read(fds[0], b.as_mut_ptr().cast(), 1))
            };
            assert_eq!(
                (n, got),
                (1, 0),
                "no end of file: the monitor holds the pipe"
            );
            // SAFETY: closing our own read end.
            unsafe { libc::close(fds[0]) };
            assert!(m.shutdown(PATIENT).is_some());
        }
    }
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, TRUE};
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: TRUE,
        };
        let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
        // SAFETY: valid out-pointers; both ends inheritable.
        assert_ne!(unsafe { CreatePipe(&mut r, &mut w, &sa, 0) }, 0);
        let dir = tmp("inherit");
        let m = spawn_monitor(&binary_opts(&dir)).expect("spawn");
        // SAFETY: closing our own write end.
        unsafe { CloseHandle(w) };
        wait_until("end of file on the pipe", PATIENT, || {
            let mut avail = 0u32;
            // SAFETY: a valid out-pointer; a broken pipe is the end of file.
            unsafe { PeekNamedPipe(r, null_mut(), 0, null_mut(), &mut avail, null_mut()) == 0 }
        });
        // SAFETY: closing our own read end.
        unsafe { CloseHandle(r) };
        assert!(m.shutdown(PATIENT).is_some());
    }
}

#[cfg(unix)]
mod hostile {
    use super::*;

    extern "C" fn noop(_: i32) {}

    const HOST_BLOCKED: [i32; 4] = [libc::SIGUSR1, libc::SIGTERM, libc::SIGWINCH, libc::SIGINT];

    /// A host that ignores `SIGCHLD` has its children reaped by the kernel; the
    /// monitor's end is still reported (as gone, status unknown), never an error,
    /// and a later `kill` touches nothing.
    pub fn reaped_by_the_kernel() {
        let dir = tmp("autoreap");
        // SAFETY: changes this test process's `SIGCHLD` disposition, restored below.
        let prev = unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = libc::SIG_IGN;
            let mut prev: libc::sigaction = std::mem::zeroed();
            libc::sigaction(libc::SIGCHLD, &sa, &mut prev);
            prev
        };
        let result = spawn_monitor(&binary_opts(&dir));
        let outcome = result.map(|mut m| {
            m.kill();
            let s = m.wait_timeout(PATIENT);
            m.kill();
            s
        });
        // SAFETY: restores the saved disposition.
        unsafe { libc::sigaction(libc::SIGCHLD, &prev, std::ptr::null_mut()) };
        assert!(
            matches!(
                outcome,
                Ok(Some(ExitStatus::Unknown)) | Ok(Some(ExitStatus::Signal(9)))
            ),
            "{outcome:?}"
        );
    }

    /// Spawn from a host in the worst state: every signal blocked, several ignored
    /// and one handled, descriptors open without close-on-exec (one far above the
    /// low range), and report what the monitor started with.
    pub fn clean_start(force_fallback: bool) {
        let dir = tmp(if force_fallback {
            "hostile-cmd"
        } else {
            "hostile-raw"
        });
        let report = dir.join("report");
        set_mode("probe");
        std::env::set_var("BGS_TEST_REPORT", &report);

        // SAFETY: changes this single-threaded test process's signal state and
        // descriptor table, all restored or closed below.
        let (old_mask, saved, extra) = unsafe {
            // A partial set, so that a mask the spawn forgot to restore (it blocks
            // everything while it works) is told apart from the host's own.
            let mut mine: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mine);
            for sig in HOST_BLOCKED {
                libc::sigaddset(&mut mine, sig);
            }
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_SETMASK, &mine, &mut old);
            let mut saved = Vec::new();
            for (sig, handler) in [
                (libc::SIGTERM, libc::SIG_IGN),
                (libc::SIGPIPE, libc::SIG_IGN),
                (libc::SIGCONT, libc::SIG_IGN),
                (libc::SIGALRM, libc::SIG_IGN),
                (libc::SIGHUP, libc::SIG_IGN),
                (libc::SIGUSR2, noop as *const () as usize),
            ] {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = handler;
                let mut prev: libc::sigaction = std::mem::zeroed();
                libc::sigaction(sig, &sa, &mut prev);
                saved.push((sig, prev));
            }
            let mut extra = Vec::new();
            for _ in 0..3 {
                extra.push(libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY));
            }
            let mut p = [0; 2];
            libc::pipe(p.as_mut_ptr());
            extra.extend(p);
            let hi = libc::dup2(extra[0], 300);
            extra.push(hi);
            (old, saved, extra)
        };

        // This test binary is the helper, so its constructor takes the report.
        let mut o = SpawnOptions::new(
            &dir,
            LaunchModel::SeparateBinary {
                helper: Some(std::env::current_exe().unwrap()),
            },
        );
        o.handshake_deadline = PATIENT;
        o.force_fallback = force_fallback;
        let result = spawn_monitor(&o);

        // The host's state is exactly as it was left.
        // SAFETY: reads and restores this process's own state.
        unsafe {
            let mut cur: libc::sigset_t = std::mem::zeroed();
            libc::sigprocmask(libc::SIG_BLOCK, std::ptr::null(), &mut cur);
            for sig in 1..32 {
                if sig == libc::SIGKILL || sig == libc::SIGSTOP {
                    continue;
                }
                let want = i32::from(HOST_BLOCKED.contains(&sig));
                assert_eq!(
                    libc::sigismember(&cur, sig),
                    want,
                    "mask not restored ({sig})"
                );
            }
            for (sig, prev) in &saved {
                libc::sigaction(*sig, prev, std::ptr::null_mut());
            }
            libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
            for fd in &extra {
                libc::close(*fd);
            }
        }
        std::env::remove_var("BGS_TEST_REPORT");
        let m = result.expect("spawn");
        if force_fallback {
            assert_eq!(m.spawn_path(), SpawnPath::Command);
        } else {
            assert_preferred(m.spawn_path());
        }
        let text = fs::read_to_string(&report).expect("the monitor reported its start state");
        assert!(text.contains("blocked=[]"), "mask not cleared: {text}");
        assert!(
            text.contains("nondefault=[]"),
            "dispositions not reset: {text}"
        );
        assert!(
            text.contains("fds=0:null,1:null,2:null,3:pipe,4:pipe\n"),
            "descriptors: {text}"
        );
        assert!(
            text.contains("session_leader=true"),
            "no own session: {text}"
        );
        assert!(m.shutdown(PATIENT).is_some());
    }
}

/// Hosts that already run inside a job object (a service manager, a harness).
#[cfg(windows)]
mod jobs {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    fn make_job(flags: u32) -> HANDLE {
        // SAFETY: a new anonymous job, configured with a zeroed structure.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            assert!(!job.is_null(), "CreateJobObjectW");
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = flags;
            assert_ne!(
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ),
                0
            );
            job
        }
    }

    /// Run a host inside a job with `flags`; returns what the host said first and
    /// the pieces to end it with.
    fn host_in_job(tag: &str, flags: u32) -> (HANDLE, std::process::Child, String, PathBuf) {
        let dir = tmp(tag);
        let gate = dir.join("gate");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg("--bgs-host")
            .env("BGS_HOST_DIR", &dir)
            .env("BGS_HOST_GATE", &gate)
            .stdout(Stdio::piped())
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let job = make_job(flags);
        // SAFETY: the job and the child's process handle are valid.
        assert_ne!(
            unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as HANDLE) },
            0,
            "assign the host to its job"
        );
        fs::write(&gate, b"go").unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        (job, child, line, dir)
    }

    fn pid_of(line: &str) -> u32 {
        line.strip_prefix("PID ")
            .unwrap_or_else(|| panic!("host said {line:?}"))
            .trim()
            .parse()
            .unwrap()
    }

    /// The job's owner allows breakaway, so the monitor leaves the job: when the
    /// job is closed and ends the host, the monitor lives to record the end.
    pub fn breakaway_allowed() {
        let (job, mut host, line, dir) = host_in_job(
            "job-breakaway",
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK,
        );
        let monitor = pid_of(&line);
        assert!(process_alive(monitor));
        // SAFETY: closes the only handle on the job: everything in it ends.
        unsafe { CloseHandle(job) };
        let _ = host.wait();
        wait_until("the monitor to finish by itself", PATIENT, || {
            find(&dir, "monitor_done.bgsmeta")
        });
        assert!(find(&dir, "monitor_done.bgsmeta"), "no done marker");
        assert!(find(&dir, "crash_exit.bgsfile"), "no exit record");
        wait_until("the monitor to end", PATIENT, || !process_alive(monitor));
    }

    /// Breakaway forbidden and the job kills on close: the monitor stays inside, and
    /// ends with the job. The documented limit: a host whose job is closed as it
    /// dies leaves its in-process evidence alone (no done marker, no record).
    pub fn forbidden_and_killing() {
        let (job, mut host, line, dir) =
            host_in_job("job-forbidden", JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE);
        let monitor = pid_of(&line);
        assert!(process_alive(monitor), "the monitor runs inside the job");
        // SAFETY: closes the only handle on the job: everything in it ends.
        unsafe { CloseHandle(job) };
        let _ = host.wait();
        wait_until("the monitor to end with the job", PATIENT, || {
            !process_alive(monitor)
        });
        assert!(
            !find(&dir, "monitor_done.bgsmeta"),
            "it was killed, not done"
        );
    }

    /// A job that ends nothing on close: the monitor stays in it and works.
    pub fn kills_nothing() {
        let (job, mut host, line, dir) = host_in_job("job-quiet", 0);
        let monitor = pid_of(&line);
        assert!(process_alive(monitor));
        host.kill().unwrap();
        let _ = host.wait();
        wait_until("the monitor to finish by itself", PATIENT, || {
            find(&dir, "monitor_done.bgsmeta")
        });
        wait_until("the monitor to end", PATIENT, || !process_alive(monitor));
        // It worked inside the job: the end of the host is on record.
        assert!(find(&dir, "crash_exit.bgsfile"), "no exit record");
        // SAFETY: as above.
        unsafe { CloseHandle(job) };
    }

    fn find(dir: &Path, name: &str) -> bool {
        dir.join(name).exists()
    }
}

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a.starts_with(ROLE_ARG)) {
        helper_main();
        return;
    }
    if args.iter().any(|a| a == "--bgs-host") {
        host_main();
        return;
    }

    #[allow(unused_mut)]
    let mut tests: Vec<(&str, fn())> = vec![
        (
            "separate_binary_confirms_and_ends_with_the_host",
            separate_binary_confirms_and_ends_with_the_host,
        ),
        (
            "reexec_with_a_host_that_diverts_works",
            reexec_with_a_host_that_diverts_works,
        ),
        (
            "reexec_host_that_does_not_divert_is_killed_at_the_deadline",
            reexec_host_that_does_not_divert_is_killed_at_the_deadline,
        ),
        (
            "a_non_diverting_child_cannot_start_a_grandchild",
            a_non_diverting_child_cannot_start_a_grandchild,
        ),
        (
            "the_reservation_is_renewed_while_the_monitor_starts",
            the_reservation_is_renewed_while_the_monitor_starts,
        ),
        (
            "the_reservation_is_renewed_during_a_slow_start",
            the_reservation_is_renewed_during_a_slow_start,
        ),
        (
            "an_unbounded_deadline_is_clamped_not_a_panic",
            an_unbounded_deadline_is_clamped_not_a_panic,
        ),
        (
            "a_stopped_monitor_is_killed_at_the_deadline",
            a_stopped_monitor_is_killed_at_the_deadline,
        ),
        (
            "a_monitor_that_exits_early_is_reported_and_reservation_removed",
            a_monitor_that_exits_early_is_reported_and_reservation_removed,
        ),
        (
            "a_missing_helper_fails_without_spawning_or_reserving",
            a_missing_helper_fails_without_spawning_or_reserving,
        ),
        (
            "an_unusable_helper_fails_and_gives_the_reservation_back",
            an_unusable_helper_fails_and_gives_the_reservation_back,
        ),
        (
            "no_reservation_means_nothing_is_started",
            no_reservation_means_nothing_is_started,
        ),
        (
            "a_killed_monitor_is_reaped_and_reported",
            a_killed_monitor_is_reaped_and_reported,
        ),
        (
            "the_deadline_also_ends_what_the_second_instance_started",
            the_deadline_also_ends_what_the_second_instance_started,
        ),
        ("a_spoofed_role_never_diverts", a_spoofed_role_never_diverts),
        (
            "the_binary_run_by_hand_explains_and_exits",
            the_binary_run_by_hand_explains_and_exits,
        ),
        (
            "a_host_that_dies_takes_the_monitor_with_it",
            a_host_that_dies_takes_the_monitor_with_it,
        ),
        (
            "a_host_that_drops_the_monitor_ends_it_cleanly",
            a_host_that_drops_the_monitor_ends_it_cleanly,
        ),
        (
            "the_monitor_does_not_hold_the_hosts_inheritable_pipe",
            the_monitor_does_not_hold_the_hosts_inheritable_pipe,
        ),
    ];
    #[cfg(unix)]
    {
        tests.push((
            "a_worker_left_by_an_exited_second_instance_is_ended",
            a_worker_left_by_an_exited_second_instance_is_ended,
        ));
        tests.push((
            "a_monitor_reaped_by_the_kernel_is_reported_gone",
            hostile::reaped_by_the_kernel,
        ));
        tests.push((
            "a_lifeline_kept_open_by_a_forked_child_does_not_keep_the_monitor",
            a_lifeline_kept_open_by_a_forked_child_does_not_keep_the_monitor,
        ));
        tests.push(("clean_child_state_on_the_preferred_path", || {
            hostile::clean_start(false)
        }));
        tests.push(("clean_child_state_on_the_command_fallback", || {
            hostile::clean_start(true)
        }));
    }

    #[cfg(windows)]
    {
        tests.push((
            "a_host_in_a_job_that_allows_breakaway_keeps_its_monitor",
            jobs::breakaway_allowed,
        ));
        tests.push((
            "a_host_in_a_job_that_forbids_breakaway_keeps_its_monitor_inside_it",
            jobs::forbidden_and_killing,
        ));
        tests.push((
            "a_host_in_a_job_that_kills_nothing_keeps_its_monitor",
            jobs::kills_nothing,
        ));
    }

    let filter = args.get(1).cloned().unwrap_or_default();
    let mut failed = 0;
    for (name, f) in tests {
        if !name.contains(&filter) {
            continue;
        }
        set_mode("divert");
        println!("test {name} ...");
        match std::panic::catch_unwind(f) {
            Ok(()) => println!("test {name} ... ok"),
            Err(_) => {
                println!("test {name} ... FAILED");
                failed += 1;
            }
        }
    }
    if failed > 0 {
        println!("{failed} failed");
        std::process::exit(1);
    }
    println!("all passed");
}
