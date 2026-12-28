//
//  imp.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! See `main.rs`. The parent runs every case in a child process (this very binary
//! with `BGS_FACADE_KIND` set), which launches the SDK, does what the case says and
//! usually dies; the parent then looks at what is left and recovers it.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
#[path = "exit.rs"]
mod exit;

use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions, MonitorMode};
use serde_json::Value;
use zip::ZipArchive;

const MONITOR_BIN: &str = env!("CARGO_BIN_EXE_bugsee-monitor");

const ENV_KIND: &str = "BGS_FACADE_KIND";
const ENV_DIR: &str = "BGS_FACADE_DIR";
const ENV_MODE: &str = "BGS_FACADE_MODE";
const ENV_HELPER: &str = "BGS_FACADE_HELPER";
const ENV_NOTE: &str = "BGS_FACADE_NOTE";
const ENV_AS_HELPER: &str = "BGS_FACADE_AS_HELPER";
/// Set: the child launches through the C API instead of the Rust one.
const ENV_VIA_C: &str = "BGS_FACADE_VIA_C";

pub fn main() {
    // A helper started from this binary (the wrong-helper cases) behaves as told
    // and never reaches the rest.
    if std::env::args().any(|a| a.starts_with(bugsee_monitor::ROLE_ARG)) {
        match std::env::var(ENV_AS_HELPER).as_deref() {
            // What a monitor of another version does.
            Ok("exit4") => std::process::exit(4),
            // What a program that is not a monitor does: runs on, says nothing. Long
            // enough for the host's deadline (3 s) and short enough not to outlive a
            // host that was killed meanwhile by much.
            Ok("hang") => {
                std::thread::sleep(Duration::from_secs(15));
                std::process::exit(0)
            }
            _ => std::process::exit(5),
        }
    }
    if let Ok(kind) = std::env::var(ENV_KIND) {
        run_child(&kind);
    }
    run_parent();
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod proc_ {
    pub fn alive(pid: u32) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        if unsafe { libc::kill(pid as i32, 0) } != 0 {
            return false;
        }
        // An orphan nobody reaps (a container's init) stays a zombie: gone.
        #[cfg(target_os = "linux")]
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if stat
                .rsplit(')')
                .next()
                .is_some_and(|rest| rest.trim_start().starts_with('Z'))
            {
                return false;
            }
        }
        #[cfg(target_os = "macos")]
        if let Ok(out) = std::process::Command::new("ps")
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
    pub fn kill(pid: u32) {
        // SAFETY: a signal to a process this test started.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    }
    pub fn stop(pid: u32) {
        // SAFETY: as above.
        unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
    }
}

#[cfg(windows)]
mod proc_ {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_TERMINATE,
    };

    pub fn alive(pid: u32) -> bool {
        // SAFETY: a handle opened, waited on with a zero timeout and closed.
        unsafe {
            let h = OpenProcess(SYNCHRONIZE, 0, pid);
            if h.is_null() {
                return false;
            }
            let signalled = WaitForSingleObject(h, 0) == 0;
            CloseHandle(h);
            !signalled
        }
    }
    pub fn kill(pid: u32) {
        // SAFETY: a handle opened for termination, used and closed.
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !h.is_null() {
                TerminateProcess(h, 1);
                CloseHandle(h);
            }
        }
    }
}

/// Whether the time from the fault to the process's end says anything about the
/// crash path. Where the system takes seconds of its own to end a faulting process
/// (Windows, with its error reporting, 5 to 7 s and varying), it does not, and the
/// cases there check the reports alone.
fn latency_is_comparable() -> bool {
    cfg!(unix)
}

fn wait_until(what: &str, secs: u64, mut done: impl FnMut() -> bool) -> Result<(), String> {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if done() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("timed out waiting for {what}"))
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

// ---------------------------------------------------------------------------
// The child: launch, do what the case says, usually die.
// ---------------------------------------------------------------------------

#[inline(never)]
fn fault_null() {
    // SAFETY: deliberately faulting.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) }
}

fn say_status(label: &str) {
    match Bugsee::crash_backend() {
        Some(s) => println!(
            "{label} backend={:?} pid={} reason={}",
            s.backend,
            s.monitor_pid.map_or("none".to_string(), |p| p.to_string()),
            s.fallback_reason
                .as_deref()
                .unwrap_or("none")
                .replace('\n', " ")
        ),
        None => println!("{label} backend=NotLaunched"),
    }
}

fn child_options(dir: &str) -> LaunchOptions {
    let mut o = LaunchOptions::new("APP_TOKEN")
        .data_dir(dir)
        .crash_signals(bugsee::CrashSignals::DEFAULT)
        // The child never delivers; the parent recovers and delivers.
        .with_transport(Arc::new(MockTransport::default()));
    o = match std::env::var(ENV_MODE).as_deref() {
        Ok("inprocess") => o.monitor_mode(MonitorMode::InProcess),
        Ok("binary") => o.monitor_mode(MonitorMode::SeparateBinary),
        Ok("auto") => o,
        // Native capture off: no handler, so no backend to speak of.
        Ok("nosignals") => o
            .crash_signals(bugsee::CrashSignals::NONE)
            .monitor_mode(MonitorMode::InProcess),
        // Auto as the engine step will make it: with a real engine.
        Ok("auto_engine") => o.__monitor_auto_without_engine(true),
        Ok("auto_engine_off") => o
            .__monitor_auto_without_engine(true)
            .dump_level(bugsee::DumpLevel::Off),
        other => panic!("unknown mode {other:?}"),
    };
    #[cfg(windows)]
    if exit::hook_on() {
        o = o.flush_at_exit(Duration::from_secs(2));
    }
    match std::env::var(ENV_HELPER).as_deref() {
        Ok("bin") => o.monitor_path(MONITOR_BIN),
        Ok("self") => o.monitor_path(std::env::current_exe().unwrap()),
        Ok("missing") => o.monitor_path(Path::new(dir).join("no-such-monitor")),
        _ => o,
    }
}

/// Launch through the C functions, as an interpreter's extension would.
fn c_launch(dir: &str) {
    use std::ffi::CString;
    let c = |s: &str| CString::new(s).unwrap();
    // SAFETY: plain calls of the C API with live NUL-terminated strings.
    unsafe {
        let mut o = std::ptr::null_mut();
        let token = c("APP_TOKEN");
        assert_eq!(
            bugsee_ffi::bugsee_options_new(
                bugsee_ffi::bugsee_abi_version(),
                token.as_ptr(),
                &mut o
            ),
            bugsee_ffi::BugseeStatus::Ok
        );
        let ok = bugsee_ffi::BugseeStatus::Ok;
        assert_eq!(
            bugsee_ffi::bugsee_options_set_data_dir(o, c(dir).as_ptr()),
            ok
        );
        // Nothing listens here: the child never delivers anything.
        assert_eq!(
            bugsee_ffi::bugsee_options_set_endpoint(o, c("http://127.0.0.1:1").as_ptr()),
            ok
        );
        let mode = match std::env::var(ENV_MODE).as_deref() {
            Ok("inprocess") => bugsee_ffi::BUGSEE_MONITOR_IN_PROCESS,
            Ok("binary") => bugsee_ffi::BUGSEE_MONITOR_SEPARATE_BINARY,
            _ => bugsee_ffi::BUGSEE_MONITOR_AUTO,
        };
        assert_eq!(bugsee_ffi::bugsee_options_set_monitor_mode(o, mode), ok);
        match std::env::var(ENV_HELPER).as_deref() {
            Ok("bin") => assert_eq!(
                bugsee_ffi::bugsee_options_set_monitor_path(o, c(MONITOR_BIN).as_ptr()),
                ok
            ),
            Ok("missing") => assert_eq!(
                bugsee_ffi::bugsee_options_set_monitor_path(
                    o,
                    c(&format!("{dir}/no-such-monitor")).as_ptr()
                ),
                ok
            ),
            _ => {}
        }
        assert_eq!(
            bugsee_ffi::bugsee_options_set_dump_level(o, bugsee_ffi::BUGSEE_DUMP_LEVEL_STACKS),
            ok
        );
        assert_eq!(bugsee_ffi::bugsee_options_set_dump_size_cap(o, 1 << 20), ok);
        assert_eq!(bugsee_ffi::bugsee_launch_with_options(o), ok);
        bugsee_ffi::bugsee_options_free(o);
        let mut backend = 0;
        assert_eq!(bugsee_ffi::bugsee_crash_backend(&mut backend), ok);
        println!("C_BACKEND={backend}");
        let mut text = [0u8; 256];
        let n = bugsee_ffi::bugsee_crash_backend_reason(text.as_mut_ptr().cast(), text.len());
        assert!(n < text.len(), "the reason fits");
        let reason = std::str::from_utf8(&text[..n]).expect("a UTF-8 reason");
        println!("C_REASON={reason}");
    }
}

fn mark_fault() {
    if let Ok(note) = std::env::var(ENV_NOTE) {
        std::fs::write(note, now_ms().to_string()).unwrap();
    }
}

fn run_child(kind: &str) -> ! {
    let dir = std::env::var(ENV_DIR).unwrap();
    // An early start first: the launch that follows takes it over.
    let _early = (kind == "early_then_launch")
        .then(|| Bugsee::start_early(&child_options(&dir)).expect("start early"));
    if kind == "segv_during_start" {
        // Another thread crashes while `launch` is still waiting for a monitor
        // that is slow to start: the handler is already in, and reports it.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(1200));
            mark_fault();
            fault_null();
        });
    }
    let launch_began = Instant::now();
    let guard = if std::env::var_os(ENV_VIA_C).is_some() {
        c_launch(&dir);
        None
    } else {
        Some(Bugsee::launch_with(child_options(&dir)).expect("launch"))
    };
    println!("LAUNCH_MS={}", launch_began.elapsed().as_millis());
    say_status("LAUNCHED");
    let monitor_pid = Bugsee::crash_backend().and_then(|s| s.monitor_pid);
    // Let the recorder establish its generation and liveness marker first, so the
    // parent sees a session that ended abnormally.
    std::thread::sleep(Duration::from_millis(300));
    #[cfg(windows)]
    if exit::child_death(kind) {
        std::process::exit(0);
    }
    match kind {
        "segv" => {
            mark_fault();
            fault_null();
        }
        "segv_stopped" => {
            #[cfg(unix)]
            proc_::stop(monitor_pid.expect("a monitor"));
            mark_fault();
            fault_null();
        }
        "segv_killed" => {
            proc_::kill(monitor_pid.expect("a monitor"));
            mark_fault();
            fault_null();
        }
        "respawn" => {
            let first = monitor_pid.expect("a monitor");
            proc_::kill(first);
            let end = Instant::now() + Duration::from_secs(20);
            let second = loop {
                let now = Bugsee::crash_backend().and_then(|s| s.monitor_pid);
                if let Some(p) = now.filter(|p| *p != first) {
                    break p;
                }
                assert!(Instant::now() < end, "the monitor was not restarted");
                std::thread::sleep(Duration::from_millis(50));
            };
            println!("RESPAWNED first={first} second={second}");
            // The restarted monitor serves a crash like the first one did.
            std::thread::sleep(Duration::from_millis(300));
            mark_fault();
            fault_null();
        }
        "relaunch" | "early_then_launch" => {
            let first = monitor_pid;
            let _second_guard = if kind == "relaunch" {
                // A shutdown ends the first session and its monitor and leaves the
                // handler armed; the launch that follows replaces that handler (on
                // Windows it is taken out just before the install) and starts a
                // monitor of its own.
                Bugsee::shutdown(Duration::from_secs(5));
                Some(Bugsee::launch_with(child_options(&dir)).expect("relaunch"))
            } else {
                None
            };
            say_status("RELAUNCHED");
            let now = Bugsee::crash_backend().and_then(|s| s.monitor_pid);
            let end = Instant::now() + Duration::from_secs(10);
            if let Some(first) = first.filter(|f| Some(*f) != now) {
                while proc_::alive(first) && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(20));
                }
                println!("FIRST_ALIVE={}", proc_::alive(first));
            }
            std::thread::sleep(Duration::from_millis(300));
            mark_fault();
            fault_null();
        }
        "clean_after_kill" => {
            // The monitor dies, its keeper restarts it (or is in the middle of
            // doing so), and the stop that follows must end whatever runs.
            proc_::kill(monitor_pid.expect("a monitor"));
            let first = monitor_pid.expect("a monitor");
            let end = Instant::now() + Duration::from_secs(20);
            let second = loop {
                let now = Bugsee::crash_backend().and_then(|s| s.monitor_pid);
                if let Some(p) = now.filter(|p| *p != first) {
                    break p;
                }
                assert!(Instant::now() < end, "the monitor was not restarted");
                std::thread::sleep(Duration::from_millis(50));
            };
            println!("RESTARTED pid={second}");
            let stop_began = Instant::now();
            Bugsee::stop();
            println!("STOP_MS={}", stop_began.elapsed().as_millis());
            drop(guard);
            std::process::exit(0);
        }
        "clean" => {
            let stop_began = Instant::now();
            Bugsee::stop();
            println!("STOP_MS={}", stop_began.elapsed().as_millis());
            // Read at once: it must be there when `stop` returns, not later.
            println!(
                "DONE_AFTER_STOP={}",
                !find_files(std::path::Path::new(&dir), "monitor_done.bgsmeta").is_empty()
            );
            say_status("STOPPED");
            drop(guard);
            std::process::exit(0);
        }
        #[cfg(unix)]
        "fork_lingering" => {
            // A forked child that outlives the parent's clean stop (a prefork
            // server's worker) must not keep the monitor from ending.
            // SAFETY: a plain fork; the child sleeps and is killed by the parent.
            let child = unsafe {
                let pid = libc::fork();
                // A failed fork must not reach `kill(-1, ...)` below.
                assert!(pid >= 0, "fork failed");
                if pid == 0 {
                    libc::sleep(60);
                    libc::_exit(0);
                }
                pid
            };
            std::thread::sleep(Duration::from_millis(200));
            let stop_began = Instant::now();
            Bugsee::stop();
            println!("STOP_MS={}", stop_began.elapsed().as_millis());
            println!(
                "DONE_AFTER_STOP={}",
                !find_files(std::path::Path::new(&dir), "monitor_done.bgsmeta").is_empty()
            );
            // SAFETY: our own child.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(child, &mut status, 0);
            }
            drop(guard);
            std::process::exit(0);
        }
        #[cfg(unix)]
        "fork" => {
            // SAFETY: the standard fork-and-wait; the child ends with `_exit` or a fault.
            unsafe {
                let pid = libc::fork();
                assert!(pid >= 0, "fork failed");
                if pid == 0 {
                    say_status("CHILD");
                    mark_fault();
                    fault_null();
                    libc::_exit(0);
                }
                let mut status = 0;
                libc::waitpid(pid, &mut status, 0);
                println!(
                    "CHILD_SIGNAL={}",
                    if libc::WIFSIGNALED(status) {
                        libc::WTERMSIG(status)
                    } else {
                        -1
                    }
                );
            }
            say_status("PARENT");
            println!(
                "PARENT_MONITOR_ALIVE={}",
                monitor_pid.is_some_and(proc_::alive)
            );
            Bugsee::stop();
            drop(guard);
            std::process::exit(0);
        }
        // The fault comes from the thread started before the launch; where the
        // process takes seconds to die, this thread just waits for it.
        "segv_during_start" => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
        other => panic!("unknown kind {other}"),
    }
    // Not reached when the fault kills the process.
    std::process::exit(0)
}

// ---------------------------------------------------------------------------
// The parent
// ---------------------------------------------------------------------------

struct Run {
    out: Output,
    dir: PathBuf,
    /// Milliseconds from the fault to the parent seeing the child gone.
    latency_ms: Option<u128>,
}

impl Run {
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.out.stdout).into_owned()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }
    /// The value of `key=` on the line starting with `label`.
    fn field(&self, label: &str, key: &str) -> Option<String> {
        let line = self
            .stdout()
            .lines()
            .find(|l| l.starts_with(label))?
            .to_string();
        let rest = line.split(&format!("{key}=")).nth(1)?;
        Some(rest.split(' ').next()?.to_string())
    }
    fn reason(&self, label: &str) -> String {
        let line = self
            .stdout()
            .lines()
            .find(|l| l.starts_with(label))
            .unwrap_or("")
            .to_string();
        line.split("reason=").nth(1).unwrap_or("").to_string()
    }
    fn monitor_pid(&self, label: &str) -> Option<u32> {
        self.field(label, "pid")?.parse().ok()
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bgs-facade-{name}-{}-{}",
        std::process::id(),
        bugsee::core::util::random_hex(4)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn host(name: &str, kind: &str, mode: &str, helper: &str, envs: &[(&str, &str)]) -> Run {
    let dir = scratch(name);
    let note = dir.join("fault_at.txt");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.env(ENV_KIND, kind)
        .env(ENV_DIR, &data)
        .env(ENV_MODE, mode)
        .env(ENV_HELPER, helper)
        .env(ENV_NOTE, &note)
        .env_remove("BUGSEE_MONITOR");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    // `output` waits for the pipes to close: a monitor that kept the host's stdout
    // would hang it, which is itself a defect worth failing on.
    let out = cmd.output().expect("spawn the host");
    let done = now_ms();
    let latency_ms = std::fs::read_to_string(&note)
        .ok()
        .and_then(|t| t.trim().parse::<u128>().ok())
        .map(|at| done.saturating_sub(at));
    Run {
        out,
        dir: data,
        latency_ms,
    }
}

fn find_files(root: &Path, name: &str) -> Vec<PathBuf> {
    fn walk(dir: &Path, name: &str, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, name, out);
            } else if p.file_name().is_some_and(|n| n == name) {
                out.push(p);
            }
        }
    }
    let mut v = Vec::new();
    walk(root, name, &mut v);
    v
}

fn crash_json_from(bundle: &[u8]) -> Value {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("bundle is a zip");
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).expect("zip entry");
        if entry.name().is_ok_and(|n| n == "crash.json") {
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw).expect("read crash.json");
            return serde_json::from_slice(&raw).expect("crash.json parses");
        }
    }
    panic!("no crash.json in the delivered bundle");
}

/// The `manifest.json` of a delivered bundle.
#[cfg_attr(not(windows), allow(dead_code))]
fn manifest_from(bundle: &[u8]) -> Value {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("bundle is a zip");
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).expect("zip entry");
        if entry.name().is_ok_and(|n| n == "manifest.json") {
            let mut raw = Vec::new();
            entry.read_to_end(&mut raw).expect("read manifest.json");
            return serde_json::from_slice(&raw).expect("manifest.json parses");
        }
    }
    panic!("no manifest.json in the delivered bundle");
}

/// Launch over `dir` with a mock transport and return what it delivered.
fn recover(dir: &Path) -> Vec<Vec<u8>> {
    let mock = Arc::new(MockTransport::default());
    let guard = Bugsee::launch_with(
        LaunchOptions::new("APP_TOKEN")
            .data_dir(dir)
            .crash_signals(bugsee::CrashSignals::NONE)
            .monitor_mode(MonitorMode::InProcess)
            .with_transport(mock.clone()),
    )
    .expect("relaunch");
    std::thread::sleep(Duration::from_millis(1500));
    Bugsee::flush(Duration::from_secs(10));
    let bundles = mock.uploaded_bundles.lock().unwrap().clone();
    drop(guard);
    bundles
}

/// One report, a native `SIGSEGV` with frames and a module: what the in-process
/// handler gives with no monitor at all, so the monitor cannot have made it worse.
fn expect_one_native_segv(dir: &Path) -> Result<(), String> {
    let bundles = recover(dir);
    if bundles.len() != 1 {
        return Err(format!("expected one report, got {}", bundles.len()));
    }
    let crash = crash_json_from(&bundles[0]);
    if crash["exception_type"] != "native" || crash["signal"]["name"] != "SIGSEGV" {
        return Err(format!("not a native SIGSEGV: {crash}"));
    }
    let frames = crash["frames"].as_array().ok_or("no frames[]")?;
    if frames.is_empty() {
        return Err("no frames captured".into());
    }
    if !frames
        .iter()
        .any(|f| f["module"].as_str().is_some_and(|s| !s.is_empty()))
    {
        return Err("no frame resolved to a module".into());
    }
    Ok(())
}

fn died_of_a_signal_or_fault(run: &Run) -> Result<(), String> {
    if run.out.status.success() {
        return Err(format!(
            "the host should have died; stdout={} stderr={}",
            run.stdout(),
            run.stderr()
        ));
    }
    Ok(())
}

fn expect(cond: bool, what: impl FnOnce() -> String) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(what())
    }
}

fn gone(pid: u32) -> Result<(), String> {
    wait_until(&format!("monitor {pid} to end"), 15, || !proc_::alive(pid))
}

struct Latencies {
    in_process: u128,
}

// ---------------------------------------------------------------------------
// The cases
// ---------------------------------------------------------------------------

fn baseline_in_process() -> Result<Latencies, String> {
    let run = host("inprocess", "segv", "inprocess", "bin", &[]);
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("InProcess"),
        || run.stdout(),
    )?;
    expect(run.reason("LAUNCHED") == "none", || run.stdout())?;
    expect(find_files(&run.dir, "monitor.bgslock").is_empty(), || {
        "an in-process launch left a monitor lock".into()
    })?;
    let latency = run.latency_ms.ok_or("no fault time")?;
    expect_one_native_segv(&run.dir)?;
    Ok(Latencies {
        in_process: latency,
    })
}

fn crash_with_a_monitor(base: &Latencies) -> Result<(), String> {
    let run = host("monitor", "segv", "binary", "bin", &[]);
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("OutOfProcess"),
        || format!("{}\n{}", run.stdout(), run.stderr()),
    )?;
    let pid = run.monitor_pid("LAUNCHED").ok_or("no monitor pid")?;
    // The monitor ends with its host, and leaves its marker that it was done.
    gone(pid)?;
    expect(
        !find_files(&run.dir, "monitor_done.bgsmeta").is_empty(),
        || "the monitor left no done marker".into(),
    )?;
    let latency = run.latency_ms.ok_or("no fault time")?;
    println!(
        "    crash path: in-process {} ms, with a healthy monitor {} ms",
        base.in_process, latency
    );
    expect(
        !latency_is_comparable() || latency <= base.in_process + 1000,
        || {
            format!(
                "a healthy monitor made the crash path {latency} ms against {}",
                base.in_process
            )
        },
    )?;
    // On Windows the monitor also recorded how the host ended (read before recovery,
    // which collects the session). The observer is on top of the handler, never
    // instead of it: the report below still has its frames.
    #[cfg(windows)]
    {
        let files = find_files(&run.dir, "crash_exit.bgsfile");
        expect(files.len() == 1, || {
            "no exit record beside the report".into()
        })?;
        let record = bugsee_evidence::parse::read_exit(&files[0]).ok_or("unreadable record")?;
        expect(
            record.exit_code == run.out.status.code().map(|c| c as u32),
            || {
                format!(
                    "recorded {:?}, ended {:?}",
                    record.exit_code, run.out.status
                )
            },
        )?;
    }
    expect_one_native_segv(&run.dir)?;
    Ok(())
}

/// Recovery waits for a monitor that is starting, young by its reservation (three
/// seconds): a crash recovered sooner than that is deferred to a later launch, not
/// lost. The cases whose monitor died with its host in the first moments let it
/// pass first, as a real restart would.
fn let_the_start_window_pass() {
    std::thread::sleep(Duration::from_millis(3500));
}

#[cfg(unix)]
fn crash_with_a_stopped_monitor(base: &Latencies) -> Result<(), String> {
    let run = host("stopped", "segv_stopped", "binary", "bin", &[]);
    let pid = run.monitor_pid("LAUNCHED");
    // A stopped process does not see its host go, and holds its lock: ending it is
    // the test's job (and what an operator would do), and recovery waits for it.
    // Done first, so that no failure below leaves it behind.
    if let Some(pid) = pid {
        proc_::kill(pid);
        gone(pid)?;
    }
    died_of_a_signal_or_fault(&run)?;
    let latency = run.latency_ms.ok_or("no fault time")?;
    println!(
        "    crash path: in-process {} ms, with a stopped monitor {} ms",
        base.in_process, latency
    );
    // The wait for a monitor that does not answer is short while the monitor
    // has only the no-op engine: the in-process frames come after it.
    expect(latency <= base.in_process + 1500, || {
        format!(
            "a stopped monitor delayed the crash by {latency} ms against {}",
            base.in_process
        )
    })?;
    let_the_start_window_pass();
    expect_one_native_segv(&run.dir)
}

fn crash_with_a_killed_monitor(base: &Latencies) -> Result<(), String> {
    let run = host("killed", "segv_killed", "binary", "bin", &[]);
    died_of_a_signal_or_fault(&run)?;
    let latency = run.latency_ms.ok_or("no fault time")?;
    println!(
        "    crash path: in-process {} ms, monitor killed just before {} ms",
        base.in_process, latency
    );
    expect(
        !latency_is_comparable() || latency <= base.in_process + 1000,
        || format!("a dead monitor made the crash path {latency} ms"),
    )?;
    let_the_start_window_pass();
    expect_one_native_segv(&run.dir)
}

fn a_killed_monitor_is_restarted() -> Result<(), String> {
    let run = host("respawn", "respawn", "binary", "bin", &[]);
    died_of_a_signal_or_fault(&run)?;
    let first: u32 = run
        .field("RESPAWNED", "first")
        .ok_or(run.stdout())?
        .parse()
        .unwrap();
    let second: u32 = run
        .field("RESPAWNED", "second")
        .ok_or(run.stdout())?
        .parse()
        .unwrap();
    expect(first != second, || "same pid".into())?;
    gone(first)?;
    gone(second)?;
    expect_one_native_segv(&run.dir)
}

fn a_missing_monitor_falls_back() -> Result<(), String> {
    let run = host("missing", "segv", "binary", "missing", &[]);
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("InProcess"),
        || run.stdout(),
    )?;
    expect(run.reason("LAUNCHED").contains("not found"), || {
        run.stdout()
    })?;
    expect(
        run.stderr().contains("out-of-process monitor not started"),
        || {
            format!(
                "an explicit request that fell back must say so once: {}",
                run.stderr()
            )
        },
    )?;
    expect(
        find_files(&run.dir, "monitor_start.bgsmeta").is_empty(),
        || "a start reservation was left for a monitor that never started".into(),
    )?;
    expect_one_native_segv(&run.dir)
}

fn a_wrong_helper_falls_back() -> Result<(), String> {
    // Another version of the monitor exits at once (4).
    let run = host(
        "wrongver",
        "segv",
        "binary",
        "self",
        &[(ENV_AS_HELPER, "exit4")],
    );
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("InProcess"),
        || format!("{}\n{}", run.stdout(), run.stderr()),
    )?;
    expect(
        find_files(&run.dir, "monitor_start.bgsmeta").is_empty(),
        || "a start reservation was left".into(),
    )?;
    expect_one_native_segv(&run.dir)?;
    // A program that never takes the monitor role is given up on at the deadline,
    // and what was started is ended.
    let started = Instant::now();
    let run = host("hang", "segv", "binary", "self", &[(ENV_AS_HELPER, "hang")]);
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("InProcess"),
        || format!("{}\n{}", run.stdout(), run.stderr()),
    )?;
    expect(started.elapsed() < Duration::from_secs(30), || {
        "slow".into()
    })?;
    expect_one_native_segv(&run.dir)
}

fn a_crash_while_the_monitor_is_starting_is_reported() -> Result<(), String> {
    // A monitor that takes seconds to start (it never answers) does not leave the
    // process without its handler meanwhile.
    let run = host(
        "slow-start",
        "segv_during_start",
        "binary",
        "self",
        &[(ENV_AS_HELPER, "hang")],
    );
    died_of_a_signal_or_fault(&run)?;
    // (Where the process takes seconds to die after the fault, as on Windows, the
    // launch may have finished by then; the report is what matters. It is lost if
    // the handler was installed only after the monitor's start, which takes 3 s.)
    let_the_start_window_pass();
    expect_one_native_segv(&run.dir)
}

fn a_launch_without_native_capture_says_so() -> Result<(), String> {
    let run = host("nosignals", "clean", "nosignals", "none", &[]);
    expect(run.out.status.success(), || {
        format!("{}\n{}", run.stdout(), run.stderr())
    })?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("NotInstalled"),
        || run.stdout(),
    )?;
    expect(run.reason("LAUNCHED").contains("not installed"), || {
        run.stdout()
    })
}

fn auto_is_in_process_until_an_engine_exists() -> Result<(), String> {
    // The helper is right there and Auto still starts nothing: it would add a
    // process and no crash data.
    let run = host("auto", "segv", "auto", "bin", &[]);
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("InProcess"),
        || run.stdout(),
    )?;
    expect(run.reason("LAUNCHED").contains("no dump engine"), || {
        run.stdout()
    })?;
    expect(!run.stderr().contains("bugsee:"), || {
        format!("Auto falls back silently: {}", run.stderr())
    })?;
    expect(find_files(&run.dir, "monitor.bgslock").is_empty(), || {
        "Auto started a monitor".into()
    })?;
    expect_one_native_segv(&run.dir)
}

fn auto_with_an_engine_uses_the_monitor_where_it_can() -> Result<(), String> {
    // As Auto will behave once an engine exists.
    let run = host("auto-engine", "segv", "auto_engine", "bin", &[]);
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("OutOfProcess"),
        || format!("{}\n{}", run.stdout(), run.stderr()),
    )?;
    let pid = run.monitor_pid("LAUNCHED").ok_or("no pid")?;
    gone(pid)?;
    expect_one_native_segv(&run.dir)?;
    // No executable to find: silently in-process, nothing said.
    let run = host("auto-engine-none", "segv", "auto_engine", "none", &[]);
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("InProcess"),
        || run.stdout(),
    )?;
    expect(run.reason("LAUNCHED").contains("not found"), || {
        run.stdout()
    })?;
    expect(!run.stderr().contains("bugsee:"), || {
        format!("Auto falls back silently: {}", run.stderr())
    })?;
    expect_one_native_segv(&run.dir)?;
    // Nothing to dump at level Off: no monitor.
    let run = host("auto-engine-off", "segv", "auto_engine_off", "bin", &[]);
    died_of_a_signal_or_fault(&run)?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("InProcess"),
        || run.stdout(),
    )?;
    expect(run.reason("LAUNCHED").contains("Off"), || run.stdout())?;
    expect_one_native_segv(&run.dir)
}

fn a_clean_stop_ends_the_monitor_and_leaves_nothing() -> Result<(), String> {
    let run = host("clean", "clean", "binary", "bin", &[]);
    expect(run.out.status.success(), || {
        format!("{}\n{}", run.stdout(), run.stderr())
    })?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("OutOfProcess"),
        || run.stdout(),
    )?;
    let pid = run.monitor_pid("LAUNCHED").ok_or("no pid")?;
    gone(pid)?;
    // The goodbye came before `stop` returned: the monitor had written its done
    // marker by then (the host looked right after the call), and it is gone.
    expect(run.stdout().contains("DONE_AFTER_STOP=true"), || {
        format!(
            "the monitor did not finish before the stop returned: {}",
            run.stdout()
        )
    })?;
    expect(
        run.field("STOPPED", "backend").as_deref() == Some("NotLaunched"),
        || run.stdout(),
    )?;
    expect(recover(&run.dir).is_empty(), || {
        "a clean stop reported a crash".into()
    })
}

fn a_stop_after_the_monitor_died_ends_the_restarted_one() -> Result<(), String> {
    let run = host("clean-killed", "clean_after_kill", "binary", "bin", &[]);
    expect(run.out.status.success(), || {
        format!("{}\n{}", run.stdout(), run.stderr())
    })?;
    let first = run.monitor_pid("LAUNCHED").ok_or("no pid")?;
    gone(first)?;
    let second: Option<u32> = run.field("RESTARTED", "pid").and_then(|p| p.parse().ok());
    let second =
        second.ok_or_else(|| format!("the monitor was not restarted: {}", run.stdout()))?;
    gone(second)?;
    let stop_ms: u128 = run
        .field("STOP_MS", "STOP_MS")
        .and_then(|p| p.parse().ok())
        .ok_or("no stop time")?;
    expect(stop_ms < 4000, || format!("stop took {stop_ms} ms"))?;
    expect(recover(&run.dir).is_empty(), || {
        "a clean stop reported a crash".into()
    })
}

fn a_relaunch_replaces_the_monitor_and_still_reports_a_crash() -> Result<(), String> {
    for kind in ["relaunch", "early_then_launch"] {
        let run = host(kind, kind, "binary", "bin", &[]);
        died_of_a_signal_or_fault(&run)?;
        expect(
            run.field("RELAUNCHED", "backend").as_deref() == Some("OutOfProcess"),
            || format!("{kind}: {}", run.stdout()),
        )?;
        let second = run.monitor_pid("RELAUNCHED").ok_or("no monitor after")?;
        if kind == "relaunch" {
            let first = run.monitor_pid("LAUNCHED").ok_or("no first monitor")?;
            expect(first != second, || {
                format!("the same monitor served both: {first}")
            })?;
            expect(run.stdout().contains("FIRST_ALIVE=false"), || {
                format!("the first monitor was left running: {}", run.stdout())
            })?;
        }
        gone(second)?;
        let_the_start_window_pass();
        expect_one_native_segv(&run.dir)?;
    }
    Ok(())
}

#[cfg(unix)]
fn a_lingering_fork_child_does_not_hold_the_monitor() -> Result<(), String> {
    let run = host("fork-lingering", "fork_lingering", "binary", "bin", &[]);
    expect(run.out.status.success(), || {
        format!("{}\n{}", run.stdout(), run.stderr())
    })?;
    let pid = run.monitor_pid("LAUNCHED").ok_or("no pid")?;
    gone(pid)?;
    let stop_ms: u128 = run
        .field("STOP_MS", "STOP_MS")
        .and_then(|p| p.parse().ok())
        .ok_or("no stop time")?;
    // The goodbye alone ends the monitor, in well under a second; waiting out
    // its grace and killing it would take over a second.
    expect(stop_ms < 900, || format!("the stop took {stop_ms} ms"))?;
    expect(run.stdout().contains("DONE_AFTER_STOP=true"), || {
        format!("the monitor was killed, not finished: {}", run.stdout())
    })
}

#[cfg(unix)]
fn a_fork_child_leaves_the_parents_monitor_alone() -> Result<(), String> {
    let run = host("fork", "fork", "binary", "bin", &[]);
    expect(run.out.status.success(), || {
        format!("{}\n{}", run.stdout(), run.stderr())
    })?;
    expect(
        run.field("LAUNCHED", "backend").as_deref() == Some("OutOfProcess"),
        || run.stdout(),
    )?;
    let pid = run.monitor_pid("LAUNCHED").ok_or("no pid")?;
    // The child is covered by the in-process handler alone and says why.
    expect(
        run.field("CHILD", "backend").as_deref() == Some("InProcess"),
        || run.stdout(),
    )?;
    expect(run.reason("CHILD").contains("forked"), || run.stdout())?;
    expect(
        run.stdout()
            .contains(&format!("CHILD_SIGNAL={}", libc::SIGSEGV)),
        || format!("the child should have died of SIGSEGV: {}", run.stdout()),
    )?;
    // The child's death did not touch the parent's monitor or its link.
    expect(run.stdout().contains("PARENT_MONITOR_ALIVE=true"), || {
        run.stdout()
    })?;
    expect(
        run.field("PARENT", "backend").as_deref() == Some("OutOfProcess")
            && run.monitor_pid("PARENT") == Some(pid),
        || run.stdout(),
    )?;
    gone(pid)?;
    // The child's crash is the one report: the parent stopped cleanly.
    expect_one_native_segv(&run.dir)
}

fn the_c_api_chooses_and_reports_the_monitor() -> Result<(), String> {
    let run = host("c-api", "segv", "binary", "bin", &[(ENV_VIA_C, "1")]);
    died_of_a_signal_or_fault(&run)?;
    expect(run.stdout().contains("C_BACKEND=2"), || {
        format!("{}\n{}", run.stdout(), run.stderr())
    })?;
    let pid = run.monitor_pid("LAUNCHED").ok_or("no monitor pid")?;
    gone(pid)?;
    expect_one_native_segv(&run.dir)?;
    // A path that is wrong means the in-process handler, and the launch succeeds.
    let run = host(
        "c-api-missing",
        "segv",
        "binary",
        "missing",
        &[(ENV_VIA_C, "1")],
    );
    died_of_a_signal_or_fault(&run)?;
    expect(run.stdout().contains("C_BACKEND=1"), || run.stdout())?;
    expect(
        run.stdout()
            .contains("C_REASON=monitor executable not found"),
        || format!("the reason is available to a C host: {}", run.stdout()),
    )?;
    expect_one_native_segv(&run.dir)?;
    // The default (Auto) starts nothing until an engine exists.
    let run = host("c-api-auto", "segv", "auto", "bin", &[(ENV_VIA_C, "1")]);
    died_of_a_signal_or_fault(&run)?;
    expect(run.stdout().contains("C_BACKEND=1"), || run.stdout())?;
    expect(
        run.stdout()
            .contains("C_REASON=the monitor has no dump engine yet"),
        || run.stdout(),
    )?;
    expect_one_native_segv(&run.dir)
}

pub fn run_parent() -> ! {
    // A hang guard, not an expectation.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(600));
        eprintln!("facade tests: timed out");
        std::process::exit(2);
    });
    // The Windows and Unix reasons for a monitor to be missing differ, but the
    // case is the same: a path that is not there.
    let mut failed = 0;
    let mut report = |name: &str, r: Result<(), String>| match r {
        Ok(()) => println!("test {name} ... ok"),
        Err(e) => {
            println!("test {name} ... FAILED\n    {e}");
            failed += 1;
        }
    };
    let base = match baseline_in_process() {
        Ok(b) => {
            println!("test a_crash_without_a_monitor_is_reported ... ok");
            b
        }
        Err(e) => {
            println!("test a_crash_without_a_monitor_is_reported ... FAILED\n    {e}");
            std::process::exit(1);
        }
    };
    report(
        "a_crash_with_a_monitor_is_reported_the_same",
        crash_with_a_monitor(&base),
    );
    #[cfg(unix)]
    report(
        "a_stopped_monitor_costs_the_crash_path_little",
        crash_with_a_stopped_monitor(&base),
    );
    report(
        "a_killed_monitor_costs_the_crash_path_nothing",
        crash_with_a_killed_monitor(&base),
    );
    report(
        "a_killed_monitor_is_restarted",
        a_killed_monitor_is_restarted(),
    );
    report(
        "a_missing_monitor_falls_back",
        a_missing_monitor_falls_back(),
    );
    report("a_wrong_helper_falls_back", a_wrong_helper_falls_back());
    report(
        "auto_is_in_process_until_an_engine_exists",
        auto_is_in_process_until_an_engine_exists(),
    );
    report(
        "auto_with_an_engine_uses_the_monitor_where_it_can",
        auto_with_an_engine_uses_the_monitor_where_it_can(),
    );
    report(
        "a_clean_stop_ends_the_monitor_and_leaves_nothing",
        a_clean_stop_ends_the_monitor_and_leaves_nothing(),
    );
    report(
        "the_c_api_chooses_and_reports_the_monitor",
        the_c_api_chooses_and_reports_the_monitor(),
    );
    report(
        "a_stop_after_the_monitor_died_ends_the_restarted_one",
        a_stop_after_the_monitor_died_ends_the_restarted_one(),
    );
    report(
        "a_launch_without_native_capture_says_so",
        a_launch_without_native_capture_says_so(),
    );
    report(
        "a_crash_while_the_monitor_is_starting_is_reported",
        a_crash_while_the_monitor_is_starting_is_reported(),
    );
    report(
        "a_relaunch_replaces_the_monitor_and_still_reports_a_crash",
        a_relaunch_replaces_the_monitor_and_still_reports_a_crash(),
    );
    #[cfg(unix)]
    report(
        "a_lingering_fork_child_does_not_hold_the_monitor",
        a_lingering_fork_child_does_not_hold_the_monitor(),
    );
    #[cfg(unix)]
    report(
        "a_fork_child_leaves_the_parents_monitor_alone",
        a_fork_child_leaves_the_parents_monitor_alone(),
    );
    #[cfg(windows)]
    {
        report("abort_is_a_fast_fail", exit::abort_is_a_fast_fail());
        report(
            "exits_are_reported_with_their_class_and_numbers",
            exit::exits_are_reported_with_their_class_and_numbers(),
        );
        report(
            "without_a_monitor_an_exit_is_reported_as_it_always_was",
            exit::without_a_monitor_an_exit_is_reported_as_it_always_was(),
        );
        #[cfg(target_arch = "x86_64")]
        report(
            "a_fast_fail_interrupt_is_a_fast_fail",
            exit::a_fast_fail_interrupt_is_a_fast_fail(),
        );
        report(
            "a_stack_overflow_is_signaled",
            exit::a_stack_overflow_is_signaled(),
        );
        report(
            "a_corrupted_heap_is_a_fast_fail",
            exit::a_corrupted_heap_is_a_fast_fail(),
        );
        report("an_exit_code_is_recorded", exit::an_exit_code_is_recorded());
        report(
            "a_plain_exit_without_a_stop_is_recorded_as_unknown",
            exit::a_plain_exit_without_a_stop_is_recorded_as_unknown(),
        );
        report(
            "ctrl_c_is_terminated_without_the_exit_hook_and_deliberate_with_it",
            exit::ctrl_c_is_terminated_without_the_exit_hook_and_deliberate_with_it(),
        );
        report(
            "an_abort_is_reported_with_its_class",
            exit::an_abort_is_reported_with_its_class(),
        );
        report(
            "an_aborting_panic_keeps_its_report",
            exit::an_aborting_panic_keeps_its_report(),
        );
        report(
            "a_clean_stop_leaves_no_exit_record",
            exit::a_clean_stop_leaves_no_exit_record(),
        );
    }
    if failed > 0 {
        println!("{failed} failed");
        std::process::exit(1);
    }
    println!("all facade tests passed");
    std::process::exit(0)
}
