//
//  sink_lifecycle_unix.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Sinks and observers configured with `BackendConfig::with_sink` and
//! `with_observer`, and what happens to them over the life of the handler, on
//! Unix.
//!
//! Each case runs in a child process that re-enters the same test function (a
//! fatal fault ends the process, and the handler is process-global):
//!
//! * an observer is told of a committed event after the sinks and before the flush,
//!   and of a retracted one;
//! * a `fork()` child gets `after_fork_child` on every sink and observer, drops the
//!   inherited guards without running a `Drop` of a sink, and the parent's
//!   connection stays up;
//! * a relaunch while a fatal event's secondary `commit` is blocked does not close
//!   the old sink's descriptor (a descriptor opened meanwhile gets another
//!   number, and the late `commit` reaches its own file);
//! * `launch`/`stop` cycles with a sink that owns a descriptor leave the
//!   descriptor count where it was;
//! * more sinks than a set holds are refused and leave the running handler as it was.

#![cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]

use bugsee_native_api::{BackendConfig, CrashEvent, CrashObserver, EvidenceSink, Outcome, Ticket};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

const KIND_ENV: &str = "BUGSEE_LIFECYCLE_KIND";
const DIR_ENV: &str = "BUGSEE_LIFECYCLE_DIR";
const SURVIVED: i32 = 7;
/// The ticket the recording secondary hands out.
const TICKET: u64 = 77;

fn dir() -> PathBuf {
    PathBuf::from(std::env::var(DIR_ENV).expect("dir"))
}

fn marker() -> PathBuf {
    dir().join("crash_info.bgsfile")
}

fn log_line(line: &str) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir().join("calls.log"))
        .expect("open log");
    writeln!(f, "{line}").expect("write log");
}

/// The faulting thread `begin` was given. `retract` must be handed the same one.
static BEGIN_TID: AtomicU32 = AtomicU32::new(0);

/// A secondary that logs the calls that matter here.
struct Recorder;

// SAFETY: test sink; allocation is fine off the crash path of a test.
unsafe impl EvidenceSink for Recorder {
    fn begin(&self, ev: &CrashEvent) -> Ticket {
        BEGIN_TID.store(ev.tid, Ordering::SeqCst);
        log_line("S:begin");
        Ticket::from_raw(TICKET)
    }
    fn commit(&self, _: &CrashEvent, t: Ticket) -> Outcome {
        log_line(&format!("S:commit({})", t.raw()));
        Outcome::Done
    }
    fn retract(&self, tid: u32, t: Ticket) {
        // The thread `retract` names is the faulting thread `begin` was given (and
        // `commit` would get), not whichever thread runs the retract.
        if tid == 0 || tid != BEGIN_TID.load(Ordering::SeqCst) {
            log_line(&format!(
                "BAD_TID retract={tid} begin={}",
                BEGIN_TID.load(Ordering::SeqCst)
            ));
        }
        log_line(&format!("S:retract({})", t.raw()));
    }
}

/// Logs what it is told, and counts `after_fork_child`.
struct Watcher;

static OBSERVER_FORKED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: test observer.
unsafe impl CrashObserver for Watcher {
    fn on_commit(&self, ev: &CrashEvent) {
        log_line(&format!("O:on_commit(signo={})", ev.signo));
    }
    fn on_retract(&self) {
        log_line("O:on_retract");
    }
    fn after_fork_child(&self) {
        OBSERVER_FORKED.fetch_add(1, Ordering::SeqCst);
    }
}

fn flush_tap() {
    log_line("flush");
}

static DROPS: AtomicUsize = AtomicUsize::new(0);
static SINK_FORKED: AtomicUsize = AtomicUsize::new(0);
static GATE: AtomicBool = AtomicBool::new(false);
static IN_COMMIT: AtomicBool = AtomicBool::new(false);

/// A sink that owns a descriptor, as an out-of-process sender does. Dropping it
/// severs a shared socket and closes the number, unless it was told it is in a
/// fork child (then it must do neither).
struct FdSink {
    fd: i32,
    forked: AtomicBool,
    /// Block `commit` until the gate opens, then write to the descriptor.
    block_commit: bool,
}

impl FdSink {
    fn new(fd: i32, block_commit: bool) -> Arc<Self> {
        Arc::new(Self {
            fd,
            forked: AtomicBool::new(false),
            block_commit,
        })
    }
}

// SAFETY: test sink; raw syscalls and atomics only on the crash path.
unsafe impl EvidenceSink for FdSink {
    fn commit(&self, _: &CrashEvent, _: Ticket) -> Outcome {
        if !self.block_commit {
            return Outcome::Done;
        }
        IN_COMMIT.store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        while !GATE.load(Ordering::SeqCst) && start.elapsed().as_secs() < 20 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let msg = b"committed\n";
        // SAFETY: write(2) of a live buffer.
        let n = unsafe { libc::write(self.fd, msg.as_ptr().cast(), msg.len()) };
        log_line(&format!("S:commit wrote={n}"));
        Outcome::Done
    }

    fn after_fork_child(&self) {
        self.forked.store(true, Ordering::SeqCst);
        SINK_FORKED.fetch_add(1, Ordering::SeqCst);
        // SAFETY: open and dup2 on a descriptor this process owns.
        unsafe {
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if null >= 0 {
                libc::dup2(null, self.fd);
                libc::close(null);
            }
        }
    }
}

impl Drop for FdSink {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
        if self.forked.load(Ordering::SeqCst) {
            return;
        }
        // SAFETY: the descriptor belongs to this sink.
        unsafe {
            libc::shutdown(self.fd, libc::SHUT_RDWR);
            libc::close(self.fd);
        }
    }
}

fn open_fd(path: &std::path::Path) -> i32 {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: open(2) with a valid NUL-terminated path.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
            0o600,
        )
    };
    assert!(fd >= 0, "open {path:?}");
    fd
}

fn fd_is_open(fd: i32) -> bool {
    // SAFETY: fcntl(2) query.
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

fn count_fds() -> usize {
    std::fs::read_dir("/dev/fd").expect("/dev/fd").count()
}

fn install(config: BackendConfig) -> std::io::Result<bugsee_native::NativeHandler> {
    bugsee_native::install_with(&bugsee_native::InProcessBackend, config)
}

#[inline(never)]
fn fault_on_null() {
    // SAFETY: deliberate null write.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) };
}

static PAGE: AtomicUsize = AtomicUsize::new(0);

extern "C" fn host_recover(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: async-signal-safe call on a page this process mapped.
    unsafe {
        let addr = (*info).si_addr() as usize & !4095;
        libc::mprotect(addr as *mut _, 4096, libc::PROT_READ | libc::PROT_WRITE);
    }
}

fn install_host(handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void)) {
    // SAFETY: zeroed + filled sigaction.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as *const () as usize;
        sa.sa_flags = libc::SA_ONSTACK | libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
    }
}

fn fault_on_guarded_page() {
    // SAFETY: anonymous mapping, then a deliberate fault the host recovers from.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED);
        PAGE.store(p as usize, Ordering::SeqCst);
        std::ptr::write_volatile(p as *mut u8, 1);
    }
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    match kind.as_str() {
        "observer_fatal" => {
            bugsee_native::tap_flush_for_test(flush_tap);
            let config = BackendConfig::new(marker())
                .with_sink(Arc::new(Recorder))
                .with_observer(Arc::new(Watcher));
            let _handler = install(config).expect("install");
            fault_on_null();
        }
        "observer_recovered" => {
            install_host(host_recover);
            bugsee_native::tap_flush_for_test(flush_tap);
            let config = BackendConfig::new(marker())
                .with_sink(Arc::new(Recorder))
                .with_observer(Arc::new(Watcher));
            let _handler = install(config).expect("install");
            fault_on_guarded_page();
            std::process::exit(SURVIVED);
        }
        "fork" => {
            let mut fds = [0i32; 2];
            // SAFETY: socketpair(2) into a live array.
            let rc =
                unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
            assert_eq!(rc, 0);
            let [near, far] = fds;
            let config = BackendConfig::new(marker())
                .with_sink(FdSink::new(near, false))
                .with_observer(Arc::new(Watcher));
            let handler = install(config).expect("install");
            // SAFETY: the child only reads atomics, drops the handler and exits.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                // The hook ran `after_fork_child` on the sink and the observer.
                let hooked = SINK_FORKED.load(Ordering::SeqCst) == 1
                    && OBSERVER_FORKED.load(Ordering::SeqCst) == 1;
                // The facade's revive drops the inherited guards.
                drop(handler);
                let dropped = DROPS.load(Ordering::SeqCst);
                // SAFETY: leaves without running destructors of the parent's state.
                unsafe { libc::_exit(if hooked && dropped == 0 { 0 } else { 1 }) };
            }
            let mut status = 0;
            // SAFETY: waits for the process just forked.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            if libc::WIFEXITED(status) {
                println!("CHILD_STATUS {}", libc::WEXITSTATUS(status));
            } else {
                println!("CHILD_STATUS not exited (raw {status})");
            }
            // The parent's connection is untouched: a byte written on its end of the
            // pair arrives on the other.
            let msg = b"x";
            // SAFETY: write(2) and read(2) on descriptors this process owns.
            let (wrote, got) = unsafe {
                let wrote = libc::write(near, msg.as_ptr().cast(), 1);
                let mut buf = [0u8; 1];
                let got = libc::read(far, buf.as_mut_ptr().cast(), 1);
                (wrote, got)
            };
            println!("PARENT_CONNECTION wrote={wrote} read={got}");
            println!("DROPS_BEFORE_STOP {}", DROPS.load(Ordering::SeqCst));
            drop(handler);
            println!("DROPS_AFTER_STOP {}", DROPS.load(Ordering::SeqCst));
            std::process::exit(0);
        }
        "relaunch_blocked_commit" => {
            let sink_path = dir().join("sink.txt");
            let decoy_path = dir().join("decoy.txt");
            let sink_fd = open_fd(&sink_path);
            let first = install(BackendConfig::new(marker()).with_sink(FdSink::new(sink_fd, true)))
                .expect("install");
            let relauncher = std::thread::spawn(move || {
                let start = std::time::Instant::now();
                while !IN_COMMIT.load(Ordering::SeqCst) && start.elapsed().as_secs() < 20 {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                // The SDK relaunches: the new handler goes in, then the old guard
                // drops.
                let second = install(BackendConfig::new(marker())).expect("install");
                drop(first);
                let decoy_fd = open_fd(&decoy_path);
                log_line(&format!(
                    "RELAUNCHED drops={} sink_open={} decoy_reused_number={}",
                    DROPS.load(Ordering::SeqCst),
                    fd_is_open(sink_fd),
                    decoy_fd == sink_fd
                ));
                GATE.store(true, Ordering::SeqCst);
                // The faulting thread finishes its report and the process dies.
                std::thread::sleep(std::time::Duration::from_secs(30));
                drop(second);
            });
            fault_on_null();
            relauncher.join().unwrap();
        }
        "cycles" => {
            let devnull = std::path::Path::new("/dev/null");
            // One cycle first, so lazily opened descriptors are not counted.
            drop(install(BackendConfig::new(marker())).expect("install"));
            let before = count_fds();
            for _ in 0..200 {
                let config =
                    BackendConfig::new(marker()).with_sink(FdSink::new(open_fd(devnull), false));
                drop(install(config).expect("install"));
            }
            println!(
                "STOP_CYCLES drops={} fds={}",
                DROPS.load(Ordering::SeqCst),
                count_fds() - before
            );
            // Relaunching: the new handler goes in, then the old guard drops.
            let mut current = install(
                BackendConfig::new(marker()).with_sink(FdSink::new(open_fd(devnull), false)),
            )
            .expect("install");
            for _ in 0..200 {
                let next = install(
                    BackendConfig::new(marker()).with_sink(FdSink::new(open_fd(devnull), false)),
                )
                .expect("install");
                drop(current);
                current = next;
            }
            // The last one is still installed: one descriptor.
            println!(
                "RELAUNCH_CYCLES drops={} fds={}",
                DROPS.load(Ordering::SeqCst),
                count_fds() - before
            );
            drop(current);
            println!(
                "STOPPED drops={} fds={}",
                DROPS.load(Ordering::SeqCst),
                count_fds() - before
            );
            std::process::exit(0);
        }
        "refuse_extra" => {
            bugsee_native::tap_flush_for_test(flush_tap);
            let _first = install(BackendConfig::new(marker()).with_sink(Arc::new(Recorder)))
                .expect("install");
            let too_many = BackendConfig::new(marker())
                .with_sink(Arc::new(Recorder))
                .with_sink(Arc::new(Recorder))
                .with_sink(Arc::new(Recorder));
            match install(too_many) {
                Err(e) => println!("REFUSED {:?}", e.kind()),
                Ok(_) => println!("NOT REFUSED"),
            }
            let too_many = BackendConfig::new(marker())
                .with_observer(Arc::new(Watcher))
                .with_observer(Arc::new(Watcher))
                .with_observer(Arc::new(Watcher));
            match install(too_many) {
                Err(e) => println!("REFUSED {:?}", e.kind()),
                Ok(_) => println!("NOT REFUSED"),
            }
            // The running handler still has its sink.
            fault_on_null();
        }
        other => panic!("unknown kind {other}"),
    }
    std::process::exit(0);
}

struct Run {
    status: std::process::ExitStatus,
    log: Vec<String>,
    stdout: String,
    files: std::collections::HashMap<&'static str, String>,
}

fn run_child(kind: &str) -> Run {
    let dir = std::env::temp_dir().join(format!("bugsee-lifecycle-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["unix_sink_lifecycle", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(DIR_ENV, &dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child");
    let pid = child.id() as libc::pid_t;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let output = match rx.recv_timeout(std::time::Duration::from_secs(90)) {
        Ok(out) => out.unwrap(),
        Err(_) => {
            // SAFETY: kills the child we spawned.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let seen = std::fs::read_to_string(dir.join("calls.log")).unwrap_or_default();
            panic!("{kind}: the child hung; log so far: {seen:?}");
        }
    };
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap_or_default();
    let run = Run {
        status: output.status,
        log: read("calls.log").lines().map(str::to_owned).collect(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr),
        files: [
            ("marker", read("crash_info.bgsfile")),
            ("sink", read("sink.txt")),
            ("decoy", read("decoy.txt")),
        ]
        .into_iter()
        .collect(),
    };
    let _ = std::fs::remove_dir_all(&dir);
    run
}

impl Run {
    fn died_of_fault(&self) -> bool {
        matches!(
            self.status.signal(),
            Some(libc::SIGSEGV) | Some(libc::SIGBUS)
        )
    }

    fn has_line(&self, line: &str) -> bool {
        self.stdout.lines().any(|l| l == line)
    }
}

#[test]
fn unix_sink_lifecycle() {
    run_as_child_if_requested();

    // An observer is told after the last sink and before the flush.
    let run = run_child("observer_fatal");
    assert!(run.died_of_fault(), "{:?} {}", run.status, run.stdout);
    let signo = run.files["marker"]
        .lines()
        .find_map(|l| l.strip_prefix("signal="))
        .unwrap_or_else(|| panic!("no signal in the marker: {:?}", run.files))
        .to_owned();
    assert_eq!(
        run.log,
        [
            "S:begin".to_string(),
            "S:commit(77)".to_string(),
            format!("O:on_commit(signo={signo})"),
            "flush".to_string()
        ]
    );

    // ... and of a retracted event; nothing is committed or flushed.
    let run = run_child("observer_recovered");
    assert_eq!(run.status.code(), Some(SURVIVED), "{:?}", run.status);
    assert_eq!(run.log, ["S:begin", "S:retract(77)", "O:on_retract"]);
    assert_eq!(run.files["marker"], "");

    // A fork child: every sink and observer is told, the child drops the inherited
    // guards without running a sink's `Drop`, and the parent's connection is up.
    let run = run_child("fork");
    assert_eq!(
        run.status.code(),
        Some(0),
        "{:?} {}",
        run.status,
        run.stdout
    );
    assert!(run.has_line("CHILD_STATUS 0"), "{}", run.stdout);
    assert!(
        run.has_line("PARENT_CONNECTION wrote=1 read=1"),
        "{}",
        run.stdout
    );
    assert!(run.has_line("DROPS_BEFORE_STOP 0"), "{}", run.stdout);
    assert!(run.has_line("DROPS_AFTER_STOP 1"), "{}", run.stdout);

    // A relaunch while a fatal event's secondary is still committing: the old
    // sink stays open, a descriptor opened meanwhile gets another number, and the
    // late commit reaches the old sink's own file.
    let run = run_child("relaunch_blocked_commit");
    assert!(run.died_of_fault(), "{:?} {}", run.status, run.stdout);
    assert_eq!(
        run.log,
        [
            "RELAUNCHED drops=0 sink_open=true decoy_reused_number=false",
            "S:commit wrote=10"
        ]
    );
    assert_eq!(run.files["sink"], "committed\n");
    assert_eq!(run.files["decoy"], "");
    assert!(run.files["marker"].contains("signal="), "{:?}", run.files);

    // Cycles of a sink that owns a descriptor do not accumulate descriptors.
    let run = run_child("cycles");
    assert_eq!(
        run.status.code(),
        Some(0),
        "{:?} {}",
        run.status,
        run.stdout
    );
    assert!(
        run.has_line("STOP_CYCLES drops=200 fds=0"),
        "{}",
        run.stdout
    );
    assert!(
        run.has_line("RELAUNCH_CYCLES drops=400 fds=1"),
        "{}",
        run.stdout
    );
    assert!(run.has_line("STOPPED drops=401 fds=0"), "{}", run.stdout);

    // More sinks (or observers) than a set holds are refused; the running
    // handler keeps its own.
    let run = run_child("refuse_extra");
    assert!(run.died_of_fault(), "{:?} {}", run.status, run.stdout);
    assert_eq!(
        run.stdout
            .lines()
            .filter(|l| *l == "REFUSED InvalidInput")
            .count(),
        2,
        "{}",
        run.stdout
    );
    assert_eq!(run.log, ["S:begin", "S:commit(77)", "flush"]);
}
