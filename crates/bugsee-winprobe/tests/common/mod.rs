//! Shared by the probes: scratch directories, bounded child processes, the DLL
//! and the C hosts.

#![allow(dead_code)]

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Long enough for a loaded machine; a probe that hangs is killed, by handle.
pub const LIMIT: Duration = Duration::from_secs(60);

pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
pub const STATUS_STACK_OVERFLOW: u32 = 0xC000_00FD;
pub const STATUS_HEAP_CORRUPTION: u32 = 0xC000_0374;
pub const STATUS_FAIL_FAST: u32 = 0xC000_0409;

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "bugsee-winprobe-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch directory");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
pub struct Outcome {
    /// `None`: killed because it ran past its limit.
    pub code: Option<u32>,
    pub out: String,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        job: *mut c_void,
        class: i32,
        information: *const c_void,
        length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

/// A job that takes every process in it down when it is dropped, so that a
/// child's own children (the linker of a compiler) do not outlive a probe.
struct Job(*mut c_void);

impl Job {
    fn of(child: &std::process::Child) -> Job {
        const EXTENDED_LIMITS: i32 = 9;
        const KILL_ON_CLOSE: u32 = 0x2000;
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION; the limit flags are at byte 16.
        let mut limits = [0u64; 18];
        limits[2] = u64::from(KILL_ON_CLOSE);
        let size = if cfg!(target_pointer_width = "64") {
            144
        } else {
            112
        };
        // SAFETY: a new job, a buffer of the size the class takes, and the
        // handle of a child this process holds.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            assert!(!job.is_null(), "job object");
            let set = SetInformationJobObject(job, EXTENDED_LIMITS, limits.as_ptr().cast(), size);
            assert!(set != 0, "job limits");
            // Fails only for a child that is already gone.
            AssignProcessToJobObject(job, child.as_raw_handle().cast());
            Job(job)
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: opened in `of`.
        unsafe { CloseHandle(self.0) };
    }
}

/// Output goes to files, not pipes: a process left over cannot hold the read up.
pub fn run_within(mut command: Command, limit: Duration) -> Outcome {
    let logs = Scratch::new("logs");
    let (out, err) = (logs.0.join("out"), logs.0.join("err"));
    let mut child = command
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out).expect("output file"))
        .stderr(std::fs::File::create(&err).expect("output file"))
        .spawn()
        .expect("spawn");
    let job = Job::of(&child);
    let started = Instant::now();
    let code = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status.code().map(|c| c as u32);
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    drop(job);
    let mut text = String::new();
    for path in [out, err] {
        let bytes = std::fs::read(path).unwrap_or_default();
        text.push_str(&String::from_utf8_lossy(&bytes));
    }
    Outcome { code, out: text }
}

pub fn run(command: Command) -> Outcome {
    run_within(command, LIMIT)
}

/// The probe DLL cargo built along with this test binary. Where it is depends on
/// the cargo version's layout of the target directory: beside the binary, in the
/// profile directory, or in the library's own `build/bugsee-winprobe/*/out`.
/// The newest of those found is the one just built.
pub fn probe_dll() -> PathBuf {
    const NAME: &str = "bugsee_winprobe.dll";
    let exe = std::env::current_exe().expect("current exe");
    let mut found = Vec::new();
    for dir in exe.ancestors().skip(1).take(5) {
        found.push(dir.join(NAME));
        // `dir` is the directory of the crate's build units.
        if dir.file_name().is_some_and(|n| n == "bugsee-winprobe") {
            let units = std::fs::read_dir(dir).expect("build units");
            found.extend(units.flatten().map(|u| u.path().join("out").join(NAME)));
        }
    }
    found
        .into_iter()
        .filter_map(|path| Some((path.metadata().ok()?.modified().ok()?, path)))
        .max()
        .map(|(_, path)| path)
        .unwrap_or_else(|| panic!("no {NAME} near {}", exe.display()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crt {
    /// `/MD`: the Universal CRT DLL, the one the SDK's DLL uses.
    Dynamic,
    /// `/MT`: a C runtime of the host's own.
    Static,
}

const ARCH: &str = if cfg!(target_arch = "x86") {
    "i686-pc-windows-msvc"
} else if cfg!(target_arch = "aarch64") {
    "aarch64-pc-windows-msvc"
} else {
    "x86_64-pc-windows-msvc"
};

/// Compiles `tests/c/host.c` with the given C runtime.
pub fn build_host(dir: &Path, crt: Crt) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/c/host.c");
    let exe = dir.join(format!("host-{crt:?}.exe"));
    let tool = cc::windows_registry::find_tool(ARCH, "cl.exe")
        .expect("the probes need the MSVC compiler (Visual Studio build tools)");
    let mut command = tool.to_command();
    command
        .current_dir(dir)
        .args(["/nologo", "/W3", "/WX", "/Od", "/D_CRT_SECURE_NO_WARNINGS"])
        .arg(match crt {
            Crt::Dynamic => "/MD",
            Crt::Static => "/MT",
        })
        .arg(&source)
        .arg(format!("/Fe:{}", exe.display()))
        .arg(format!(
            "/Fo:{}",
            dir.join(format!("{crt:?}.obj")).display()
        ));
    let built = run(command);
    assert_eq!(built.code, Some(0), "cl failed:\n{}", built.out);
    exe
}

/// Did the SDK write a crash marker anywhere under `dir`?
pub fn crash_marker(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            crash_marker(&path)
        } else {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("crash_info")
                && entry.metadata().is_ok_and(|m| m.len() > 0)
        }
    })
}

/// One case of the C host: its outcome, and whether a crash marker was left.
pub fn host_case(host: &Path, case: &str) -> (Outcome, bool) {
    let data = Scratch::new(case);
    let mut command = Command::new(host);
    command.arg(probe_dll()).arg(&data.0).arg(case);
    let outcome = run(command);
    let marker = crash_marker(&data.0);
    println!("{case}: exit {:x?}, marker {marker}", outcome.code);
    (outcome, marker)
}
