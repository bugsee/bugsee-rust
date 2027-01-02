//! Shared by the probes: scratch directories, bounded child processes, the DLL
//! and the C hosts.

#![allow(dead_code)]

use std::io::Read;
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

fn drain(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut text);
        }
        String::from_utf8_lossy(&text).into_owned()
    })
}

pub fn run_within(mut command: Command, limit: Duration) -> Outcome {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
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
    let mut text = out.join().unwrap_or_default();
    text.push_str(&err.join().unwrap_or_default());
    Outcome { code, out: text }
}

pub fn run(command: Command) -> Outcome {
    run_within(command, LIMIT)
}

/// The probe DLL cargo built next to this test binary.
pub fn probe_dll() -> PathBuf {
    let exe = std::env::current_exe().expect("current exe");
    let dll = exe.with_file_name("bugsee_winprobe.dll");
    assert!(dll.is_file(), "no probe DLL at {}", dll.display());
    dll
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
