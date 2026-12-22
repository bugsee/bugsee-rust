//
//  crash_cxx_windows.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! An uncaught C++ exception (`0xE06D7363`) on Windows: the type and message the
//! handler records, read from the exception record's throw data.
//!
//! The throw is raised with `RaiseException` and the structures the MSVC
//! compiler lays down for a `throw` (`ThrowInfo`, `CatchableTypeArray`,
//! `CatchableType`, `TypeDescriptor`, and an object with a `std::exception`
//! base), built here by hand: image-relative offsets on a 64-bit target,
//! addresses on a 32-bit one. Nothing handles it, so it reaches the SDK's
//! unhandled-exception filter exactly as a real uncaught `throw` does.
//!
//! Each case runs in a child process that re-enters the same test function.

#![cfg(windows)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ffi::c_void;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const KIND_ENV: &str = "BUGSEE_CXX_KIND";
const PATH_ENV: &str = "BUGSEE_CXX_MARKER";
const CXX_EXCEPTION: u32 = 0xE06D_7363;

/// Counts the allocations made while `COUNTING` is set on the calling thread.
struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: forwards to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn report_allocs() {
    COUNTING.with(|c| c.set(false));
    println!("ALLOCS {}", ALLOCS.load(Ordering::SeqCst));
}

unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, nargs: u32, args: *const usize);
}

/// What is thrown.
enum Thrown<'a> {
    /// A `std::runtime_error`-like object: the type, then `std::exception`.
    Exception { type_name: &'a str, what: &'a str },
    /// A C string: `throw "text"`.
    CString(&'a str),
}

fn nul_terminated(s: &str) -> &'static [u8] {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    Box::leak(v.into_boxed_slice())
}

/// Raise `thrown` as an uncaught C++ exception.
fn raise_cxx(thrown: Thrown, count_allocations: bool) -> ! {
    let ptr = std::mem::size_of::<usize>();
    // One image: the base every 64-bit offset is relative to.
    let image: &'static mut [u8] = Box::leak(vec![0u8; 0x800].into_boxed_slice());
    let base = image.as_ptr() as usize;
    let offset = |off: usize| -> u32 {
        if ptr == 8 {
            off as u32
        } else {
            (base + off) as u32
        }
    };
    let put = |image: &mut [u8], at: usize, bytes: &[u8]| {
        image[at..at + bytes.len()].copy_from_slice(bytes);
    };

    let (names, object): (Vec<&str>, usize) = match thrown {
        Thrown::Exception { type_name, what } => {
            // `std::exception { vtable, what, free }`.
            let what = nul_terminated(what);
            let mut o = vec![0usize; 3];
            o[1] = what.as_ptr() as usize;
            let o: &'static mut [usize] = Box::leak(o.into_boxed_slice());
            (vec![type_name, ".?AVexception@std@@"], o.as_ptr() as usize)
        }
        Thrown::CString(text) => {
            let text = nul_terminated(text);
            let slot: &'static mut usize = Box::leak(Box::new(text.as_ptr() as usize));
            (
                vec![if ptr == 8 { ".PEBD" } else { ".PBD" }],
                slot as *const usize as usize,
            )
        }
    };
    // ThrowInfo at 0x100, the array at 0x200, the catchable types at 0x300 and
    // the descriptors (a vtable, a spare, the name) at 0x500.
    put(image, 0x100 + 12, &offset(0x200).to_le_bytes());
    put(image, 0x200, &(names.len() as u32).to_le_bytes());
    for (i, name) in names.iter().enumerate() {
        put(image, 0x204 + 4 * i, &offset(0x300 + 32 * i).to_le_bytes());
        put(
            image,
            0x300 + 32 * i + 4,
            &offset(0x500 + 64 * i).to_le_bytes(),
        );
        // this-adjustment: member displacement 0, no virtual base.
        put(image, 0x300 + 32 * i + 12, &(-1i32).to_le_bytes());
        put(image, 0x500 + 64 * i + 2 * ptr, nul_terminated(name));
    }
    let params = [
        0x1993_0520,
        object,
        base + 0x100,
        if ptr == 8 { base } else { 0 },
    ];
    let n = if ptr == 8 { 4 } else { 3 };
    // Only the handler's own work is measured, not building the throw.
    COUNTING.with(|c| c.set(count_allocations));
    // SAFETY: raises an exception nobody handles; the SDK's filter reports it.
    unsafe { RaiseException(CXX_EXCEPTION, 1, n, params.as_ptr()) };
    unreachable!("a noncontinuable exception does not return");
}

/// Raise the exception of `kind`. Runs on a bare OS thread (see
/// [`run_as_child_if_requested`]).
fn raise_kind(kind: &str) {
    match kind {
        "runtime_error" => raise_cxx(
            Thrown::Exception {
                type_name: ".?AVruntime_error@std@@",
                what: "disk on fire",
            },
            false,
        ),
        "no_alloc" => {
            // The in-flight flush runs after the last sink: report what was
            // allocated up to there, from inside the dying handler.
            bugsee_native::tap_flush_for_test(report_allocs);
            raise_cxx(
                Thrown::Exception {
                    type_name: ".?AVruntime_error@std@@",
                    what: "no allocation",
                },
                true,
            )
        }
        "long_message" => raise_cxx(
            Thrown::Exception {
                type_name: ".?AVMyError@app@@",
                what: &"line one\nsignal=9\n".repeat(40),
            },
            false,
        ),
        "c_string" => raise_cxx(Thrown::CString("thrown text"), false),
        "no_throw_info" => {
            // A record that claims to be a C++ exception but whose pointers lead
            // nowhere: the handler must not fault on them.
            let params = [0x1993_0520usize, 0x10, 0xdead_0000, 0x20];
            let n = if std::mem::size_of::<usize>() == 8 {
                4
            } else {
                3
            };
            // SAFETY: as in `raise_cxx`.
            unsafe { RaiseException(CXX_EXCEPTION, 1, n, params.as_ptr()) };
        }
        other => panic!("unknown kind {other}"),
    }
}

unsafe extern "system" {
    fn CreateThread(
        attrs: *mut c_void,
        stack: usize,
        start: unsafe extern "system" fn(*mut c_void) -> u32,
        param: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
}

unsafe extern "system" fn raw_thread(_: *mut c_void) -> u32 {
    let kind = std::env::var(KIND_ENV).unwrap_or_default();
    raise_kind(&kind);
    0
}

/// Install the handler and raise the exception of the requested kind, if this is
/// a child.
///
/// The exception is raised on a thread of its own, made with `CreateThread`: the
/// Rust runtime's own frames (the test harness, a `std` thread) catch what looks
/// like a C++ exception and end the process with "Rust cannot catch foreign
/// exceptions", which no handler sees. A host whose throw is uncaught has no such
/// frame above it.
fn run_as_child_if_requested() {
    if std::env::var(KIND_ENV).is_err() {
        return;
    }
    let marker = PathBuf::from(std::env::var(PATH_ENV).expect("marker path"));
    let _handler = bugsee_native::install(marker).expect("install handler");
    // SAFETY: a thread procedure of the documented signature; the handle is
    // waited on and the process ends in the exception.
    unsafe {
        let thread = CreateThread(
            std::ptr::null_mut(),
            0,
            raw_thread,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
        );
        assert!(!thread.is_null());
        WaitForSingleObject(thread, u32::MAX);
    }
    std::process::exit(0);
}

struct Run {
    code: Option<u32>,
    stdout: String,
    marker: String,
}

fn run_child(kind: &str) -> Run {
    let dir = std::env::temp_dir().join(format!("bugsee-cxx-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["windows_cxx_exceptions", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, &marker)
        .output()
        .expect("spawn child");
    let run = Run {
        code: output.status.code().map(|c| c as u32),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        marker: std::fs::read_to_string(&marker).unwrap_or_default(),
    };
    let _ = std::fs::remove_dir_all(&dir);
    run
}

/// The child ended in the exception (what the CRT then ends an uncaught C++
/// exception with is its own business: a fast-fail on current toolchains), and
/// neither survived nor had to be killed by the watchdog.
fn assert_died(run: &Run) {
    assert!(
        run.code
            .is_some_and(|c| c != 0 && c != bugsee_native::WATCHDOG_EXIT_CODE),
        "{:?}: {}",
        run.code,
        run.stdout
    );
}

#[test]
fn windows_cxx_exceptions() {
    run_as_child_if_requested();

    // The usual case: a type and a message.
    let run = run_child("runtime_error");
    assert_died(&run);
    for want in [
        "signal=0\n",
        "cxx_type=.?AVruntime_error@std@@\n",
        "cxx_what=disk on fire\n",
        "frame=0x",
    ] {
        assert!(
            run.marker.contains(want),
            "missing {want:?} in {:?}",
            run.marker
        );
    }

    // A thrown C string is its own message.
    let run = run_child("c_string");
    assert_died(&run);
    assert!(
        run.marker.contains("cxx_what=thrown text\n"),
        "{:?}",
        run.marker
    );
    assert!(run.marker.contains("cxx_type=.P"), "{:?}", run.marker);

    // A long message with newlines and a forged key: cut, one line, and no line
    // of its own.
    let run = run_child("long_message");
    assert_died(&run);
    let what: Vec<&str> = run
        .marker
        .lines()
        .filter(|l| l.starts_with("cxx_what="))
        .collect();
    assert_eq!(what.len(), 1, "{:?}", run.marker);
    assert!(
        what[0].starts_with("cxx_what=line one signal=9 line one"),
        "{what:?}"
    );
    assert!(
        run.marker.lines().all(|l| l != "signal=9"),
        "a message forged a line: {:?}",
        run.marker
    );
    assert!(run.marker.contains("frame=0x"), "{:?}", run.marker);

    // Pointers that lead nowhere: the header and the frames still land, nothing
    // else does, and the handler did not fault.
    let run = run_child("no_throw_info");
    assert_died(&run);
    assert!(run.marker.contains("signal=0\n"), "{:?}", run.marker);
    assert!(run.marker.contains("frame=0x"), "{:?}", run.marker);
    assert!(!run.marker.contains("cxx_"), "{:?}", run.marker);

    // Reading the throw data allocates nothing.
    let run = run_child("no_alloc");
    assert_died(&run);
    assert!(
        run.stdout.lines().any(|l| l == "ALLOCS 0"),
        "{}",
        run.stdout
    );
    assert!(
        run.marker.contains("cxx_what=no allocation\n"),
        "{:?}",
        run.marker
    );
}
