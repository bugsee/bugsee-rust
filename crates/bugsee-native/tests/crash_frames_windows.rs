//
//  crash_frames_windows.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! How many of the SDK's own handler frames sit above the host's frames in the
//! `crash_info.bgsfile` of a CRT-reported event (a synthetic event has no
//! faulting instruction to anchor the walk, so the whole walk is kept).
//!
//! The child calls a known function that raises the event; the parent finds that
//! function's frame among the recorded `frame=` lines and reports how many frames
//! precede it. Moving the writer behind the sink set must not add to that count.

#![cfg(windows)]

use std::path::PathBuf;
use std::process::Command;

const KIND_ENV: &str = "BUGSEE_FRAMES_KIND";
const PATH_ENV: &str = "BUGSEE_FRAMES_MARKER";

unsafe extern "C" {
    fn raise(sig: i32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *const u8;
}

/// The address range of this executable's own image: the SDK is linked into it,
/// so its handler frames are the frames in this range.
fn image_range() -> (usize, usize) {
    // SAFETY: the module handle of the running executable is its mapped image, whose
    // DOS header gives the offset of the PE header, whose optional header holds
    // `SizeOfImage` at offset 0x38 (the same for PE32 and PE32+).
    unsafe {
        let base = GetModuleHandleW(std::ptr::null());
        let pe = base.add(std::ptr::read_unaligned(base.add(0x3c) as *const u32) as usize);
        let size = std::ptr::read_unaligned(pe.add(4 + 20 + 0x38) as *const u32);
        (base as usize, size as usize)
    }
}

#[inline(never)]
fn trigger_crt_abort() {
    // SAFETY: nobody handles it; the default action ends the process.
    unsafe { raise(22) };
    std::hint::black_box(());
}

#[inline(never)]
fn trigger_access_violation() {
    // SAFETY: deliberate null write; nobody handles it.
    unsafe { std::ptr::write_volatile(std::hint::black_box(std::ptr::null_mut::<u8>()), 1) };
}

fn run_as_child_if_requested() {
    let Ok(kind) = std::env::var(KIND_ENV) else {
        return;
    };
    let marker = PathBuf::from(std::env::var(PATH_ENV).expect("marker path"));
    let (base, size) = image_range();
    println!("IMAGE {base:#x} {size:#x}");
    let _handler = bugsee_native::install(marker).expect("install handler");
    match kind.as_str() {
        "crt_abort" => {
            println!("TRIGGER {:#x}", trigger_crt_abort as *const () as usize);
            trigger_crt_abort();
        }
        _ => {
            println!(
                "TRIGGER {:#x}",
                trigger_access_violation as *const () as usize
            );
            trigger_access_violation();
        }
    }
}

/// Run the child for `kind`: the recorded frames, the trigger's address and the
/// child's image range.
fn run_child(kind: &str) -> (Vec<usize>, usize, (usize, usize)) {
    let dir = std::env::temp_dir().join(format!("bugsee-frames-{}-{kind}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("crash_info.bgsfile");
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["windows_sdk_frames_are_not_added", "--exact", "--nocapture"])
        .env(KIND_ENV, kind)
        .env(PATH_ENV, &marker)
        .output()
        .expect("spawn child");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let start = stdout
        .lines()
        .find_map(|l| l.strip_prefix("TRIGGER 0x"))
        .map(|h| usize::from_str_radix(h.trim(), 16).unwrap())
        .unwrap_or_else(|| panic!("no TRIGGER line: {stdout}"));
    let image = stdout
        .lines()
        .find_map(|l| l.strip_prefix("IMAGE 0x"))
        .map(|r| {
            let (b, z) = r.split_once(" 0x").expect("IMAGE line");
            (
                usize::from_str_radix(b, 16).unwrap(),
                usize::from_str_radix(z.trim(), 16).unwrap(),
            )
        })
        .unwrap_or_else(|| panic!("no IMAGE line: {stdout}"));
    let text = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let frames = text
        .lines()
        .filter_map(|l| l.strip_prefix("frame=0x"))
        .map(|h| usize::from_str_radix(h, 16).unwrap())
        .collect();
    (frames, start, image)
}

fn position_in(frames: &[usize], start: usize) -> usize {
    frames
        .iter()
        .position(|&pc| pc >= start && pc < start + 0x100)
        .unwrap_or_else(|| panic!("trigger not in {frames:x?}"))
}

#[test]
fn windows_sdk_frames_are_not_added() {
    run_as_child_if_requested();

    // A CRT-reported event keeps the whole walk, so the handler's own frames sit at
    // the top of it, in this executable's image (the SDK is linked into it), above
    // the CRT's and then the host's. No more of them than before the sink set.
    let (frames, start, (base, size)) = run_child("crt_abort");
    let sdk = frames
        .iter()
        .take_while(|&&pc| pc >= base && pc < base + size)
        .count();
    assert!(
        position_in(&frames, start) > sdk,
        "the trigger must lie below the CRT frames: {frames:x?}"
    );
    assert_eq!(sdk, EXPECTED_SDK_FRAMES, "frames: {frames:x?}");

    // A fault is anchored at the faulting instruction: the walk starts in the host's
    // own code, none of the SDK's handler. (The instruction is `write_volatile`'s,
    // which a debug build does not inline into the trigger: one frame at most.)
    let (frames, start, _) = run_child("access_violation");
    assert!(position_in(&frames, start) <= 1, "frames: {frames:x?}");
}

/// SDK handler frames at the top of the walk of a CRT-reported event, measured on
/// `main` before the writer moved behind the sink set, per profile.
#[cfg(debug_assertions)]
const EXPECTED_SDK_FRAMES: usize = 6;
#[cfg(not(debug_assertions))]
const EXPECTED_SDK_FRAMES: usize = 3;
