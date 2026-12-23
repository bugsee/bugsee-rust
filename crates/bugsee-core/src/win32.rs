//
//  win32.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The few kernel32 calls this crate needs, declared ONCE.
//!
//! kernel32 is always linked, so declaring them directly avoids a dependency.
//! They live in one module on purpose: two declarations of the same symbol with
//! different Rust types (a `HANDLE` as `*mut c_void` in one place, `usize` in
//! another) trip `clashing_extern_declarations`, a crate-wide lint. Any new
//! kernel32 call in this crate goes here.

use std::ffi::c_void;

pub type Handle = *mut c_void;

pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_TIMEOUT: u32 = 258;
pub const ERROR_ACCESS_DENIED: i32 = 5;
pub const ERROR_INVALID_PARAMETER: u32 = 87;

extern "system" {
    pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    pub fn CloseHandle(handle: Handle) -> i32;
    pub fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
    pub fn CreateEventW(
        attrs: *const c_void,
        manual_reset: i32,
        initial: i32,
        name: *const u16,
    ) -> Handle;
    pub fn SetEvent(event: Handle) -> i32;
    pub fn GetCurrentThreadId() -> u32;
    pub fn QueryPerformanceCounter(value: *mut i64) -> i32;
    pub fn QueryPerformanceFrequency(value: *mut i64) -> i32;
    pub fn GetCurrentProcessId() -> u32;
    pub fn GetLastError() -> u32;
    pub fn GetExitCodeThread(thread: Handle, code: *mut u32) -> i32;
    pub fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
    pub fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
    pub fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
    pub fn OpenThread(access: u32, inherit: i32, tid: u32) -> Handle;
    pub fn GetThreadTimes(
        thread: Handle,
        creation: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
}

pub const STILL_ACTIVE: u32 = 259;
pub const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
pub const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;

/// `THREADENTRY32`.
#[repr(C)]
pub struct ThreadEntry32 {
    pub size: u32,
    pub usage: u32,
    pub thread_id: u32,
    pub owner_process_id: u32,
    pub base_priority: i32,
    pub delta_priority: i32,
    pub flags: u32,
}
