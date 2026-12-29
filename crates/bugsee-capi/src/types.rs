//! Types of the C interface.

use core::ffi::{c_char, c_void};
use core::marker::{PhantomData, PhantomPinned};

pub type BugseeStatus = i32;

/// Status values the stubs use.
pub const UNSUPPORTED: BugseeStatus = -5;
pub const PANIC: BugseeStatus = -12;

macro_rules! opaque { ($($n:ident),*) => {$(
    /// An opaque handle type; only ever used behind a pointer.
    #[repr(C)]
    pub struct $n {
        _private: [u8; 0],
        _marker: PhantomData<(*mut u8, PhantomPinned)>,
    }
)*} }
opaque!(
    BugseeOptions,
    BugseeReport,
    BugseeSpan,
    BugseeEntry,
    BugseeRequest
);

pub type BugseeReportHandlerFn = Option<
    unsafe extern "C" fn(
        report: *mut BugseeReport,
        phase: i32,
        flags: u32,
        user_data: *mut c_void,
    ) -> i32,
>;
pub type BugseeEntryFilterFn =
    Option<unsafe extern "C" fn(entry: *mut BugseeEntry, kind: i32, user_data: *mut c_void) -> i32>;
pub type BugseeEventFn = Option<
    unsafe extern "C" fn(
        event: i32,
        detail: *const c_char,
        detail_len: usize,
        user_data: *mut c_void,
    ),
>;
pub type BugseeDiagnosticFn = Option<
    unsafe extern "C" fn(
        level: i32,
        message: *const c_char,
        message_len: usize,
        user_data: *mut c_void,
    ),
>;
pub type BugseeTransportFn =
    Option<unsafe extern "C" fn(request: *mut BugseeRequest, user_data: *mut c_void) -> i32>;
