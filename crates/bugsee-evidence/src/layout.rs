//! File and directory names of the crash evidence, defined once.
//!
//! The helpers here describe the layout as it is today; the names are what every
//! writer and the reader share, so none of them may be spelled anywhere else.

/// The native minidump file name written by the crash handler under a part dir.
pub const MINIDUMP_NAME: &str = "crash.minidump";
/// The async-signal-safe crash-info marker written by the native handler.
pub const CRASH_INFO_NAME: &str = "crash.info";
/// The install-time module map (`base→name`) written by the native handler.
pub const MODULES_NAME: &str = "crash.modules";
/// File name of the persisted panic snapshot under a session's part dir.
pub const PANIC_INFO_NAME: &str = "panic.info";
/// Written beside the capture parts when the recorder is dropped while its
/// thread is unwinding from a panic: the process is dying of that panic, which
/// settles a panic snapshot's staleness without any clock.
pub const PANIC_UNWINDING_NAME: &str = "panic.unwinding";

/// Byte form of [`MINIDUMP_NAME`], for building C paths without allocating.
pub const MINIDUMP_NAME_BYTES: &[u8] = MINIDUMP_NAME.as_bytes();
/// Byte form of [`CRASH_INFO_NAME`].
pub const CRASH_INFO_NAME_BYTES: &[u8] = CRASH_INFO_NAME.as_bytes();
/// Byte form of [`MODULES_NAME`].
pub const MODULES_NAME_BYTES: &[u8] = MODULES_NAME.as_bytes();
/// Byte form of [`PANIC_INFO_NAME`].
pub const PANIC_INFO_NAME_BYTES: &[u8] = PANIC_INFO_NAME.as_bytes();
/// Byte form of [`PANIC_UNWINDING_NAME`].
pub const PANIC_UNWINDING_NAME_BYTES: &[u8] = PANIC_UNWINDING_NAME.as_bytes();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_pinned() {
        assert_eq!(MINIDUMP_NAME, "crash.minidump");
        assert_eq!(CRASH_INFO_NAME, "crash.info");
        assert_eq!(MODULES_NAME, "crash.modules");
        assert_eq!(PANIC_INFO_NAME, "panic.info");
        assert_eq!(PANIC_UNWINDING_NAME, "panic.unwinding");
    }

    #[test]
    fn byte_forms_match() {
        assert_eq!(MINIDUMP_NAME_BYTES, MINIDUMP_NAME.as_bytes());
        assert_eq!(CRASH_INFO_NAME_BYTES, CRASH_INFO_NAME.as_bytes());
        assert_eq!(MODULES_NAME_BYTES, MODULES_NAME.as_bytes());
        assert_eq!(PANIC_INFO_NAME_BYTES, PANIC_INFO_NAME.as_bytes());
        assert_eq!(PANIC_UNWINDING_NAME_BYTES, PANIC_UNWINDING_NAME.as_bytes());
    }
}
