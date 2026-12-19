//! File and directory names of the crash evidence, defined once.
//!
//! Every evidence, scope, context and capture-part file the SDK names itself carries a Bugsee-specific extension, so that no name
//! can clash with one the operating system treats specially: data files use
//! [`FILE_EXT`] and markers use [`META_EXT`] (lock files will use `bgslock`).
//!
//! The names are what every writer and the reader share, so none of them may be
//! spelled anywhere else. Path helpers are added by the steps that need them.

#![forbid(unsafe_code)]

/// Extension of SDK-owned data files.
pub const FILE_EXT: &str = "bgsfile";
/// Extension of SDK-owned markers and bookkeeping files.
pub const META_EXT: &str = "bgsmeta";
/// Suffix (with its dot) of a capture part file, `<channel>` + this.
pub const PART_SUFFIX: &str = ".bgsfile";

/// The native minidump file name written by the crash handler under a part dir.
pub const MINIDUMP_NAME: &str = "minidump.bgsfile";
/// The async-signal-safe crash-info marker written by the native handler.
pub const CRASH_INFO_NAME: &str = "crash_info.bgsfile";
/// The install-time module map (`base→name`) written by the native handler.
pub const MODULES_NAME: &str = "crash_modules.bgsfile";
/// File name of the persisted panic snapshot under a session's part dir.
pub const PANIC_INFO_NAME: &str = "panic_info.bgsfile";
/// Written beside the capture parts when the recorder is dropped while its
/// thread is unwinding from a panic: the process is dying of that panic, which
/// settles a panic snapshot's staleness without any clock.
pub const PANIC_UNWINDING_NAME: &str = "panic_unwinding.bgsmeta";

/// File name of the persisted scope inside a session's parts directory.
pub const SCOPE_NAME: &str = "scope.bgsfile";
/// File name of the persisted context inside a session's parts directory.
pub const CONTEXT_NAME: &str = "context.bgsfile";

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
        assert_eq!(MINIDUMP_NAME, "minidump.bgsfile");
        assert_eq!(CRASH_INFO_NAME, "crash_info.bgsfile");
        assert_eq!(MODULES_NAME, "crash_modules.bgsfile");
        assert_eq!(PANIC_INFO_NAME, "panic_info.bgsfile");
        assert_eq!(PANIC_UNWINDING_NAME, "panic_unwinding.bgsmeta");
        assert_eq!(SCOPE_NAME, "scope.bgsfile");
        assert_eq!(CONTEXT_NAME, "context.bgsfile");
        assert_eq!(PART_SUFFIX, ".bgsfile");
    }

    #[test]
    fn extensions_follow_the_rule() {
        for n in [
            MINIDUMP_NAME,
            CRASH_INFO_NAME,
            MODULES_NAME,
            PANIC_INFO_NAME,
            SCOPE_NAME,
            CONTEXT_NAME,
        ] {
            assert_eq!(n.rsplit_once('.').map(|x| x.1), Some(FILE_EXT), "{n}");
        }
        assert_eq!(
            PANIC_UNWINDING_NAME.rsplit_once('.').map(|x| x.1),
            Some(META_EXT)
        );
        assert_eq!(PART_SUFFIX, format!(".{FILE_EXT}"));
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
