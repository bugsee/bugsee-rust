//! Keeps the library loaded where unloading it would crash the process.
//!
//! Before glibc 2.18 there is no `__cxa_thread_atexit_impl`. The standard library
//! then runs the destructor of a thread-local value from a pthread key of its own,
//! which does not keep the library loaded: a thread that ends after a host's
//! `dlclose` calls into memory that is no longer mapped. A later glibc holds the
//! library until such threads have ended, and nothing is done there.

/// To be called before the first use of a thread-local value that has a
/// destructor. Not for a signal handler or the fatal path: it calls the loader.
pub(crate) fn before_thread_state() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    gnu::keep_if_needed();
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod gnu {
    use std::ffi::CStr;
    use std::sync::atomic::{AtomicBool, Ordering};

    static DONE: AtomicBool = AtomicBool::new(false);

    /// Racing callers may do this twice, which is harmless.
    ///
    /// The running glibc is asked for its version, which calls nothing in the
    /// loader: any `dl*` call drops a `dlerror` message the host has not read yet,
    /// so on a glibc that needs no pin none is made. Where the library is pinned,
    /// the first such call can lose that message; there is no way round it.
    pub(super) fn keep_if_needed() {
        if DONE.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: no arguments; the answer is a static NUL-terminated string.
        let version = unsafe { CStr::from_ptr(libc::gnu_get_libc_version()) };
        if lacks_thread_atexit(version.to_bytes()) {
            keep();
        }
        DONE.store(true, Ordering::Release);
    }

    /// Whether this "major.minor" glibc is older than 2.18. One that cannot be
    /// read counts as old: keeping the library is the safe side.
    fn lacks_thread_atexit(version: &[u8]) -> bool {
        let number = |part: Option<&str>| part.and_then(|p| p.parse::<u32>().ok());
        let text = core::str::from_utf8(version).unwrap_or("");
        let mut parts = text.split('.');
        match (number(parts.next()), number(parts.next())) {
            (Some(major), Some(minor)) => (major, minor) < (2, 18),
            _ => true,
        }
    }

    /// `dlopen` of this library itself with `RTLD_NODELETE`, and `RTLD_NOLOAD` so
    /// that nothing is ever loaded by it. Where the code is part of the program
    /// (the static object linked into it) there is nothing to unload.
    fn keep() {
        // SAFETY: `Dl_info` is plain pointers, which zero is valid for.
        let mut info: libc::Dl_info = unsafe { core::mem::zeroed() };
        let address = keep as fn() as *const libc::c_void;
        // SAFETY: an address of this library and room for the answer.
        if unsafe { libc::dladdr(address, &mut info) } == 0 || info.dli_fname.is_null() {
            return;
        }
        // SAFETY: a NUL-terminated name from the loader. The handle is kept for the
        // life of the process on purpose.
        let handle = unsafe {
            libc::dlopen(
                info.dli_fname,
                libc::RTLD_LAZY | libc::RTLD_NOLOAD | libc::RTLD_NODELETE,
            )
        };
        if handle.is_null() {
            // A refusal leaves a message that the host's own `dlerror` would see.
            // SAFETY: no arguments.
            unsafe { libc::dlerror() };
        }
    }

    #[cfg(test)]
    mod tests {
        use super::lacks_thread_atexit;

        #[test]
        fn only_a_glibc_before_2_18_lacks_it() {
            for old in ["2.17", "2.5", "2.3.4", "", "2", "x.y"] {
                assert!(lacks_thread_atexit(old.as_bytes()), "{old}");
            }
            for new in ["2.18", "2.28", "2.41", "2.100", "3.0"] {
                assert!(!lacks_thread_atexit(new.as_bytes()), "{new}");
            }
        }
    }
}
