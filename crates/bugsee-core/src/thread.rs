//
//  thread.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Threads the SDK starts itself.
//!
//! A stack overflow can only reach the native crash handler from a thread that
//! has an alternate signal stack (see `bugsee_native::prepare_current_thread`).
//! This crate sits below the crate that knows how to make one, so the SDK
//! registers a *prepare hook* here at launch and every thread the SDK spawns goes
//! through [`spawn_sdk_thread`], which runs the hook as the thread's first act.
//! Spawn SDK-owned threads with this function, never with `std::thread` directly
//! (a test in this crate fails on a stray spawn).

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;

/// What a prepare hook looks like: runs on the thread being prepared, returns
/// whether it now has an alternate signal stack.
pub type PrepareHook = fn() -> bool;

/// 0 = none; otherwise a `PrepareHook` as an address.
static HOOK: AtomicUsize = AtomicUsize::new(0);

/// Set (or clear) the hook run at the start of every SDK-owned thread. The
/// facade sets it at launch when native crash capture is compiled in and enabled.
/// Threads already running keep what they have.
pub fn set_prepare_hook(hook: Option<PrepareHook>) {
    HOOK.store(hook.map_or(0, |f| f as usize), Ordering::SeqCst);
}

/// Whether a prepare hook is registered.
pub fn has_prepare_hook() -> bool {
    HOOK.load(Ordering::SeqCst) != 0
}

/// Run the registered hook for the calling thread, if there is one. Called by
/// [`spawn_sdk_thread`]; call it directly only from a thread the SDK started by
/// other means.
pub fn prepare_sdk_thread() {
    let raw = HOOK.load(Ordering::SeqCst);
    if raw != 0 {
        // SAFETY: the only non-zero values stored are `PrepareHook` addresses
        // (see `set_prepare_hook`), and a function pointer has the size of usize.
        let hook = unsafe { core::mem::transmute::<usize, PrepareHook>(raw) };
        let _ = hook();
    }
}

/// Start a named thread that is prepared for crash capture (see the module
/// docs) before `f` runs.
pub fn spawn_sdk_thread<F, T>(name: impl Into<String>, f: F) -> io::Result<JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            prepare_sdk_thread();
            f()
        })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// Every thread the SDK starts goes through [`spawn_sdk_thread`]: a plain
    /// `std::thread` spawn in library code would leave that thread without an
    /// alternate signal stack.
    #[test]
    fn library_code_spawns_only_through_the_helper() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut stray = Vec::new();
        for entry in std::fs::read_dir(&crates).unwrap().flatten() {
            let src = entry.path().join("src");
            if src.is_dir() {
                scan(&src, &mut stray);
            }
        }
        assert!(
            stray.is_empty(),
            "spawn SDK threads with bugsee_core::thread::spawn_sdk_thread: {stray:?}"
        );
    }

    fn scan(dir: &Path, stray: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                scan(&path, stray);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                // Code before the file's test module only.
                let body = text.split("#[cfg(test)]").next().unwrap_or("");
                for (n, line) in body.lines().enumerate() {
                    let l = line.trim_start();
                    if l.starts_with("//") {
                        continue;
                    }
                    if l.contains("thread::Builder::new") || l.contains("thread::spawn(") {
                        let name = path.file_name().unwrap().to_string_lossy();
                        if name != "thread.rs" {
                            stray.push(format!("{name}:{}", n + 1));
                        }
                    }
                }
            }
        }
    }
}
