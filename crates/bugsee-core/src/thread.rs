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
//!
//! A thread started once per process takes the hook as it stands then: the crash
//! flush helper, for one, is prepared only if the first launch had native capture
//! on. (The termination watcher is the one exception: it can start before any
//! launch, so it prepares itself directly.)

use std::io;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::thread::JoinHandle;

/// What a prepare hook looks like: runs on the thread being prepared, returns
/// whether it now has an alternate signal stack.
pub type PrepareHook = fn() -> bool;

/// Null = none; otherwise a `PrepareHook`.
static HOOK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Set (or clear) the hook run at the start of every SDK-owned thread. The
/// facade sets it at launch when native crash capture is compiled in and enabled.
/// Threads already running keep what they have.
pub fn set_prepare_hook(hook: Option<PrepareHook>) {
    HOOK.store(
        hook.map_or(core::ptr::null_mut(), |f| f as *mut ()),
        Ordering::SeqCst,
    );
}

/// Whether a prepare hook is registered.
pub fn has_prepare_hook() -> bool {
    !HOOK.load(Ordering::SeqCst).is_null()
}

/// Run the registered hook for the calling thread, if there is one. Called by
/// [`spawn_sdk_thread`]; call it directly only from a thread the SDK started by
/// other means.
pub fn prepare_sdk_thread() {
    let raw = HOOK.load(Ordering::SeqCst);
    if !raw.is_null() {
        // SAFETY: the only non-null values stored are `PrepareHook` pointers
        // (see `set_prepare_hook`).
        let hook = unsafe { core::mem::transmute::<*mut (), PrepareHook>(raw) };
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
        // Only meaningful in the workspace (a published copy sits among unrelated crates).
        if !crates.join("bugsee-core/src/thread.rs").is_file() {
            return;
        }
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
                let mut skip_until: Option<String> = None;
                let lines: Vec<&str> = text.lines().collect();
                for (n, line) in lines.iter().enumerate() {
                    if let Some(end) = &skip_until {
                        if *line == end.as_str() {
                            skip_until = None;
                        }
                        continue;
                    }
                    let l = line.trim_start();
                    // A test module is skipped whole.
                    if l == "#[cfg(test)]" {
                        let next = lines.get(n + 1).map_or("", |x| x.trim_start());
                        if next.starts_with("mod ") && next.ends_with('{') {
                            let indent = &line[..line.len() - l.len()];
                            skip_until = Some(format!("{indent}}}"));
                        }
                        continue;
                    }
                    if l.starts_with("//") {
                        continue;
                    }
                    if l.contains("thread::Builder")
                        || l.contains("thread::spawn(")
                        || l.contains("thread::scope(")
                    {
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
