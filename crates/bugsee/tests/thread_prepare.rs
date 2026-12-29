//
//  thread_prepare.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The facade's thread-preparation surface: `Bugsee::prepare_current_thread` and
//! the hook a launch registers so the SDK's own threads are prepared too.

#![cfg(feature = "native")]

use std::sync::Arc;

use bugsee::core::MockTransport;
use bugsee::{Bugsee, CrashSignals, LaunchOptions, ThreadStack};

fn expected() -> ThreadStack {
    if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos"
    )) {
        ThreadStack::Ready
    } else {
        ThreadStack::Unsupported
    }
}

#[test]
fn prepare_current_thread_outcomes_and_launch_hook() {
    // Valid before any launch, and idempotent. (A Rust-made thread already has
    // std's own stack, so this checks the keep-what-exists path; the real mapping
    // is covered by the C ABI tests on raw pthreads.)
    std::thread::spawn(|| {
        for _ in 0..3 {
            assert_eq!(Bugsee::prepare_current_thread(), expected());
        }
    })
    .join()
    .unwrap();

    // Where no native handler can be installed (iOS) a launch leaves no hook.
    let handler_installs = cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows
    ));
    let dir = std::env::temp_dir().join(format!("bugsee-prep-{}", std::process::id()));
    let launch = |signals: Option<CrashSignals>| {
        let mut o = LaunchOptions::new("T")
            .data_dir(&dir)
            .with_transport(Arc::new(MockTransport::default()));
        if let Some(s) = signals {
            o = o.crash_signals(s);
        }
        Bugsee::launch_with(o).unwrap()
    };

    assert!(!bugsee::core::thread::has_prepare_hook());
    // Native capture off: the SDK's threads are left as they are.
    drop(launch(Some(CrashSignals::NONE)));
    assert!(!bugsee::core::thread::has_prepare_hook());
    // On (the default): every SDK-owned thread prepares itself.
    let guard = launch(None);
    assert_eq!(bugsee::core::thread::has_prepare_hook(), handler_installs);
    assert_eq!(Bugsee::prepare_current_thread(), expected());
    drop(guard);
    // Stopping removes the handler, and the hook with it.
    assert!(!bugsee::core::thread::has_prepare_hook());
    // A shutdown leaves the handler (and the hook) armed; a launch with capture off
    // from that state uninstalls the handler and takes the hook away with it.
    let guard = launch(None);
    assert_eq!(bugsee::core::thread::has_prepare_hook(), handler_installs);
    Bugsee::shutdown(std::time::Duration::from_secs(1));
    assert_eq!(bugsee::core::thread::has_prepare_hook(), handler_installs);
    let relaunched = launch(Some(CrashSignals::NONE));
    assert!(!bugsee::core::thread::has_prepare_hook());
    drop(relaunched);
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}
