//
//  crash_signals.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! `LaunchOptions::crash_signals` reaches the native backend: the handler takes
//! over exactly the selected signals, an internal re-install swaps the set, and `NONE`
//! (also a relaunch to `NONE`) leaves every signal as the host had it.
//!
//! One test in its own binary: it changes process-wide signal dispositions.

#![cfg(all(unix, feature = "native"))]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::MockTransport;
use bugsee::{Bugsee, CrashSignals, LaunchOptions};

const SIGNALS: [libc::c_int; 6] = [
    libc::SIGABRT,
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGILL,
    libc::SIGFPE,
    libc::SIGTRAP,
];

fn dispositions() -> Vec<(usize, libc::c_int)> {
    SIGNALS
        .iter()
        .map(|&sig| {
            // SAFETY: reads the current disposition.
            unsafe {
                let mut cur: libc::sigaction = std::mem::zeroed();
                assert_eq!(libc::sigaction(sig, std::ptr::null(), &mut cur), 0);
                (cur.sa_sigaction, cur.sa_flags & libc::SA_SIGINFO)
            }
        })
        .collect()
}

fn launch(dir: &PathBuf, signals: CrashSignals) -> bugsee::LaunchGuard {
    Bugsee::launch_with(
        LaunchOptions::new("T")
            .data_dir(dir)
            .crash_signals(signals)
            .with_transport(Arc::new(MockTransport::default())),
    )
    .expect("launch")
}

/// Which of `SIGNALS` differ from `before`.
fn taken(before: &[(usize, libc::c_int)]) -> Vec<libc::c_int> {
    let now = dispositions();
    SIGNALS
        .iter()
        .zip(before.iter().zip(now.iter()))
        .filter(|(_, (b, n))| b != n)
        .map(|(&s, _)| s)
        .collect()
}

#[test]
fn the_option_selects_what_the_handler_takes_over() {
    let dir =
        std::env::temp_dir().join(format!("bugsee-sigs-{}", bugsee::core::util::random_hex(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let before = dispositions();

    // The default is every kind.
    let guard = launch(&dir, CrashSignals::default());
    assert_eq!(taken(&before).len(), 6);

    // A shutdown ends the session and leaves the handlers armed; the next launch
    // (from the ended state) replaces the set, and a smaller one gives the rest back.
    Bugsee::shutdown(Duration::from_secs(1));
    assert_eq!(taken(&before).len(), 6, "shutdown leaves capture armed");
    let guard2 = launch(&dir, CrashSignals::ILL | CrashSignals::FPE);
    assert_eq!(taken(&before), vec![libc::SIGILL, libc::SIGFPE]);

    // A launch to NONE leaves nothing installed.
    Bugsee::shutdown(Duration::from_secs(1));
    let guard3 = launch(&dir, CrashSignals::NONE);
    assert!(taken(&before).is_empty());

    // The guards are for sessions that ended; `stop` is what disarms.
    Bugsee::stop();
    drop((guard, guard2, guard3));
    assert!(taken(&before).is_empty(), "stop restores everything");

    // A non-zero value with no supported bit (here 128, the mobile SDKs' numeric
    // default) is every supported kind, never NONE.
    let guard4 = launch(&dir, CrashSignals::from_bits(128));
    assert_eq!(taken(&before).len(), 6);
    drop(guard4);
    assert!(taken(&before).is_empty(), "shutdown restores everything");
    let _ = std::fs::remove_dir_all(&dir);
}
