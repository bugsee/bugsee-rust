//
//  priority.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The Windows monitor runs at normal priority, whatever class its host has.
//!
//! A child inherits an idle or below-normal class from its creator unless the
//! creation flags name one, and a below-normal monitor on a machine whose cores are
//! all busy was starved far past its start deadline (and its acknowledgement is at
//! risk when it has real work to do). The test is
//! deterministic: no load, it reads the priority class (the class the process had
//! at the first line of `main`, and the class it has once it serves).
//!
//! It has its own `main` (`harness = false`): the test binary is its own monitor,
//! and it changes its own priority class, which is process-wide.

#[cfg(not(windows))]
fn main() {
    println!("priority: Windows only");
}

#[cfg(windows)]
fn main() {
    imp::main();
}

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;
    use std::time::Duration;

    use bugsee_monitor::{run_if_monitor, spawn_monitor, LaunchModel, SpawnOptions};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetPriorityClass, OpenProcess, SetPriorityClass,
        BELOW_NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const RECORD: &str = "BGS_PRIORITY_RECORD";
    /// Set: the child drops itself to idle right after recording, so only the
    /// monitor's own `serve` can bring it back to normal.
    const LOWER: &str = "BGS_PRIORITY_LOWER";

    fn class_of_self() -> u32 {
        // SAFETY: this process's own pseudo handle.
        unsafe { GetPriorityClass(GetCurrentProcess()) }
    }

    fn class_of(pid: u32) -> u32 {
        // SAFETY: a query-only handle, closed before returning.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            assert!(!h.is_null(), "OpenProcess({pid}) failed");
            let c = GetPriorityClass(h);
            CloseHandle(h);
            c
        }
    }

    fn name(c: u32) -> &'static str {
        match c {
            IDLE_PRIORITY_CLASS => "idle",
            BELOW_NORMAL_PRIORITY_CLASS => "below normal",
            NORMAL_PRIORITY_CLASS => "normal",
            _ => "other",
        }
    }

    pub fn main() {
        // The re-executed child: record the class it was created with, before
        // anything of the monitor ran, then become the monitor.
        if let Ok(path) = std::env::var(RECORD) {
            let _ = std::fs::write(&path, class_of_self().to_string());
            if std::env::var_os(LOWER).is_some() {
                // SAFETY: this process's own pseudo handle.
                unsafe { SetPriorityClass(GetCurrentProcess(), IDLE_PRIORITY_CLASS) };
            }
            run_if_monitor();
            return;
        }

        let dir: PathBuf = std::env::temp_dir().join(format!("bgs-prio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let original = class_of_self();
        let mut failures = 0;
        for (host, lower) in [
            (NORMAL_PRIORITY_CLASS, false),
            (BELOW_NORMAL_PRIORITY_CLASS, false),
            (IDLE_PRIORITY_CLASS, false),
            // A monitor started at a lower class by some other route.
            (NORMAL_PRIORITY_CLASS, true),
        ] {
            let record = dir.join(format!("class-{host}-{lower}.txt"));
            if lower {
                std::env::set_var(LOWER, "1");
            } else {
                std::env::remove_var(LOWER);
            }
            std::env::set_var(RECORD, &record);
            // SAFETY: this process's own pseudo handle.
            assert_ne!(
                unsafe { SetPriorityClass(GetCurrentProcess(), host) },
                0,
                "cannot set the host class"
            );
            assert_eq!(class_of_self(), host);
            let mut opts = SpawnOptions::new(&dir, LaunchModel::ReExec);
            opts.handshake_deadline = Duration::from_secs(60);
            let monitor = spawn_monitor(&opts).expect("the monitor must start");
            let at_start: u32 = std::fs::read_to_string(&record)
                .expect("the child records its class")
                .trim()
                .parse()
                .unwrap();
            let serving = class_of(monitor.pid());
            for (what, got) in [("created", at_start), ("serving", serving)] {
                let ok = got == NORMAL_PRIORITY_CLASS;
                println!(
                    "{} host {}{}: monitor {what} {}",
                    if ok { "ok  " } else { "FAIL" },
                    name(host),
                    if lower { " (child lowered itself)" } else { "" },
                    name(got)
                );
                failures += usize::from(!ok);
            }
            monitor.shutdown(Duration::from_secs(5));
        }
        // SAFETY: restores this process's own class.
        unsafe { SetPriorityClass(GetCurrentProcess(), original) };
        let _ = std::fs::remove_dir_all(&dir);
        if failures > 0 {
            eprintln!("{failures} priority checks failed");
            std::process::exit(1);
        }
    }
}
