//
//  lifecycle.rs
//  bugsee-ffi
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Exercise the C ABI from Rust: launch → capture → flush → stop, plus argument
//! validation. Delivery goes to an unreachable endpoint (validated elsewhere);
//! this proves the ABI is callable and panic-safe.

use std::ffi::CString;

use bugsee_ffi::*;

/// The SDK is process-global: the tests in this file take turns.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

#[test]
fn full_c_abi_lifecycle() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let token = c(&format!("ffiLifecycle{}", std::process::id()));
    let endpoint = c("http://127.0.0.1:1"); // connection refused; offline-safe

    // Keep the SDK's state out of the developer's real data directory.
    let data = std::env::temp_dir().join(format!("bugsee-ffi-{}", std::process::id()));
    std::env::set_var(bugsee::DATA_DIR_ENV, &data);

    assert_eq!(
        unsafe { bugsee_launch_with_endpoint(token.as_ptr(), endpoint.as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(bugsee_is_active(), 1);

    assert_eq!(
        unsafe { bugsee_log(BugseeStatus::Ok as i32 + 3, c("hello").as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_event(c("app_started").as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe {
            bugsee_event_with_params(c("promo").as_ptr(), c(r#"{"code":"SAVE10"}"#).as_ptr())
        },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_trace(c("temp").as_ptr(), c("21.5").as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_set_email(c("user@example.com").as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_set_attribute(c("tier").as_ptr(), c(r#""premium""#).as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_capture_exception(c("PaymentError").as_ptr(), c("declined").as_ptr()) },
        BugseeStatus::Ok
    );

    // Invalid JSON parameters are rejected, not panicked.
    assert_eq!(
        unsafe { bugsee_event_with_params(c("bad").as_ptr(), c("this is not json").as_ptr()) },
        BugseeStatus::InvalidArgument
    );
    // Null arguments are rejected.
    assert_eq!(
        unsafe { bugsee_event(std::ptr::null()) },
        BugseeStatus::InvalidArgument
    );

    assert_eq!(bugsee_pause(), BugseeStatus::Ok);
    assert_eq!(bugsee_is_active(), 0, "paused is not active");
    assert_eq!(bugsee_resume(), BugseeStatus::Ok);

    // The captured exception is queued for an unreachable endpoint, so this flush
    // is launched but cannot drain — it reports Timeout, distinct from
    // NotLaunched (F1), and no longer silently deletes the still-deliverable
    // queued report to "succeed" (F13).
    assert_eq!(
        bugsee_flush(2000),
        BugseeStatus::Timeout,
        "a launched-but-undrained flush reports Timeout, not NotLaunched/Ok"
    );
    assert_eq!(bugsee_stop(), BugseeStatus::Ok);
    assert_eq!(bugsee_is_active(), 0, "stopped is not active");

    let _ = std::fs::remove_dir_all(data);
}

#[test]
fn early_start_through_the_c_abi() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let data = std::env::temp_dir().join(format!("bugsee-ffi-early-{}", std::process::id()));
    let token = c(&format!("ffiEarly{}", std::process::id()));
    let mut options: *mut BugseeOptions = std::ptr::null_mut();
    assert_eq!(
        unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, token.as_ptr(), &mut options) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_options_set_data_dir(options, c(data.to_str().unwrap()).as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_options_set_endpoint(options, c("http://127.0.0.1:1").as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_start_early(std::ptr::null()) },
        BugseeStatus::InvalidArgument
    );
    assert_eq!(unsafe { bugsee_start_early(options) }, BugseeStatus::Ok);
    // Again: a no-op.
    assert_eq!(unsafe { bugsee_start_early(options) }, BugseeStatus::Ok);
    assert_eq!(bugsee_is_active(), 0, "armed, not launched");
    assert_eq!(
        unsafe { bugsee_launch_with_options(options) },
        BugseeStatus::Ok
    );
    assert_eq!(bugsee_is_active(), 1);
    assert_eq!(bugsee_stop(), BugseeStatus::Ok);
    unsafe { bugsee_options_free(options) };
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn shutdown_ends_an_early_start_that_was_never_launched() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let data = std::env::temp_dir().join(format!("bugsee-ffi-early-sd-{}", std::process::id()));
    let token = c(&format!("ffiEarlySd{}", std::process::id()));
    let mut options: *mut BugseeOptions = std::ptr::null_mut();
    assert_eq!(
        unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, token.as_ptr(), &mut options) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_options_set_data_dir(options, c(data.to_str().unwrap()).as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(unsafe { bugsee_start_early(options) }, BugseeStatus::Ok);
    let live = || {
        std::fs::read_dir(data.join("capture").join("generations"))
            .map(|d| {
                d.flatten()
                    .filter(|g| g.path().join("crash").join("alive.bgsmeta").exists())
                    .count()
            })
            .unwrap_or(0)
    };
    assert_eq!(live(), 1);
    assert_eq!(bugsee_shutdown(100), BugseeStatus::NotLaunched);
    assert_eq!(live(), 0, "the early session was ended");
    unsafe { bugsee_options_free(options) };
    let _ = std::fs::remove_dir_all(&data);
}

/// Whether `signal` has a handler installed (not the default or ignore).
#[cfg(unix)]
fn handled(signal: libc::c_int) -> bool {
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::sigaction(signal, std::ptr::null(), &mut old) },
        0
    );
    old.sa_sigaction != libc::SIG_DFL && old.sa_sigaction != libc::SIG_IGN
}

/// `bugsee_start_early` honours `bugsee_options_set_crash_signals`: only the
/// kinds chosen are intercepted.
#[cfg(unix)]
#[test]
fn early_start_honours_the_crash_signals_set_from_c() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let data = std::env::temp_dir().join(format!("bugsee-ffi-early-sig-{}", std::process::id()));
    let token = c(&format!("ffiEarlySig{}", std::process::id()));
    let mut options: *mut BugseeOptions = std::ptr::null_mut();
    assert_eq!(
        unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, token.as_ptr(), &mut options) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_options_set_data_dir(options, c(data.to_str().unwrap()).as_ptr()) },
        BugseeStatus::Ok
    );
    // A kind the SDK also covers on Apple (where SEGV and BUS go together) is
    // avoided: ILL alone leaves SIGFPE untouched.
    assert_eq!(
        unsafe { bugsee_options_set_crash_signals(options, BUGSEE_CRASH_SIGNAL_ILL) },
        BugseeStatus::Ok
    );
    assert!(!handled(libc::SIGFPE) && !handled(libc::SIGILL));
    assert_eq!(unsafe { bugsee_start_early(options) }, BugseeStatus::Ok);
    assert!(handled(libc::SIGILL), "the chosen kind is intercepted");
    assert!(!handled(libc::SIGFPE), "a kind left out is untouched");
    assert_eq!(bugsee_stop(), BugseeStatus::Ok);
    assert!(!handled(libc::SIGILL), "stop restores it");
    unsafe { bugsee_options_free(options) };
    let _ = std::fs::remove_dir_all(&data);
}

const EXIT_CHILD_ENV: &str = "BUGSEE_FFI_EXIT_HOOK_CHILD";

/// The child half of the exit-hook test: an early start through the C ABI, with
/// the exit hook per the environment, then a plain process exit.
#[test]
fn exit_hook_child_entry() {
    let Ok(mode) = std::env::var(EXIT_CHILD_ENV) else {
        return;
    };
    let data = std::env::var("BUGSEE_FFI_EXIT_HOOK_DIR").expect("data dir");
    let token = c("ffiExitHook");
    let mut options: *mut BugseeOptions = std::ptr::null_mut();
    assert_eq!(
        unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, token.as_ptr(), &mut options) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_options_set_data_dir(options, c(&data).as_ptr()) },
        BugseeStatus::Ok
    );
    if mode == "on" {
        assert_eq!(
            unsafe { bugsee_options_set_end_early_at_exit(options, 1) },
            BugseeStatus::Ok
        );
    }
    assert_eq!(unsafe { bugsee_start_early(options) }, BugseeStatus::Ok);
    // Live until the exit, so only the hook can have ended it.
    let live = std::fs::read_dir(
        std::path::Path::new(&data)
            .join("capture")
            .join("generations"),
    )
    .expect("generations dir")
    .flatten()
    .filter(|g| g.path().join("crash").join("alive.bgsmeta").exists())
    .count();
    assert_eq!(live, 1, "the session is live before the exit");
    std::process::exit(0);
}

/// The C option reaches `bugsee_start_early`: with it, a plain exit ends the
/// early session; without it, the marker is left behind.
#[test]
fn end_early_at_exit_through_the_c_abi() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for (mode, markers) in [("on", 0), ("off", 1)] {
        let data = std::env::temp_dir().join(format!(
            "bugsee-ffi-exit-hook-{mode}-{}",
            std::process::id()
        ));
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "exit_hook_child_entry"])
            .env(EXIT_CHILD_ENV, mode)
            .env("BUGSEE_FFI_EXIT_HOOK_DIR", &data)
            .output()
            .expect("spawn child");
        assert!(out.status.success(), "{mode}: {out:?}");
        let live = std::fs::read_dir(data.join("capture").join("generations"))
            .map(|d| {
                d.flatten()
                    .filter(|g| g.path().join("crash").join("alive.bgsmeta").exists())
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(live, markers, "{mode}");
        let _ = std::fs::remove_dir_all(&data);
    }
}

/// Launching while launched is refused (it used to replace the running SDK);
/// `bugsee_shutdown` ends the session and leaves crash capture armed, and
/// `bugsee_stop` is the call that disarms.
#[cfg(unix)]
#[test]
fn launch_while_launched_is_refused_and_shutdown_leaves_capture_armed() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let data = std::env::temp_dir().join(format!("bugsee-ffi-life-{}", std::process::id()));
    let other = data.join("other");
    let token = c(&format!("ffiLife{}", std::process::id()));
    let new_options = |dir: &std::path::Path| {
        let mut options: *mut BugseeOptions = std::ptr::null_mut();
        assert_eq!(
            unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, token.as_ptr(), &mut options) },
            BugseeStatus::Ok
        );
        assert_eq!(
            unsafe { bugsee_options_set_data_dir(options, c(dir.to_str().unwrap()).as_ptr()) },
            BugseeStatus::Ok
        );
        assert_eq!(
            unsafe { bugsee_options_set_endpoint(options, c("http://127.0.0.1:1").as_ptr()) },
            BugseeStatus::Ok
        );
        assert_eq!(
            unsafe { bugsee_options_set_crash_signals(options, BUGSEE_CRASH_SIGNAL_ILL) },
            BugseeStatus::Ok
        );
        options
    };
    let first = new_options(&data);
    let second = new_options(&other);
    assert!(!handled(libc::SIGILL));

    assert_eq!(
        unsafe { bugsee_launch_with_options(first) },
        BugseeStatus::Ok
    );
    assert!(handled(libc::SIGILL));
    // Refused, with the option that was in force kept: nothing was created for the
    // second options.
    assert_eq!(
        unsafe { bugsee_launch_with_options(second) },
        BugseeStatus::AlreadyLaunched
    );
    assert_eq!(
        unsafe { bugsee_launch(token.as_ptr()) },
        BugseeStatus::AlreadyLaunched
    );
    assert!(!other.exists(), "the refused launch applied nothing");
    assert_eq!(bugsee_is_active(), 1);

    // Shutdown ends the session; the handler stays until stop.
    assert_ne!(bugsee_shutdown(500), BugseeStatus::NotLaunched);
    assert_eq!(bugsee_is_active(), 0);
    assert!(handled(libc::SIGILL), "shutdown leaves crash capture armed");
    assert_eq!(
        bugsee_shutdown(100),
        BugseeStatus::NotLaunched,
        "ended already"
    );
    assert_eq!(bugsee_flush(100), BugseeStatus::NotLaunched);

    // A launch from the ended state is ordinary; stop disarms.
    assert_eq!(
        unsafe { bugsee_launch_with_options(second) },
        BugseeStatus::Ok
    );
    assert_eq!(bugsee_is_active(), 1);
    assert_eq!(bugsee_stop(), BugseeStatus::Ok);
    assert!(!handled(libc::SIGILL), "stop disarms");
    unsafe {
        bugsee_options_free(first);
        bugsee_options_free(second);
    }
    let _ = std::fs::remove_dir_all(&data);
}

/// `bugsee_shutdown` while a launch is in progress on another thread waits for it;
/// when the wait runs out it reports `INVALID_STATE` and changes nothing. (`TIMEOUT`
/// for a flush that cannot drain is covered in `options.rs`.)
#[test]
fn shutdown_reports_invalid_state_when_a_launch_does_not_finish_in_time() {
    use bugsee::__lifecycle_testing as hooks;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let data = std::env::temp_dir().join(format!("bugsee-ffi-busy-{}", std::process::id()));
    let token = c(&format!("ffiBusy{}", std::process::id()));
    let mut options: *mut BugseeOptions = std::ptr::null_mut();
    assert_eq!(
        unsafe { bugsee_options_new(BUGSEE_ABI_VERSION, token.as_ptr(), &mut options) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_options_set_data_dir(options, c(data.to_str().unwrap()).as_ptr()) },
        BugseeStatus::Ok
    );
    assert_eq!(
        unsafe { bugsee_options_set_endpoint(options, c("http://127.0.0.1:1").as_ptr()) },
        BugseeStatus::Ok
    );
    let hold = hooks::hold(hooks::Where::Launching);
    // Undone even if an assertion below fails, so later tests are not affected.
    struct Bound;
    impl Drop for Bound {
        fn drop(&mut self) {
            hooks::set_wait_bound(None);
        }
    }
    let _bound = Bound;
    let raw = options as usize;
    let launch = std::thread::spawn(move || unsafe {
        bugsee_launch_with_options(raw as *const BugseeOptions)
    });
    assert!(hold.wait_held(1, std::time::Duration::from_secs(10)));
    hooks::set_wait_bound(Some(std::time::Duration::from_millis(50)));
    assert_eq!(bugsee_shutdown(100), BugseeStatus::InvalidState);
    hooks::set_wait_bound(None);
    hold.release();
    assert_eq!(launch.join().unwrap(), BugseeStatus::Ok);
    drop(hold);
    assert_eq!(bugsee_is_active(), 1, "the launch it did not end went on");
    assert_eq!(bugsee_stop(), BugseeStatus::Ok);
    unsafe { bugsee_options_free(options) };
    let _ = std::fs::remove_dir_all(&data);
}
