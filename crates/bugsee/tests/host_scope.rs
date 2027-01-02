//
//  host_scope.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! What the C interface does to the facade: the host's user identifier and
//! attributes in reports and across runs, and the options only it sets.
//!
//! Each run of a host is a real child process (the record is process-global);
//! the parent then launches over the same data directory, as the next run, and
//! reads what is delivered.

#![cfg(all(feature = "native", any(unix, windows)))]

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bugsee::__host as host;
use bugsee::core::MockTransport;
use bugsee::{Bugsee, CrashSignals, LaunchOptions};
use serde_json::{json, Value};
use zip::ZipArchive;

const CHILD_ENV: &str = "BUGSEE_HOST_SCOPE_CHILD";
const DIR_ENV: &str = "BUGSEE_HOST_SCOPE_DIR";

fn options(dir: &Path, mock: &Arc<MockTransport>) -> LaunchOptions {
    LaunchOptions::new("APP_TOKEN")
        .data_dir(dir)
        .crash_signals(CrashSignals::DEFAULT)
        .with_transport(mock.clone())
}

fn set(key: &str, value: Value) {
    host::set_attribute(key, value).expect("within the limits");
}

fn launch(dir: &Path, mock: &Arc<MockTransport>) {
    std::mem::forget(Bugsee::launch_with(options(dir, mock)).expect("launch"));
}

fn fault() -> ! {
    // SAFETY: none; the point is the fault.
    unsafe {
        let p: *mut u8 = std::hint::black_box(std::ptr::null_mut());
        std::ptr::write_volatile(p, 1);
    }
    std::process::exit(0);
}

/// The bundles a run delivers, once it has flushed.
fn delivered(mock: &MockTransport) -> Vec<Vec<u8>> {
    assert!(Bugsee::flush(Duration::from_secs(20)), "flush");
    mock.uploaded_bundles.lock().unwrap().clone()
}

fn entry(bundle: &[u8], name: &str) -> Option<Value> {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("a zip");
    let mut file = zip.by_name(name).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).expect("read");
    Some(serde_json::from_slice(&bytes).expect("json"))
}

/// The attributes, user and wrapper of a bundle.
fn said(bundle: &[u8]) -> String {
    let mut zip = ZipArchive::new(Cursor::new(bundle)).expect("a zip");
    let names: Vec<String> = zip
        .file_names()
        .map(|n| n.expect("name").into_owned())
        .collect();
    let mut all = String::new();
    for name in names {
        if !name.ends_with(".json") {
            continue;
        }
        let mut file = zip.by_name(&name).expect("entry");
        file.read_to_string(&mut all).expect("read");
        all.push('\n');
    }
    all
}

/// Every `"attrs"`-like member of a bundle's documents that holds `key`.
fn find<'a>(value: &'a Value, key: &str, found: &mut Vec<&'a Value>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k == key {
                    found.push(v);
                }
                find(v, key, found);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| find(v, key, found)),
        _ => {}
    }
}

fn values_of(bundle: &[u8], key: &str) -> Vec<Value> {
    let zip = ZipArchive::new(Cursor::new(bundle)).expect("a zip");
    let names: Vec<String> = zip
        .file_names()
        .map(|n| n.expect("name").into_owned())
        .collect();
    let mut out = Vec::new();
    for name in names.iter().filter(|n| n.ends_with(".json")) {
        let document = entry(bundle, name).expect("entry");
        let mut found = Vec::new();
        find(&document, key, &mut found);
        out.extend(found.into_iter().cloned());
    }
    out
}

fn saved(dir: &Path) -> Value {
    std::fs::read(dir.join("host_scope.bgsfile"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null)
}

/// The user of each session's scope file.
#[cfg(unix)]
fn session_users(dir: &Path) -> Vec<Value> {
    std::fs::read_dir(dir.join("capture").join("generations"))
        .expect("generations")
        .flatten()
        .filter_map(|g| std::fs::read(g.path().join("scope.bgsfile")).ok())
        .map(|bytes| serde_json::from_slice::<Value>(&bytes).expect("json")["email"].clone())
        .collect()
}

#[cfg(unix)]
fn wait_for(pid: libc::pid_t) {
    assert!(pid > 0, "fork");
    let mut status = 0;
    // SAFETY: our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "the child ended with wait status {status:#x}"
    );
}

#[cfg(unix)]
fn in_child(run: impl FnOnce()) {
    // SAFETY: the child runs `run` and leaves with `_exit`.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        run();
        // SAFETY: ends the child.
        unsafe { libc::_exit(0) };
    }
    wait_for(pid);
}

fn saved_keys(dir: &Path) -> Vec<String> {
    saved(dir)["attributes"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|e| e[0].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn run_child(scenario: &str) {
    let Ok(requested) = std::env::var(CHILD_ENV) else {
        return;
    };
    if requested != scenario {
        return;
    }
    let dir = PathBuf::from(std::env::var(DIR_ENV).expect("data dir"));
    let mock = Arc::new(MockTransport::default());
    host::enable();
    match scenario {
        // Set before the launch and after it, then a crash.
        "crash_with_scope" => {
            host::set_user_identifier(Some("user-1".into()));
            set("before", json!("launch"));
            launch(&dir, &mock);
            set("after", json!({"n": [1, true]}));
            fault();
        }
        // Set before an early start and after it, then a crash with no launch.
        "crash_early" => {
            set("before", json!("early"));
            let guard = Bugsee::start_early(&options(&dir, &mock)).expect("early start");
            guard.__release();
            host::set_user_identifier(Some("early-user".into()));
            set("after", json!("early too"));
            fault();
        }
        "save" => {
            host::set_user_identifier(Some("kept".into()));
            launch(&dir, &mock);
            set("a", json!("1"));
            set("b", json!("2"));
            set("c", json!("3"));
            // Set again: now the newest.
            set("a", json!("1"));
            Bugsee::stop();
        }
        "change_while_stopped" => {
            set("b", json!("changed"));
            assert!(!host::clear_attribute("c"), "no store is armed");
            assert_eq!(host::user_identifier(), None);
            launch(&dir, &mock);
            assert_eq!(host::user_identifier().as_deref(), Some("kept"));
            assert!(host::clear_attribute("missing"));
            Bugsee::stop();
            // A stop does not forget what the host set.
            assert_eq!(host::user_identifier(), None);
        }
        "clear_while_stopped" => {
            host::clear_attributes();
            host::set_user_identifier(None);
            launch(&dir, &mock);
            Bugsee::stop();
        }
        "fill" => {
            launch(&dir, &mock);
            for i in 10..35 {
                set(&i.to_string(), json!("x".repeat(1000)));
            }
            Bugsee::stop();
        }
        "overfill" => {
            set("hh", json!("y".repeat(1000)));
            assert!(host::set_attribute("big", json!("x".repeat(1025))).is_err());
            launch(&dir, &mock);
            assert!(host::set_attribute("ii", json!("y".repeat(1000))).is_err());
            Bugsee::stop();
        }
        "unclean_end" => {
            launch(&dir, &mock);
            std::process::exit(0);
        }
        "wrapper" => {
            let options = options(&dir, &mock).__sdk_wrapper("shell", Some("2.0"));
            std::mem::forget(Bugsee::launch_with(options).expect("launch"));
            Bugsee::capture_message(bugsee::LogLevel::Error, "hello");
            let bundles = delivered(&mock);
            let wrappers: Vec<Value> = bundles
                .iter()
                .flat_map(|b| values_of(b, "wrapper"))
                .collect();
            assert!(
                wrappers.contains(&json!({"type": "shell", "version": "2.0"})),
                "{wrappers:?}"
            );
        }
        // A master that only started early: its worker must not write into the
        // master's session or saved file.
        #[cfg(unix)]
        "fork_early" => {
            let guard = Bugsee::start_early(&options(&dir, &mock)).expect("early start");
            guard.__release();
            host::set_user_identifier(Some("master".into()));
            in_child(|| {
                Bugsee::shutdown(Duration::ZERO);
                host::set_user_identifier(Some("worker".into()));
                set("worker", json!("x"));
            });
            assert_eq!(saved(&dir)["user"], json!("master"));
            assert_eq!(saved_keys(&dir), Vec::<String>::new());
            let sessions = session_users(&dir);
            assert_eq!(sessions, [json!("master")]);
            Bugsee::stop();
        }
        // What the parent cleared after the fork stays cleared when the child
        // gets its own session, and the child's own changes are kept.
        #[cfg(unix)]
        "fork_launched" => {
            host::set_user_identifier(Some("alice".into()));
            set("inherited", json!("1"));
            launch(&dir, &mock);
            let mut pipe = [0; 2];
            // SAFETY: room for the two descriptors.
            assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
            // SAFETY: the child reads, revives and leaves with `_exit`.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let mut byte = 0u8;
                // SAFETY: one byte into a local.
                unsafe { libc::read(pipe[0], std::ptr::addr_of_mut!(byte).cast(), 1) };
                Bugsee::flush(Duration::from_millis(100));
                set("own", json!("2"));
                // SAFETY: ends the child.
                unsafe { libc::_exit(0) };
            }
            host::set_user_identifier(None);
            assert!(!host::clear_attribute("inherited"));
            // SAFETY: one byte from a local.
            unsafe { libc::write(pipe[1], [1u8].as_ptr().cast(), 1) };
            wait_for(pid);
            assert_eq!(saved(&dir)["user"], Value::Null);
            assert_eq!(saved_keys(&dir), ["own"]);
            Bugsee::stop();
        }
        // A daemon: what is set before the fork is the launching child's.
        #[cfg(unix)]
        "fork_before_launch" => {
            host::set_user_identifier(None);
            set("daemon", json!("1"));
            in_child(|| {
                // No system telemetry: Apple platforms do not allow it after a fork.
                let options = options(&dir, &mock).system_telemetry(false);
                std::mem::forget(Bugsee::launch_with(options).expect("launch"));
                Bugsee::shutdown(Duration::from_secs(5));
            });
        }
        // A worker takes the scope it inherited, not what a sibling set since.
        #[cfg(unix)]
        "fork_sibling" => {
            launch(&dir, &mock);
            let mut pipe = [0; 2];
            // SAFETY: room for the two descriptors.
            assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
            // SAFETY: the child reads, revives and leaves with `_exit`.
            let waiting = unsafe { libc::fork() };
            if waiting == 0 {
                let mut byte = 0u8;
                // SAFETY: one byte into a local.
                unsafe { libc::read(pipe[0], std::ptr::addr_of_mut!(byte).cast(), 1) };
                Bugsee::flush(Duration::from_millis(100));
                let own = host::user_identifier();
                // SAFETY: ends the child.
                unsafe { libc::_exit(i32::from(own.is_some())) };
            }
            in_child(|| {
                Bugsee::flush(Duration::from_millis(100));
                host::set_user_identifier(Some("sibling".into()));
            });
            // SAFETY: one byte from a local.
            unsafe { libc::write(pipe[1], [1u8].as_ptr().cast(), 1) };
            wait_for(waiting);
            Bugsee::stop();
        }
        // A lock file another user made, readable only.
        #[cfg(unix)]
        "read_only_lock" => {
            use std::os::unix::fs::PermissionsExt;
            host::set_user_identifier(Some("alice".into()));
            launch(&dir, &mock);
            std::fs::set_permissions(
                dir.join("host_scope.bgsfile.lock"),
                std::fs::Permissions::from_mode(0o444),
            )
            .expect("mode");
            host::set_user_identifier(None);
            assert_eq!(saved(&dir)["user"], Value::Null);
            Bugsee::stop();
        }
        // Another process holds the lock while the host clears, and lets go
        // before the exit call.
        "held_lock" => {
            host::set_user_identifier(Some("alice".into()));
            set("a", json!("1"));
            launch(&dir, &mock);
            let other = std::fs::File::open(dir.join("host_scope.bgsfile.lock")).expect("lock");
            other.lock().expect("held");
            host::set_user_identifier(None);
            assert_eq!(saved(&dir)["user"], Value::Null, "not left meanwhile");
            other.unlock().expect("let go");
            Bugsee::shutdown(Duration::from_secs(5));
            assert_eq!(saved(&dir)["user"], Value::Null);
            assert_eq!(saved_keys(&dir), Vec::<String>::new());
            set("b", json!("2"));
            assert_eq!(saved_keys(&dir), ["b"]);
        }
        other => panic!("unknown scenario {other}"),
    }
    std::process::exit(0);
}

macro_rules! children {
    ($($name:ident => $scenario:literal),* $(,)?) => {
        $(#[test]
        fn $name() {
            run_child($scenario);
        })*
    };
}

children! {
    child_crash_with_scope => "crash_with_scope",
    child_crash_early => "crash_early",
    child_save => "save",
    child_change_while_stopped => "change_while_stopped",
    child_clear_while_stopped => "clear_while_stopped",
    child_fill => "fill",
    child_overfill => "overfill",
    child_unclean_end => "unclean_end",
    child_wrapper => "wrapper",
    child_held_lock => "held_lock",
}

#[cfg(unix)]
children! {
    child_fork_before_launch => "fork_before_launch",
    child_fork_sibling => "fork_sibling",
    child_read_only_lock => "read_only_lock",
    child_fork_early => "fork_early",
    child_fork_launched => "fork_launched",
}

#[cfg(unix)]
#[test]
fn a_forked_child_writes_only_what_it_changed_and_only_to_a_store_of_its_own() {
    if !is_parent() {
        return;
    }
    for scenario in ["fork_early", "fork_launched"] {
        let dir = temp(scenario);
        assert!(host_run(scenario, &dir), "{scenario}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Run one run of a host; whether it ended with status 0.
fn host_run(scenario: &str, dir: &Path) -> bool {
    let output = std::process::Command::new(std::env::current_exe().expect("test exe"))
        .args(["--exact", &format!("child_{scenario}"), "--nocapture"])
        .env(CHILD_ENV, scenario)
        .env(DIR_ENV, dir)
        .output()
        .expect("spawn child");
    if !output.status.success() {
        eprintln!("{}", String::from_utf8_lossy(&output.stderr));
    }
    output.status.success()
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bugsee-host-scope-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// The next run, in this process: what it delivers of what the last one left.
/// The parent half of one test only may do this at a time.
fn next_run(dir: &Path, adjust: impl FnOnce(LaunchOptions) -> LaunchOptions) -> Vec<Vec<u8>> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mock = Arc::new(MockTransport::default());
    let options = adjust(options(dir, &mock).crash_signals(CrashSignals::NONE));
    let guard = Bugsee::launch_with(options).expect("launch");
    let bundles = delivered(&mock);
    drop(guard);
    bundles
}

fn is_parent() -> bool {
    std::env::var_os(CHILD_ENV).is_none()
}

#[test]
fn a_crash_report_carries_what_the_host_set_before_and_after_the_launch() {
    if !is_parent() {
        return;
    }
    let dir = temp("crash");
    assert!(!host_run("crash_with_scope", &dir), "the child must crash");
    let bundles = next_run(&dir, |o| o);
    assert_eq!(bundles.len(), 1);
    let said = said(&bundles[0]);
    assert!(said.contains("user-1"), "{said}");
    assert_eq!(values_of(&bundles[0], "before"), [json!("launch")]);
    assert_eq!(values_of(&bundles[0], "after"), [json!({"n": [1, true]})]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_crash_after_an_early_start_carries_the_scope() {
    if !is_parent() {
        return;
    }
    let dir = temp("early");
    assert!(!host_run("crash_early", &dir), "the child must crash");
    let bundles = next_run(&dir, |o| o);
    assert_eq!(bundles.len(), 1);
    let said = said(&bundles[0]);
    assert!(said.contains("early-user"), "{said}");
    assert_eq!(values_of(&bundles[0], "before"), [json!("early")]);
    assert_eq!(values_of(&bundles[0], "after"), [json!("early too")]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn what_is_set_is_kept_from_run_to_run_and_changed_by_the_host() {
    if !is_parent() {
        return;
    }
    let dir = temp("persist");
    assert!(host_run("save", &dir));
    assert_eq!(saved_keys(&dir), ["b", "c", "a"]);
    assert_eq!(saved(&dir)["user"], json!("kept"));

    assert!(host_run("change_while_stopped", &dir));
    assert_eq!(saved_keys(&dir), ["a", "b"]);
    assert_eq!(saved(&dir)["attributes"][1][1], json!("changed"));
    assert_eq!(saved(&dir)["user"], json!("kept"));

    assert!(host_run("clear_while_stopped", &dir));
    assert_eq!(saved(&dir), Value::Null);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_oldest_saved_attributes_make_way_at_the_launch() {
    if !is_parent() {
        return;
    }
    let dir = temp("limit");
    assert!(host_run("fill", &dir));
    assert_eq!(saved_keys(&dir).len(), 25);
    assert!(host_run("overfill", &dir));
    let keys = saved_keys(&dir);
    assert_eq!(keys.len(), 25);
    assert_eq!(keys.first().map(String::as_str), Some("11"));
    assert_eq!(keys.last().map(String::as_str), Some("hh"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_abnormal_exit_is_not_reported_where_that_is_off() {
    if !is_parent() {
        return;
    }
    let dir = temp("exit");
    assert!(host_run("unclean_end", &dir));
    assert_eq!(
        next_run(&dir, |o| o.__report_abnormal_exits(false)).len(),
        0
    );
    // It was consumed, not left for a run that reports them.
    assert_eq!(next_run(&dir, |o| o).len(), 0);
    assert!(host_run("unclean_end", &dir));
    assert_eq!(next_run(&dir, |o| o).len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_clear_made_while_another_process_writes_is_not_lost() {
    if !is_parent() {
        return;
    }
    let dir = temp("held");
    assert!(host_run("held_lock", &dir));
    let _ = std::fs::remove_dir_all(&dir);
}

// Apple platforms do not let a child launch after a fork without an exec.
#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn what_was_set_before_a_fork_is_saved_by_the_child_that_launches() {
    if !is_parent() {
        return;
    }
    let dir = temp("daemon");
    std::fs::write(
        dir.join("host_scope.bgsfile"),
        r#"{"v":1,"user":"alice","attributes":[]}"#,
    )
    .expect("saved");
    assert!(host_run("fork_before_launch", &dir));
    assert_eq!(saved(&dir)["user"], Value::Null);
    assert_eq!(saved_keys(&dir), ["daemon"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_worker_keeps_its_own_identity_and_a_read_only_lock_file_still_works() {
    if !is_parent() {
        return;
    }
    for scenario in ["fork_sibling", "read_only_lock"] {
        let dir = temp(scenario);
        assert!(host_run(scenario, &dir), "{scenario}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn the_wrapper_is_named_in_reports() {
    if !is_parent() {
        return;
    }
    let dir = temp("wrapper");
    assert!(host_run("wrapper", &dir));
    let _ = std::fs::remove_dir_all(&dir);
}
