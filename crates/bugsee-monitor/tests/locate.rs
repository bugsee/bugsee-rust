//
//  locate.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The lookup for the monitor executable against the real process environment: a
//! file of the right name in the current directory and in a directory on `PATH` is
//! never taken. One test in the file, so it owns the process and may change both.

#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]

use std::path::PathBuf;

#[test]
fn the_current_directory_and_path_are_never_searched() {
    let dir = std::env::temp_dir().join(format!("bgs-locate-ambient-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let helper = dir.join(bugsee_monitor::locate::helper_file_name());
    std::fs::write(&helper, b"#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // The directory is the current one and is on PATH.
    std::env::set_current_dir(&dir).unwrap();
    let mut path: Vec<PathBuf> =
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
    path.push(dir.clone());
    std::env::set_var("PATH", std::env::join_paths(path).unwrap());
    std::env::remove_var(bugsee_monitor::locate::HELPER_ENV);

    // This test binary is not next to a monitor (the monitor is built beside the
    // test's own directory, not in it), so nothing may be found.
    assert_eq!(bugsee_monitor::locate::locate_helper(None, None), None);
    // A bare name is not looked up on PATH either: it is read once against the
    // current directory, where it does exist, and that is the caller's own choice.
    let bare = std::path::Path::new(bugsee_monitor::locate::helper_file_name());
    let found = bugsee_monitor::locate::locate_helper(Some(bare), None);
    assert_eq!(
        found.map(|p| p.canonicalize().unwrap()),
        Some(helper.canonicalize().unwrap())
    );
    // A relative directory is ignored, even though it holds the file.
    assert_eq!(
        bugsee_monitor::locate::locate_helper(None, Some(std::path::Path::new("."))),
        None
    );
    std::env::set_current_dir(std::env::temp_dir()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
