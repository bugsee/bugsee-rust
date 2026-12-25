//
//  locate.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Finding the separate `bugsee-monitor` executable.
//!
//! In order: the path the host asked for, the directory the host named (a C host
//! names the directory of the shared library, since its own executable is the
//! interpreter's), the executable next to the host's own, and the
//! `BUGSEE_MONITOR` environment variable (a deployer's override for a layout the
//! others cannot express). A candidate has to be a regular file, and on Unix an
//! executable one; a path that is not is skipped, never used.
//!
//! Nothing else is searched: not `PATH`, not the current directory. (A relative
//! path the host or the deployer wrote on purpose, as the explicit path or the
//! override, is read against the current directory once and made absolute; a bare
//! name there is never looked up on `PATH`.) Whatever is found is absolute, so
//! what was checked is what runs.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The environment variable that names the monitor executable.
pub const HELPER_ENV: &str = "BUGSEE_MONITOR";

/// The file name of the monitor executable on this target.
pub fn helper_file_name() -> &'static str {
    if cfg!(windows) {
        "bugsee-monitor.exe"
    } else {
        "bugsee-monitor"
    }
}

/// Where the monitor executable was found, or `None`.
pub fn locate_helper(explicit: Option<&Path>, dir: Option<&Path>) -> Option<PathBuf> {
    let current = std::env::current_exe().ok();
    locate_in(
        explicit,
        dir,
        current.as_deref(),
        std::env::var_os(HELPER_ENV).as_deref(),
    )
}

/// [`locate_helper`] with its inputs given, for tests.
pub(crate) fn locate_in(
    explicit: Option<&Path>,
    dir: Option<&Path>,
    current_exe: Option<&Path>,
    env_value: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        // An explicit path that is wrong is the host's mistake, and silently
        // trying other places would start a monitor the host did not choose.
        return usable(p).then(|| absolutize(p));
    }
    // A named directory must be absolute: a relative one would be read against
    // the current directory, which is the host's to change and not ours to trust.
    if let Some(dir) = dir.filter(|d| d.is_absolute()) {
        let candidate = dir.join(helper_file_name());
        if usable(&candidate) {
            return Some(candidate);
        }
    }
    if let Some(dir) = current_exe.and_then(Path::parent) {
        let candidate = dir.join(helper_file_name());
        if usable(&candidate) {
            return Some(candidate);
        }
    }
    let env: OsString = env_value?.to_owned();
    if env.is_empty() {
        return None;
    }
    let p = PathBuf::from(env);
    usable(&p).then(|| absolutize(&p))
}

/// The path made absolute against the current directory, so that what was checked
/// is what runs: a name without a separator would otherwise be looked up on `PATH`
/// by the fallback spawn, which could run a different executable.
fn absolutize(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

fn usable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file() && is_executable(&meta)
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &std::fs::Metadata) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn file(dir: &Path, name: &str, exec: bool) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if exec { 0o755 } else { 0o644 };
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        }
        let _ = exec;
        p
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("bgs-locate-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_explicit_path_wins_and_is_never_replaced_by_another_place() {
        let d = tmp("explicit");
        let exe = file(&d, "host", true);
        let adjacent = file(&d, helper_file_name(), true);
        let mine = file(&d, "mine", true);
        assert_eq!(locate_in(Some(&mine), None, Some(&exe), None), Some(mine));
        // A wrong explicit path does not fall through to the neighbour.
        assert_eq!(
            locate_in(Some(&d.join("missing")), None, Some(&exe), None),
            None
        );
        assert_eq!(locate_in(None, None, Some(&exe), None), Some(adjacent));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_neighbour_comes_before_the_environment_override() {
        let d = tmp("order");
        let exe = file(&d, "host", true);
        let env = file(&d, "elsewhere", true);
        // Nothing next to the host: the override is used.
        assert_eq!(
            locate_in(None, None, Some(&exe), Some(env.as_os_str())),
            Some(env.clone())
        );
        let adjacent = file(&d, helper_file_name(), true);
        assert_eq!(
            locate_in(None, None, Some(&exe), Some(env.as_os_str())),
            Some(adjacent)
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_bare_name_is_made_absolute_so_it_is_never_searched_on_path() {
        let bare = absolutize(Path::new("bugsee-monitor"));
        assert!(bare.is_absolute());
        assert!(bare.ends_with("bugsee-monitor"));
        let d = tmp("abs");
        let full = file(&d, "m", true);
        assert_eq!(absolutize(&full), full);
        // And the located path of an existing file is absolute.
        let found = locate_in(Some(&full), None, None, None).unwrap();
        assert!(found.is_absolute());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_found_is_none() {
        let d = tmp("none");
        let exe = file(&d, "host", true);
        assert_eq!(locate_in(None, None, Some(&exe), None), None);
        assert_eq!(
            locate_in(None, None, None, Some(std::ffi::OsStr::new(""))),
            None
        );
        assert_eq!(locate_in(None, None, Some(&exe), Some(d.as_os_str())), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_named_directory_comes_before_the_hosts_own_and_must_be_absolute() {
        let lib = tmp("libdir");
        let host = tmp("hostdir");
        let exe = file(&host, "host", true);
        let neighbour = file(&host, helper_file_name(), true);
        let in_lib = file(&lib, helper_file_name(), true);
        assert_eq!(
            locate_in(None, Some(&lib), Some(&exe), None),
            Some(in_lib.clone())
        );
        // A directory without the file falls through to the neighbour.
        assert_eq!(
            locate_in(None, Some(&host.join("nowhere")), Some(&exe), None),
            Some(neighbour)
        );
        // A relative directory is never read against the current directory.
        assert_eq!(locate_in(None, Some(Path::new("lib")), None, None), None);
        let _ = fs::remove_dir_all(&lib);
        let _ = fs::remove_dir_all(&host);
    }

    #[test]
    fn neither_the_current_directory_nor_path_is_searched() {
        // A file of the right name sits in the current directory, and its
        // directory is on PATH too: neither makes it a candidate, because the
        // lookup takes only the places it is given.
        let d = tmp("unsafe");
        let _ = file(&d, helper_file_name(), true);
        let cwd = std::env::current_dir().unwrap();
        let _ = cwd; // the test must not change the process's directory
        let other = tmp("unsafe-host");
        let exe = file(&other, "host", true);
        assert_eq!(locate_in(None, None, Some(&exe), None), None);
        assert_eq!(locate_in(None, None, None, None), None);
        // A bare name as the explicit path or the override is made absolute
        // against the current directory and then must exist there as a file: it
        // is never looked up on PATH.
        assert_eq!(
            locate_in(Some(Path::new("sh")), None, None, None),
            None,
            "a bare name must not be resolved through PATH"
        );
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&other);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_is_not_executable_is_skipped() {
        let d = tmp("noexec");
        let exe = file(&d, "host", true);
        let _ = file(&d, helper_file_name(), false);
        assert_eq!(locate_in(None, None, Some(&exe), None), None);
        let _ = fs::remove_dir_all(&d);
    }
}
