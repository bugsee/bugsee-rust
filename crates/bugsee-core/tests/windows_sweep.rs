//
//  windows_sweep.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! What Windows does with a directory that holds a locked (open) file, and how
//! long the deepest path of the layout is. These pin the facts the sweep order
//! of the design document (3.4 rule 5) rests on.

#![cfg(windows)]

use std::path::PathBuf;

use bugsee_core::claim::try_claim;
use bugsee_core::layout::{self, GenerationId};

fn tmp() -> PathBuf {
    let p = std::env::temp_dir().join(format!("bugsee-win-{}", bugsee_core::util::random_hex(8)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// What Windows does with a lock file that is held (open): the rename of the
/// directory is refused (asserted); the other operations are reported, because
/// they depend on the Windows version and the filesystem (Windows 11 NTFS lets
/// a held file be unlinked, older versions and SMB shares do not).
#[test]
fn what_windows_allows_on_a_held_lock_file() {
    let data = tmp();
    let id = GenerationId::new(1_797_663_660_541, 53_560);
    let dir = layout::generation_dir(&data, id);
    let crash = layout::crash_dir(&dir);
    std::fs::create_dir_all(&crash).unwrap();
    let lock = crash.join(layout::ALIVE_LOCK_NAME);
    let claim = try_claim(&lock).expect("claim");
    let gc = layout::gc_dir(&data, id);

    let rename = std::fs::rename(&dir, &gc);
    eprintln!("rename dir while held: {:?}", rename.as_ref().err());
    // The one fact the sweep order depends on: a directory holding a held lock
    // file cannot be renamed, so the sweep lets go of its claim first.
    assert!(rename.is_err(), "rename of a directory with a held file");
    let at = if rename.is_ok() {
        gc.clone()
    } else {
        dir.clone()
    };
    let lock_now = layout::crash_dir(&at).join(layout::ALIVE_LOCK_NAME);
    let unlink = std::fs::remove_file(&lock_now);
    eprintln!("unlink held file: {:?}", unlink.as_ref().err());
    let rm = std::fs::remove_dir_all(&at);
    eprintln!(
        "remove_dir_all while held: {:?} (still exists: {})",
        rm.as_ref().err(),
        at.exists()
    );
    let again = try_claim(&lock_now);
    eprintln!(
        "a second claim of the path after all that: {}",
        again.is_some()
    );
    drop(claim);
    drop(again);
    let _ = std::fs::remove_dir_all(&data);
}

/// The deepest path of the layout under a realistic data directory, against
/// `MAX_PATH` (260): reported, and required to be usable by std.
#[test]
fn the_deepest_layout_path_length_is_measured() {
    let data = PathBuf::from(
        r"C:\Users\someuser.DOMAIN\AppData\Local\Bugsee\0123456789abcdef0123456789abcdef",
    );
    let id = GenerationId::new(1_797_663_660_541, 4_294_967_295);
    let dir = layout::generation_dir(&data, id);
    let deepest =
        layout::dump_tmp(&layout::crash_dir(&dir), "claimantname").join(layout::MINIDUMP_NAME);
    let part = layout::part_dir(&dir, 99_999_999_999_999).join("events.system.bgsfile");
    eprintln!("data dir: {}", data.as_os_str().len());
    eprintln!("deepest crash path: {}", deepest.as_os_str().len());
    eprintln!("deepest part path: {}", part.as_os_str().len());
    assert!(deepest.as_os_str().len() < 260);
    assert!(part.as_os_str().len() < 260);
}
