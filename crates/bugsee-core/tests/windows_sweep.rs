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

/// With the lock file open (held), the directory around it cannot be renamed or
/// removed, and the file itself cannot be unlinked: the sweep must let go first.
#[test]
fn a_directory_holding_a_locked_file_cannot_be_renamed_or_removed() {
    let data = tmp();
    let id = GenerationId::new(1_797_663_660_541, 53_560);
    let dir = layout::generation_dir(&data, id);
    let crash = layout::crash_dir(&dir);
    std::fs::create_dir_all(&crash).unwrap();
    let lock = crash.join(layout::ALIVE_LOCK_NAME);
    let claim = try_claim(&lock).expect("claim");

    let gc = layout::gc_dir(&data, id);
    assert!(std::fs::rename(&dir, &gc).is_err(), "rename while held");
    assert!(std::fs::remove_file(&lock).is_err(), "unlink while held");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(lock.exists(), "remove_dir_all leaves the held file");

    drop(claim);
    std::fs::rename(&dir, &gc).expect("rename once released");
    std::fs::remove_dir_all(&gc).expect("remove once released");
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
