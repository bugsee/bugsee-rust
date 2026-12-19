//! Fixture-tree helpers shared by the integration tests that lay a crashed
//! generation down by hand. The layout is spelled in one place
//! (`bugsee_core::layout`); these only number the generations.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use bugsee_core::layout::{self, GenerationId};

/// The id of the fixture generation `n`: far in the past, another process's pid.
pub fn gen_id(n: u64) -> GenerationId {
    GenerationId::new(1_000 + n, 4242)
}

/// `<data>/capture/generations/<id of n>`.
pub fn gen_dir(data: &Path, n: u64) -> PathBuf {
    layout::generation_dir(data, gen_id(n))
}

/// The fixture generation's `crash/` directory.
pub fn crash_dir(data: &Path, n: u64) -> PathBuf {
    layout::crash_dir(&gen_dir(data, n))
}

/// The fixture generation's `parts/` directory.
pub fn parts_dir(data: &Path, n: u64) -> PathBuf {
    layout::parts_dir(&gen_dir(data, n))
}

/// Part folder `part` of the fixture generation (created by the caller).
pub fn part_dir(data: &Path, n: u64, part: u64) -> PathBuf {
    layout::part_dir(&gen_dir(data, n), part)
}

/// The fixture generation's liveness marker.
pub fn marker(data: &Path, n: u64) -> PathBuf {
    crash_dir(data, n).join(layout::ALIVE_NAME)
}

/// Create the fixture generation's directories and write its marker with
/// `owner` as the owning pid (`"0"` is the portable "owner gone" sentinel).
pub fn seed_marker(data: &Path, n: u64, owner: &str) {
    std::fs::create_dir_all(crash_dir(data, n)).unwrap();
    std::fs::create_dir_all(parts_dir(data, n)).unwrap();
    std::fs::write(marker(data, n), owner).unwrap();
}

/// The generation directory of a recorder, from its `crash_info_path()` (which
/// lies in the generation's `crash/` directory).
pub fn generation_of(crash_info_path: &Path) -> PathBuf {
    crash_info_path
        .parent()
        .and_then(Path::parent)
        .expect("crash/ lies in a generation directory")
        .to_path_buf()
}

/// Set the modification time of a file or directory to `age` ago.
pub fn set_mtime(path: &Path, age: std::time::Duration) {
    let when = std::time::SystemTime::now() - age;
    #[cfg(windows)]
    let f = {
        use std::os::windows::fs::OpenOptionsExt;
        // A directory needs backup semantics, and writing attributes.
        std::fs::OpenOptions::new()
            .access_mode(0x100)
            .custom_flags(0x0200_0000)
            .open(path)
            .unwrap()
    };
    #[cfg(not(windows))]
    let f = std::fs::File::open(path).unwrap();
    f.set_modified(when).unwrap();
}

/// Make the fixture generation `n` look untouched for an hour, so the orphan
/// sweep (which leaves young directories alone) considers it.
pub fn age_generation(data: &Path, n: u64) {
    for p in [crash_dir(data, n), gen_dir(data, n)] {
        set_mtime(&p, std::time::Duration::from_secs(3600));
    }
}
