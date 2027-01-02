//
//  macos_module_range.rs
//  bugsee-native
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! The range reported for the executable on macOS is the memory the image
//! occupies. Its `__PAGEZERO` segment (4 GiB from address 0, below the load
//! base) is not part of it: counted, it stretched `base + size` about 4 GiB past
//! the image, and recovery gave every wild address in that stretch to the
//! application, with an offset that changes on each launch. (Recovery skips an
//! address past a module's end, which `bugsee-core` tests.)

#![cfg(target_os = "macos")]

use std::ffi::{c_char, c_ulong};

use mach2::dyld::_dyld_get_image_header;
use mach2::loader::mach_header;

unsafe extern "C" {
    fn getsegmentdata(
        header: *const mach_header,
        segment: *const c_char,
        size: *mut c_ulong,
    ) -> *mut u8;
}

#[test]
fn the_executable_range_ends_at_its_last_segment() {
    // SAFETY: image 0 is the main executable, which is never unloaded.
    let header = unsafe { _dyld_get_image_header(0) };
    assert!(!header.is_null());
    let base = header as usize;
    // Where the loaded image ends, asked of the system: `__LINKEDIT` is the last
    // segment the linker lays out.
    let mut linkedit_size: c_ulong = 0;
    // SAFETY: a loaded 64-bit image and a NUL-terminated segment name.
    let linkedit = unsafe { getsegmentdata(header, c"__LINKEDIT".as_ptr(), &mut linkedit_size) };
    assert!(!linkedit.is_null());
    let image_end = linkedit as usize + linkedit_size as usize;

    let dir = std::env::temp_dir().join(format!("bugsee-module-range-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let guard = bugsee_native::install(dir.join("crash_info.bgsfile")).expect("install handler");

    // Both the enumeration and the table the crash handler writes out.
    for modules in [
        bugsee_native::snapshot_modules_for_test(),
        bugsee_native::tracked_modules_for_test(),
    ] {
        let &(_, size, ..) = modules
            .iter()
            .find(|m| m.0 == base)
            .expect("the executable is listed");
        assert_eq!(base + size, image_end, "end of the executable's range");
    }

    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}
