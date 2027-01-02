//! A write shaped like the fatal call's: create, write, rename, relative to the
//! handle of a directory opened beforehand, with native calls only and the names
//! in buffers on the stack. Plus variants broken on purpose, which the checks
//! that watch the correct one must catch.

use std::ffi::c_void;
use std::mem::{offset_of, size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

type Handle = *mut c_void;

/// The name the write ends under.
pub const FINAL_NAME: &str = "evidence.bgsfile";
const TEMP_NAME: &str = "evidence.tmp";
const NAME_CAP: usize = 32;

const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
const DELETE: u32 = 0x0001_0000;
const SHARE_ALL: u32 = 7;
const FILE_OVERWRITE_IF: u32 = 5;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const FILE_RENAME_INFORMATION_CLASS: i32 = 10;
const FILE_DISPOSITION_INFORMATION_CLASS: i32 = 13;
const FILE_INTERNAL_INFORMATION_CLASS: i32 = 6;
const FILE_FS_VOLUME_INFORMATION_CLASS: i32 = 1;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: Handle,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[repr(C)]
struct RenameInformation {
    replace_if_exists: u32,
    root_directory: Handle,
    file_name_length: u32,
    file_name: [u16; NAME_CAP],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        io: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea: *const c_void,
        ea_length: u32,
    ) -> i32;
    fn NtWriteFile(
        handle: Handle,
        event: Handle,
        apc: *const c_void,
        context: *const c_void,
        io: *mut IoStatusBlock,
        buffer: *const u8,
        length: u32,
        offset: *const i64,
        key: *const u32,
    ) -> i32;
    fn NtSetInformationFile(
        handle: Handle,
        io: *mut IoStatusBlock,
        information: *const c_void,
        length: u32,
        class: i32,
    ) -> i32;
    fn NtQueryInformationFile(
        handle: Handle,
        io: *mut IoStatusBlock,
        information: *mut c_void,
        length: u32,
        class: i32,
    ) -> i32;
    fn NtQueryVolumeInformationFile(
        handle: Handle,
        io: *mut IoStatusBlock,
        information: *mut c_void,
        length: u32,
        class: i32,
    ) -> i32;
    fn NtClose(handle: Handle) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn AcquireSRWLockExclusive(lock: *mut usize);
    fn ReleaseSRWLockExclusive(lock: *mut usize);
}

/// The lock wrapper: a lock of the kind the fatal write must not take, which
/// counts who takes it. It only sees takers of this lock: that the write takes
/// none of the system's either is what the debugger's trace shows.
pub struct CountedLock {
    word: std::cell::UnsafeCell<usize>,
    taken: AtomicUsize,
}

// SAFETY: the word is only ever used as an SRW lock.
unsafe impl Sync for CountedLock {}

impl CountedLock {
    pub fn taken(&self) -> usize {
        self.taken.load(Ordering::SeqCst)
    }

    fn with<T>(&self, f: impl FnOnce() -> T) -> T {
        self.taken.fetch_add(1, Ordering::SeqCst);
        // SAFETY: an SRW lock, zero initialised, released below.
        unsafe { AcquireSRWLockExclusive(self.word.get()) };
        let result = f();
        // SAFETY: held by this thread.
        unsafe { ReleaseSRWLockExclusive(self.word.get()) };
        result
    }
}

pub static PROBE_LOCK: CountedLock = CountedLock {
    word: std::cell::UnsafeCell::new(0),
    taken: AtomicUsize::new(0),
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Correct,
    /// Broken: a heap allocation on the way.
    Allocates,
    /// Broken: a lock on the way.
    Locks,
    /// Broken: the Win32 path calls instead of the native relative ones.
    Win32,
}

/// What is prepared in ordinary code, before anything is wrong.
pub struct Armed {
    directory: Handle,
    identity: (u32, i64),
    win32_temp: Vec<u16>,
    win32_final: Vec<u16>,
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

impl Armed {
    /// Opens `dir` and remembers which directory the handle names.
    pub fn new(dir: &Path) -> std::io::Result<Self> {
        const ACCESS: u32 = 0x0010_0021; // list, traverse, synchronize
        const OPEN_EXISTING: u32 = 3;
        const BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let name = wide(dir);
        // SAFETY: a NUL-terminated path.
        let directory = unsafe {
            CreateFileW(
                name.as_ptr(),
                ACCESS,
                SHARE_ALL,
                std::ptr::null(),
                OPEN_EXISTING,
                BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if directory as isize == -1 {
            return Err(std::io::Error::last_os_error());
        }
        let Some(identity) = identity_of(directory) else {
            // SAFETY: opened above.
            unsafe { CloseHandle(directory) };
            return Err(std::io::Error::other("no identity for the directory"));
        };
        Ok(Armed {
            directory,
            identity,
            win32_temp: wide(&dir.join(TEMP_NAME)),
            win32_final: wide(&dir.join(FINAL_NAME)),
        })
    }

    /// The write under test. 0, or the status of the call that failed.
    pub fn write(&self, payload: &[u8], variant: Variant) -> i32 {
        match variant {
            Variant::Correct => self.write_native(payload),
            Variant::Allocates => {
                let copy = std::hint::black_box(payload.to_vec());
                self.write_native(&copy)
            }
            Variant::Locks => PROBE_LOCK.with(|| self.write_native(payload)),
            Variant::Win32 => self.write_win32(payload),
        }
    }

    fn write_native(&self, payload: &[u8]) -> i32 {
        // The handle's number may have been closed and reused behind our back.
        if identity_of(self.directory) != Some(self.identity) {
            return -1;
        }
        let mut temp = [0u16; NAME_CAP];
        let temp_len = ascii_into(TEMP_NAME, &mut temp);
        let name = UnicodeString {
            length: (temp_len * 2) as u16,
            maximum_length: (NAME_CAP * 2) as u16,
            buffer: temp.as_ptr(),
        };
        let attributes = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root_directory: self.directory,
            object_name: &name,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: std::ptr::null(),
            security_quality_of_service: std::ptr::null(),
        };
        let mut io = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut file: Handle = std::ptr::null_mut();
        // SAFETY: every pointer is to a live local of the declared layout.
        let status = unsafe {
            NtCreateFile(
                &mut file,
                FILE_GENERIC_WRITE | DELETE,
                &attributes,
                &mut io,
                std::ptr::null(),
                0x80,
                SHARE_ALL,
                FILE_OVERWRITE_IF,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
                std::ptr::null(),
                0,
            )
        };
        if status < 0 {
            return status;
        }
        let status = self.fill_and_rename(file, payload);
        if status < 0 {
            let delete: u8 = 1;
            // SAFETY: `file` is open with delete access.
            unsafe {
                NtSetInformationFile(
                    file,
                    &mut io,
                    (&raw const delete).cast(),
                    1,
                    FILE_DISPOSITION_INFORMATION_CLASS,
                )
            };
        }
        // SAFETY: `file` is open and ours.
        unsafe { NtClose(file) };
        status.min(0)
    }

    fn fill_and_rename(&self, file: Handle, mut rest: &[u8]) -> i32 {
        let mut io = IoStatusBlock {
            status: 0,
            information: 0,
        };
        while !rest.is_empty() {
            let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
            // SAFETY: a synchronous handle; the buffer outlives the call.
            let status = unsafe {
                NtWriteFile(
                    file,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    &mut io,
                    rest.as_ptr(),
                    len,
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if status < 0 || io.information == 0 {
                return if status < 0 { status } else { -2 };
            }
            rest = rest.get(io.information..).unwrap_or_default();
        }
        let mut rename = RenameInformation {
            replace_if_exists: 1,
            root_directory: self.directory,
            file_name_length: 0,
            file_name: [0; NAME_CAP],
        };
        let len = ascii_into(FINAL_NAME, &mut rename.file_name);
        rename.file_name_length = (len * 2) as u32;
        let size =
            (offset_of!(RenameInformation, file_name) + len * 2).max(size_of_val(&rename) / 2);
        // SAFETY: `size` bytes of `rename` are initialised and within it.
        unsafe {
            NtSetInformationFile(
                file,
                &mut io,
                (&raw const rename).cast(),
                size as u32,
                FILE_RENAME_INFORMATION_CLASS,
            )
        }
    }

    fn write_win32(&self, payload: &[u8]) -> i32 {
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const CREATE_ALWAYS: u32 = 2;
        // SAFETY: NUL-terminated names prepared in `new`; the handle is ours.
        unsafe {
            let file = CreateFileW(
                self.win32_temp.as_ptr(),
                GENERIC_WRITE,
                SHARE_ALL,
                std::ptr::null(),
                CREATE_ALWAYS,
                0x80,
                std::ptr::null_mut(),
            );
            if file as isize == -1 {
                return -3;
            }
            let mut written = 0;
            let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
            let ok = WriteFile(
                file,
                payload.as_ptr(),
                len,
                &mut written,
                std::ptr::null_mut(),
            );
            CloseHandle(file);
            if ok == 0 || MoveFileExW(self.win32_temp.as_ptr(), self.win32_final.as_ptr(), 1) == 0 {
                return -4;
            }
        }
        0
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        // SAFETY: opened in `new`.
        unsafe { CloseHandle(self.directory) };
    }
}

fn ascii_into(name: &str, buffer: &mut [u16]) -> usize {
    let mut len = 0;
    for (slot, byte) in buffer.iter_mut().zip(name.bytes()) {
        *slot = u16::from(byte);
        len += 1;
    }
    len
}

/// (volume serial number, file index) of what `directory` names.
fn identity_of(directory: Handle) -> Option<(u32, i64)> {
    let mut io = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut index: i64 = 0;
    // SAFETY: an 8-byte buffer for an 8-byte answer.
    let status = unsafe {
        NtQueryInformationFile(
            directory,
            &mut io,
            (&raw mut index).cast(),
            8,
            FILE_INTERNAL_INFORMATION_CLASS,
        )
    };
    if status < 0 {
        return None;
    }
    // Creation time (8 bytes), serial (4), label length, flag, label.
    let mut volume = [0u64; 12];
    // SAFETY: the buffer's size is passed with it.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            directory,
            &mut io,
            volume.as_mut_ptr().cast(),
            size_of_val(&volume) as u32,
            FILE_FS_VOLUME_INFORMATION_CLASS,
        )
    };
    // A long volume label is cut off, after the serial number.
    if status < 0 && status != STATUS_BUFFER_OVERFLOW {
        return None;
    }
    Some((volume[1] as u32, index))
}
