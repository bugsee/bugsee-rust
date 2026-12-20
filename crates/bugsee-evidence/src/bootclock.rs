//
//  bootclock.rs
//  bugsee-evidence
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! A clock that a wall-clock step cannot move, for the caps on how long recovery
//! waits for a writer that is still holding a lock.
//!
//! A stamp carries the **kind** of clock that made it, and for a boot clock the
//! boot id. Two stamps are only ever compared when kind and boot id agree:
//!
//! * [`ClockKind::Boot`]: `CLOCK_BOOTTIME` on Linux and Android,
//!   `CLOCK_MONOTONIC_RAW` (`mach_continuous_time`) on Apple platforms, with the
//!   OS's boot id (Linux `boot_id`, Apple `kern.bootsessionuuid`). Both keep
//!   counting through sleep.
//! * [`ClockKind::Tick`]: `GetTickCount64` on Windows, which has no boot id. A
//!   stored tick that is **higher** than the current one means a reboot happened
//!   (the writer is gone): [`since`] says so, and the wait ends at once.
//! * [`ClockKind::Wall`]: the system clock, only where neither of the above
//!   exists.
//!
//! A stamp of another kind or boot id (a fallback run followed by a boot-clock run,
//! another machine or a WSL reader of a shared directory) is
//! [`Since::Foreign`], never compared: the caller treats it as a new first
//! observation.
//!
//! Class N: none of this runs on the crash path.

use std::time::{SystemTime, UNIX_EPOCH};

/// Which clock made a [`Stamp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClockKind {
    /// A monotonic clock that counts through sleep, with a boot id.
    Boot,
    /// The Windows tick count (no boot id; a lower tick is a reboot).
    Tick,
    /// The wall clock.
    Wall,
}

impl ClockKind {
    /// The spelling in files and in `recover_stall_<kind>.bgsmeta` names.
    pub const fn as_str(self) -> &'static str {
        match self {
            ClockKind::Boot => "boot",
            ClockKind::Tick => "tick",
            ClockKind::Wall => "wall",
        }
    }

    /// The kind spelled `s`.
    pub fn parse(s: &str) -> Option<ClockKind> {
        match s {
            "boot" => Some(ClockKind::Boot),
            "tick" => Some(ClockKind::Tick),
            "wall" => Some(ClockKind::Wall),
            _ => None,
        }
    }
}

/// A reading of a clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub kind: ClockKind,
    /// The boot id for [`ClockKind::Boot`]; empty for the other kinds.
    pub boot_id: String,
    /// Milliseconds on that clock.
    pub ms: u64,
}

/// How a stored stamp relates to a current one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Since {
    /// Same clock and boot: this many milliseconds have passed.
    Elapsed(u64),
    /// The stored stamp is of another kind or boot id: never compared.
    Foreign,
    /// The stored stamp is later than now on the same clock and boot (a backwards
    /// wall-clock step, or a fixture).
    Future,
    /// A tick count lower than the stored one: the machine rebooted since.
    Reboot,
}

/// Compare a stored stamp `then` with the current reading `now`.
pub fn since(now: &Stamp, then: &Stamp) -> Since {
    if now.kind != then.kind || now.boot_id != then.boot_id {
        return Since::Foreign;
    }
    if then.ms <= now.ms {
        return Since::Elapsed(now.ms - then.ms);
    }
    match now.kind {
        ClockKind::Tick => Since::Reboot,
        ClockKind::Boot | ClockKind::Wall => Since::Future,
    }
}

impl Stamp {
    /// The current reading of the best clock this platform has.
    pub fn now() -> Stamp {
        platform_now().unwrap_or_else(Stamp::wall_now)
    }

    /// The current reading of the wall clock.
    pub fn wall_now() -> Stamp {
        Stamp {
            kind: ClockKind::Wall,
            boot_id: String::new(),
            ms: wall_ms(),
        }
    }
}

/// Milliseconds since the Unix epoch (`0` for a clock set before it).
pub fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn platform_now() -> Option<Stamp> {
    let ms = unix_clock_ms(libc::CLOCK_BOOTTIME)?;
    let boot_id = boot_id()?;
    Some(Stamp {
        kind: ClockKind::Boot,
        boot_id,
        ms,
    })
}

#[cfg(target_vendor = "apple")]
fn platform_now() -> Option<Stamp> {
    // `CLOCK_MONOTONIC_RAW` is `mach_continuous_time`: it keeps counting while the
    // machine sleeps.
    let ms = unix_clock_ms(libc::CLOCK_MONOTONIC_RAW)?;
    let boot_id = boot_id()?;
    Some(Stamp {
        kind: ClockKind::Boot,
        boot_id,
        ms,
    })
}

#[cfg(windows)]
fn platform_now() -> Option<Stamp> {
    extern "system" {
        fn GetTickCount64() -> u64;
    }
    // SAFETY: a plain call with no arguments and no pointers.
    let ms = unsafe { GetTickCount64() };
    Some(Stamp {
        kind: ClockKind::Tick,
        boot_id: String::new(),
        ms,
    })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
fn platform_now() -> Option<Stamp> {
    None
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn unix_clock_ms(clock: libc::clockid_t) -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable `timespec` for the duration of the call.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return None;
    }
    let secs = u64::try_from(ts.tv_sec).ok()?;
    let nanos = u64::try_from(ts.tv_nsec).ok()?;
    secs.checked_mul(1000)?.checked_add(nanos / 1_000_000)
}

/// The OS's id of this boot, cached: it cannot change while the process runs.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn boot_id() -> Option<String> {
    use std::sync::OnceLock;
    static ID: OnceLock<Option<String>> = OnceLock::new();
    ID.get_or_init(read_boot_id).clone()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_boot_id() -> Option<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    sanitize_boot_id(&id)
}

#[cfg(target_vendor = "apple")]
fn read_boot_id() -> Option<String> {
    let name = b"kern.bootsessionuuid\0";
    let mut buf = [0u8; 64];
    let mut len = buf.len();
    // SAFETY: `name` is NUL-terminated, `buf` and `len` describe a writable buffer
    // that outlives the call, and no new value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let text = std::str::from_utf8(buf.get(..len)?).ok()?;
    sanitize_boot_id(text.trim_end_matches('\0'))
}

/// A boot id is a short token of hex digits and dashes; anything else is not one
/// (and could not be stored on a `key=value` line).
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    test
))]
fn sanitize_boot_id(raw: &str) -> Option<String> {
    let id = raw.trim();
    let ok =
        !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    ok.then(|| id.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(kind: ClockKind, boot: &str, ms: u64) -> Stamp {
        Stamp {
            kind,
            boot_id: boot.into(),
            ms,
        }
    }

    #[test]
    fn same_clock_counts_elapsed_time() {
        let a = stamp(ClockKind::Boot, "b1", 1_000);
        let b = stamp(ClockKind::Boot, "b1", 4_500);
        assert_eq!(since(&b, &a), Since::Elapsed(3_500));
        assert_eq!(since(&a, &a), Since::Elapsed(0));
    }

    #[test]
    fn another_kind_or_boot_is_never_compared() {
        let boot = stamp(ClockKind::Boot, "b1", 1_000);
        assert_eq!(
            since(&stamp(ClockKind::Boot, "b2", 9_000), &boot),
            Since::Foreign
        );
        assert_eq!(
            since(&stamp(ClockKind::Wall, "", 9_000), &boot),
            Since::Foreign
        );
        assert_eq!(
            since(&stamp(ClockKind::Tick, "", 9_000), &boot),
            Since::Foreign
        );
    }

    #[test]
    fn a_lower_tick_is_a_reboot_and_a_later_wall_stamp_is_the_future() {
        let stored = stamp(ClockKind::Tick, "", 600_000);
        assert_eq!(
            since(&stamp(ClockKind::Tick, "", 1_000), &stored),
            Since::Reboot
        );
        let wall = stamp(ClockKind::Wall, "", 3_600_000);
        assert_eq!(since(&stamp(ClockKind::Wall, "", 10), &wall), Since::Future);
        let boot = stamp(ClockKind::Boot, "b", 3_600_000);
        assert_eq!(
            since(&stamp(ClockKind::Boot, "b", 10), &boot),
            Since::Future
        );
    }

    #[test]
    fn the_platform_clock_advances_and_names_its_kind() {
        let a = Stamp::now();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = Stamp::now();
        assert_eq!(a.kind, b.kind);
        match since(&b, &a) {
            Since::Elapsed(ms) => assert!(ms >= 15, "{ms}"),
            other => panic!("{other:?}"),
        }
        if cfg!(windows) {
            assert_eq!(a.kind, ClockKind::Tick);
            assert!(a.boot_id.is_empty());
        }
        if cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple"
        )) && a.kind == ClockKind::Boot
        {
            assert!(!a.boot_id.is_empty());
        }
    }

    #[test]
    fn kinds_round_trip() {
        for k in [ClockKind::Boot, ClockKind::Tick, ClockKind::Wall] {
            assert_eq!(ClockKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(ClockKind::parse("monotonic"), None);
    }

    #[test]
    fn boot_ids_are_checked() {
        assert_eq!(sanitize_boot_id("  3F2A-9b\n").as_deref(), Some("3f2a-9b"));
        assert_eq!(sanitize_boot_id(""), None);
        assert_eq!(sanitize_boot_id("not a boot id"), None);
        assert_eq!(sanitize_boot_id(&"a".repeat(65)), None);
    }
}
