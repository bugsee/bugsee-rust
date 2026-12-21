//
//  linux.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Environment probes for Linux and Android: `/proc`, `/sys`, `/etc/os-release`
//! and, on Android, the world-readable `ro.*` build properties.
//!
//! An Android app reaches all of this from native code without a JVM, but not
//! everything the Java SDK reports: the battery and display metrics sit behind
//! SELinux or Java-only services on current releases, and are omitted when the
//! files cannot be read rather than guessed. The host's Kotlin/Java layer is
//! where those belong.

/// `CLOCK_BOOTTIME` (which, unlike `CLOCK_MONOTONIC`, counts suspend) taken
/// from wall-clock now: the boot time in epoch ms. The same arithmetic as
/// Android's `currentTimeMillis() - elapsedRealtime()`, and readable where
/// `/proc/stat` is not (Android 8+ denies apps `btime`).
pub(crate) fn boot_time_ms() -> Option<i64> {
    Some(bugsee_core::util::epoch_ms() - clock_ms(libc::CLOCK_BOOTTIME)?)
}

/// A clock's current reading, in ms.
fn clock_ms(clock: libc::clockid_t) -> Option<i64> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `ts` is a writable out-parameter.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)] // `time_t` is 32-bit on 32-bit Android.
    Some(ts.tv_sec as i64 * 1000 + ts.tv_nsec as i64 / 1_000_000)
}

/// When this process started, epoch ms: field 22 of `/proc/self/stat` (start
/// time in clock ticks) measured against the clock the kernel counts it on.
/// That is `CLOCK_BOOTTIME` from Linux 5.5 and `CLOCK_MONOTONIC` before, which
/// excludes suspend: on an older kernel (most Android devices), adding the
/// ticks to the boot time would skew the start by every sleep since boot.
pub(crate) fn process_start_ms() -> Option<i64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let ticks = start_ticks(&stat)?;
    // SAFETY: no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 {
        return None;
    }
    let clock = if kernel_at_least(&kernel_release()?, (5, 5)) {
        libc::CLOCK_BOOTTIME
    } else {
        libc::CLOCK_MONOTONIC
    };
    let since_start = clock_ms(clock)? - (ticks as i64 * 1000) / hz as i64;
    Some(bugsee_core::util::epoch_ms() - since_start.max(0))
}

/// `uname -r`, e.g. `6.8.0-45-generic` or `4.19.157-perf+`.
fn kernel_release() -> Option<String> {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `uts` is a writable out-parameter; `release` is NUL-terminated.
    if unsafe { libc::uname(&mut uts) } != 0 {
        return None;
    }
    let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
    Some(release.to_string_lossy().into_owned())
}

fn kernel_at_least(release: &str, (major, minor): (u32, u32)) -> bool {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse::<u32>().ok());
    match (parts.next().flatten(), parts.next().flatten()) {
        (Some(a), Some(b)) => (a, b) >= (major, minor),
        _ => false,
    }
}

/// The `starttime` field. The command name (field 2) is parenthesised and may
/// itself contain spaces and `)`, so fields are counted from the LAST `)`.
fn start_ticks(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // `rest` starts at field 3 (state), so field 22 is index 19.
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// `TracerPid` in `/proc/self/status` is non-zero while a debugger (or any
/// ptrace tracer) is attached.
pub(crate) fn debugger_attached() -> Option<bool> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    tracer_attached(&status)
}

fn tracer_attached(status: &str) -> Option<bool> {
    let line = status.lines().find(|l| l.starts_with("TracerPid:"))?;
    let pid: u32 = line["TracerPid:".len()..].trim().parse().ok()?;
    Some(pid != 0)
}

/// The system's own battery (not a mouse's or a phone's tethered to it):
/// `(percent, charging)` from the first `power_supply` of type `Battery` whose
/// scope is not `Device`. `None` on a machine with none, or where the files
/// are unreadable (Android apps, mostly).
pub(crate) fn battery() -> Option<(f64, bool)> {
    let dir = std::fs::read_dir("/sys/class/power_supply").ok()?;
    let mut supplies: Vec<_> = dir.flatten().map(|e| e.path()).collect();
    supplies.sort();
    supplies.into_iter().find_map(|p| {
        let read = |name: &str| std::fs::read_to_string(p.join(name)).ok();
        if read("type")?.trim() != "Battery" {
            return None;
        }
        if read("scope").is_some_and(|s| s.trim() == "Device") {
            return None;
        }
        let pct: f64 = read("capacity")?.trim().parse().ok()?;
        if !(0.0..=100.0).contains(&pct) {
            return None;
        }
        // "Full" is not charging, as on iOS and Android.
        let charging = read("status").is_some_and(|s| s.trim() == "Charging");
        Some((pct, charging))
    })
}

#[cfg(target_os = "linux")]
mod desktop {
    use bugsee_core::model::environment::Screen;

    /// `/etc/os-release` (or its `/usr/lib` original) as `(PRETTY_NAME, BUILD_ID)`.
    pub(crate) fn os_release() -> (Option<String>, Option<String>) {
        let text = ["/etc/os-release", "/usr/lib/os-release"]
            .into_iter()
            .find_map(|p| std::fs::read_to_string(p).ok());
        match text {
            Some(t) => (
                os_release_value(&t, "PRETTY_NAME"),
                os_release_value(&t, "BUILD_ID"),
            ),
            None => (None, None),
        }
    }

    /// One `KEY=value` from os-release, unquoted. The format is shell-like, so
    /// the value may be bare, single- or double-quoted.
    pub(super) fn os_release_value(text: &str, key: &str) -> Option<String> {
        let line = text.lines().find(|l| {
            l.strip_prefix(key)
                .is_some_and(|rest| rest.starts_with('='))
        })?;
        let raw = line[key.len() + 1..].trim();
        let v = raw
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .or_else(|| raw.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
            .unwrap_or(raw)
            .replace("\\\"", "\"");
        (!v.is_empty()).then_some(v)
    }

    /// `model name` from `/proc/cpuinfo` (x86, and arm64 with a recent
    /// kernel), else the board's `Hardware` line (older ARM kernels).
    pub(crate) fn chipset() -> Option<String> {
        let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
        cpuinfo_chipset(&text)
    }

    pub(super) fn cpuinfo_chipset(text: &str) -> Option<String> {
        let field = |name: &str| {
            text.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.trim() == name)
                    .then(|| v.trim().to_string())
                    .filter(|v| !v.is_empty())
            })
        };
        field("model name").or_else(|| field("Hardware"))
    }

    /// Enabled DRM connectors and their preferred (native) mode, in pixels.
    /// Linux has no display-server-independent notion of a scale or of a main
    /// display, so only the pixel size is reported, and `screen` only when
    /// there is exactly one display.
    pub(crate) fn screens() -> (Option<Screen>, Vec<Screen>) {
        let Ok(dir) = std::fs::read_dir("/sys/class/drm") else {
            return (None, Vec::new());
        };
        let mut connectors: Vec<_> = dir
            .flatten()
            .map(|e| e.path())
            // `card0-HDMI-A-1`, not `card0` or `renderD128`.
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().contains('-'))
            })
            .collect();
        connectors.sort();
        let all: Vec<Screen> = connectors
            .iter()
            // Connected AND driven: a monitor switched off in the display
            // settings stays `connected` but is not `enabled`.
            .filter(|p| {
                let read = |f: &str| std::fs::read_to_string(p.join(f)).unwrap_or_default();
                read("status").trim() == "connected" && read("enabled").trim() == "enabled"
            })
            // sysfs has no current mode (that lives in the compositor, behind
            // KMS ioctls or X11/Wayland); the first listed mode is the panel's
            // preferred, native one, which desktops run at by default.
            .filter_map(|p| {
                parse_mode(
                    std::fs::read_to_string(p.join("modes"))
                        .ok()?
                        .lines()
                        .next()?,
                )
            })
            .enumerate()
            .map(|(i, (w, h))| Screen {
                display_id: i as u32,
                width_px: w,
                height_px: h,
                ..Default::default()
            })
            .collect();
        let main = (all.len() == 1).then(|| all[0].clone());
        (main, all)
    }

    /// `1920x1080` (sometimes `1920x1080i`) -> `(1920, 1080)`.
    pub(super) fn parse_mode(mode: &str) -> Option<(u32, u32)> {
        let (w, h) = mode.trim().split_once('x')?;
        let h: String = h.chars().take_while(|c| c.is_ascii_digit()).collect();
        Some((w.parse().ok()?, h.parse().ok()?)).filter(|(w, h)| *w > 0 && *h > 0)
    }
}

#[cfg(target_os = "linux")]
pub(crate) use desktop::{chipset, os_release, screens};

#[cfg(target_os = "android")]
mod android {
    use super::super::system_property;

    /// `platform.version`: the API level (`"34"`), as the Android SDK sends.
    pub(crate) fn os_version() -> Option<String> {
        system_property(c"ro.build.version.sdk")
    }

    /// `platform.release_name`: `Build.VERSION.RELEASE` (`"14"`).
    pub(crate) fn release_name() -> Option<String> {
        system_property(c"ro.build.version.release_or_preview_display")
            .or_else(|| system_property(c"ro.build.version.release"))
    }

    /// `platform.build`: `Build.DISPLAY`.
    pub(crate) fn os_build() -> Option<String> {
        system_property(c"ro.build.display.id")
    }

    /// `platform.supported_abis`: `Build.SUPPORTED_ABIS`.
    pub(crate) fn supported_abis() -> Option<Vec<String>> {
        let list = system_property(c"ro.product.cpu.abilist")?;
        let abis: Vec<String> = list
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(String::from)
            .collect();
        (!abis.is_empty()).then_some(abis)
    }

    /// `hardware.chipset`: `Build.SOC_MANUFACTURER + " " + Build.SOC_MODEL`
    /// (Android 12+; older releases have neither property).
    pub(crate) fn chipset() -> Option<String> {
        let parts: Vec<String> = [c"ro.soc.manufacturer", c"ro.soc.model"]
            .into_iter()
            .filter_map(system_property)
            .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }

    /// The Android SDK's root probe, minus the package-manager checks that
    /// need Java: `su` on the usual paths, Magisk, a `test-keys` build, and
    /// the "dangerous" props (`ro.debuggable=1` with `ro.secure=0`).
    pub(crate) fn jailbreak() -> bool {
        const PATHS: [&str; 12] = [
            "/system/app/Superuser.apk",
            "/sbin/su",
            "/system/bin/su",
            "/system/xbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/su/bin/su",
            "/sbin/magisk",
            "/data/adb/magisk",
        ];
        if PATHS.iter().any(|p| std::path::Path::new(p).exists()) {
            return true;
        }
        if system_property(c"ro.build.tags").is_some_and(|t| t.contains("test-keys")) {
            return true;
        }
        system_property(c"ro.debuggable").as_deref() == Some("1")
            && system_property(c"ro.secure").as_deref() == Some("0")
    }

    /// The app's package name: an app process is named after its package
    /// (`com.example.app`, or `com.example.app:service` for a secondary
    /// process). A plain native executable is not, and is left to the
    /// executable-name default.
    pub(crate) fn package_id() -> Option<String> {
        let raw = std::fs::read("/proc/self/cmdline").ok()?;
        package_from_cmdline(&raw)
    }

    pub(super) fn package_from_cmdline(raw: &[u8]) -> Option<String> {
        let first = raw.split(|b| *b == 0).next()?;
        let name = std::str::from_utf8(first).ok()?;
        let name = name.split(':').next()?.trim();
        let looks_like_package = name.contains('.')
            && !name.contains('/')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_');
        looks_like_package.then(|| name.to_string())
    }
}

#[cfg(target_os = "android")]
pub(crate) use android::{
    chipset, jailbreak, os_build, os_version, package_id, release_name, supported_abis,
};

#[cfg(test)]
mod tests {
    #[test]
    fn kernel_releases_compare_by_major_and_minor() {
        assert!(super::kernel_at_least("6.8.0-45-generic", (5, 5)));
        assert!(super::kernel_at_least("5.5.0", (5, 5)));
        assert!(!super::kernel_at_least("5.4.302-android12", (5, 5)));
        assert!(!super::kernel_at_least("4.19.157-perf+", (5, 5)));
        assert!(!super::kernel_at_least("garbage", (5, 5)));
    }

    use super::*;

    #[test]
    fn the_start_time_is_read_past_a_hostile_command_name() {
        // A command name containing ") " must not shift the fields.
        let stat = "4242 (evil) name) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 \
                    987654 1000000 200 18446744073709551615";
        assert_eq!(start_ticks(stat), Some(987654));
        assert_eq!(start_ticks("garbage"), None);
    }

    #[test]
    fn a_tracer_pid_means_a_debugger() {
        assert_eq!(tracer_attached("Name:\tx\nTracerPid:\t0\n"), Some(false));
        assert_eq!(tracer_attached("TracerPid:\t812\nUid:\t0\n"), Some(true));
        assert_eq!(tracer_attached("Name:\tx\n"), None);
    }

    #[test]
    fn this_process_started_after_boot_and_is_not_traced() {
        let boot = boot_time_ms().expect("CLOCK_BOOTTIME");
        let start = process_start_ms().expect("/proc/self/stat");
        let now = bugsee_core::util::epoch_ms();
        // One clock tick of slack: the start time is tick-granular.
        assert!(
            boot <= start + 10 && start <= now,
            "boot {boot} start {start} now {now}"
        );
        // Readable; `true` when the suite itself runs under a debugger.
        assert!(debugger_attached().is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn os_release_values_are_unquoted() {
        let text = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\nBUILD_ID=rolling\n\
                    VERSION_ID='22.04'\nPRETTY_NAME_X=no\n";
        assert_eq!(
            desktop::os_release_value(text, "PRETTY_NAME").as_deref(),
            Some("Ubuntu 22.04.3 LTS")
        );
        assert_eq!(
            desktop::os_release_value(text, "BUILD_ID").as_deref(),
            Some("rolling")
        );
        assert_eq!(
            desktop::os_release_value(text, "VERSION_ID").as_deref(),
            Some("22.04")
        );
        assert_eq!(desktop::os_release_value(text, "MISSING"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cpuinfo_names_the_cpu_or_the_board() {
        let x86 = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i7\n";
        assert_eq!(
            desktop::cpuinfo_chipset(x86).as_deref(),
            Some("Intel(R) Core(TM) i7")
        );
        let arm = "processor\t: 0\nBogoMIPS\t: 108.00\n\nHardware\t: BCM2835\n";
        assert_eq!(desktop::cpuinfo_chipset(arm).as_deref(), Some("BCM2835"));
        assert_eq!(desktop::cpuinfo_chipset("processor\t: 0\n"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn drm_modes_parse_to_pixels() {
        assert_eq!(desktop::parse_mode("1920x1080\n"), Some((1920, 1080)));
        assert_eq!(desktop::parse_mode("1920x1080i"), Some((1920, 1080)));
        assert_eq!(desktop::parse_mode("0x0"), None);
        assert_eq!(desktop::parse_mode("junk"), None);
    }

    #[cfg(target_os = "android")]
    #[test]
    fn the_package_comes_from_the_process_name() {
        use super::android::package_from_cmdline;
        assert_eq!(
            package_from_cmdline(b"com.example.app\0").as_deref(),
            Some("com.example.app")
        );
        assert_eq!(
            package_from_cmdline(b"com.example.app:sync\0").as_deref(),
            Some("com.example.app")
        );
        assert_eq!(
            package_from_cmdline(b"/data/local/tmp/tool\0--flag\0"),
            None
        );
    }
}
