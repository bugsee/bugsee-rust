//
//  hostinfo.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Per-platform host facts that neither `std` nor `sysinfo` expose: the local
//! UTC offset, the hardware model and manufacturer, and the user locale on the
//! platforms where the POSIX environment says nothing (Windows, Apple).
//!
//! This is the one place in the host crate that calls into the OS directly, so
//! the `unsafe` is confined here and kept to single FFI calls with no
//! invariants beyond their arguments. No binding crate is used: `libc` is
//! already in the tree, and the handful of Win32 calls are declared by hand (a
//! binding crate for a few functions is a worse trade than a few lines of
//! `extern`). Everything is best-effort and returns `None` rather than a guess.

/// Minutes east of UTC for the local time zone right now.
///
/// Not the `time` crate: it refuses to read the local offset once a process is
/// multithreaded (an SDK always is), because `localtime_r` reads `TZ` through
/// `getenv` and a concurrent `setenv` elsewhere in the process is a data race
/// that, in glibc, can be a use-after-free of `environ` — not merely a wrong
/// number. We accept that risk for one diagnostic value because, off Windows,
/// this is called exactly once, from `init` (`api.rs`), before the SDK starts
/// its own threads; the per-report sample keeps that launch value
/// (`telemetry::HostVolatileFacts`). Hosts that mutate the environment from
/// other threads should call `init` first. Windows reads no environment
/// (`GetTimeZoneInformation`) and is re-sampled for every report.
///
/// Off Windows it is sampled once at launch, so a DST change during a very long
/// run is not reflected in that run's reports. Unix targets whose `libc`
/// has no `tm_gmtoff` (illumos, Solaris, AIX, newlib, VxWorks) report `None`.
pub(crate) fn utc_offset_minutes() -> Option<i32> {
    imp::utc_offset_minutes()
}

/// The machine's model string, e.g. `MacBookPro18,3` (macOS), `iPhone14,2`
/// (iOS), `ThinkPad X1 Carbon` or `Raspberry Pi 4 Model B`.
///
/// On desktop Linux and Windows this is the firmware's product name, which on
/// white-box or DIY machines is often a placeholder; those are reported as
/// absent (see [`clean_model`]) rather than as a model. Note that on some
/// vendors the field holds a part number rather than a marketing name.
pub(crate) fn hardware_model() -> Option<String> {
    imp::hardware_model()
}

/// The hardware manufacturer, e.g. `Apple`, `LENOVO`, `samsung`.
///
/// Linux reads the DMI `sys_vendor`, Windows the SMBIOS `SystemManufacturer`
/// registry value, Android `ro.product.manufacturer`; Apple platforms are
/// always `Apple`. Firmware placeholders are reported as absent, as for
/// [`hardware_model`]. ARM boards that only have a device tree report none.
pub(crate) fn manufacturer() -> Option<String> {
    imp::manufacturer()
}

/// The user's locale from the OS settings, in the `en_US` form, for when the
/// POSIX environment variables the caller already reads say nothing: Windows
/// reads the user's UI language, and macOS GUI apps and iOS (which do not set
/// `LANG`) read the preferred language from CoreFoundation.
pub(crate) fn locale() -> Option<String> {
    imp::locale()
}

/// Trim, drop embedded NULs (device-tree strings are NUL-terminated), and
/// reject the placeholders firmware vendors ship when they never filled the
/// field in. Reporting "To Be Filled By O.E.M." as a hardware model would be
/// worse than reporting nothing.
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
fn clean_model(raw: &str) -> Option<String> {
    let value = raw.replace('\0', "");
    let value = value.trim();
    const PLACEHOLDERS: [&str; 13] = [
        "to be filled by o.e.m.",
        "system product name",
        "system manufacturer",
        "oem",
        "default string",
        "not specified",
        "not applicable",
        "all series",
        "type1productconfigid",
        "invalid",
        "unknown",
        "none",
        "n/a",
    ];
    if value.is_empty() || PLACEHOLDERS.iter().any(|p| value.eq_ignore_ascii_case(p)) {
        return None;
    }
    Some(value.to_string())
}

/// `en-US` -> `en_US`. Keeps the language and the region only: a 4-letter
/// script (`sr-Latn-RS` -> `sr_RS`) or variant (`ca-ES-valencia` -> `ca_ES`) is
/// skipped, so the value matches the language_REGION form the other SDKs send.
/// The region is the first subtag after the language that is 2 letters or 3
/// digits; a tag without one (`fr`, `sr-Latn`) yields the bare language.
/// Anything from a `_` on (`de-DE_phoneb`, a Windows sort-order suffix) is cut
/// first.
#[cfg_attr(
    not(any(windows, target_vendor = "apple", target_os = "android")),
    allow(dead_code)
)]
fn locale_from_bcp47(tag: &str) -> Option<String> {
    let tag = tag.split('_').next().unwrap_or("");
    let mut parts = tag.split('-');
    let lang = parts.next().filter(|l| !l.is_empty())?;
    let region = parts.find(|p| {
        (p.len() == 2 && p.bytes().all(|b| b.is_ascii_alphabetic()))
            || (p.len() == 3 && p.bytes().all(|b| b.is_ascii_digit()))
    });
    Some(match region {
        Some(region) => format!("{lang}_{region}"),
        None => lang.to_string(),
    })
}

/// An Android build property (`ro.product.model`, `persist.sys.locale`).
/// Android exposes neither DMI nor a device tree to an app, but the `ro.*`
/// build properties are world-readable through bionic.
#[cfg(target_os = "android")]
fn system_property(name: &std::ffi::CStr) -> Option<String> {
    // PROP_VALUE_MAX: the value buffer bionic requires, terminator included.
    let mut buf = [0u8; 92];
    // SAFETY: `name` is NUL-terminated and `buf` is the PROP_VALUE_MAX
    // bytes the function is documented to write at most.
    let n = unsafe { libc::__system_property_get(name.as_ptr(), buf.as_mut_ptr().cast()) };
    if n <= 0 {
        return None;
    }
    clean_model(&String::from_utf8_lossy(
        &buf[..(n as usize).min(buf.len() - 1)],
    ))
}

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(windows)]
mod windows;

use bugsee_core::model::environment::{LocaleExtendedInfo, Screen};

/// The OS identity fields beyond what `sysinfo` reports.
#[derive(Debug, Default, Clone)]
pub(crate) struct OsIdentity {
    /// Replaces `sysinfo`'s `os_version` where the platform has a better
    /// source: Apple's marketing version (sysinfo has no iOS-family support),
    /// Android's API level (what the Android SDK sends as the version).
    pub version: Option<String>,
    pub release_name: Option<String>,
    pub build: Option<String>,
}

#[allow(clippy::needless_return)]
pub(crate) fn os_identity() -> OsIdentity {
    #[cfg(target_vendor = "apple")]
    {
        let version = apple::os_version();
        let model = hardware_model();
        return OsIdentity {
            release_name: apple::release_name(version.as_deref(), model.as_deref()),
            build: apple::os_build(),
            version,
        };
    }
    #[cfg(target_os = "android")]
    return OsIdentity {
        version: linux::os_version(),
        release_name: linux::release_name(),
        build: linux::os_build(),
    };
    #[cfg(target_os = "linux")]
    {
        let (release_name, build) = linux::os_release();
        return OsIdentity {
            version: None,
            release_name,
            build,
        };
    }
    #[cfg(windows)]
    return OsIdentity {
        version: None,
        release_name: windows::release_name(),
        build: windows::os_build(),
    };
    #[allow(unreachable_code)]
    OsIdentity::default()
}

/// `platform.supported_abis` (Android only).
pub(crate) fn supported_abis() -> Option<Vec<String>> {
    #[cfg(target_os = "android")]
    return linux::supported_abis();
    #[cfg(not(target_os = "android"))]
    None
}

/// `platform.jailbreak` from a real probe, where the mobile SDKs run one
/// (the iOS family and Android). `None` elsewhere, reported as `false`.
pub(crate) fn jailbreak() -> Option<bool> {
    #[cfg(target_vendor = "apple")]
    return apple::jailbreak();
    #[cfg(target_os = "android")]
    return Some(linux::jailbreak());
    #[cfg(not(any(target_vendor = "apple", target_os = "android")))]
    None
}

/// `hardware.chipset`: the CPU or SoC name.
#[allow(clippy::needless_return)]
pub(crate) fn chipset() -> Option<String> {
    #[cfg(target_vendor = "apple")]
    return apple::chipset();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return linux::chipset().and_then(|c| clean_model(&c));
    #[cfg(windows)]
    return windows::chipset();
    #[allow(unreachable_code)]
    None
}

/// `hardware.boot_time`, epoch ms.
#[allow(clippy::needless_return)]
pub(crate) fn boot_time_ms() -> Option<i64> {
    #[cfg(target_vendor = "apple")]
    return apple::boot_time_ms();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return linux::boot_time_ms();
    #[cfg(windows)]
    return windows::boot_time_ms();
    #[allow(unreachable_code)]
    None
}

/// When this process started, epoch ms (for `app.uptime_s`).
#[allow(clippy::needless_return)]
pub(crate) fn process_start_ms() -> Option<i64> {
    #[cfg(target_vendor = "apple")]
    return apple::process_start_ms();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return linux::process_start_ms();
    #[cfg(windows)]
    return windows::process_start_ms();
    #[allow(unreachable_code)]
    None
}

/// `app.debugger_attached`.
#[allow(clippy::needless_return)]
pub(crate) fn debugger_attached() -> Option<bool> {
    #[cfg(target_vendor = "apple")]
    return apple::debugger_attached();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return linux::debugger_attached();
    #[cfg(windows)]
    return windows::debugger_attached();
    #[allow(unreachable_code)]
    None
}

/// Battery and power-saving state.
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Power {
    /// `(percent, charging)` when the device has a battery that can be read.
    pub battery: Option<(f64, bool)>,
    pub low_power_mode: Option<bool>,
}

#[allow(clippy::needless_return)]
pub(crate) fn power() -> Power {
    #[cfg(target_vendor = "apple")]
    return Power {
        battery: apple::battery(),
        low_power_mode: apple::low_power_mode(),
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return Power {
        battery: linux::battery(),
        low_power_mode: None,
    };
    #[cfg(windows)]
    {
        let (battery, low_power_mode) = windows::power();
        return Power {
            battery,
            low_power_mode,
        };
    }
    #[allow(unreachable_code)]
    Power::default()
}

/// `hardware.screen` and `hardware.screens`.
#[allow(clippy::needless_return)]
pub(crate) fn screens() -> (Option<Screen>, Vec<Screen>) {
    #[cfg(target_vendor = "apple")]
    return apple::screens();
    #[cfg(target_os = "linux")]
    return linux::screens();
    #[cfg(windows)]
    return windows::screens();
    #[allow(unreachable_code)]
    (None, Vec::new())
}

/// What the platform itself declares about the application.
#[derive(Debug, Default, Clone)]
pub(crate) struct PlatformApp {
    pub package_id: Option<String>,
    pub version: Option<String>,
    pub build: Option<String>,
    pub extension: Option<bool>,
    pub dt_xcode: Option<String>,
    pub dt_sdk_name: Option<String>,
}

#[allow(clippy::needless_return)]
pub(crate) fn platform_app() -> PlatformApp {
    #[cfg(target_vendor = "apple")]
    {
        let b = apple::bundle_info();
        return PlatformApp {
            package_id: b.package_id,
            version: b.version,
            build: b.build,
            extension: Some(apple::is_app_extension()),
            dt_xcode: b.dt_xcode,
            dt_sdk_name: b.dt_sdk_name,
        };
    }
    #[cfg(target_os = "android")]
    return PlatformApp {
        package_id: linux::package_id(),
        ..Default::default()
    };
    #[cfg(windows)]
    return PlatformApp {
        version: windows::exe_version(),
        ..Default::default()
    };
    #[allow(unreachable_code)]
    PlatformApp::default()
}

/// `platform.locale_extended_info`: the user's language list and the display
/// and format locales, from the same settings `locale` reads. `None` when the
/// platform says nothing beyond `locale` itself.
pub(crate) fn locale_extended_info(locale: Option<&str>) -> Option<LocaleExtendedInfo> {
    let info = imp_locale_extended(locale);
    (info != LocaleExtendedInfo::default()).then_some(info)
}

#[cfg(target_vendor = "apple")]
fn imp_locale_extended(locale: Option<&str>) -> LocaleExtendedInfo {
    LocaleExtendedInfo {
        chosen_locales: apple::preferred_languages(),
        format_locale: apple::format_locale(),
        display_locale: locale.map(String::from),
    }
}

#[cfg(windows)]
fn imp_locale_extended(locale: Option<&str>) -> LocaleExtendedInfo {
    LocaleExtendedInfo {
        chosen_locales: imp::ui_languages(),
        format_locale: imp::regional_locale(),
        display_locale: locale.map(String::from),
    }
}

/// POSIX: `LANGUAGE` is the user's ordered language list; the format locale is
/// what `LC_TIME`/`LC_NUMERIC` resolve to, `LC_ALL` overriding both.
#[cfg(not(any(target_vendor = "apple", windows)))]
fn imp_locale_extended(locale: Option<&str>) -> LocaleExtendedInfo {
    posix_locale_extended(&|k| std::env::var(k).ok(), locale)
}

#[cfg_attr(
    all(not(test), any(target_vendor = "apple", windows)),
    allow(dead_code)
)]
fn posix_locale_extended(
    var: &dyn Fn(&str) -> Option<String>,
    locale: Option<&str>,
) -> LocaleExtendedInfo {
    let norm = |v: String| {
        let v = v.split(['.', '@']).next().unwrap_or("").trim().to_string();
        (!v.is_empty() && v != "C" && v != "POSIX").then_some(v)
    };
    let chosen_locales = var("LANGUAGE")
        .map(|l| l.split(':').filter_map(|x| norm(x.to_string())).collect())
        .unwrap_or_default();
    // The C library's precedence: the first variable that is SET wins, even
    // when its value is `C` (which is then reported as no format locale, not
    // as a lower-priority variable it overrides).
    let format_locale = ["LC_ALL", "LC_TIME", "LC_NUMERIC", "LANG"]
        .into_iter()
        .find_map(|k| var(k).filter(|v| !v.trim().is_empty()))
        .and_then(norm);
    LocaleExtendedInfo {
        chosen_locales,
        format_locale,
        display_locale: locale.map(String::from),
    }
}

#[cfg(unix)]
mod imp {
    #[cfg(not(target_os = "android"))]
    use super::clean_model;

    // The OSes whose `libc::tm` carries `tm_gmtoff`.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    pub(super) fn utc_offset_minutes() -> Option<i32> {
        // SAFETY: `tzset` takes no arguments; `localtime_r` writes only into
        // the `tm` we hand it and reads the `time_t` by value; a zeroed `tm` is
        // a valid out-parameter. See the caller's note on the `TZ` race.
        let gmtoff = unsafe {
            // POSIX, but not every `libc` crate target binds it.
            extern "C" {
                fn tzset();
            }
            tzset();
            let now = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            if libc::localtime_r(&now, &mut tm).is_null() {
                return None;
            }
            tm.tm_gmtoff
        };
        Some((gmtoff / 60) as i32)
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    pub(super) fn utc_offset_minutes() -> Option<i32> {
        None
    }

    /// macOS: `hw.model` is the model identifier ("MacBookPro18,3"). Every other
    /// Apple OS: `hw.model` is the *board* id ("D63AP"), and the product
    /// identifier ("iPhone14,2") is `hw.machine`, the same value iOS apps read
    /// from `utsname.machine`. In the simulator `hw.machine` is the host's
    /// architecture, so the simulated device's identifier is taken from
    /// `SIMULATOR_MODEL_IDENTIFIER` first.
    #[cfg(target_vendor = "apple")]
    pub(super) fn hardware_model() -> Option<String> {
        #[cfg(not(target_os = "macos"))]
        if let Some(sim) = std::env::var("SIMULATOR_MODEL_IDENTIFIER")
            .ok()
            .and_then(|v| clean_model(&v))
        {
            return Some(sim);
        }
        #[cfg(target_os = "macos")]
        let name = c"hw.model";
        #[cfg(not(target_os = "macos"))]
        let name = c"hw.machine";
        let mut len: libc::size_t = 0;
        // SAFETY: a null buffer asks for the required length only.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len];
        // SAFETY: `buf` is `len` bytes, the size the kernel just reported.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        buf.truncate(len);
        clean_model(&String::from_utf8_lossy(&buf))
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "android")))]
    pub(super) fn hardware_model() -> Option<String> {
        // DMI covers x86 servers and laptops; the device tree covers ARM
        // boards (Raspberry Pi and friends), which have no DMI.
        [
            "/sys/class/dmi/id/product_name",
            "/sys/firmware/devicetree/base/model",
        ]
        .into_iter()
        .find_map(|path| clean_model(&std::fs::read_to_string(path).ok()?))
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "android")))]
    pub(super) fn manufacturer() -> Option<String> {
        clean_model(&std::fs::read_to_string("/sys/class/dmi/id/sys_vendor").ok()?)
    }

    #[cfg(target_os = "android")]
    pub(super) fn hardware_model() -> Option<String> {
        super::system_property(c"ro.product.model")
    }

    #[cfg(target_os = "android")]
    pub(super) fn manufacturer() -> Option<String> {
        super::system_property(c"ro.product.manufacturer")
    }

    #[cfg(target_vendor = "apple")]
    pub(super) fn manufacturer() -> Option<String> {
        Some("Apple".to_string())
    }

    /// The preferred language from CoreFoundation, which is what the system
    /// settings show (`en-US`, `zh-Hans-CN`). Bare-language answers (`en`)
    /// pass through as the bare language. Declared by hand like the Win32
    /// calls; CoreFoundation is public API on every Apple OS.
    #[cfg(target_vendor = "apple")]
    pub(super) fn locale() -> Option<String> {
        use std::ffi::c_void;
        type CFIndex = isize;
        const UTF8: u32 = 0x0800_0100; // kCFStringEncodingUTF8

        #[link(name = "CoreFoundation", kind = "framework")]
        extern "C" {
            fn CFLocaleCopyPreferredLanguages() -> *const c_void;
            fn CFArrayGetCount(array: *const c_void) -> CFIndex;
            fn CFArrayGetValueAtIndex(array: *const c_void, idx: CFIndex) -> *const c_void;
            fn CFStringGetCString(
                s: *const c_void,
                buf: *mut libc::c_char,
                size: CFIndex,
                encoding: u32,
            ) -> u8;
            fn CFRelease(cf: *const c_void);
        }

        // SAFETY: "Copy" returns a +1 array that we release exactly once; the
        // element is borrowed from it (so only read before the release); the
        // buffer is the size passed to `CFStringGetCString`.
        let tag = unsafe {
            let langs = CFLocaleCopyPreferredLanguages();
            if langs.is_null() {
                return None;
            }
            let mut buf = [0 as libc::c_char; 128];
            let tag = if CFArrayGetCount(langs) > 0 {
                let first = CFArrayGetValueAtIndex(langs, 0);
                (!first.is_null()
                    && CFStringGetCString(first, buf.as_mut_ptr(), buf.len() as CFIndex, UTF8) != 0)
                    .then(|| {
                        std::ffi::CStr::from_ptr(buf.as_ptr())
                            .to_string_lossy()
                            .into_owned()
                    })
            } else {
                None
            };
            CFRelease(langs);
            tag
        };
        super::locale_from_bcp47(&tag?)
    }

    /// Android keeps the user's language in a property, not the environment:
    /// `persist.sys.locale` once the user picked one (a BCP-47 tag), else the
    /// image's default `ro.product.locale`.
    #[cfg(target_os = "android")]
    pub(super) fn locale() -> Option<String> {
        [c"persist.sys.locale", c"ro.product.locale"]
            .into_iter()
            .find_map(super::system_property)
            .and_then(|tag| super::locale_from_bcp47(&tag))
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "android")))]
    pub(super) fn locale() -> Option<String> {
        None
    }
}

#[cfg(windows)]
mod imp {
    use super::clean_model;

    // `std` already links kernel32; advapi32 is part of every Windows install.
    #[repr(C)]
    struct SystemTime([u16; 8]);

    #[repr(C)]
    struct TimeZoneInformation {
        bias: i32,
        standard_name: [u16; 32],
        standard_date: SystemTime,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SystemTime,
        daylight_bias: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetTimeZoneInformation(info: *mut TimeZoneInformation) -> u32;
        fn GetUserDefaultLocaleName(name: *mut u16, len: i32) -> i32;
        fn GetUserPreferredUILanguages(
            flags: u32,
            count: *mut u32,
            buf: *mut u16,
            len: *mut u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: isize,
            subkey: *const u16,
            value: *const u16,
            flags: u32,
            kind: *mut u32,
            data: *mut core::ffi::c_void,
            len: *mut u32,
        ) -> i32;
    }

    const TIME_ZONE_ID_INVALID: u32 = 0xFFFF_FFFF;
    const TIME_ZONE_ID_STANDARD: u32 = 1;
    const TIME_ZONE_ID_DAYLIGHT: u32 = 2;
    const MUI_LANGUAGE_NAME: u32 = 0x8;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;

    /// Windows reports the *bias*: minutes WEST of UTC (`UTC = local + bias`),
    /// plus a correction while daylight time is in force. The contract wants
    /// minutes east, so negate. `TIME_ZONE_ID_UNKNOWN` (no DST rules for the
    /// zone) is just the bias.
    pub(super) fn offset_from_bias(
        bias: i32,
        standard_bias: i32,
        daylight_bias: i32,
        id: u32,
    ) -> i32 {
        let adjust = match id {
            TIME_ZONE_ID_DAYLIGHT => daylight_bias,
            TIME_ZONE_ID_STANDARD => standard_bias,
            _ => 0,
        };
        -(bias + adjust)
    }

    pub(super) fn utc_offset_minutes() -> Option<i32> {
        // SAFETY: `info` is a correctly laid-out, writable out-parameter.
        let (id, info) = unsafe {
            let mut info: TimeZoneInformation = std::mem::zeroed();
            let id = GetTimeZoneInformation(&mut info);
            (id, info)
        };
        if id == TIME_ZONE_ID_INVALID {
            return None;
        }
        Some(offset_from_bias(
            info.bias,
            info.standard_bias,
            info.daylight_bias,
            id,
        ))
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn hardware_model() -> Option<String> {
        bios_string("SystemProductName")
    }

    pub(super) fn manufacturer() -> Option<String> {
        bios_string("SystemManufacturer")
    }

    /// An SMBIOS string Windows caches in the registry at boot.
    fn bios_string(name: &str) -> Option<String> {
        let subkey = wide(r"HARDWARE\DESCRIPTION\System\BIOS");
        let value = wide(name);
        let mut len: u32 = 0;
        // SAFETY: a null buffer asks for the required size (in bytes) only.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if rc != 0 || len < 2 {
            return None;
        }
        let mut buf = vec![0u16; (len as usize).div_ceil(2)];
        // SAFETY: `buf` holds at least `len` bytes, the size just reported.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        buf.truncate(len as usize / 2);
        clean_model(&String::from_utf16_lossy(&buf))
    }

    /// The user's first preferred UI language (`en-US`), which is what POSIX
    /// `LC_MESSAGES` and Android's `Locale.getDefault()` correspond to.
    fn ui_language() -> Option<String> {
        super::locale_from_bcp47(ui_languages().first()?)
    }

    /// Every preferred UI language, as Windows spells them (`en-US`, `de-DE`).
    pub(super) fn ui_languages() -> Vec<String> {
        ui_languages_raw().unwrap_or_default()
    }

    fn ui_languages_raw() -> Option<Vec<String>> {
        let mut count: u32 = 0;
        let mut len: u32 = 0;
        // SAFETY: a null buffer asks for the required length (in u16 units).
        let ok = unsafe {
            GetUserPreferredUILanguages(
                MUI_LANGUAGE_NAME,
                &mut count,
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if ok == 0 || len < 2 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` holds `len` u16 units, the size just reported.
        let ok = unsafe {
            GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, buf.as_mut_ptr(), &mut len)
        };
        if ok == 0 {
            return None;
        }
        // A double-NUL-terminated list, most preferred first.
        Some(
            buf.split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(String::from_utf16_lossy)
                .collect(),
        )
    }

    /// Prefers the UI language, falling back to the regional-format locale
    /// (`GetUserDefaultLocaleName`) if the former cannot be read. The two can
    /// differ (English UI with German number formats); the UI language is the
    /// better match for what other platforms report as the locale.
    pub(super) fn locale() -> Option<String> {
        ui_language().or_else(regional_locale)
    }

    pub(super) fn regional_locale() -> Option<String> {
        // LOCALE_NAME_MAX_LENGTH is 85, including the terminator.
        let mut buf = [0u16; 85];
        // SAFETY: `buf` is writable for the `len` code units we pass.
        let n = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
        if n <= 1 {
            return None;
        }
        super::locale_from_bcp47(&String::from_utf16_lossy(&buf[..n as usize - 1]))
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    pub(super) fn utc_offset_minutes() -> Option<i32> {
        None
    }
    pub(super) fn hardware_model() -> Option<String> {
        None
    }
    pub(super) fn manufacturer() -> Option<String> {
        None
    }
    pub(super) fn locale() -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_format_locale_follows_the_c_librarys_precedence() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        // LC_ALL=C overrides LANG: no format locale, not the overridden German.
        let info =
            super::posix_locale_extended(&env(&[("LC_ALL", "C"), ("LANG", "de_DE.UTF-8")]), None);
        assert_eq!(info.format_locale, None);
        // An empty variable is unset and does not override.
        let info = super::posix_locale_extended(
            &env(&[
                ("LC_ALL", ""),
                ("LC_TIME", "fr_FR.UTF-8"),
                ("LANG", "de_DE"),
            ]),
            Some("de_DE"),
        );
        assert_eq!(info.format_locale.as_deref(), Some("fr_FR"));
        assert_eq!(info.display_locale.as_deref(), Some("de_DE"));
        let info = super::posix_locale_extended(
            &env(&[("LANGUAGE", "pt_BR:C:en"), ("LANG", "pt_BR.UTF-8")]),
            None,
        );
        assert_eq!(info.chosen_locales, ["pt_BR", "en"]);
        assert_eq!(info.format_locale.as_deref(), Some("pt_BR"));
    }

    use super::*;

    #[test]
    fn placeholder_and_blank_models_are_reported_as_absent() {
        for raw in [
            "",
            "   ",
            "\0",
            "To Be Filled By O.E.M.",
            "System Product Name",
            "Default string",
            "unknown",
            "All Series",
            "Type1ProductConfigId",
            "INVALID",
        ] {
            assert_eq!(clean_model(raw), None, "{raw:?} must be absent");
        }
    }

    #[test]
    fn real_models_are_trimmed_and_nul_stripped() {
        assert_eq!(
            clean_model("MacBookPro18,3\n").as_deref(),
            Some("MacBookPro18,3")
        );
        // Device-tree `model` files end in a NUL.
        assert_eq!(
            clean_model("Raspberry Pi 4 Model B Rev 1.4\0").as_deref(),
            Some("Raspberry Pi 4 Model B Rev 1.4")
        );
    }

    #[test]
    fn utc_offset_is_a_plausible_whole_minute_value() {
        // Real offsets span UTC-12:00 to UTC+14:00. The exact value depends on
        // the runner, so this pins "resolved and sane", not a number.
        let off = utc_offset_minutes().expect("local offset must resolve on a desktop host");
        assert!((-12 * 60..=14 * 60).contains(&off), "implausible: {off}");
    }

    #[cfg(unix)]
    #[test]
    fn utc_offset_agrees_with_the_tz_environment() {
        // `date +%z` is the independent oracle: same zone database, different
        // code path. Compared only when `date` exists (it does on every CI
        // image we run).
        let Ok(out) = std::process::Command::new("date").arg("+%z").output() else {
            return;
        };
        let z = String::from_utf8_lossy(&out.stdout);
        let z = z.trim();
        if z.len() != 5 {
            return;
        }
        let sign = if z.starts_with('-') { -1 } else { 1 };
        let (h, m): (i32, i32) = (z[1..3].parse().unwrap(), z[3..5].parse().unwrap());
        assert_eq!(utc_offset_minutes(), Some(sign * (h * 60 + m)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_reports_a_hardware_model() {
        let model = hardware_model().expect("hw.model must resolve on Apple hosts");
        assert!(model.contains(','), "expected e.g. MacBookPro18,3: {model}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_reports_apple_and_a_preferred_language() {
        assert_eq!(manufacturer().as_deref(), Some("Apple"));
        // The form must be language[_REGION], never a dashed BCP-47 tag.
        let loc = locale().expect("CoreFoundation preferred language must resolve");
        assert!(!loc.contains('-') && loc.len() >= 2, "{loc}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_manufacturer_and_model_match_dmi_when_present() {
        // Containers and VMs often have no DMI, so absence is legitimate; what
        // must hold is that a readable, non-placeholder file is reported
        // verbatim (trimmed) and that nothing is invented without one.
        let read = |p: &str| {
            std::fs::read_to_string(p)
                .ok()
                .and_then(|r| clean_model(&r))
        };
        assert_eq!(manufacturer(), read("/sys/class/dmi/id/sys_vendor"));
        if let Some(expected) = read("/sys/class/dmi/id/product_name") {
            assert_eq!(hardware_model(), Some(expected));
        }
    }

    #[test]
    fn manufacturer_placeholders_are_reported_as_absent() {
        for raw in ["System manufacturer", "OEM", "To Be Filled By O.E.M."] {
            assert_eq!(clean_model(raw), None, "{raw:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_bias_is_negated_and_daylight_adjusted() {
        use super::imp::offset_from_bias;
        // US Eastern: bias 300 west; DST bias -60 -> UTC-4 while in force.
        assert_eq!(offset_from_bias(300, 0, -60, 1), -300);
        assert_eq!(offset_from_bias(300, 0, -60, 2), -240);
        // India has no DST and a half-hour zone: UTC+5:30.
        assert_eq!(offset_from_bias(-330, 0, 0, 0), 330);
        // TIME_ZONE_ID_UNKNOWN ignores the (garbage-prone) standard bias.
        assert_eq!(offset_from_bias(-330, 77, 0, 0), 330);
    }

    #[test]
    fn bcp47_tags_map_to_the_posix_form() {
        for (tag, expected) in [
            ("en-US", Some("en_US")),
            ("zh-Hans-CN", Some("zh_CN")),
            ("fr", Some("fr")),
            ("sr-Latn", Some("sr")),
            ("sr-Latn-RS", Some("sr_RS")),
            ("ca-ES-valencia", Some("ca_ES")),
            ("de-DE_phoneb", Some("de_DE")),
            ("es-419", Some("es_419")),
            ("", None),
        ] {
            assert_eq!(locale_from_bcp47(tag).as_deref(), expected, "{tag:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_resolves_locale_and_model_on_a_real_host() {
        let locale = locale().expect("user locale must resolve on Windows");
        assert!(locale.len() >= 2, "{locale}");
        // Model may legitimately be absent on a VM with placeholder SMBIOS, so
        // only assert it never comes back as a placeholder.
        for m in [hardware_model(), manufacturer()].into_iter().flatten() {
            assert_eq!(clean_model(&m).as_deref(), Some(m.as_str()));
        }
    }
}
