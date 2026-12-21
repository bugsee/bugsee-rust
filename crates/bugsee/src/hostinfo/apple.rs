//
//  apple.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Environment probes for every Apple OS: macOS, iOS, iPadOS, tvOS, visionOS
//! and watchOS (and Mac Catalyst, which is `target_os = "ios"`).
//!
//! Only interfaces present on all of them are linked: `sysctl` (libSystem),
//! CoreFoundation and the Objective-C runtime (libobjc, which CoreFoundation
//! loads anyway). IOKit (battery) and CoreGraphics (displays) are linked on
//! macOS alone, where they are public API.
//!
//! Nothing is looked up with `dlsym`: the shipped library must not import it
//! (CI checks; it is how private API gets reached). Whether the host is a GUI
//! app is instead asked of the Objective-C runtime: `objc_getClass` finds a
//! class only once its framework is loaded, so `NSProcessInfo` exists only with
//! Foundation and `NSApplication` only with AppKit. Low Power Mode is read only
//! with Foundation loaded, and the displays only with AppKit loaded AND the
//! executable inside an `.app` bundle: a command-line tool or daemon, even one
//! linking AppKit, never queries the window server on the SDK's account
//! (loading CoreGraphics does not connect to it; querying displays does).
//!
//! UIKit (`UIDevice` battery, `UIScreen` metrics) is deliberately absent: those
//! objects are main-thread-only and this SDK samples on its own threads. The
//! iOS-family battery and screens are therefore not reported; the host's
//! Objective-C/Swift layer is where they belong.

use std::ffi::{c_char, c_void, CStr};

use bugsee_core::model::environment::Screen;

type CFTypeRef = *const c_void;
type CFIndex = isize;
const UTF8: u32 = 0x0800_0100; // kCFStringEncodingUTF8

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFBundleGetMainBundle() -> CFTypeRef;
    fn CFBundleGetIdentifier(bundle: CFTypeRef) -> CFTypeRef;
    fn CFBundleGetValueForInfoDictionaryKey(bundle: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithCString(alloc: CFTypeRef, s: *const c_char, enc: u32) -> CFTypeRef;
    fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, size: CFIndex, enc: u32) -> u8;
    fn CFStringGetTypeID() -> usize;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFRelease(cf: CFTypeRef);
    fn CFLocaleCopyPreferredLanguages() -> CFTypeRef;
    fn CFLocaleCopyCurrent() -> CFTypeRef;
    fn CFLocaleGetIdentifier(locale: CFTypeRef) -> CFTypeRef;
    fn CFArrayGetCount(array: CFTypeRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(array: CFTypeRef, idx: CFIndex) -> CFTypeRef;
}

/// A borrowed CFString as a Rust string; `None` for null or a non-string.
///
/// # Safety
/// `s` must be null or a valid CF object for the duration of the call.
unsafe fn cf_string(s: CFTypeRef) -> Option<String> {
    if s.is_null() || CFGetTypeID(s) != CFStringGetTypeID() {
        return None;
    }
    let mut buf = [0 as c_char; 512];
    if CFStringGetCString(s, buf.as_mut_ptr(), buf.len() as CFIndex, UTF8) == 0 {
        return None;
    }
    let v = CStr::from_ptr(buf.as_ptr())
        .to_string_lossy()
        .trim()
        .to_string();
    (!v.is_empty()).then_some(v)
}

/// An owned CFString for a Rust literal; the caller releases it.
fn cf_str(s: &CStr) -> CFTypeRef {
    // SAFETY: `s` is NUL-terminated; a null allocator means the default one.
    unsafe { CFStringCreateWithCString(std::ptr::null(), s.as_ptr(), UTF8) }
}

/// A `sysctlbyname` string, NUL and whitespace trimmed.
pub(crate) fn sysctl_string(name: &CStr) -> Option<String> {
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
    let v = String::from_utf8_lossy(&buf)
        .replace('\0', "")
        .trim()
        .to_string();
    (!v.is_empty()).then_some(v)
}

/// `"18.2"`: the marketing version, the same value as `UIDevice.systemVersion`
/// and `sw_vers -productVersion`.
pub(crate) fn os_version() -> Option<String> {
    sysctl_string(c"kern.osproductversion")
}

/// `"22C152"`: the OS build, as the iOS SDK reports it.
pub(crate) fn os_build() -> Option<String> {
    sysctl_string(c"kern.osversion")
}

/// The OS's marketing name, as `UIDevice.systemName` spells it.
///
/// iPadOS is an iOS build (`target_os = "ios"`); it is told apart by the
/// device, the way `UIDevice` itself does since iPadOS 13.
fn product_name(model: Option<&str>) -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_abi = "macabi") {
        "Mac Catalyst"
    } else if cfg!(target_os = "tvos") {
        "tvOS"
    } else if cfg!(target_os = "watchos") {
        "watchOS"
    } else if cfg!(target_os = "visionos") {
        "visionOS"
    } else if model.is_some_and(|m| m.starts_with("iPad")) {
        "iPadOS"
    } else {
        "iOS"
    }
}

/// The macOS release's name, by major version.
fn macos_codename(version: &str) -> Option<&'static str> {
    let major: u32 = version.split('.').next()?.parse().ok()?;
    Some(match major {
        11 => "Big Sur",
        12 => "Monterey",
        13 => "Ventura",
        14 => "Sonoma",
        15 => "Sequoia",
        26 => "Tahoe",
        _ => return None,
    })
}

/// `"macOS 15.3 Sequoia"`, `"iPadOS 18.2"`, `"watchOS 11.2"`.
pub(crate) fn release_name(version: Option<&str>, model: Option<&str>) -> Option<String> {
    let version = version?;
    let product = product_name(model);
    Some(match (product, macos_codename(version)) {
        ("macOS", Some(name)) => format!("{product} {version} {name}"),
        _ => format!("{product} {version}"),
    })
}

/// `machdep.cpu.brand_string`: `"Apple M2 Pro"`, `"Intel(R) Core(TM) i9-…"`.
/// macOS only; the iOS family has no such sysctl.
pub(crate) fn chipset() -> Option<String> {
    #[cfg(target_os = "macos")]
    return sysctl_string(c"machdep.cpu.brand_string");
    #[cfg(not(target_os = "macos"))]
    None
}

/// `kern.boottime`, epoch ms.
pub(crate) fn boot_time_ms() -> Option<i64> {
    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::timeval>();
    // SAFETY: `tv` is a writable `timeval` of the size passed.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&mut tv as *mut libc::timeval).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    #[allow(clippy::unnecessary_cast)] // `time_t` is 32-bit on arm64_32.
    let ms = tv.tv_sec as i64 * 1000 + tv.tv_usec as i64 / 1000;
    (rc == 0 && tv.tv_sec > 0).then_some(ms)
}

/// This process's `kinfo_proc`: its start time (epoch ms) and whether it is
/// being traced (`P_TRACED`, how the iOS SDK detects a debugger).
///
/// `libc` does not bind `kinfo_proc` for Apple targets, and only two fields of
/// its leading `extern_proc` are needed, so they are read at their offsets:
/// `p_un` (a union of two pointers and a `timeval`, the start time) comes
/// first, then the `p_vmspace` and `p_sigacts` pointers, then `p_flag`. The
/// offsets follow from the pointer width, which keeps this right on watchOS's
/// 32-bit-pointer `arm64_32` as well as everywhere else.
fn kinfo_self() -> Option<(i64, bool)> {
    const P_TRACED: i32 = 0x0000_0800;
    let ptr = std::mem::size_of::<usize>();
    let tv = std::mem::size_of::<libc::timeval>();
    let flag_at = (2 * ptr).max(tv) + 2 * ptr;

    let mut mib = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        // SAFETY: no preconditions.
        unsafe { libc::getpid() },
    ];
    // Larger than `kinfo_proc` (648 bytes on 64-bit); the kernel writes its size.
    let mut buf = [0u64; 128];
    let mut len = std::mem::size_of_val(&buf);
    // SAFETY: `buf` is writable for `len` bytes, and 8-byte aligned.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len < flag_at + 4 {
        return None;
    }
    // SAFETY: `len` bytes were written and both reads are in bounds; `timeval`
    // is at offset 0 of an 8-byte aligned buffer.
    let (start, flag) = unsafe {
        let bytes = buf.as_ptr().cast::<u8>();
        let start = std::ptr::read(bytes.cast::<libc::timeval>());
        let flag = std::ptr::read_unaligned(bytes.add(flag_at).cast::<i32>());
        (start, flag)
    };
    #[allow(clippy::unnecessary_cast)] // `time_t` is 32-bit on arm64_32.
    let start_ms = start.tv_sec as i64 * 1000 + start.tv_usec as i64 / 1000;
    Some((start_ms, flag & P_TRACED != 0))
}

pub(crate) fn process_start_ms() -> Option<i64> {
    kinfo_self().map(|(start, _)| start).filter(|s| *s > 0)
}

pub(crate) fn debugger_attached() -> Option<bool> {
    kinfo_self().map(|(_, traced)| traced)
}

/// The iOS SDK's jailbreak probe: the files a jailbreak leaves behind.
///
/// Not meaningful (`None`, reported as `false`) wherever the process actually
/// runs on macOS, which ships `/usr/sbin/sshd` and `/usr/libexec/sftp-server`
/// on every install: macOS itself, Mac Catalyst (`target_abi = "macabi"`), and
/// an unmodified iPhone/iPad build on Apple silicon (`isiOSAppOnMac`). In the
/// simulator, which also runs on a Mac, `false`.
pub(crate) fn jailbreak() -> Option<bool> {
    #[cfg(any(target_os = "macos", target_abi = "macabi"))]
    return None;
    #[cfg(not(any(target_os = "macos", target_abi = "macabi")))]
    {
        if cfg!(target_abi = "sim") || std::env::var_os("SIMULATOR_DEVICE_NAME").is_some() {
            return Some(false);
        }
        if process_info_flag(c"isiOSAppOnMac") == Some(true) {
            return None;
        }
        const PATHS: [&str; 7] = [
            "/Applications/Cydia.app",
            "/usr/libexec/sftp-server",
            "/usr/bin/sshd",
            "/usr/sbin/sshd",
            "/Applications/FakeCarrier.app",
            "/Applications/SBSettings.app",
            "/Applications/WinterBoard.app",
        ];
        Some(PATHS.iter().any(|p| std::path::Path::new(p).exists()))
    }
}

/// What the main bundle's Info.plist says about the app.
#[derive(Default)]
pub(crate) struct BundleInfo {
    pub package_id: Option<String>,
    pub version: Option<String>,
    pub build: Option<String>,
    pub dt_xcode: Option<String>,
    pub dt_sdk_name: Option<String>,
}

/// The main bundle's identity: `CFBundleIdentifier`, `CFBundleShortVersionString`,
/// `CFBundleVersion`, and the Xcode/SDK it was built with. A command-line tool
/// with no Info.plist has none of these, and every field is then `None`.
pub(crate) fn bundle_info() -> BundleInfo {
    // SAFETY: the main bundle is a "Get" (not owned) and lives for the
    // process; every value read from it is borrowed and copied out at once;
    // each key string is created here and released exactly once.
    unsafe {
        let bundle = CFBundleGetMainBundle();
        if bundle.is_null() {
            return BundleInfo::default();
        }
        let value = |key: &CStr| {
            let k = cf_str(key);
            if k.is_null() {
                return None;
            }
            let v = cf_string(CFBundleGetValueForInfoDictionaryKey(bundle, k));
            CFRelease(k);
            v
        };
        BundleInfo {
            package_id: cf_string(CFBundleGetIdentifier(bundle)),
            version: value(c"CFBundleShortVersionString"),
            build: value(c"CFBundleVersion"),
            dt_xcode: value(c"DTXcode"),
            dt_sdk_name: value(c"DTSDKName"),
        }
    }
}

/// The process runs inside an app extension (`Foo.appex`), as the iOS SDK's
/// `app.extension` reports.
pub(crate) fn is_app_extension() -> bool {
    std::env::current_exe().ok().is_some_and(|p| {
        p.ancestors()
            .any(|a| a.extension().is_some_and(|e| e == "appex"))
    })
}

/// Whether the executable is inside an `.app` bundle (`Foo.app/Contents/MacOS/Foo`).
#[cfg(target_os = "macos")]
fn in_app_bundle() -> bool {
    std::env::current_exe().ok().is_some_and(|p| {
        p.ancestors()
            .any(|a| a.extension().is_some_and(|e| e == "app"))
    })
}

/// Every preferred language, as the system spells them (`en-US`, `zh-Hans-CN`).
pub(crate) fn preferred_languages() -> Vec<String> {
    // SAFETY: "Copy" returns a +1 array, released once; elements are borrowed
    // from it and copied out before the release.
    unsafe {
        let langs = CFLocaleCopyPreferredLanguages();
        if langs.is_null() {
            return Vec::new();
        }
        let out = (0..CFArrayGetCount(langs))
            .filter_map(|i| cf_string(CFArrayGetValueAtIndex(langs, i)))
            .collect();
        CFRelease(langs);
        out
    }
}

/// The region-format locale (`en_DE` for English with German formats), the
/// identifier of `CFLocaleCopyCurrent`, without `@` keywords.
pub(crate) fn format_locale() -> Option<String> {
    // SAFETY: the locale is a +1 copy released once; its identifier is
    // borrowed and copied out first.
    let id = unsafe {
        let locale = CFLocaleCopyCurrent();
        if locale.is_null() {
            return None;
        }
        let id = cf_string(CFLocaleGetIdentifier(locale));
        CFRelease(locale);
        id
    }?;
    let id = id.split('@').next().unwrap_or("").to_string();
    (!id.is_empty()).then_some(id)
}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> *mut c_void;
    fn sel_registerName(name: *const c_char) -> *mut c_void;
    // Declared without arguments: it must be cast to each message's exact
    // signature before the call.
    fn objc_msgSend();
}

/// Whether a class is registered, i.e. its framework is in the process. Never
/// loads anything.
#[cfg(any(target_os = "macos", test))]
fn class_loaded(name: &CStr) -> bool {
    // SAFETY: `name` is NUL-terminated; objc_getClass only looks it up.
    !unsafe { objc_getClass(name.as_ptr()) }.is_null()
}

/// `NSProcessInfo.processInfo.isLowPowerModeEnabled`, when Foundation is
/// loaded and the OS has the property (macOS 12+, iOS 9+, watchOS, visionOS;
/// tvOS does not).
pub(crate) fn low_power_mode() -> Option<bool> {
    process_info_flag(c"isLowPowerModeEnabled")
}

/// A Boolean property of `NSProcessInfo.processInfo`, through the Objective-C
/// runtime: `None` when Foundation is not loaded or the OS lacks the property.
fn process_info_flag(property: &CStr) -> Option<bool> {
    type SendObj = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type SendSelBool = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i8;
    type SendBool = unsafe extern "C" fn(*mut c_void, *mut c_void) -> i8;

    // SAFETY: objc_msgSend is cast to the exact signature of each message sent
    // (it must be cast per call site). The class is nil unless Foundation is
    // loaded. `processInfo` is a shared autoreleased singleton, not retained
    // here; the selector is checked with `respondsToSelector:` first.
    unsafe {
        let cls = objc_getClass(c"NSProcessInfo".as_ptr());
        if cls.is_null() {
            return None;
        }
        let shared = sel_registerName(c"processInfo".as_ptr());
        let responds = sel_registerName(c"respondsToSelector:".as_ptr());
        let getter = sel_registerName(property.as_ptr());
        let msg_send = objc_msgSend as unsafe extern "C" fn();
        let send_obj: SendObj = std::mem::transmute(msg_send);
        let info = send_obj(cls, shared);
        if info.is_null() {
            return None;
        }
        let send_sel_bool: SendSelBool = std::mem::transmute(msg_send);
        if send_sel_bool(info, responds, getter) == 0 {
            return None;
        }
        let send_bool: SendBool = std::mem::transmute(msg_send);
        Some(send_bool(info, getter) != 0)
    }
}

/// The internal battery from IOKit's power-source list: `(percent, charging)`.
/// `None` on a Mac without a battery. macOS only: IOKit is not public API on
/// the iOS family.
#[cfg(target_os = "macos")]
pub(crate) fn battery() -> Option<(f64, bool)> {
    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOPSCopyPowerSourcesInfo() -> CFTypeRef;
        fn IOPSCopyPowerSourcesList(blob: CFTypeRef) -> CFTypeRef;
        fn IOPSGetPowerSourceDescription(blob: CFTypeRef, ps: CFTypeRef) -> CFTypeRef;
    }
    extern "C" {
        fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
        fn CFNumberGetValue(number: CFTypeRef, kind: CFIndex, out: *mut c_void) -> u8;
        fn CFBooleanGetValue(b: CFTypeRef) -> u8;
        fn CFNumberGetTypeID() -> usize;
        fn CFBooleanGetTypeID() -> usize;
    }
    const SINT64: CFIndex = 4; // kCFNumberSInt64Type

    // SAFETY: the blob and list are +1 copies, released once at the end; each
    // description and every value inside it is borrowed from the blob and read
    // before the release; key strings are created and released here.
    unsafe {
        let blob = IOPSCopyPowerSourcesInfo();
        if blob.is_null() {
            return None;
        }
        let list = IOPSCopyPowerSourcesList(blob);
        let mut found = None;
        if !list.is_null() {
            let get = |dict: CFTypeRef, key: &CStr| {
                let k = cf_str(key);
                let v = if k.is_null() {
                    std::ptr::null()
                } else {
                    CFDictionaryGetValue(dict, k)
                };
                if !k.is_null() {
                    CFRelease(k);
                }
                v
            };
            let number = |v: CFTypeRef| {
                let mut n: i64 = 0;
                (!v.is_null()
                    && CFGetTypeID(v) == CFNumberGetTypeID()
                    && CFNumberGetValue(v, SINT64, (&mut n as *mut i64).cast()) != 0)
                    .then_some(n)
            };
            for i in 0..CFArrayGetCount(list) {
                let desc = IOPSGetPowerSourceDescription(blob, CFArrayGetValueAtIndex(list, i));
                if desc.is_null()
                    || cf_string(get(desc, c"Type")).as_deref() != Some("InternalBattery")
                {
                    continue;
                }
                let (Some(cur), Some(max)) = (
                    number(get(desc, c"Current Capacity")),
                    number(get(desc, c"Max Capacity")),
                ) else {
                    continue;
                };
                if max <= 0 {
                    continue;
                }
                let charging = get(desc, c"Is Charging");
                let charging = !charging.is_null()
                    && CFGetTypeID(charging) == CFBooleanGetTypeID()
                    && CFBooleanGetValue(charging) != 0;
                found = Some((
                    (cur as f64 * 100.0 / max as f64).clamp(0.0, 100.0),
                    charging,
                ));
                break;
            }
            CFRelease(list);
        }
        CFRelease(blob);
        found
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn battery() -> Option<(f64, bool)> {
    None
}

/// The active displays from CoreGraphics, `(main, all)`, when the process is
/// an AppKit app. macOS only; the iOS family's `UIScreen` is main-thread-only.
#[cfg(target_os = "macos")]
pub(crate) fn screens() -> (Option<Screen>, Vec<Screen>) {
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGGetActiveDisplayList(max: u32, ids: *mut u32, count: *mut u32) -> i32;
        fn CGMainDisplayID() -> u32;
        fn CGDisplayCopyDisplayMode(id: u32) -> CFTypeRef;
        fn CGDisplayModeGetWidth(mode: CFTypeRef) -> usize;
        fn CGDisplayModeGetHeight(mode: CFTypeRef) -> usize;
        fn CGDisplayModeGetPixelWidth(mode: CFTypeRef) -> usize;
        fn CGDisplayModeGetPixelHeight(mode: CFTypeRef) -> usize;
        fn CGDisplayModeRelease(mode: CFTypeRef);
    }
    // Querying displays connects the process to the window server: a GUI app
    // already is, a command-line tool or daemon must not be made to. AppKit
    // being loaded is not enough (a CLI may link it for NSImage or
    // NSWorkspace), so the executable must also live in an `.app` bundle. The
    // `NSApp` global would say it outright, but reading it needs `dlsym` or
    // linking AppKit, and neither is acceptable here.
    if !class_loaded(c"NSApplication") || !in_app_bundle() {
        return (None, Vec::new());
    }
    // SAFETY: the display list buffer is the size passed; each mode is a +1
    // copy released once after its four reads.
    unsafe {
        let mut ids = [0u32; 16];
        let mut count = 0u32;
        if CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) != 0 {
            return (None, Vec::new());
        }
        let main = CGMainDisplayID();
        let mut all = Vec::new();
        let mut primary = None;
        for (i, id) in ids.iter().take(count as usize).enumerate() {
            let mode = CGDisplayCopyDisplayMode(*id);
            if mode.is_null() {
                continue;
            }
            let (w, h, pw, ph) = (
                CGDisplayModeGetWidth(mode),
                CGDisplayModeGetHeight(mode),
                CGDisplayModeGetPixelWidth(mode),
                CGDisplayModeGetPixelHeight(mode),
            );
            CGDisplayModeRelease(mode);
            if w == 0 || h == 0 || pw == 0 || ph == 0 {
                continue;
            }
            let screen = Screen {
                display_id: i as u32,
                width: Some(w as u32),
                height: Some(h as u32),
                width_px: pw as u32,
                height_px: ph as u32,
                scale: Some(pw as f64 / w as f64),
            };
            if *id == main {
                primary = Some(screen.clone());
            }
            all.push(screen);
        }
        (primary, all)
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn screens() -> (Option<Screen>, Vec<Screen>) {
    (None, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_names_follow_the_systems_own_naming() {
        assert_eq!(macos_codename("15.3.1"), Some("Sequoia"));
        assert_eq!(macos_codename("26.1"), Some("Tahoe"));
        assert_eq!(macos_codename("10.15.7"), None);
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                release_name(Some("14.4"), None).as_deref(),
                Some("macOS 14.4 Sonoma")
            );
            assert_eq!(
                release_name(Some("99.0"), None).as_deref(),
                Some("macOS 99.0")
            );
        }
        #[cfg(all(target_os = "ios", not(target_abi = "macabi")))]
        {
            assert_eq!(
                release_name(Some("18.2"), Some("iPad14,1")).as_deref(),
                Some("iPadOS 18.2")
            );
            assert_eq!(
                release_name(Some("18.2"), Some("iPhone15,2")).as_deref(),
                Some("iOS 18.2")
            );
        }
        assert_eq!(release_name(None, None), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn this_mac_reports_its_os_build_chip_and_process() {
        let version = os_version().expect("kern.osproductversion");
        assert!(
            version.chars().next().unwrap().is_ascii_digit(),
            "{version}"
        );
        let build = os_build().expect("kern.osversion");
        assert!(build.len() >= 4, "{build}");
        assert!(chipset().is_some());

        let now = bugsee_core::util::epoch_ms();
        let boot = boot_time_ms().expect("kern.boottime");
        let start = process_start_ms().expect("kinfo_proc start");
        assert!(
            boot < start && start <= now,
            "boot {boot} start {start} now {now}"
        );
        // Readable; `true` when the suite itself runs under a debugger.
        assert!(debugger_attached().is_some());
        assert_eq!(jailbreak(), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_battery_reading_is_a_percentage() {
        // Desktops and CI VMs have none; a laptop must report a sane value.
        if let Some((pct, _)) = battery() {
            assert!((0.0..=100.0).contains(&pct), "{pct}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn displays_are_read_only_in_an_appkit_app() {
        // A plain test binary has no AppKit: nothing is read, so the SDK never
        // connects a command-line tool to the window server.
        if !class_loaded(c"NSApplication") {
            assert_eq!(screens(), (None, Vec::new()));
        }
        let appkit = c"/System/Library/Frameworks/AppKit.framework/AppKit";
        // SAFETY: loading a system framework by path, as a GUI app's link does.
        let handle = unsafe { libc::dlopen(appkit.as_ptr(), libc::RTLD_LAZY) };
        assert!(!handle.is_null(), "AppKit must load on macOS");
        assert!(class_loaded(c"NSApplication"));
        if !in_app_bundle() {
            // AppKit alone does not make a GUI app: a CLI linking it for
            // NSImage must not be connected to the window server either.
            assert_eq!(screens(), (None, Vec::new()));
            return;
        }
        let (main, all) = screens();
        // A headless runner may have no display; what is reported must be sane.
        for s in &all {
            let scale = s.scale.unwrap();
            assert!(scale >= 1.0, "{s:?}");
            assert_eq!(
                s.width_px as f64,
                (s.width.unwrap() as f64 * scale).round(),
                "{s:?}"
            );
        }
        if !all.is_empty() {
            assert!(
                main.is_some_and(|m| all.contains(&m)),
                "main is one of them"
            );
        }
    }

    #[test]
    fn low_power_mode_needs_foundation() {
        // Read only through a loaded Foundation; with it, a plain Boolean.
        if class_loaded(c"NSProcessInfo") {
            let _ = low_power_mode();
        } else {
            assert_eq!(low_power_mode(), None);
        }
    }

    #[test]
    fn preferred_languages_are_the_systems_tags() {
        // A CI image may have none configured; when present they are tags.
        for tag in preferred_languages() {
            assert!(!tag.is_empty() && !tag.contains(' '), "{tag:?}");
        }
        if let Some(f) = format_locale() {
            assert!(!f.contains('@'), "{f}");
        }
    }
}
