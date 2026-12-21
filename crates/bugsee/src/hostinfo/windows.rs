//
//  windows.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Environment probes for Windows: the `CurrentVersion` registry key, the
//! power status, the monitors, and the executable's version resource.
//!
//! Declared by hand like the rest of `hostinfo`; every call is a single Win32
//! function with only out-parameters. Everything is best-effort.

use std::ffi::c_void;

use bugsee_core::model::environment::Screen;

#[repr(C)]
#[derive(Default)]
struct PowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct MonitorInfoEx {
    cb_size: u32,
    rc_monitor: Rect,
    rc_work: Rect,
    flags: u32,
    device: [u16; 32],
}

/// `DEVMODEW`, display variant. Only `dm_size` (in) and the pixel size (out)
/// are used; the layout must still be exact up to them.
#[repr(C)]
struct DevMode {
    device_name: [u16; 32],
    spec_version: u16,
    driver_version: u16,
    size: u16,
    driver_extra: u16,
    fields: u32,
    position_union: [u32; 4],
    color: i16,
    duplex: i16,
    y_resolution: i16,
    tt_option: i16,
    collate: i16,
    form_name: [u16; 32],
    log_pixels: u16,
    bits_per_pel: u32,
    pels_width: u32,
    pels_height: u32,
    display_flags: u32,
    display_frequency: u32,
    icm_method: u32,
    icm_intent: u32,
    media_type: u32,
    dither_type: u32,
    reserved1: u32,
    reserved2: u32,
    panning_width: u32,
    panning_height: u32,
}

#[repr(C)]
#[derive(Default)]
struct FileTime {
    low: u32,
    high: u32,
}

type MonitorEnumProc = unsafe extern "system" fn(isize, isize, *mut Rect, isize) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemPowerStatus(status: *mut PowerStatus) -> i32;
    fn GetTickCount64() -> u64;
    fn GetCurrentProcess() -> isize;
    fn GetProcessTimes(
        process: isize,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn IsDebuggerPresent() -> i32;
    fn CheckRemoteDebuggerPresent(process: isize, present: *mut i32) -> i32;
    fn LoadLibraryW(name: *const u16) -> isize;
    fn GetProcAddress(module: isize, name: *const u8) -> *mut c_void;
}

#[link(name = "user32")]
extern "system" {
    fn EnumDisplayMonitors(
        hdc: isize,
        clip: *const Rect,
        callback: MonitorEnumProc,
        data: isize,
    ) -> i32;
    fn GetMonitorInfoW(monitor: isize, info: *mut MonitorInfoEx) -> i32;
    fn EnumDisplaySettingsW(device: *const u16, mode: u32, devmode: *mut DevMode) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegGetValueW(
        hkey: isize,
        subkey: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        len: *mut u32,
    ) -> i32;
}

#[link(name = "version")]
extern "system" {
    fn GetFileVersionInfoSizeW(file: *const u16, handle: *mut u32) -> u32;
    fn GetFileVersionInfoW(file: *const u16, handle: u32, len: u32, data: *mut c_void) -> i32;
    fn VerQueryValueW(
        block: *const c_void,
        sub: *const u16,
        buf: *mut *mut c_void,
        len: *mut u32,
    ) -> i32;
}

const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
const RRF_RT_REG_SZ: u32 = 0x0000_0002;
const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const ENUM_CURRENT_SETTINGS: u32 = 0xFFFF_FFFF;
const MONITORINFOF_PRIMARY: u32 = 1;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A `REG_SZ` under `HKEY_LOCAL_MACHINE`, trimmed.
pub(crate) fn reg_string(subkey: &str, name: &str) -> Option<String> {
    let subkey = wide(subkey);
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
    let v = String::from_utf16_lossy(&buf)
        .replace('\0', "")
        .trim()
        .to_string();
    (!v.is_empty()).then_some(v)
}

fn reg_dword(subkey: &str, name: &str) -> Option<u32> {
    let subkey = wide(subkey);
    let value = wide(name);
    let mut data: u32 = 0;
    let mut len: u32 = 4;
    // SAFETY: `data` is a writable DWORD of the size passed.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(data)
}

/// `"22631.4602"`: the build number and update revision, which together name
/// the exact patch level (`winver` shows the same pair).
pub(crate) fn os_build() -> Option<String> {
    let build = reg_string(CURRENT_VERSION, "CurrentBuildNumber")?;
    Some(match reg_dword(CURRENT_VERSION, "UBR") {
        Some(ubr) => format!("{build}.{ubr}"),
        None => build,
    })
}

/// `"Windows 11 Pro 23H2"`.
pub(crate) fn release_name() -> Option<String> {
    let product = reg_string(CURRENT_VERSION, "ProductName")?;
    let build: u32 = reg_string(CURRENT_VERSION, "CurrentBuildNumber")
        .and_then(|b| b.parse().ok())
        .unwrap_or(0);
    let display = reg_string(CURRENT_VERSION, "DisplayVersion")
        .or_else(|| reg_string(CURRENT_VERSION, "ReleaseId"));
    Some(compose_release_name(&product, build, display.as_deref()))
}

/// Windows 11 still says "Windows 10" in `ProductName` (Microsoft kept the
/// value for compatibility); build 22000 is where 11 begins.
fn compose_release_name(product: &str, build: u32, display: Option<&str>) -> String {
    let product = if build >= 22000 && product.starts_with("Windows 10") {
        product.replacen("Windows 10", "Windows 11", 1)
    } else {
        product.to_string()
    };
    match display {
        Some(d) => format!("{product} {d}"),
        None => product,
    }
}

/// `"Intel(R) Core(TM) i7-1185G7 @ 3.00GHz"`.
pub(crate) fn chipset() -> Option<String> {
    reg_string(
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    )
}

/// FILETIME (100 ns since 1601) -> epoch ms.
fn filetime_ms(ft: &FileTime) -> i64 {
    const EPOCH_DIFF_MS: i64 = 11_644_473_600_000;
    let ticks = ((ft.high as u64) << 32) | ft.low as u64;
    (ticks / 10_000) as i64 - EPOCH_DIFF_MS
}

pub(crate) fn boot_time_ms() -> Option<i64> {
    // SAFETY: no preconditions.
    let up = unsafe { GetTickCount64() } as i64;
    Some(bugsee_core::util::epoch_ms() - up)
}

pub(crate) fn process_start_ms() -> Option<i64> {
    let (mut c, mut e, mut k, mut u) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    // SAFETY: the pseudo-handle needs no closing; all four are out-parameters.
    let ok = unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) };
    (ok != 0).then(|| filetime_ms(&c)).filter(|ms| *ms > 0)
}

pub(crate) fn debugger_attached() -> Option<bool> {
    let mut remote: i32 = 0;
    // SAFETY: no preconditions; `remote` is an out-parameter.
    let local = unsafe { IsDebuggerPresent() } != 0;
    let ok = unsafe { CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) } != 0;
    Some(local || (ok && remote != 0))
}

/// `(battery, low_power_mode)`: the battery as `(percent, charging)` when the
/// machine has one, and whether battery saver is on.
pub(crate) fn power() -> (Option<(f64, bool)>, Option<bool>) {
    let mut s = PowerStatus::default();
    // SAFETY: `s` is a correctly laid-out out-parameter.
    if unsafe { GetSystemPowerStatus(&mut s) } == 0 {
        return (None, None);
    }
    (battery_from(&s), Some(s.system_status_flag == 1))
}

fn battery_from(s: &PowerStatus) -> Option<(f64, bool)> {
    const NO_BATTERY: u8 = 128;
    const UNKNOWN: u8 = 255;
    const CHARGING: u8 = 8;
    if s.battery_flag == UNKNOWN || s.battery_flag & NO_BATTERY != 0 || s.battery_life_percent > 100
    {
        return None;
    }
    Some((
        s.battery_life_percent as f64,
        s.battery_flag & CHARGING != 0,
    ))
}

/// `GetDpiForMonitor`, loaded at run time: it is Windows 8.1+, and the SDK
/// supports older releases.
fn monitor_dpi(monitor: isize) -> Option<u32> {
    type GetDpi = unsafe extern "system" fn(isize, i32, *mut u32, *mut u32) -> i32;
    let name = wide("shcore.dll");
    // SAFETY: LoadLibrary of a system DLL by name; the module is never freed
    // (shcore is loaded by any GUI process anyway). The symbol is cast to its
    // documented signature; both outs are writable.
    unsafe {
        let module = LoadLibraryW(name.as_ptr());
        if module == 0 {
            return None;
        }
        let f = GetProcAddress(module, c"GetDpiForMonitor".as_ptr().cast());
        if f.is_null() {
            return None;
        }
        let get: GetDpi = std::mem::transmute(f);
        let (mut x, mut y) = (0u32, 0u32);
        (get(monitor, 0 /* MDT_EFFECTIVE_DPI */, &mut x, &mut y) == 0 && x > 0).then_some(x)
    }
}

/// How the calling thread sees DPI, which decides what the monitor APIs return.
#[derive(Clone, Copy, Debug, PartialEq)]
enum DpiAwareness {
    /// Told 96 DPI everywhere and handed virtualised (logical) rectangles.
    Unaware,
    /// Told the system DPI for every monitor, whatever each one's own is.
    System,
    /// Told each monitor's effective DPI.
    PerMonitor,
}

/// The calling thread's DPI awareness (Windows 10 1607+), else the process's
/// (8.1+); `None` before that or when neither call answers. Both are loaded at
/// run time, like [`monitor_dpi`].
fn dpi_awareness() -> Option<DpiAwareness> {
    type ThreadContext = unsafe extern "system" fn() -> isize;
    type ContextAwareness = unsafe extern "system" fn(isize) -> i32;
    type ProcessAwareness = unsafe extern "system" fn(isize, *mut i32) -> i32;
    let from = |v: i32| match v {
        0 => Some(DpiAwareness::Unaware),
        1 => Some(DpiAwareness::System),
        2 => Some(DpiAwareness::PerMonitor),
        _ => None,
    };
    // SAFETY: LoadLibrary of system DLLs by name, never freed (user32 is in
    // every GUI process, shcore in most). Each symbol is cast to its documented
    // signature; the out-parameter is writable.
    unsafe {
        let user32 = LoadLibraryW(wide("user32.dll").as_ptr());
        if user32 != 0 {
            let thread = GetProcAddress(user32, c"GetThreadDpiAwarenessContext".as_ptr().cast());
            let awareness = GetProcAddress(
                user32,
                c"GetAwarenessFromDpiAwarenessContext".as_ptr().cast(),
            );
            if !thread.is_null() && !awareness.is_null() {
                let thread: ThreadContext = std::mem::transmute(thread);
                let awareness: ContextAwareness = std::mem::transmute(awareness);
                if let Some(a) = from(awareness(thread())) {
                    return Some(a);
                }
            }
        }
        let shcore = LoadLibraryW(wide("shcore.dll").as_ptr());
        if shcore == 0 {
            return None;
        }
        let f = GetProcAddress(shcore, c"GetProcessDpiAwareness".as_ptr().cast());
        if f.is_null() {
            return None;
        }
        let get: ProcessAwareness = std::mem::transmute(f);
        let mut value = -1;
        (get(0, &mut value) == 0).then(|| from(value)).flatten()
    }
}

/// The monitors: `(primary, all)`.
///
/// Pixels come from the display mode, which is never DPI-virtualised. The
/// scale depends on how this thread sees DPI ([`DpiAwareness`]): a per-monitor
/// aware one is told each monitor's effective DPI; an unaware one is handed
/// virtualised (logical) monitor rectangles, so the ratio of pixels to that
/// rectangle recovers the scale; a system-aware one is told one DPI for all
/// monitors, so no per-monitor scale is known and only pixels are reported.
pub(crate) fn screens() -> (Option<Screen>, Vec<Screen>) {
    unsafe extern "system" fn collect(monitor: isize, _: isize, _: *mut Rect, data: isize) -> i32 {
        // SAFETY: `data` is the `Vec` passed to EnumDisplayMonitors below,
        // alive and exclusively ours for the duration of the enumeration.
        let list = unsafe { &mut *(data as *mut Vec<isize>) };
        list.push(monitor);
        1
    }
    let mut monitors: Vec<isize> = Vec::new();
    // SAFETY: the callback only pushes into `monitors`, which outlives the call.
    let ok = unsafe {
        EnumDisplayMonitors(
            0,
            std::ptr::null(),
            collect,
            (&mut monitors as *mut Vec<isize>) as isize,
        )
    };
    if ok == 0 {
        return (None, Vec::new());
    }
    let awareness = dpi_awareness();
    let mut all = Vec::new();
    let mut primary = None;
    for (i, &monitor) in monitors.iter().enumerate() {
        // SAFETY: zeroed is a valid initial state for both structs; their size
        // fields are set as the APIs require before the calls.
        let (info, mode) = unsafe {
            let mut info: MonitorInfoEx = std::mem::zeroed();
            info.cb_size = std::mem::size_of::<MonitorInfoEx>() as u32;
            if GetMonitorInfoW(monitor, &mut info) == 0 {
                continue;
            }
            let mut mode: DevMode = std::mem::zeroed();
            mode.size = std::mem::size_of::<DevMode>() as u16;
            if EnumDisplaySettingsW(info.device.as_ptr(), ENUM_CURRENT_SETTINGS, &mut mode) == 0 {
                continue;
            }
            (info, mode)
        };
        let Some(screen) = screen_from(
            i as u32,
            mode.pels_width,
            mode.pels_height,
            info.rc_monitor,
            awareness,
            monitor_dpi(monitor),
        ) else {
            continue;
        };
        if info.flags & MONITORINFOF_PRIMARY != 0 {
            primary = Some(screen.clone());
        }
        all.push(screen);
    }
    (primary, all)
}

fn screen_from(
    id: u32,
    pw: u32,
    ph: u32,
    rect: Rect,
    awareness: Option<DpiAwareness>,
    dpi: Option<u32>,
) -> Option<Screen> {
    if pw == 0 || ph == 0 {
        return None;
    }
    let rect_w = (rect.right - rect.left).max(0) as f64;
    let scale = match awareness {
        Some(DpiAwareness::PerMonitor) => dpi.map(|dpi| dpi as f64 / 96.0),
        // Two decimals, not quarter steps: Windows also offers 110%, 175%...
        Some(DpiAwareness::Unaware) if rect_w > 0.0 => {
            Some((pw as f64 / rect_w * 100.0).round() / 100.0)
        }
        _ => None,
    }
    .filter(|s| *s > 0.0);
    Some(Screen {
        display_id: id,
        width: scale.map(|s| (pw as f64 / s).round() as u32),
        height: scale.map(|s| (ph as f64 / s).round() as u32),
        width_px: pw,
        height_px: ph,
        scale,
    })
}

/// The executable's `ProductVersion` from its version resource (`1.4.2.0`),
/// trailing `.0` components dropped. `None` for an executable without one,
/// which is every `cargo build` binary unless the host embeds a resource.
pub(crate) fn exe_version() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let path: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut handle = 0u32;
    // SAFETY: `path` is NUL-terminated; `handle` is an ignored out-parameter.
    let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    let root = wide("\\");
    // SAFETY: `data` is `size` bytes; VerQueryValueW returns a pointer INTO it
    // (valid while `data` lives), checked for null and for the struct's size.
    let (ms, ls) = unsafe {
        if GetFileVersionInfoW(path.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let mut info: *mut c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if VerQueryValueW(data.as_ptr().cast(), root.as_ptr(), &mut info, &mut len) == 0
            || info.is_null()
            || (len as usize) < 13 * 4
        {
            return None;
        }
        // VS_FIXEDFILEINFO: signature, struc version, file MS/LS, product MS/LS, …
        // Read through a slice of exactly `len` bytes, so every access is
        // bounds-checked rather than pointer arithmetic.
        let fixed = std::slice::from_raw_parts(info as *const u8, len as usize);
        let word = |i: usize| {
            fixed
                .get(i * 4..i * 4 + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        if word(0) != Some(0xFEEF_04BD) {
            return None;
        }
        (word(4)?, word(5)?)
    };
    version_string(ms, ls)
}

fn version_string(ms: u32, ls: u32) -> Option<String> {
    let mut parts = vec![ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF];
    while parts.len() > 2 && parts.last() == Some(&0) {
        parts.pop();
    }
    if parts.iter().all(|p| *p == 0) {
        return None;
    }
    Some(
        parts
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_11_is_named_as_such_despite_the_registry() {
        assert_eq!(
            compose_release_name("Windows 10 Pro", 22631, Some("23H2")),
            "Windows 11 Pro 23H2"
        );
        assert_eq!(
            compose_release_name("Windows 10 Enterprise", 19045, Some("22H2")),
            "Windows 10 Enterprise 22H2"
        );
        assert_eq!(
            compose_release_name("Windows Server 2022 Standard", 20348, None),
            "Windows Server 2022 Standard"
        );
    }

    #[test]
    fn battery_flags_decode_like_the_mobile_sdks() {
        let s = |flag, pct| PowerStatus {
            battery_flag: flag,
            battery_life_percent: pct,
            ..Default::default()
        };
        assert_eq!(battery_from(&s(128, 255)), None, "no system battery");
        assert_eq!(battery_from(&s(255, 255)), None, "unknown");
        assert_eq!(battery_from(&s(1 | 8, 80)), Some((80.0, true)));
        assert_eq!(battery_from(&s(1, 100)), Some((100.0, false)));
    }

    #[test]
    fn the_scale_comes_from_dpi_or_from_virtualised_rects() {
        let rect = |w, h| Rect {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        use DpiAwareness::*;
        // Per-monitor aware at 150%.
        let s = screen_from(0, 2880, 1620, rect(2880, 1620), Some(PerMonitor), Some(144)).unwrap();
        assert_eq!(
            (s.width, s.height, s.scale),
            (Some(1920), Some(1080), Some(1.5))
        );
        // Unaware at 150%: told 96 DPI, handed the logical rectangle.
        let s = screen_from(0, 2880, 1620, rect(1920, 1080), Some(Unaware), Some(96)).unwrap();
        assert_eq!((s.width, s.scale), (Some(1920), Some(1.5)));
        // Unaware at 110%: not snapped to a quarter step.
        let s = screen_from(0, 3840, 2160, rect(3491, 1964), Some(Unaware), Some(96)).unwrap();
        assert_eq!(s.scale, Some(1.1));
        // System aware: one DPI for every monitor says nothing about this one.
        let s = screen_from(0, 3840, 2160, rect(2560, 1440), Some(System), Some(144)).unwrap();
        assert_eq!((s.width, s.height, s.scale), (None, None, None));
        assert_eq!((s.width_px, s.height_px), (3840, 2160));
        assert!(screen_from(0, 0, 0, rect(0, 0), None, None).is_none());
        assert!(dpi_awareness().is_some(), "Windows 10+ answers");
    }

    #[test]
    fn version_resources_drop_trailing_zero_components() {
        assert_eq!(
            version_string(0x0001_0004, 0x0002_0000).as_deref(),
            Some("1.4.2")
        );
        assert_eq!(version_string(0x0002_0000, 0).as_deref(), Some("2.0"));
        assert_eq!(
            version_string(0x0001_0002, 0x0003_0004).as_deref(),
            Some("1.2.3.4")
        );
        assert_eq!(version_string(0, 0), None);
    }

    #[test]
    fn devmode_matches_the_sdk_size() {
        // DEVMODEW is 220 bytes; EnumDisplaySettingsW rejects any other dmSize.
        assert_eq!(std::mem::size_of::<DevMode>(), 220);
        assert_eq!(std::mem::size_of::<MonitorInfoEx>(), 104);
    }

    #[test]
    fn this_host_reports_its_build_and_process() {
        let build = os_build().expect("CurrentBuildNumber");
        assert!(build.chars().next().unwrap().is_ascii_digit(), "{build}");
        assert!(release_name().is_some_and(|r| r.starts_with("Windows")));
        let boot = boot_time_ms().unwrap();
        let start = process_start_ms().unwrap();
        assert!(boot < start && start <= bugsee_core::util::epoch_ms());
        // Readable; `true` when the suite itself runs under a debugger.
        assert!(debugger_attached().is_some());
    }
}
