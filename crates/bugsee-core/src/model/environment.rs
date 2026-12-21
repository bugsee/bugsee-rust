//
//  environment.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The `environment` object of `request.json`: four sub-objects
//! (`platform`, `app`, `hardware`, `sdk`). The shape is shared across SDKs; the
//! key inventory inside each sub-object is platform-reported.
//!
//! Two fields carry the Rust-specific backend contract (DESIGN.md §15):
//! - `sdk.type` = `"rust"` — the authoritative routing discriminator; the worker
//!   dispatches on it before `platform.type` (see [`SDK_TYPE`]).
//! - `platform.type` — OS-typed (`linux`/`windows`/`macos`), unlike the mobile
//!   SDKs' `ios`/`android`. The appserver treats `rust` as an umbrella app type
//!   with the per-session OS riding here, exactly like the `javascript` type.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// OS identity and state.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Platform {
    #[serde(rename = "type")]
    pub os_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The OS's human-readable release: `"macOS 15.3 Sequoia"`, `"iPadOS 18.2"`,
    /// `"Windows 11 Pro 23H2"`, `"Ubuntu 22.04.3 LTS"`. On Android it is
    /// `Build.VERSION.RELEASE` (`"14"`), with `version` holding the API level,
    /// exactly as the Android SDK reports the pair.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_name: Option<String>,
    /// The OS build: `"24D60"` (Apple `kern.osversion`), `"22631.4602"`
    /// (Windows build.UBR), `Build.DISPLAY` on Android.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    /// Minutes east of UTC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utc_offset: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// The user's language list and the locales behind display and formatting,
    /// when they can differ from `locale`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale_extended_info: Option<LocaleExtendedInfo>,
    /// Android only: the ABIs the device runs (`ro.product.cpu.abilist`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported_abis: Option<Vec<String>>,
    /// MB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_free: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_free: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_total: Option<u64>,
    /// Jailbroken (iOS) / rooted (Android) — a privilege-escalated,
    /// otherwise-locked-down device.
    ///
    /// `false` on the desktop OSes, which have no such notion: a statement of
    /// fact rather than the result of a probe. On iOS-family and Android
    /// targets the host layer runs the same file-system probes the mobile
    /// SDKs run and supplies the answer through [`HostFacts::jailbreak`].
    ///
    /// It is emitted rather than skipped because the backend aggregates this
    /// field arithmetically and an absent value poisons the running total —
    /// see [`Environment::detect`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jailbreak: Option<bool>,
}

/// `platform.locale_extended_info`, the shape iOS and Android send.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct LocaleExtendedInfo {
    /// The user's preferred languages, most preferred first, as the OS spells
    /// them (`en-US`, `zh-Hans-CN`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chosen_locales: Vec<String>,
    /// The locale behind number, date and currency formats (`de_DE`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_locale: Option<String>,
    /// The locale behind the UI language (`en_US`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_locale: Option<String>,
}

/// One display (`hardware.screen` / `hardware.screens[]`), in the snake_case
/// form the backend declares and both mobile SDKs send in `screens`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Screen {
    /// Index of the display in the OS's list; `0` is not necessarily the main
    /// one (that is what `hardware.screen` is for).
    pub display_id: u32,
    /// Logical size (points / device-independent pixels), when the scale is
    /// known. Omitted rather than equated to pixels when it is not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Physical size in pixels.
    pub width_px: u32,
    pub height_px: u32,
    /// Pixels per point (`2.0` on a Retina display, `1.5` at 144 DPI).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale: Option<f64>,
}

/// Application identity and build.
///
/// `package_id` / `version` / `build` are the keys every other Bugsee SDK
/// sends and the only ones the backend stores. This crate previously reported
/// `name` and `path` instead — neither exists in the shared schema, so both
/// were silently discarded on ingest and an issue's app block arrived empty.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct App {
    /// Bundle/package identifier on the mobile SDKs. A Rust binary has no such
    /// concept, so it defaults to the executable's file name and can be
    /// overridden by the host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Whole seconds from process start to the start of the capture session.
    /// Taken once per process (it describes the session, not the report); a
    /// report recovered on a later launch carries the dead session's value,
    /// or none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_s: Option<u64>,
    /// A debugger is tracing the process (re-read for every report).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debugger_attached: Option<bool>,
    /// The host declared a debug build (`LaunchOptions::app_debug`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug: Option<bool>,
    /// Apple only: the process is an app extension (`.appex`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension: Option<bool>,
    /// The app's locale; the same value as `platform.locale`, as Android sends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// Apple only: `DTXcode` from the bundle's Info.plist (`"1620"`).
    #[serde(rename = "DTXcode", skip_serializing_if = "Option::is_none")]
    pub dt_xcode: Option<String>,
    /// Apple only: `DTSDKName` from the bundle's Info.plist (`"iphoneos18.2"`).
    #[serde(rename = "DTSDKName", skip_serializing_if = "Option::is_none")]
    pub dt_sdk_name: Option<String>,
}

/// Best-effort GPU info (`hardware.gpu`), Android-compatible placement.
///
/// Only the keys the backend declares: it drops any other on ingest (the
/// `api` / `driver_version` / `vram_mb` this struct used to carry never
/// arrived anywhere). Nothing fills it yet; a GPU probe needs a graphics
/// context this SDK does not own.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Gpu {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renderer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gl_version: Option<String>,
}

/// Device / host identity and state.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Hardware {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The hardware vendor (`Apple`, `LENOVO`, `samsung`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u32>,
    /// The CPU or SoC: `"Apple M2 Pro"`, `"Intel(R) Core(TM) i7-1185G7 @
    /// 3.00GHz"`, `"Qualcomm SM8550"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chipset: Option<String>,
    /// Epoch ms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_total: Option<u64>,
    /// Battery charge, percent `0..=100`. Absent on machines with no battery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub battery: Option<f64>,
    /// Charging right now. A full battery on AC power is `false`, as on iOS
    /// and Android.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub charging: Option<bool>,
    /// Low Power Mode (Apple) / battery saver (Windows) is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub low_power_mode: Option<bool>,
    /// A random identifier for this installation, kept in the data directory.
    /// Never derived from a hardware or OS identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// The main display.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen: Option<Screen>,
    /// Every active display.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub screens: Vec<Screen>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu: Option<Gpu>,
}

/// The SDK family this recording came from — the **authoritative backend routing
/// discriminator**, stamped on every recording (mirrors the JS SDK's
/// `environment.sdk.type == "javascript"`). The worker routes on this *before*
/// looking at `platform.type`, so a `macos` Rust report is never mistaken for an
/// Apple/iOS native crash. Must stay in sync with the worker's `crash/rust.py`
/// routing and the appserver's `rust` application type.
pub const SDK_TYPE: &str = "rust";

/// The platform this build targets, as the backend names platforms:
/// `linux` / `windows` / `macos` / `android` / `ios`.
///
/// Single source of truth for both `environment.platform.type` and
/// `crash.json`'s `source_platform`, so the two can never disagree.
pub fn source_platform() -> &'static str {
    // `std::env::consts::OS` already uses the names the backend expects for
    // every target we ship (including `android` and `ios` via the FFI), so it
    // passes through; anything else is reported verbatim rather than guessed at.
    std::env::consts::OS
}

/// The CPU architecture, normalized to the naming the rest of Bugsee uses.
///
/// Rust spells 64-bit ARM `aarch64`, but every symbol file in the pipeline is
/// parsed by `symbolic`, which (like Apple and the Android NDK) spells it
/// `arm64`. Reporting the Rust spelling would mean a crash's arch never
/// string-matched the arch recorded on its own symbols — the worker's
/// `normalize_arch` only strips ISA suffixes, it does not translate between the
/// two vocabularies. Everything else already agrees, so it passes through.
///
/// Used for both `environment.hardware.arch` and `crash.json`'s `source_arch`.
pub fn source_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    }
}

/// SDK identity and effective configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sdk {
    /// Always [`SDK_TYPE`]. Never skipped — the backend requires it to route.
    #[serde(rename = "type")]
    pub sdk_type: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(skip_serializing_if = "Map::is_empty", default)]
    pub options: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrapper: Option<Value>,
}

impl Default for Sdk {
    fn default() -> Self {
        Sdk {
            sdk_type: SDK_TYPE.to_string(),
            version: String::new(),
            build: None,
            options: Map::new(),
            wrapper: None,
        }
    }
}

/// The full `environment` object.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Environment {
    pub platform: Platform,
    pub app: App,
    pub hardware: Hardware,
    pub sdk: Sdk,
}

/// Application identity the host must supply — core cannot infer it.
///
/// A library cannot see its host's version: `env!("CARGO_PKG_VERSION")` inside
/// this crate yields the SDK's own version, not the application's. The host
/// passes it in, and `bugsee::app_version!()` makes that a one-liner by
/// expanding `env!` at the CALL SITE, where `CARGO_PKG_*` describes the host
/// crate.
///
/// Unset fields are omitted rather than guessed. Without a version an issue
/// cannot be filtered or tracked across releases at all, so this is worth the
/// one line of host configuration.
#[derive(Debug, Clone, Default)]
pub struct AppIdentity {
    /// Defaults to the platform's own identity (the Apple bundle id, the
    /// Android package name), then the executable's file name.
    pub package_id: Option<String>,
    pub version: Option<String>,
    pub build: Option<String>,
    /// `app.debug`: whether this is a debug build. Only the host knows.
    pub debug: Option<bool>,
}

/// Facts that change while a process runs, re-sampled for every report (and
/// once at launch, for the session registration).
///
/// Both mobile SDKs build a fresh environment per report, so a crash report
/// carries the free memory and battery at the time of the crash, not at
/// launch. Core asks the host for these through [`VolatileFactsSource`].
#[derive(Debug, Clone, Default)]
pub struct VolatileFacts {
    /// `platform.memory_free`, MB.
    pub memory_free: Option<u64>,
    /// `platform.disk_total`, MB — the volume holding the SDK's data directory,
    /// not the root volume. That is the one whose exhaustion actually loses
    /// reports.
    pub disk_total: Option<u64>,
    /// `platform.disk_free`, MB, same volume.
    pub disk_free: Option<u64>,
    /// `platform.locale` and `app.locale`, in the `en_US` form the other SDKs
    /// report.
    pub locale: Option<String>,
    /// `platform.locale_extended_info`.
    pub locale_extended_info: Option<LocaleExtendedInfo>,
    /// `platform.utc_offset`, minutes east of UTC when the facts were taken.
    pub utc_offset: Option<i32>,
    /// `hardware.battery`, percent.
    pub battery: Option<f64>,
    /// `hardware.charging`.
    pub charging: Option<bool>,
    /// `hardware.low_power_mode`.
    pub low_power_mode: Option<bool>,
    /// `hardware.screen`, the main display.
    pub screen: Option<Screen>,
    /// `hardware.screens`.
    pub screens: Vec<Screen>,
    /// `app.debugger_attached`.
    pub debugger_attached: Option<bool>,
}

/// Re-samples [`VolatileFacts`]; implemented by the host layer.
///
/// Called on the SDK's own threads when a report is assembled, never from a
/// signal handler. It must not block for long: it delays the report, not the
/// application.
pub trait VolatileFactsSource: Send + Sync {
    fn sample(&self) -> VolatileFacts;
}

/// Facts the host layer can obtain but pure-`std` core cannot.
///
/// `bugsee-core` deliberately has no host-integration dependencies, and `std`
/// exposes no OS version, kernel version or memory totals. Rather than pull a
/// platform crate into core — or reach for `libc`/Win32 and spread `unsafe`
/// across it — the host crate gathers these and passes them in, mirroring how
/// [`crate::runtime::TelemetrySampler`] is supplied.
///
/// Every field is optional and simply omitted when the host cannot supply it,
/// so an embedder that builds without the telemetry feature still gets a valid
/// environment — just a thinner one.
#[derive(Debug, Clone, Default)]
pub struct HostFacts {
    /// `platform.version` — the OS release (e.g. `"15.3.1"`, `"22.04"`); the
    /// API level on Android.
    pub os_version: Option<String>,
    /// `platform.release_name`.
    pub os_release_name: Option<String>,
    /// `platform.build`.
    pub os_build: Option<String>,
    /// `platform.kernel_version`.
    pub kernel_version: Option<String>,
    /// `platform.memory_total`, MB (the contract's unit, not bytes).
    pub memory_total: Option<u64>,
    /// `platform.supported_abis` (Android).
    pub supported_abis: Option<Vec<String>>,
    /// `platform.jailbreak`. `None` means "no probe ran", reported as `false`
    /// (see [`Platform::jailbreak`]).
    pub jailbreak: Option<bool>,
    /// `hardware.model`, the machine's model string (e.g. `"MacBookPro18,3"`).
    pub hardware_model: Option<String>,
    /// `hardware.manufacturer`, the hardware vendor (e.g. `"Apple"`).
    pub hardware_manufacturer: Option<String>,
    /// `hardware.chipset`.
    pub chipset: Option<String>,
    /// `hardware.boot_time`, epoch ms.
    pub boot_time: Option<i64>,
    /// `hardware.device_id`.
    pub device_id: Option<String>,
    /// The application identity the platform itself declares (Apple bundle,
    /// Android package, Windows version resource). The host's own
    /// [`AppIdentity`] wins field by field; this fills what it leaves unset.
    pub platform_app: AppIdentity,
    /// `app.uptime_s`.
    pub app_uptime_s: Option<u64>,
    /// `app.extension`.
    pub app_extension: Option<bool>,
    /// `app.DTXcode`.
    pub dt_xcode: Option<String>,
    /// `app.DTSDKName`.
    pub dt_sdk_name: Option<String>,
    /// The facts that change at run time, as sampled at launch.
    pub volatile: VolatileFacts,
}

impl Environment {
    /// Build a baseline environment from `std`-available facts alone.
    ///
    /// Thin on purpose: `std` knows the OS *name* but not its version, and
    /// nothing about memory. Prefer [`Environment::detect_with`], which layers
    /// in what the host can see.
    pub fn detect(sdk_version: &str) -> Self {
        Self::detect_with(sdk_version, &HostFacts::default(), &AppIdentity::default())
    }

    /// Build the environment, enriched with host-supplied [`HostFacts`].
    pub fn detect_with(sdk_version: &str, facts: &HostFacts, app: &AppIdentity) -> Self {
        let mut env = Self::detect_baseline(sdk_version);
        let platform_app = &facts.platform_app;
        if let Some(id) = app.package_id.as_ref().or(platform_app.package_id.as_ref()) {
            env.app.package_id = Some(id.clone());
        }
        env.app.version = app.version.clone().or_else(|| platform_app.version.clone());
        env.app.build = app.build.clone().or_else(|| platform_app.build.clone());
        env.app.debug = app.debug.or(platform_app.debug);
        env.app.uptime_s = facts.app_uptime_s;
        env.app.extension = facts.app_extension;
        env.app.dt_xcode = facts.dt_xcode.clone();
        env.app.dt_sdk_name = facts.dt_sdk_name.clone();

        env.platform.version = facts.os_version.clone();
        env.platform.release_name = facts.os_release_name.clone();
        env.platform.build = facts.os_build.clone();
        env.platform.kernel_version = facts.kernel_version.clone();
        env.platform.memory_total = facts.memory_total;
        env.platform.supported_abis = facts.supported_abis.clone();
        if let Some(jailbreak) = facts.jailbreak {
            env.platform.jailbreak = Some(jailbreak);
        }

        env.hardware.model = facts.hardware_model.clone();
        env.hardware.manufacturer = facts.hardware_manufacturer.clone();
        env.hardware.chipset = facts.chipset.clone();
        env.hardware.boot_time = facts.boot_time;
        env.hardware.device_id = facts.device_id.clone();

        env.apply_volatile(&facts.volatile);
        env
    }

    /// Overwrite the run-time facts with a fresh sample. A fact the sample
    /// could not read is cleared, not kept: a stale value would be reported
    /// as current.
    pub fn apply_volatile(&mut self, v: &VolatileFacts) {
        self.platform.memory_free = v.memory_free;
        self.platform.disk_total = v.disk_total;
        self.platform.disk_free = v.disk_free;
        self.platform.locale = v.locale.clone();
        self.platform.locale_extended_info = v.locale_extended_info.clone();
        self.platform.utc_offset = v.utc_offset;
        self.app.locale = v.locale.clone();
        self.app.debugger_attached = v.debugger_attached;
        self.hardware.battery = v.battery;
        self.hardware.charging = v.charging;
        self.hardware.low_power_mode = v.low_power_mode;
        self.hardware.screen = v.screen.clone();
        self.hardware.screens = v.screens.clone();
    }

    /// Make this (launch) environment describe a session that ended in an
    /// EARLIER process: a recovered crash or abnormal exit.
    ///
    /// Instantaneous readings (free memory and disk, power, the debugger,
    /// uptime) were taken in this process, not the dead one, and are cleared
    /// rather than reported as if they were the crash's: free memory after a
    /// relaunch says nothing about an out-of-memory kill. Slow-moving facts
    /// (OS, hardware, locale, displays) are kept, except a `boot_time` later
    /// than `ended_at` (epoch ms, the dead session's last activity): the
    /// machine rebooted since, so it is this boot's, not the crash's.
    ///
    /// What is kept describes THIS run where it may have changed in between:
    /// an OS update that rebooted the machine, or an SDK upgrade, shows its
    /// new `platform.version`/`build`/`kernel_version` and `sdk.*` here. Only
    /// the app identity is persisted with a session today.
    ///
    /// `saved` is the app identity the dead session persisted, when it did: it
    /// ran the release that died, which after an update is not this one. Only
    /// its identity fields are taken, so `app.locale` stays equal to
    /// `platform.locale`. `same_installation` is false when the session is
    /// recovered from another data directory (a previous default location),
    /// whose installation id may not be this one: the id is then omitted.
    pub fn for_recovered_session(
        &mut self,
        saved: Option<App>,
        same_installation: bool,
        ended_at: i64,
    ) {
        if self.hardware.boot_time.is_some_and(|boot| boot > ended_at) {
            self.hardware.boot_time = None;
        }
        self.platform.memory_free = None;
        self.platform.disk_free = None;
        self.hardware.battery = None;
        self.hardware.charging = None;
        self.hardware.low_power_mode = None;
        self.app.debugger_attached = None;
        self.app.uptime_s = None;
        if let Some(saved) = saved {
            self.app.package_id = saved.package_id;
            self.app.version = saved.version;
            self.app.build = saved.build;
            self.app.debug = saved.debug;
            self.app.extension = saved.extension;
            self.app.dt_xcode = saved.dt_xcode;
            self.app.dt_sdk_name = saved.dt_sdk_name;
        }
        if !same_installation {
            self.hardware.device_id = None;
        }
    }

    fn detect_baseline(sdk_version: &str) -> Self {
        let os_type = source_platform().to_string();

        let cpu_count = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .ok();

        Environment {
            platform: Platform {
                os_type,
                // Not optional in practice. The backend folds this into a
                // running counter with `(stats.jailbreak || 0) +
                // (env.platform.jailbreak && 1)`; in JS `undefined && 1` is
                // `undefined`, so an absent value makes the sum NaN and the
                // whole issue document fails validation — the report is
                // rejected outright, not merely recorded without the field.
                jailbreak: Some(false),
                ..Default::default()
            },
            app: App {
                // The nearest thing a Rust binary has to a bundle id. The host
                // or the platform can override it.
                package_id: std::env::current_exe()
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())),
                ..Default::default()
            },
            hardware: Hardware {
                arch: Some(source_arch().to_string()),
                cpu_count,
                ..Default::default()
            },
            sdk: Sdk {
                sdk_type: SDK_TYPE.to_string(),
                version: sdk_version.to_string(),
                ..Default::default()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_type_is_always_emitted_for_backend_routing() {
        let env = Environment::detect("1.2.3");
        let v = serde_json::to_value(&env).unwrap();
        assert_eq!(
            v["sdk"]["type"], "rust",
            "the worker routes on environment.sdk.type; it must always be present"
        );
        assert_eq!(v["sdk"]["version"], "1.2.3");
        // A default-constructed Sdk must also carry the discriminator.
        assert_eq!(
            serde_json::to_value(Sdk::default()).unwrap()["type"],
            "rust"
        );
    }

    #[test]
    fn platform_type_is_os_typed() {
        let env = Environment::detect("1.0.0");
        let os = env.platform.os_type;
        // Assert membership only on the platforms we actually target/CI, rather
        // than `contains(..) || !is_empty()` — that disjunct is always satisfied
        // by the second clause, so it would pass for "ios" or any garbage.
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        assert!(
            ["linux", "windows", "macos"].contains(&os.as_str()),
            "platform.type must be OS-typed (linux/windows/macos), got {os}"
        );
        // Everywhere else we only require a non-empty identifier.
        assert!(!os.is_empty(), "platform.type must never be empty");
    }

    #[test]
    fn jailbreak_is_emitted_because_the_backend_sums_it() {
        // Not a nicety. The appserver does
        //     stats.jailbreak = (stats.jailbreak || 0)
        //                     + (env.platform.jailbreak && 1);
        // and in JS `undefined && 1` evaluates to `undefined`, so an absent
        // value turns the running total into NaN. Mongoose then rejects the
        // entire issue document ("Cast to Number failed for value \"NaN\" ...
        // at path \"statistics.jailbreak\"", code 99006) and the crash report
        // is thrown away. Verified against a live deployment: the same report
        // is rejected without this field and accepted with it.
        let env = Environment::detect("1.0.0");
        let v = serde_json::to_value(&env).unwrap();
        assert!(
            v["platform"].get("jailbreak").is_some(),
            "platform.jailbreak must be PRESENT, not skipped — an absent value \
             makes the backend's running total NaN and the report is rejected"
        );
        assert_eq!(
            v["platform"]["jailbreak"], false,
            "desktop targets have no jailbreak/root notion, so false is a fact"
        );
    }

    #[test]
    fn host_facts_populate_the_platform_block() {
        let facts = HostFacts {
            os_version: Some("15.3.1".into()),
            os_release_name: Some("macOS 15.3.1 Sequoia".into()),
            os_build: Some("24D70".into()),
            kernel_version: Some("24.3.0".into()),
            memory_total: Some(32768),
            hardware_model: Some("MacBookPro18,3".into()),
            hardware_manufacturer: Some("Apple".into()),
            chipset: Some("Apple M1 Pro".into()),
            boot_time: Some(1_700_000_000_000),
            device_id: Some("6f1c0b52-2d47-4a57-9d1e-3f0e8f7b2a10".into()),
            app_uptime_s: Some(3),
            volatile: VolatileFacts {
                memory_free: Some(4096),
                disk_total: Some(500000),
                disk_free: Some(120000),
                locale: Some("en_US".into()),
                locale_extended_info: Some(LocaleExtendedInfo {
                    chosen_locales: vec!["en-US".into(), "de-DE".into()],
                    format_locale: Some("de_DE".into()),
                    display_locale: Some("en_US".into()),
                }),
                utc_offset: Some(-300),
                battery: Some(87.0),
                charging: Some(true),
                low_power_mode: Some(false),
                screen: Some(Screen {
                    display_id: 0,
                    width: Some(1512),
                    height: Some(982),
                    width_px: 3024,
                    height_px: 1964,
                    scale: Some(2.0),
                }),
                screens: vec![Screen::default()],
                debugger_attached: Some(false),
            },
            ..Default::default()
        };
        let v = serde_json::to_value(Environment::detect_with(
            "1.0.0",
            &facts,
            &AppIdentity::default(),
        ))
        .unwrap();

        assert_eq!(v["platform"]["version"], "15.3.1");
        assert_eq!(v["platform"]["release_name"], "macOS 15.3.1 Sequoia");
        assert_eq!(v["platform"]["build"], "24D70");
        assert_eq!(v["platform"]["kernel_version"], "24.3.0");
        assert_eq!(v["platform"]["memory_total"], 32768);
        assert_eq!(v["platform"]["memory_free"], 4096);
        assert_eq!(v["platform"]["disk_total"], 500000);
        assert_eq!(v["platform"]["disk_free"], 120000);
        assert_eq!(v["platform"]["locale"], "en_US");
        assert_eq!(
            v["platform"]["locale_extended_info"],
            serde_json::json!({
                "chosen_locales": ["en-US", "de-DE"],
                "format_locale": "de_DE",
                "display_locale": "en_US"
            })
        );
        // Negative: west of UTC. The sign convention is the contract's ("minutes
        // east"), so pin it here rather than only in the host crate.
        assert_eq!(v["platform"]["utc_offset"], -300);
        assert_eq!(v["hardware"]["model"], "MacBookPro18,3");
        assert_eq!(v["hardware"]["manufacturer"], "Apple");
        assert_eq!(v["hardware"]["chipset"], "Apple M1 Pro");
        assert_eq!(v["hardware"]["boot_time"], 1_700_000_000_000i64);
        assert_eq!(v["hardware"]["battery"], 87.0);
        assert_eq!(v["hardware"]["charging"], true);
        assert_eq!(v["hardware"]["low_power_mode"], false);
        assert_eq!(
            v["hardware"]["screen"],
            serde_json::json!({
                "display_id": 0, "width": 1512, "height": 982,
                "width_px": 3024, "height_px": 1964, "scale": 2.0
            })
        );
        assert_eq!(v["hardware"]["screens"].as_array().unwrap().len(), 1);
        assert_eq!(v["app"]["uptime_s"], 3);
        assert_eq!(v["app"]["locale"], "en_US");
        assert_eq!(v["app"]["debugger_attached"], false);
    }

    #[test]
    fn every_emitted_key_is_one_the_backend_declares() {
        // The appserver's EnvironmentSchema is strict: an undeclared key is
        // dropped on ingest, so sending one is dead weight at best. This list
        // mirrors code/components/shared/dao/models/_environment.js.
        const DECLARED: &[(&str, &[&str])] = &[
            (
                "platform",
                &[
                    "type",
                    "version",
                    "release_name",
                    "sdk_extension_version",
                    "build",
                    "kernel_version",
                    "jailbreak",
                    "utc_offset",
                    "memory_total",
                    "memory_free",
                    "disk_total",
                    "disk_free",
                    "os",
                    "arch",
                    "locale",
                    "locale_extended_info",
                    "supported_abis",
                ],
            ),
            (
                "hardware",
                &[
                    "manufacturer",
                    "model",
                    "arch",
                    "model_name",
                    "android_id",
                    "device_id",
                    "device_id2",
                    "device_id3",
                    "name",
                    "chipset",
                    "cpu_count",
                    "max_touch_points",
                    "form_factors",
                    "boot_time",
                    "battery",
                    "charging",
                    "low_power_mode",
                    "wifi",
                    "carrier",
                    "network",
                    "screen",
                    "screens",
                    "gpu",
                ],
            ),
            (
                "app",
                &[
                    "package_id",
                    "version",
                    "build",
                    "installer",
                    "debuggable",
                    "debugger_attached",
                    "instant",
                    "extension",
                    "locale",
                    "build_type",
                    "build_flavor",
                    "debug",
                    "is_split_apks",
                    "is_app_bubble",
                    "app_locale",
                    "distribution",
                    "mdm_config",
                    "uptime_s",
                    "conflicts",
                    "permissions",
                    "DTXcode",
                    "DTSDKName",
                    "android_sdk",
                ],
            ),
            ("sdk", &["type", "build", "version", "options", "wrapper"]),
        ];
        let mut env = Environment::detect("1.0.0");
        env.platform.release_name = Some("x".into());
        env.platform.build = Some("x".into());
        env.platform.locale_extended_info = Some(LocaleExtendedInfo::default());
        env.platform.supported_abis = Some(vec![]);
        env.app.uptime_s = Some(1);
        env.app.debugger_attached = Some(true);
        env.app.debug = Some(true);
        env.app.extension = Some(false);
        env.app.locale = Some("x".into());
        env.app.dt_xcode = Some("x".into());
        env.app.dt_sdk_name = Some("x".into());
        env.hardware.chipset = Some("x".into());
        env.hardware.boot_time = Some(1);
        env.hardware.battery = Some(1.0);
        env.hardware.charging = Some(true);
        env.hardware.low_power_mode = Some(true);
        env.hardware.device_id = Some("x".into());
        env.hardware.screen = Some(Screen::default());
        env.hardware.screens = vec![Screen::default()];
        env.hardware.gpu = Some(Gpu::default());
        let v = serde_json::to_value(&env).unwrap();
        for (block, keys) in DECLARED {
            for key in v[*block].as_object().unwrap().keys() {
                assert!(
                    keys.contains(&key.as_str()),
                    "{block}.{key} is not declared"
                );
            }
        }
        assert_eq!(v.as_object().unwrap().len(), 4, "only the four blocks");
    }

    #[test]
    fn the_hosts_identity_wins_and_the_platforms_fills_the_gaps() {
        let facts = HostFacts {
            platform_app: AppIdentity {
                package_id: Some("com.example.bundle".into()),
                version: Some("2.0".into()),
                build: Some("200".into()),
                debug: None,
            },
            ..Default::default()
        };
        let host = AppIdentity {
            version: Some("2.1".into()),
            ..Default::default()
        };
        let env = Environment::detect_with("1", &facts, &host);
        assert_eq!(env.app.package_id.as_deref(), Some("com.example.bundle"));
        assert_eq!(env.app.version.as_deref(), Some("2.1"));
        assert_eq!(env.app.build.as_deref(), Some("200"));
    }

    #[test]
    fn a_fresh_sample_replaces_the_launch_values() {
        let mut env = Environment::detect_with(
            "1",
            &HostFacts {
                volatile: VolatileFacts {
                    memory_free: Some(100),
                    battery: Some(50.0),
                    ..Default::default()
                },
                ..Default::default()
            },
            &AppIdentity::default(),
        );
        env.apply_volatile(&VolatileFacts {
            memory_free: Some(7),
            ..Default::default()
        });
        assert_eq!(env.platform.memory_free, Some(7));
        assert_eq!(env.hardware.battery, None, "an unreadable fact is cleared");
    }

    #[test]
    fn a_recovered_session_keeps_its_identity_but_not_this_runs_readings() {
        let launch = || {
            let mut env = Environment::detect_with(
                "1",
                &HostFacts {
                    device_id: Some("this-install".into()),
                    boot_time: Some(1_000),
                    volatile: VolatileFacts {
                        memory_free: Some(3200),
                        disk_free: Some(9000),
                        disk_total: Some(10000),
                        battery: Some(80.0),
                        charging: Some(true),
                        low_power_mode: Some(false),
                        debugger_attached: Some(true),
                        locale: Some("de_DE".into()),
                        ..Default::default()
                    },
                    app_uptime_s: Some(2),
                    ..Default::default()
                },
                &AppIdentity {
                    version: Some("2.0".into()),
                    debug: Some(false),
                    ..Default::default()
                },
            );
            env.apply_volatile(&VolatileFacts {
                memory_free: Some(3200),
                disk_free: Some(9000),
                disk_total: Some(10000),
                battery: Some(80.0),
                charging: Some(true),
                low_power_mode: Some(false),
                debugger_attached: Some(true),
                locale: Some("de_DE".into()),
                ..Default::default()
            });
            env
        };
        let mut env = launch();
        let saved = App {
            version: Some("1.0".into()),
            debug: Some(true),
            uptime_s: Some(1),
            locale: Some("en_US".into()),
            debugger_attached: Some(false),
            ..Default::default()
        };
        env.for_recovered_session(Some(saved), true, 2_000);
        assert_eq!(
            env.app.version.as_deref(),
            Some("1.0"),
            "the release that died"
        );
        assert_eq!(env.app.debug, Some(true));
        assert_eq!(env.app.locale, env.platform.locale, "locales stay equal");
        assert_eq!(env.app.locale.as_deref(), Some("de_DE"));
        for (name, cleared) in [
            ("memory_free", env.platform.memory_free.is_none()),
            ("disk_free", env.platform.disk_free.is_none()),
            ("battery", env.hardware.battery.is_none()),
            ("charging", env.hardware.charging.is_none()),
            ("low_power_mode", env.hardware.low_power_mode.is_none()),
            ("debugger_attached", env.app.debugger_attached.is_none()),
            ("uptime_s", env.app.uptime_s.is_none()),
        ] {
            assert!(cleared, "{name} describes this run, not the crash");
        }
        assert_eq!(env.platform.disk_total, Some(10000), "slow-moving: kept");
        assert_eq!(env.hardware.device_id.as_deref(), Some("this-install"));

        // No saved identity: this run's; another directory: no installation id.
        let mut env = launch();
        env.for_recovered_session(None, false, 2_000);
        assert_eq!(env.app.version.as_deref(), Some("2.0"));
        assert_eq!(env.hardware.device_id, None);
        assert_eq!(
            env.hardware.boot_time,
            Some(1_000),
            "booted before the crash"
        );

        // Rebooted since the session ended: this boot is not the crash's.
        let mut env = launch();
        env.for_recovered_session(None, true, 500);
        assert_eq!(env.hardware.boot_time, None);
    }

    #[test]
    fn a_probed_jailbreak_answer_replaces_the_desktop_default() {
        let facts = HostFacts {
            jailbreak: Some(true),
            ..Default::default()
        };
        let env = Environment::detect_with("1", &facts, &AppIdentity::default());
        assert_eq!(env.platform.jailbreak, Some(true));
    }

    #[test]
    fn absent_host_facts_are_omitted_rather_than_nulled() {
        // An embedder building without the telemetry feature still gets a valid
        // environment; the keys simply are not there. Emitting nulls would make
        // consumers distinguish "unknown" from "absent" for no gain.
        let v = serde_json::to_value(Environment::detect("1.0.0")).unwrap();
        let platform = v["platform"].as_object().unwrap();

        for key in [
            "version",
            "kernel_version",
            "memory_total",
            "memory_free",
            "disk_total",
            "disk_free",
            "locale",
            "utc_offset",
        ] {
            assert!(
                !platform.contains_key(key),
                "{key} should be omitted, not null"
            );
        }
        let hardware = v["hardware"].as_object().unwrap();
        assert!(!hardware.contains_key("model"));
        assert!(!hardware.contains_key("manufacturer"));
    }

    #[test]
    fn detect_is_detect_with_no_facts() {
        let a = serde_json::to_value(Environment::detect("9.9.9")).unwrap();
        let b = serde_json::to_value(Environment::detect_with(
            "9.9.9",
            &HostFacts::default(),
            &AppIdentity::default(),
        ))
        .unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn app_identity_uses_the_keys_the_backend_actually_stores() {
        // package_id / version / build are what iOS and Android send and what
        // the schema keeps. `name` and `path` — which this SDK used to send —
        // exist in neither, so they were discarded on ingest.
        let app = AppIdentity {
            package_id: Some("com.example.app".into()),
            version: Some("1.4.2".into()),
            build: Some("42".into()),
            debug: None,
        };
        let v = serde_json::to_value(Environment::detect_with(
            "1.0.0",
            &HostFacts::default(),
            &app,
        ))
        .unwrap();

        assert_eq!(v["app"]["package_id"], "com.example.app");
        assert_eq!(v["app"]["version"], "1.4.2");
        assert_eq!(v["app"]["build"], "42");
        let app_obj = v["app"].as_object().unwrap();
        assert!(
            !app_obj.contains_key("name"),
            "`name` is not in the shared schema"
        );
        assert!(
            !app_obj.contains_key("path"),
            "`path` is not in the shared schema"
        );
    }

    #[test]
    fn package_id_falls_back_to_the_executable_name() {
        // The nearest thing a Rust binary has to a bundle id, so an app that
        // configures nothing is still identifiable.
        let v = serde_json::to_value(Environment::detect("1.0.0")).unwrap();
        let package_id = v["app"]["package_id"].as_str().unwrap_or("");
        assert!(!package_id.is_empty(), "expected the executable name");
    }

    #[test]
    fn an_unset_app_version_is_omitted_not_invented() {
        let v = serde_json::to_value(Environment::detect("1.0.0")).unwrap();
        let app = v["app"].as_object().unwrap();
        assert!(!app.contains_key("version"));
        assert!(!app.contains_key("build"));
    }
}
