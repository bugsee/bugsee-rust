//! The option keys of the header: what each one holds, its range, its default and
//! whether this build has it.

/// What a key holds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Type {
    /// Text.
    Text,
    /// A file-system path.
    Path,
    Bool,
    /// An integer in this range, both ends included.
    Int(i64, i64),
    /// `capture.crash-signals`: a set of `BUGSEE_CRASH_SIGNAL_*` bits.
    CrashSignals,
    /// A number in this range, both ends included.
    Double(f64, f64),
}

/// The value of a key the host has not set.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Initial {
    /// No value of its own: read back as `null`.
    Absent,
    Bool(bool),
    Int(i64),
    Double(f64),
}

pub(crate) const PREFIX: &str = "com.bugsee.option.";

/// Another name of the endpoint key, accepted wherever a key is given.
const ENDPOINT_ALIAS: &str = "$$ENDPOINT";

/// Durations in milliseconds are `uint32_t` in the header.
const MILLIS: Type = Type::Int(0, u32::MAX as i64);
const COUNT: Type = Type::Int(0, i64::MAX);

macro_rules! keys {
    ($($variant:ident: $name:literal, $type:expr, $default:expr, $planned:literal;)*) => {
        /// An option key the library knows.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub(crate) enum Key {
            $($variant,)*
        }

        /// What is known of one key.
        pub(crate) struct Spec {
            pub key: Key,
            /// The whole key, prefix included.
            pub name: &'static str,
            pub kind: Type,
            pub default: Initial,
            /// Marked `[planned]` in the header and not built: setting and reading
            /// it is `UNSUPPORTED`.
            pub planned: bool,
        }

        /// Every key, in the order of [`Key`].
        pub(crate) const KEYS: &[Spec] = &[
            $(Spec {
                key: Key::$variant,
                name: concat!("com.bugsee.option.", $name),
                kind: $type,
                default: $default,
                planned: $planned,
            },)*
        ];
    };
}

use Initial::{Absent, Bool as B, Double as D, Int as I};
use Type::{Bool, CrashSignals, Double, Int, Path, Text};

keys! {
    AppToken: "config.app-token", Text, Absent, false;
    Endpoint: "config.endpoint", Text, Absent, false;
    DataDir: "config.data-dir", Path, Absent, false;
    AppVersion: "config.app-version", Text, Absent, false;
    AppBuild: "config.app-build", Text, Absent, false;
    AppPackageId: "config.app-package-id", Text, Absent, false;
    AppDebug: "config.app-debug", Bool, Absent, false;
    HostSdkName: "host.sdk.name", Text, Absent, false;
    HostSdkVersion: "host.sdk.version", Text, Absent, false;
    HostSdkBuild: "host.sdk.build", Text, Absent, false;
    HostLanguage: "host.language", Text, Absent, false;
    HostRuntimeName: "host.runtime.name", Text, Absent, false;
    HostRuntimeVersion: "host.runtime.version", Text, Absent, false;
    HostWrapperName: "host.wrapper.name", Text, Absent, false;
    HostWrapperVersion: "host.wrapper.version", Text, Absent, false;
    DetectCrash: "detect.crash", Bool, B(true), false;
    CrashSignalSet: "capture.crash-signals", CrashSignals, I(128), false;
    DumpLevel: "capture.crash-dump-level", Int(0, 2), I(1), false;
    DetectExit: "detect.exit", Bool, B(true), false;
    DetectExitForkChildren: "detect.exit.fork-children", Bool, B(false), true;
    PanicReportFromHook: "detect.panic.report-from-hook", Bool, B(false), false;
    LaunchRecoveryBudget: "config.launch-recovery-budget", MILLIS, I(500), false;
    FlushAtExit: "config.flush-at-exit", MILLIS, I(0), false;
    EarlyExitHook: "config.early-exit-hook", Bool, B(false), true;
    Duration: "config.duration", Int(1, u32::MAX as i64), I(60), false;
    MaxCaptureBytes: "config.max-capture-bytes", COUNT, I(8 << 20), false;
    MaxCaptureEvents: "config.max-capture-events", COUNT, I(100_000), false;
    CaptureLogs: "capture.logs", Bool, B(true), false;
    CaptureLogsLevel: "capture.logs.level", Int(1, 5), I(5), false;
    CaptureBreadcrumbs: "capture.breadcrumbs", Bool, B(true), false;
    CaptureNetwork: "capture.network", Bool, B(true), false;
    NetworkBodySizeLimit: "capture.network.body-size-limit", COUNT, I(20480), false;
    SystemTelemetry: "capture.system-telemetry", Bool, B(true), false;
    Scrubbing: "config.scrubbing", Bool, B(true), false;
    RateLimiting: "config.rate-limiting", Bool, B(true), false;
    SampleRate: "config.sample-rate", Double(0.0, 1.0), D(1.0), false;
    ReportHandlerTimeout: "config.report-handler-callback-timeout", Int(1, 600), I(30), true;
    PolledCallbackWait: "config.polled-callback-wait", Int(0, 60_000), I(2000), true;
    TransportTimeout: "config.transport-timeout", Int(1000, 600_000), I(60_000), true;
    CrashPriority: "reporting.defaults.crash-priority", Int(1, 5), Absent, true;
    ErrorPriority: "reporting.defaults.error-priority", Int(1, 5), Absent, true;
    BugPriority: "reporting.defaults.bug-priority", Int(1, 5), Absent, true;
    MaxDataSize: "config.max-data-size", COUNT, Absent, true;
    MaxPendingReports: "config.max-pending-reports", COUNT, Absent, true;
    MaxPendingReportAge: "config.max-pending-report-age", COUNT, Absent, true;
    ReleaseHealth: "config.release-health", Bool, B(false), false;
    Performance: "performance.enabled", Bool, B(true), false;
    PerformanceSampleRate: "performance.sample-rate", Double(0.0, 1.0), D(1.0), false;
}

/// The key a caller means by `name`: the whole string, prefix included.
pub(crate) fn find(name: &[u8]) -> Option<&'static Spec> {
    let rest = name.strip_prefix(PREFIX.as_bytes())?;
    if rest == ENDPOINT_ALIAS.as_bytes() {
        return Some(&KEYS[Key::Endpoint as usize]);
    }
    KEYS.iter()
        .find(|spec| spec.name.as_bytes()[PREFIX.len()..] == *rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = include_str!("../include/bugsee.h");

    /// The registry is the header's key list: the same names, the same setter
    /// type, and `[planned]` where the header says so.
    #[test]
    fn the_registry_is_the_headers_list() {
        let from = HEADER.find("/* ---- Option keys").unwrap();
        let section = &HEADER[from..];
        let section = &section[..section.find("#endif /* BUGSEE_CDEF */").unwrap()];
        let mut names = Vec::new();
        // The comment above a group of keys speaks for the whole group.
        let mut comment = String::new();
        let mut after_define = false;
        let mut lines = section.lines();
        while let Some(line) = lines.next() {
            if line.starts_with("/*") {
                if after_define {
                    comment.clear();
                    after_define = false;
                }
                let mut block = line.to_owned();
                while !block.contains("*/") {
                    block.push(' ');
                    block.push_str(lines.next().unwrap().trim());
                }
                comment.push_str(&block);
            } else if let Some(rest) = line.strip_prefix("#define BUGSEE_OPTION_") {
                after_define = true;
                let name = rest.split('"').nth(1).unwrap();
                let spec = find(name.as_bytes()).unwrap_or_else(|| panic!("{name} is missing"));
                assert_eq!(spec.name, name);
                // The one comment that covers five keys of two setters names both.
                let kind = match spec.kind {
                    Type::Text => ["string", "string"],
                    Type::Path => ["path", "path"],
                    Type::Bool => ["bool", "bool"],
                    Type::Int(..) | Type::CrashSignals => ["int", "int"],
                    Type::Double(..) => ["double", "bool, default true; double"],
                };
                assert!(
                    kind.iter().any(|k| comment.contains(k)),
                    "{name}: {comment}"
                );
                assert_eq!(spec.planned, comment.contains("[planned]"), "{name}");
                names.push(name);
            }
        }
        assert_eq!(names.len(), KEYS.len());
        for (i, spec) in KEYS.iter().enumerate() {
            assert_eq!(spec.key as usize, i);
            assert!(names.contains(&spec.name), "{}", spec.name);
        }
    }

    #[test]
    fn a_key_is_the_whole_string() {
        assert_eq!(
            find(b"com.bugsee.option.config.data-dir").unwrap().key,
            Key::DataDir
        );
        assert_eq!(
            find(b"com.bugsee.option.$$ENDPOINT").unwrap().key,
            Key::Endpoint
        );
        for unknown in [
            &b"config.data-dir"[..],
            b"$$ENDPOINT",
            b"com.bugsee.option.",
            b"com.bugsee.option.config.data-dir ",
            b"com.bugsee.option.config.data-dir\0",
            b"COM.BUGSEE.OPTION.config.data-dir",
            b"",
        ] {
            assert!(find(unknown).is_none(), "{unknown:?}");
        }
    }

    /// Defaults are inside their own ranges.
    #[test]
    fn defaults_are_values_the_key_takes() {
        for spec in KEYS {
            match (spec.kind, spec.default) {
                (_, Initial::Absent) => {}
                (Type::Bool, Initial::Bool(_)) | (Type::CrashSignals, Initial::Int(_)) => {}
                (Type::Int(lo, hi), Initial::Int(v)) => {
                    assert!(lo <= v && v <= hi, "{}", spec.name)
                }
                (Type::Double(lo, hi), Initial::Double(v)) => assert!(lo <= v && v <= hi),
                other => panic!("{}: {other:?}", spec.name),
            }
        }
    }
}
