//! The options handle: values by key, and what a launch makes of them.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use bugsee::{CrashSignals, DumpLevel, LaunchOptions};
use serde::de::IgnoredAny;
use serde_json::Value as Json;

use crate::registry::{find, Initial, Key, Spec, Type, KEYS};
use crate::status::{Fail, INTERNAL, TYPE_MISMATCH, UNKNOWN_KEY, UNSUPPORTED};
use crate::text;

/// A value a handle holds.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    Text(String),
    Path(PathBuf),
    Bool(bool),
    Int(i64),
    Double(f64),
}

/// A value as a caller hands it over, before it is checked against its key.
pub(crate) enum Input<'a> {
    /// A string setter: `None` resets the key.
    Bytes(Option<&'a [u8]>),
    Bool(bool),
    Int(i64),
    Double(f64),
}

/// What a handle says about its host.
#[derive(Clone, Debug, Default)]
pub(crate) struct StartedHost {
    pub sdk_name: Option<String>,
    pub sdk_version: Option<String>,
    pub sdk_build: Option<String>,
    pub language: Option<String>,
    pub runtime_name: Option<String>,
    pub runtime_version: Option<String>,
    pub wrapper_name: Option<String>,
    pub wrapper_version: Option<String>,
}

/// The launch options under construction: plain memory behind `BugseeOptions *`.
#[derive(std::default::Default, Debug)]
pub(crate) struct Options {
    values: BTreeMap<Key, Value>,
}

/// The kinds of `capture.crash-signals` the header names (the same numbers on
/// every platform), and `BUGSEE_CRASH_SIGNAL_DEFAULT`.
const SIGNALS: [(i64, CrashSignals); 9] = [
    (1, CrashSignals::ABRT),
    (2, CrashSignals::SEGV),
    (4, CrashSignals::BUS),
    (8, CrashSignals::ILL),
    (16, CrashSignals::FPE),
    (32, CrashSignals::TRAP),
    (64, CrashSignals::SYS),
    (256, CrashSignals::QUIT),
    (512, CrashSignals::PIPE),
];
const SIGNAL_DEFAULT: i64 = 128;

/// The set a `capture.crash-signals` value stands for: bits nothing names are
/// dropped, a non-zero value with none left is the default set, and the default
/// bit stands alone.
fn crash_signals(value: i64) -> Result<CrashSignals, Fail> {
    if value == 0 {
        return Ok(CrashSignals::NONE);
    }
    let named = SIGNALS
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .fold(CrashSignals::NONE, |set, (_, kind)| set | *kind);
    if value & SIGNAL_DEFAULT != 0 {
        if named != CrashSignals::NONE {
            return Err(Fail::invalid(
                "BUGSEE_CRASH_SIGNAL_DEFAULT cannot be combined with a named kind",
            ));
        }
        return Ok(CrashSignals::DEFAULT);
    }
    Ok(if named == CrashSignals::NONE {
        CrashSignals::DEFAULT
    } else {
        named
    })
}

/// A key as it goes into a message: readable, and short whatever was passed.
fn shown(key: &[u8]) -> String {
    let cut = &key[..key.len().min(128)];
    String::from_utf8_lossy(cut)
        .chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// The key of a typed call, refused when unknown or not built.
fn lookup(key: &[u8]) -> Result<&'static Spec, Fail> {
    let spec = find(key)
        .ok_or_else(|| Fail::new(UNKNOWN_KEY, format!("unknown option key {}", shown(key))))?;
    if spec.planned {
        return Err(Fail::new(
            UNSUPPORTED,
            format!("{} is not available in this build yet", spec.name),
        ));
    }
    Ok(spec)
}

impl Options {
    /// Applies one typed setter.
    pub(crate) fn set(&mut self, key: &[u8], input: Input<'_>) -> Result<(), Fail> {
        let spec = lookup(key)?;
        let name = spec.name;
        let wrong_type = || Fail::new(TYPE_MISMATCH, format!("{name} takes another type"));
        let out_of_range = || Fail::invalid(format!("{name}: the value is out of range"));
        let value = match (spec.kind, input) {
            (Type::Text | Type::Path, Input::Bytes(None)) => {
                self.values.remove(&spec.key);
                return Ok(());
            }
            (Type::Text, Input::Bytes(Some(bytes))) => Value::Text(text::lossy(bytes)?),
            (Type::Path, Input::Bytes(Some(bytes))) => Value::Path(
                text::path(bytes)
                    .map_err(|f| Fail::new(f.status, format!("{name}: {}", f.message)))?,
            ),
            (Type::Bool, Input::Bool(v)) => Value::Bool(v),
            (Type::Int(lo, hi), Input::Int(v)) => {
                if !(lo..=hi).contains(&v) {
                    return Err(out_of_range());
                }
                Value::Int(v)
            }
            (Type::CrashSignals, Input::Int(v)) => {
                crash_signals(v)
                    .map_err(|f| Fail::new(f.status, format!("{name}: {}", f.message)))?;
                Value::Int(v)
            }
            (Type::Double(lo, hi), Input::Double(v)) => {
                // NaN is in no range.
                if !(lo..=hi).contains(&v) {
                    return Err(out_of_range());
                }
                Value::Double(v)
            }
            _ => return Err(wrong_type()),
        };
        self.values.insert(spec.key, value);
        Ok(())
    }

    /// Applies one member of a JSON object as the matching setter would; `null`
    /// resets its key.
    fn set_member(&mut self, key: &str, value: &str) -> Result<(), Fail> {
        let spec = lookup(key.as_bytes())?;
        // Read one member at a time: a number no type holds, or nesting past the
        // parser's limit, costs that member and not the whole object.
        let mut value: Json = serde_json::from_str(value)
            .map_err(|_| Fail::invalid(format!("{}: not a value the key takes", spec.name)))?;
        if let Json::String(s) = &mut value {
            if s.contains('\0') {
                *s = s.replace('\0', "\u{fffd}");
            }
        }
        let wrong_type = || Fail::new(TYPE_MISMATCH, format!("{} takes another type", spec.name));
        let input = match (spec.kind, &value) {
            (_, Json::Null) => {
                self.values.remove(&spec.key);
                return Ok(());
            }
            (Type::Text | Type::Path, Json::String(s)) => Input::Bytes(Some(s.as_bytes())),
            (Type::Bool, Json::Bool(v)) => Input::Bool(*v),
            (Type::Int(..) | Type::CrashSignals, Json::Number(n)) => {
                Input::Int(whole(n).ok_or_else(|| {
                    Fail::invalid(format!("{}: not a whole number in range", spec.name))
                })?)
            }
            (Type::Double(..), Json::Number(n)) => {
                Input::Double(n.as_f64().ok_or_else(wrong_type)?)
            }
            _ => return Err(wrong_type()),
        };
        // A string member reaches a path as text: JSON cannot carry raw bytes.
        self.set(spec.name.as_bytes(), input)
    }

    /// Applies a whole JSON object, in the order of its members. Returns how many
    /// were skipped and why the first of them was. Nothing is applied when the
    /// text is not a JSON object.
    pub(crate) fn set_json(&mut self, bytes: &[u8]) -> Result<(u32, Option<Fail>), Fail> {
        let text = repair_surrogates(text::lossy(bytes)?)?;
        let members = members(&text)?;
        let mut skipped = 0u32;
        let mut first = None;
        for (key, value) in members {
            let key = key.replace('\0', "\u{fffd}");
            if let Err(mut fail) = self.set_member(&key, value) {
                // Out of memory is the call's failure, as with the typed setters,
                // and not something about the member.
                if fail.status == INTERNAL {
                    return Err(fail);
                }
                skipped = skipped.saturating_add(1);
                // Named as the document writes it (a key may have another name).
                let written = shown(key.as_bytes());
                if !fail.message.contains(&written) {
                    fail.message = format!("{written}: {}", fail.message);
                }
                first.get_or_insert(fail);
            }
        }
        Ok((skipped, first))
    }

    /// The value of `key` as JSON text, its default when the host set none.
    pub(crate) fn get_json(&self, key: &[u8]) -> Result<String, Fail> {
        let spec = lookup(key)?;
        let json = match self.values.get(&spec.key) {
            Some(Value::Text(s)) => Json::from(s.as_str()),
            Some(Value::Path(p)) => Json::from(p.to_string_lossy().into_owned()),
            Some(Value::Bool(v)) => Json::from(*v),
            Some(Value::Int(v)) => Json::from(*v),
            Some(Value::Double(v)) => Json::from(*v),
            None => match spec.default {
                Initial::Absent => Json::Null,
                Initial::Bool(v) => Json::from(v),
                Initial::Int(v) => Json::from(v),
                Initial::Double(v) => Json::from(v),
            },
        };
        Ok(json.to_string())
    }

    /// A start needs an application token.
    pub(crate) fn require_token(&self) -> Result<(), Fail> {
        match self.values.get(&Key::AppToken) {
            Some(Value::Text(token)) if !token.is_empty() => Ok(()),
            _ => Err(Fail::invalid("the options carry no application token")),
        }
    }

    /// The `host.*` keys the handle holds.
    pub(crate) fn host(&self) -> StartedHost {
        let text = |key| match self.values.get(&key) {
            Some(Value::Text(text)) => Some(text.clone()),
            _ => None,
        };
        StartedHost {
            sdk_name: text(Key::HostSdkName),
            sdk_version: text(Key::HostSdkVersion),
            sdk_build: text(Key::HostSdkBuild),
            language: text(Key::HostLanguage),
            runtime_name: text(Key::HostRuntimeName),
            runtime_version: text(Key::HostRuntimeVersion),
            wrapper_name: text(Key::HostWrapperName),
            wrapper_version: text(Key::HostWrapperVersion),
        }
    }

    /// What the core is launched with: only what the host set, the rest stays the
    /// core's own default.
    pub(crate) fn launch_options(&self) -> LaunchOptions {
        let token = match self.values.get(&Key::AppToken) {
            Some(Value::Text(token)) => token.as_str(),
            _ => "",
        };
        let mut o = LaunchOptions::new(token);
        for spec in KEYS {
            if let Some(value) = self.values.get(&spec.key) {
                o = apply(o, spec.key, value);
            }
        }
        // Whatever the other keys say: no crash reporting, no native capture, no
        // panic observer and no report of an abnormal exit.
        if self.values.get(&Key::DetectCrash) == Some(&Value::Bool(false)) {
            o = o
                .crash_signals(CrashSignals::NONE)
                .__observe_panics(false)
                .__report_abnormal_exits(false);
        }
        if let Some(Value::Text(name)) = self.values.get(&Key::HostWrapperName) {
            let version = match self.values.get(&Key::HostWrapperVersion) {
                Some(Value::Text(version)) => Some(version.as_str()),
                _ => None,
            };
            o = o.__sdk_wrapper(name, version);
        }
        o
    }
}

/// One set value on the core's options.
fn apply(o: LaunchOptions, key: Key, value: &Value) -> LaunchOptions {
    use Value::{Bool, Double, Int, Path, Text};
    let millis = |v: i64| Duration::from_millis(v.unsigned_abs());
    match (key, value) {
        (Key::DetectExit, Bool(v)) => o.__report_abnormal_exits(*v),
        (Key::Endpoint, Text(v)) => o.endpoint(v.as_str()),
        (Key::DataDir, Path(v)) => o.data_dir(v.clone()),
        (Key::AppVersion, Text(v)) => o.app_version(v.as_str()),
        (Key::AppBuild, Text(v)) => o.app_build(v.as_str()),
        (Key::AppPackageId, Text(v)) => o.app_package_id(v.as_str()),
        (Key::AppDebug, Bool(v)) => o.app_debug(*v),
        (Key::CrashSignalSet, Int(v)) => match crash_signals(*v) {
            Ok(set) => o.crash_signals(set),
            Err(_) => o,
        },
        (Key::DumpLevel, Int(v)) => o.dump_level(match v {
            0 => DumpLevel::Off,
            2 => DumpLevel::Stacks,
            _ => DumpLevel::Minimal,
        }),
        (Key::PanicReportFromHook, Bool(v)) => o.report_panics_from_hook(*v),
        (Key::LaunchRecoveryBudget, Int(v)) => o.launch_recovery_budget(millis(*v)),
        // 0 is off, which is the core's default.
        (Key::FlushAtExit, Int(v)) if *v > 0 => o.flush_at_exit(millis(*v)),
        (Key::Duration, Int(v)) => o.max_window(Duration::from_secs(v.unsigned_abs())),
        (Key::MaxCaptureBytes, Int(v)) => o.max_bytes(v.unsigned_abs()),
        (Key::MaxCaptureEvents, Int(v)) => o.max_events(v.unsigned_abs()),
        (Key::SystemTelemetry, Bool(v)) => o.system_telemetry(*v),
        (Key::Scrubbing, Bool(false)) => o.disable_scrubbing(),
        (Key::RateLimiting, Bool(false)) => o.disable_rate_limiting(),
        (Key::SampleRate, Double(v)) => o.sample_rate(*v),
        (Key::ReleaseHealth, Bool(v)) => o.release_health(*v),
        // The token is given to `LaunchOptions::new`; the host keys, the capture
        // switches, abnormal-exit detection and performance are held for the
        // calls that will use them: the core has no launch option for them.
        _ => o,
    }
}

/// A JSON number with no fractional part, as an integer.
fn whole(n: &serde_json::Number) -> Option<i64> {
    n.as_i64().or_else(|| {
        let f = n.as_f64()?;
        // 2^63 itself does not fit; every smaller whole f64 converts exactly.
        let limit = 9_223_372_036_854_775_808.0;
        (n.as_u64().is_none() && f.fract() == 0.0 && f >= -limit && f < limit).then_some(f as i64)
    })
}

/// The members of a JSON object, in the order they are written, each value still as
/// its text. The parser checks the syntax of the whole document first, without
/// building any value, so that the split below can rely on it.
fn members(text: &str) -> Result<Vec<(String, &str)>, Fail> {
    // The parser's own message quotes the input, which may hold the token.
    let not_an_object = |e: Option<serde_json::Error>| {
        let place = e.map_or_else(String::new, |e| {
            format!(" (line {}, column {})", e.line(), e.column())
        });
        Fail::invalid(format!("not a JSON object{place}"))
    };
    serde_json::from_str::<IgnoredAny>(text).map_err(|e| not_an_object(Some(e)))?;
    let space = [' ', '\t', '\n', '\r'];
    let mut rest = text
        .trim_matches(space)
        .strip_prefix('{')
        .and_then(|t| t.strip_suffix('}'))
        .ok_or_else(|| not_an_object(None))?
        .trim_start_matches(space);
    let mut members = Vec::new();
    while !rest.is_empty() {
        let colon = end_of_value(rest, b':');
        let key = rest[..colon].trim_end_matches(space);
        let key = serde_json::from_str(key).map_err(|e| not_an_object(Some(e)))?;
        rest = rest.get(colon + 1..).unwrap_or_default();
        let comma = end_of_value(rest, b',');
        members.try_reserve(1).map_err(|_| Fail::out_of_memory())?;
        members.push((key, rest[..comma].trim_matches(space)));
        rest = rest
            .get(comma + 1..)
            .unwrap_or_default()
            .trim_start_matches(space);
    }
    Ok(members)
}

/// Where the first `end` outside every string, array and object is in `text`, which
/// is part of a well-formed document; its length when there is none.
fn end_of_value(text: &str, end: u8) -> usize {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for (i, byte) in text.bytes().enumerate() {
        if in_string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ if byte == end && depth == 0 => return i,
            _ => {}
        }
    }
    text.len()
}

/// The code unit of a `\uXXXX` escape starting at `at`.
fn escape_at(bytes: &[u8], at: usize) -> Option<u16> {
    let hex = bytes.get(at..at + 6)?.strip_prefix(b"\\u")?;
    u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
}

/// Replaces each escape of an unpaired surrogate inside a JSON string with the
/// escape of U+FFFD: such a document is repaired, not refused. Python and
/// JavaScript write them for bytes that are no text.
pub(crate) fn repair_surrogates(mut text: String) -> Result<String, Fail> {
    let bytes = text.as_bytes();
    let mut lone = Vec::new();
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => in_string = !in_string,
            b'\\' if in_string => match escape_at(bytes, i) {
                Some(0xd800..=0xdbff)
                    if matches!(escape_at(bytes, i + 6), Some(0xdc00..=0xdfff)) =>
                {
                    i += 12;
                    continue;
                }
                Some(0xd800..=0xdfff) => {
                    lone.try_reserve(1).map_err(|_| Fail::out_of_memory())?;
                    lone.push(i);
                    i += 6;
                    continue;
                }
                // Any other escape: the next byte is part of it.
                _ => {
                    i += 2;
                    continue;
                }
            },
            _ => {}
        }
        i += 1;
    }
    // Both escapes are six bytes long, so the places found stay where they are.
    for at in lone {
        text.replace_range(at..at + 6, "\\ufffd");
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::INVALID_ARGUMENT;
    use serde_json::json;

    fn key(short: &str) -> Vec<u8> {
        format!("com.bugsee.option.{short}").into_bytes()
    }

    fn set(o: &mut Options, short: &str, input: Input<'_>) -> Result<(), i32> {
        o.set(&key(short), input).map_err(|f| f.status)
    }

    fn get(o: &Options, short: &str) -> Json {
        serde_json::from_str(&o.get_json(&key(short)).unwrap()).unwrap()
    }

    fn described(o: &Options) -> Json {
        o.launch_options().__describe()
    }

    /// With nothing set the core is launched with its own defaults, and what a
    /// handle reads back as the default is what the core really does.
    #[test]
    fn the_defaults_are_the_cores() {
        let o = Options::default();
        let core = LaunchOptions::new("").__describe();
        assert_eq!(described(&o), core);
        for (short, field) in [
            ("config.max-capture-bytes", "max_bytes"),
            ("config.max-capture-events", "max_events"),
            ("capture.system-telemetry", "system_telemetry"),
            ("detect.panic.report-from-hook", "report_panics_from_hook"),
            ("config.sample-rate", "sample_rate"),
            ("config.scrubbing", "scrubbing"),
            ("config.rate-limiting", "rate_limiting"),
            ("config.release-health", "release_health"),
            ("config.launch-recovery-budget", "launch_recovery_budget_ms"),
        ] {
            assert_eq!(get(&o, short), core[field], "{short}");
        }
        assert_eq!(
            get(&o, "config.duration").as_u64().unwrap() * 1000,
            core["max_window_ms"]
        );
        assert_eq!(core["flush_at_exit_ms"], Json::Null);
        assert_eq!(get(&o, "config.flush-at-exit"), 0);
        assert_eq!(core["crash_signals"], CrashSignals::DEFAULT.bits());
        assert_eq!(get(&o, "capture.crash-signals"), SIGNAL_DEFAULT);
        assert_eq!(core["dump_level"], "Minimal");
        assert_eq!(get(&o, "capture.crash-dump-level"), 1);
    }

    #[test]
    fn every_mapped_key_reaches_the_core() {
        let mut o = Options::default();
        for (short, value) in [
            ("config.app-token", "tok"),
            ("config.endpoint", "http://127.0.0.1:1"),
            ("config.app-version", "1.2"),
            ("config.app-build", "34"),
            ("config.app-package-id", "com.example.app"),
        ] {
            set(&mut o, short, Input::Bytes(Some(value.as_bytes()))).unwrap();
        }
        set(&mut o, "config.data-dir", Input::Bytes(Some(b"/d"))).unwrap();
        set(&mut o, "config.app-debug", Input::Bool(true)).unwrap();
        for (short, v) in [
            ("config.duration", 7),
            ("config.max-capture-bytes", 1000),
            ("config.max-capture-events", 11),
            ("capture.crash-dump-level", 2),
            ("capture.crash-signals", 1 | 8),
            ("config.flush-at-exit", 250),
            ("config.launch-recovery-budget", 0),
        ] {
            set(&mut o, short, Input::Int(v)).unwrap();
        }
        for short in ["detect.panic.report-from-hook", "config.release-health"] {
            set(&mut o, short, Input::Bool(true)).unwrap();
        }
        for short in [
            "capture.system-telemetry",
            "config.scrubbing",
            "config.rate-limiting",
        ] {
            set(&mut o, short, Input::Bool(false)).unwrap();
        }
        set(&mut o, "config.sample-rate", Input::Double(0.25)).unwrap();
        assert_eq!(
            described(&o),
            json!({
                "app_token": "tok",
                "endpoint": "http://127.0.0.1:1",
                "data_dir": b"/d",
                "app_version": "1.2",
                "app_build": "34",
                "app_package_id": "com.example.app",
                "app_debug": true,
                "max_window_ms": 7000,
                "max_bytes": 1000,
                "max_events": 11,
                "crash_signals": (CrashSignals::ABRT | CrashSignals::ILL).bits(),
                "dump_level": "Stacks",
                "report_panics_from_hook": true,
                "system_telemetry": false,
                "sample_rate": 0.25,
                "scrubbing": false,
                "rate_limiting": false,
                "release_health": true,
                "flush_at_exit_ms": 250,
                "launch_recovery_budget_ms": 0,
                "report_abnormal_exits": true,
                "observe_panics": true,
                "sdk_wrapper": null,
            })
        );
    }

    #[test]
    fn detect_crash_off_turns_native_capture_off_in_either_order() {
        for first in [true, false] {
            let mut o = Options::default();
            let signals = |o: &mut Options| set(o, "capture.crash-signals", Input::Int(1)).unwrap();
            let off = |o: &mut Options| set(o, "detect.crash", Input::Bool(false)).unwrap();
            if first {
                off(&mut o);
                signals(&mut o);
            } else {
                signals(&mut o);
                off(&mut o);
            }
            assert_eq!(described(&o)["crash_signals"], 0);
            assert_eq!(described(&o)["observe_panics"], false);
            assert_eq!(described(&o)["report_abnormal_exits"], false);
        }
    }

    #[test]
    fn abnormal_exits_and_the_wrapper_reach_the_core() {
        let mut o = Options::default();
        set(&mut o, "detect.exit", Input::Bool(false)).unwrap();
        set(&mut o, "host.wrapper.name", Input::Bytes(Some(b"shell"))).unwrap();
        assert_eq!(described(&o)["report_abnormal_exits"], false);
        assert_eq!(described(&o)["observe_panics"], true);
        assert_eq!(described(&o)["sdk_wrapper"], json!({"type": "shell"}));
        set(&mut o, "host.wrapper.version", Input::Bytes(Some(b"2"))).unwrap();
        assert_eq!(
            described(&o)["sdk_wrapper"],
            json!({"type": "shell", "version": "2"})
        );
    }

    #[test]
    fn the_crash_signal_bits() {
        let set_of = |v: i64| crash_signals(v).map_err(|f| f.status);
        assert_eq!(set_of(0), Ok(CrashSignals::NONE));
        assert_eq!(set_of(128), Ok(CrashSignals::DEFAULT));
        // Unknown bits are dropped, wherever they are.
        assert_eq!(set_of(1 | 1 << 20 | 1 << 62), Ok(CrashSignals::ABRT));
        assert_eq!(set_of(128 | 1 << 40), Ok(CrashSignals::DEFAULT));
        // Nothing known but not zero: the default set.
        assert_eq!(set_of(1 << 7 << 4), Ok(CrashSignals::DEFAULT));
        assert_eq!(set_of(i64::MIN), Ok(CrashSignals::DEFAULT));
        // 63 is the six fault kinds, 0x7F adds SYS, the opt-in kinds are added by hand.
        let six = set_of(63).unwrap();
        assert!(!six.contains(CrashSignals::SYS));
        assert_eq!(set_of(0x7f).unwrap(), six | CrashSignals::SYS);
        assert_eq!(
            set_of(0x7f | 256 | 512).unwrap(),
            six | CrashSignals::SYS | CrashSignals::QUIT | CrashSignals::PIPE
        );
        for combined in [128 | 1, 128 | 256, -1] {
            assert_eq!(set_of(combined), Err(INVALID_ARGUMENT), "{combined}");
        }
    }

    #[test]
    fn typed_setters_check_key_type_and_range() {
        let mut o = Options::default();
        assert_eq!(
            set(&mut o, "config.nonsense", Input::Bool(true)),
            Err(UNKNOWN_KEY)
        );
        assert_eq!(
            set(&mut o, "config.duration", Input::Bool(true)),
            Err(TYPE_MISMATCH)
        );
        assert_eq!(
            set(&mut o, "config.duration", Input::Bytes(None)),
            Err(TYPE_MISMATCH)
        );
        assert_eq!(
            set(&mut o, "config.app-token", Input::Int(1)),
            Err(TYPE_MISMATCH)
        );
        assert_eq!(
            set(&mut o, "config.sample-rate", Input::Int(1)),
            Err(TYPE_MISMATCH)
        );
        for (short, bad) in [
            ("config.duration", 0),
            ("config.duration", -1),
            ("capture.crash-dump-level", 3),
            ("capture.logs.level", 0),
            ("capture.logs.level", 6),
            ("config.flush-at-exit", -1),
            ("config.launch-recovery-budget", i64::from(u32::MAX) + 1),
            ("config.max-capture-bytes", -1),
        ] {
            assert_eq!(
                set(&mut o, short, Input::Int(bad)),
                Err(INVALID_ARGUMENT),
                "{short} {bad}"
            );
        }
        for bad in [-0.1, 1.5, f64::NAN, f64::INFINITY] {
            assert_eq!(
                set(&mut o, "config.sample-rate", Input::Double(bad)),
                Err(INVALID_ARGUMENT)
            );
        }
        assert_eq!(o.values, BTreeMap::new(), "a refused call changes nothing");
    }

    #[test]
    fn a_planned_key_is_unsupported_for_every_call() {
        let mut o = Options::default();
        for spec in KEYS.iter().filter(|s| s.planned) {
            let name = spec.name.as_bytes();
            for input in [Input::Bytes(None), Input::Int(1), Input::Bool(true)] {
                assert_eq!(o.set(name, input).unwrap_err().status, UNSUPPORTED);
            }
            assert_eq!(o.get_json(name).unwrap_err().status, UNSUPPORTED);
        }
        let (skipped, first) = o
            .set_json(br#"{"com.bugsee.option.config.transport-timeout": null}"#)
            .unwrap();
        assert_eq!((skipped, first.unwrap().status), (1, UNSUPPORTED));
    }

    #[test]
    fn a_null_value_resets_and_the_endpoint_has_two_names() {
        let mut o = Options::default();
        set(&mut o, "$$ENDPOINT", Input::Bytes(Some(b"http://a"))).unwrap();
        assert_eq!(get(&o, "config.endpoint"), "http://a");
        assert_eq!(get(&o, "$$ENDPOINT"), "http://a");
        set(&mut o, "config.endpoint", Input::Bytes(None)).unwrap();
        assert_eq!(get(&o, "$$ENDPOINT"), Json::Null);
    }

    #[test]
    fn a_json_object_applies_member_by_member() {
        let mut o = Options::default();
        let (skipped, first) = o
            .set_json(
                br#"{
                    "com.bugsee.option.config.app-token": "t",
                    "com.bugsee.option.nope": 1,
                    "com.bugsee.option.config.duration": 30.0,
                    "com.bugsee.option.config.max-capture-events": 1.5,
                    "com.bugsee.option.config.sample-rate": 1,
                    "com.bugsee.option.config.scrubbing": 0,
                    "com.bugsee.option.capture.logs.level": 9,
                    "com.bugsee.option.config.app-debug": true,
                    "com.bugsee.option.config.data-dir": "",
                    "com.bugsee.option.config.app-version": "1",
                    "com.bugsee.option.config.app-version": null,
                    "com.bugsee.option.$$ENDPOINT": "http://first",
                    "com.bugsee.option.config.endpoint": "http://last"
                }"#,
            )
            .unwrap();
        // The unknown key, 1.5, the 0 for a boolean, the level and the empty path.
        assert_eq!(skipped, 5);
        let first = first.unwrap();
        assert_eq!(
            first.status, UNKNOWN_KEY,
            "the first in the document's order"
        );
        assert!(
            first.message.ends_with("com.bugsee.option.nope"),
            "{}",
            first.message
        );
        assert_eq!(get(&o, "config.duration"), 30);
        assert_eq!(get(&o, "config.sample-rate"), 1.0);
        assert_eq!(get(&o, "config.app-debug"), true);
        assert_eq!(get(&o, "config.app-version"), Json::Null);
        assert_eq!(get(&o, "config.endpoint"), "http://last");
        assert_eq!(get(&o, "config.scrubbing"), true);
    }

    #[test]
    fn what_is_not_an_object_applies_nothing() {
        for bad in [
            &br#""#[..],
            br#"[]"#,
            br#"null"#,
            br#"7"#,
            br#"{"com.bugsee.option.config.app-token": "t"} x"#,
            br#"{"com.bugsee.option.config.app-token": "t",}"#,
            br#"{"com.bugsee.option.config.app-token": "t", "a": }"#,
            br#""my-secret-token""#,
        ] {
            let mut o = Options::default();
            let fail = o.set_json(bad).unwrap_err();
            assert_eq!(fail.status, INVALID_ARGUMENT, "{bad:?}");
            assert!(!fail.message.contains("secret"), "{}", fail.message);
            assert_eq!(o.values, BTreeMap::new());
        }
    }

    /// A member no value can be made of costs that member only.
    #[test]
    fn one_unreadable_member_does_not_lose_the_rest() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        for key in ["com.bugsee.option.config.max-capture-bytes", "later"] {
            for value in ["1e400", "-1e999", deep.as_str()] {
                let mut o = Options::default();
                let document =
                    format!(r#"{{"{key}": {value}, "com.bugsee.option.config.app-token": "t"}}"#);
                let (skipped, first) = o.set_json(document.as_bytes()).unwrap();
                assert_eq!(skipped, 1);
                assert!(first.unwrap().message.contains(key));
                assert_eq!(get(&o, "config.app-token"), "t");
            }
        }
    }

    /// Whatever the key and the reason, the message of a skipped member names it.
    #[test]
    fn every_refusal_names_its_key() {
        for spec in KEYS {
            let document = format!(r#"{{"{}": [1]}}"#, spec.name);
            let (skipped, first) = Options::default().set_json(document.as_bytes()).unwrap();
            assert_eq!(skipped, 1, "{}", spec.name);
            assert!(first.unwrap().message.contains(spec.name), "{}", spec.name);
        }
        for (key, value) in [
            ("com.bugsee.option.capture.crash-signals", "129"),
            ("com.bugsee.option.capture.crash-signals", "1.5"),
            ("com.bugsee.option.config.sample-rate", "2"),
            ("com.bugsee.option.config.data-dir", r#""""#),
        ] {
            let document = format!(r#"{{"{key}": {value}}}"#);
            let (_, first) = Options::default().set_json(document.as_bytes()).unwrap();
            assert!(first.unwrap().message.contains(key), "{key}");
        }
    }

    #[test]
    fn a_skipped_member_is_named_as_the_document_writes_it() {
        let (_, first) = Options::default()
            .set_json(br#"{"com.bugsee.option.$$ENDPOINT": 5}"#)
            .unwrap();
        let message = first.unwrap().message;
        assert!(
            message.contains("com.bugsee.option.$$ENDPOINT"),
            "{message}"
        );
    }

    #[test]
    fn a_long_or_odd_key_is_named_once() {
        for key in ["k".repeat(300), "a\\u0001b".to_owned()] {
            let document = format!(r#"{{"{key}": 1}}"#);
            let (_, first) = Options::default().set_json(document.as_bytes()).unwrap();
            let message = first.unwrap().message;
            assert!(message.starts_with("unknown option key"), "{message}");
        }
    }

    /// The split into members, where strings and nesting hold the separators.
    #[test]
    fn members_are_split_where_the_parser_would() {
        let text = r#" { "a,:}\"" : {"b": [1, "]}", {}]} , "c\\" :"\\\"," , "d":-1.5e3 } "#;
        assert_eq!(
            members(text).unwrap(),
            [
                ("a,:}\"".to_owned(), r#"{"b": [1, "]}", {}]}"#),
                ("c\\".to_owned(), r#""\\\",""#),
                ("d".to_owned(), "-1.5e3"),
            ]
        );
        assert_eq!(members("{ }").unwrap(), []);
        // No name a member's value may use is special.
        let mut o = Options::default();
        let (skipped, _) = o
            .set_json(
                br#"{"com.bugsee.option.config.app-token": "t",
                     "later": {"$serde_json::private::RawValue": 5}}"#,
            )
            .unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(get(&o, "config.app-token"), "t");
    }

    /// In JSON a path is text, so the text rule holds for it, NUL included.
    #[test]
    fn a_nul_in_a_json_path_is_converted_like_other_text() {
        let mut o = Options::default();
        let (skipped, _) = o
            .set_json(br#"{"com.bugsee.option.config.data-dir": "/a\u0000b"}"#)
            .unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(get(&o, "config.data-dir"), "/a\u{fffd}b");
    }

    /// The keys a launch does not take from the handle yet. A key that is added,
    /// or wired up, changes this list on purpose.
    #[test]
    fn the_keys_the_core_has_no_launch_option_for() {
        let core = LaunchOptions::new("").__describe();
        let mut ignored = Vec::new();
        for spec in KEYS.iter().filter(|s| !s.planned) {
            let mut o = Options::default();
            let input = match (spec.kind, spec.default) {
                (Type::Text | Type::Path, _) => Input::Bytes(Some(b"/x")),
                (Type::Bool, Initial::Bool(v)) => Input::Bool(!v),
                (Type::Bool, _) => Input::Bool(true),
                (Type::Int(..), Initial::Int(v)) => Input::Int(if v > 1 { v - 1 } else { v + 1 }),
                (Type::CrashSignals, _) => Input::Int(1),
                (Type::Double(..), _) => Input::Double(0.5),
                other => panic!("{}: {other:?}", spec.name),
            };
            o.set(spec.name.as_bytes(), input).unwrap();
            if described(&o) == core {
                ignored.push(&spec.name["com.bugsee.option.".len()..]);
            }
        }
        assert_eq!(
            ignored,
            [
                "host.sdk.name",
                "host.sdk.version",
                "host.sdk.build",
                "host.language",
                "host.runtime.name",
                "host.runtime.version",
                "host.wrapper.version",
                "capture.logs",
                "capture.logs.level",
                "capture.breadcrumbs",
                "capture.network",
                "capture.network.body-size-limit",
                "performance.enabled",
                "performance.sample-rate",
            ]
        );
    }

    #[test]
    fn text_in_json_is_repaired() {
        let version = |json: &[u8]| {
            let mut o = Options::default();
            let (skipped, _) = o.set_json(json).unwrap();
            assert_eq!(skipped, 0);
            get(&o, "config.app-version").as_str().unwrap().to_owned()
        };
        let doc = |value: &str| format!(r#"{{"com.bugsee.option.config.app-version": "{value}"}}"#);
        for (written, read) in [
            (r"a\udcffb", "a\u{fffd}b"),
            (r"\ud800", "\u{fffd}"),
            (r"\ud800\ud800\udc00", "\u{fffd}\u{10000}"),
            (r"\ud83d\ude00", "\u{1f600}"),
            (r"\ud800A", "\u{fffd}A"),
            (r"\ud800\n", "\u{fffd}\n"),
            // An escaped backslash before a `u` is no surrogate.
            (r"\\udcff", r"\udcff"),
            (r#"\"\udcff"#, "\"\u{fffd}"),
            (r"a\u0000b", "a\u{fffd}b"),
        ] {
            assert_eq!(version(doc(written).as_bytes()), read, "{written}");
        }
        let mut raw = doc("a?b").into_bytes();
        let at = raw.iter().position(|&b| b == b'?').unwrap();
        raw[at] = 0xff;
        assert_eq!(version(&raw), "a\u{fffd}b");
        raw[at] = 0;
        assert_eq!(version(&raw), "a\u{fffd}b");
    }

    #[test]
    fn integers_at_the_ends() {
        let parse = |s: &str| whole(&serde_json::from_str(s).unwrap());
        assert_eq!(parse("60.0"), Some(60));
        assert_eq!(parse("-3"), Some(-3));
        assert_eq!(parse("9223372036854775807"), Some(i64::MAX));
        assert_eq!(parse("9223372036854775808"), None);
        assert_eq!(parse("9.3e18"), None);
        assert_eq!(parse("-9223372036854775808"), Some(i64::MIN));
        assert_eq!(parse("60.5"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_path_keeps_its_bytes_and_reads_back_as_text() {
        let mut o = Options::default();
        set(&mut o, "config.data-dir", Input::Bytes(Some(b"/a\xffb"))).unwrap();
        assert_eq!(described(&o)["data_dir"], json!(b"/a\xffb"));
        assert_eq!(get(&o, "config.data-dir"), "/a\u{fffd}b");
    }
}
