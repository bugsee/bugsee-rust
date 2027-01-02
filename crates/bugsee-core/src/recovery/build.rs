//
//  build.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Building the report from resolved evidence.

use serde_json::Map;

use crate::model::crash::{CrashReport, ExceptionInfo, SOURCE_SDK};
use crate::model::enums::{IssueType, Severity, TriggerType};
use crate::model::environment::{source_arch, source_platform};
use crate::model::report::Source;
use crate::panic_info::PanicInfo;
use crate::reporting::{ExtraFile, ReportMeta};
use crate::signature::panic_signature;

use bugsee_evidence::cxx::msvc_type_name;
use bugsee_evidence::format::DumpLevel;
use bugsee_evidence::parse::{
    parse_crash_info, read_exit, read_modules, ExitClass, ExitRecord, ModuleEntry, SignalInfo,
    STATUS_HEAP_CORRUPTION,
};
use bugsee_evidence::signal::{
    crash_cause, signal_code_name, signal_name, windows_exception_name, FaultFacts,
};

use super::liveness::panic_is_recent;
use super::resolve::{resolve, ResolvedEvidence};
use super::{PendingSession, RecoveredReport};

/// POSIX `SIGABRT` — the signal an aborting Rust panic raises.
const SIGABRT: i32 = 6;

/// Knobs for [`build_report_with`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct BuildOptions {
    /// The recovering process's own dump level. A dump from a `dump-<claimant>/`
    /// directory is bundled only if its writer recorded [`DumpLevel::Stacks`]
    /// **and** this is still `Stacks`: the narrower of the two applies, so a
    /// process that has since turned the level down never uploads stack memory an
    /// earlier launch allowed. A root-level `minidump.bgsfile` is not subject to
    /// the gate. The default is [`DumpLevel::Minimal`] (nothing from memory is
    /// uploaded).
    pub dump_level: DumpLevel,
}

impl BuildOptions {
    /// Options for a recovering process at `dump_level`.
    pub fn with_dump_level(mut self, dump_level: DumpLevel) -> Self {
        self.dump_level = dump_level;
        self
    }
}

/// Build the crash report for a pending session. Precedence: a *fresh* aborting
/// panic (`SIGABRT` + a recent panic snapshot) correlates into one managed event;
/// any other native signal yields the thin native variant; a lone panic snapshot
/// is a fatal **unwinding** panic; and a session with neither is an abnormal
/// termination.
pub fn build_report(pending: &PendingSession, timestamp: i64) -> RecoveredReport {
    build_report_with(&resolve(pending), timestamp, &BuildOptions::default())
}

/// [`build_report`] over already-resolved evidence. Same precedence.
pub fn build_report_with(
    evidence: &ResolvedEvidence,
    timestamp: i64,
    options: &BuildOptions,
) -> RecoveredReport {
    let has_native = evidence.minidump.is_some() || evidence.crash_info.is_some();
    let signal = read_signal_info(evidence);
    let panic = evidence
        .panic_info
        .as_ref()
        .and_then(|p| PanicInfo::read_from(p));

    match (has_native, panic) {
        // Correlate ONLY a fresh panic snapshot with a SIGABRT — a stale snapshot
        // left by a caught/foreign-contained panic must not be welded onto an
        // unrelated later crash.
        (true, Some(info))
            if signal.as_ref().map(|s| s.number) == Some(SIGABRT)
                && signal.as_ref().map(|s| is_fresh(s, &info)).unwrap_or(false) =>
        {
            build_correlated(evidence, options, info, timestamp)
        }
        (true, _) => build_native(evidence, options, timestamp),
        // A lone panic snapshot with NO native signal is an uncaught UNWINDING
        // panic — the Rust default, and the case that previously went entirely
        // unreported. Two invariants make this unambiguous:
        //   1. `report_caught` DELETES the snapshot for a contained panic, so a
        //      surviving snapshot means nothing caught it;
        //   2. the session's liveness marker is only kept across a clean
        //      shutdown when `Recorder::drop` sees `thread::panicking()`, i.e.
        //      the process was unwinding out of `main` because of this panic.
        // So we report the panic itself rather than a generic abnormal exit.
        //
        // ...unless the session kept capturing long after the snapshot, in
        // which case the panic was survived and something else ended it.
        (false, Some(info)) if panic_is_recent(evidence, &info) => {
            build_fatal_panic(evidence, info, timestamp)
        }
        (false, Some(_)) | (false, None) => build_abnormal_exit(evidence, timestamp),
    }
}

/// Whether the panic [`build_report_with`] would report from `evidence` was
/// already reported by the session that died of it, whose report is stored in the
/// upload queue ([`crate::panic_info::PANIC_REPORTED_NAME`] names it).
///
/// `true` only when the recovered report would describe nothing the stored one
/// does not (its capture window runs further: what was captured after the panic
/// goes with the skipped copy): the snapshot is the very panic named, no memory dump would be attached,
/// and the death is that panic's (a fresh `SIGABRT` or no native fault at all,
/// a session that did not keep running), and no evidence names another end.
/// Every doubt answers `false`: a duplicate is better than a lost report.
///
/// What cannot be told apart from the panic's own death, and is skipped with it:
/// a bare `SIGABRT` or kill shortly after a panic the host caught itself, when
/// nothing more was captured.
pub(crate) fn panic_already_reported(evidence: &ResolvedEvidence, options: &BuildOptions) -> bool {
    let read = |path: &std::path::Path| PanicInfo::read_from(path);
    let Some(info) = evidence.panic_info.as_deref().and_then(read) else {
        return false;
    };
    let note = evidence
        .crash_dir()
        .join(crate::panic_info::PANIC_REPORTED_NAME);
    if !read(&note).is_some_and(|reported| reported.same_panic(&info)) {
        return false;
    }
    if evidence.minidump.is_some() && dump_allowed(evidence, options) {
        return false;
    }
    let has_native = evidence.minidump.is_some() || evidence.crash_info.is_some();
    // A C++ exception, or an abort message that is not this panic's (a failed
    // assertion, a heap check), names another end.
    let aborted_by_it = || {
        read_signal_info(evidence).is_some_and(|s| {
            s.number == SIGABRT
                && is_fresh(&s, &info)
                && s.cxx_type.is_none()
                && s.cxx_what.is_none()
                && s.abort_message
                    .as_deref()
                    .is_none_or(|m| m.contains(&info.reason))
        })
    };
    if evidence
        .exit
        .as_deref()
        .and_then(read_exit)
        .is_some_and(|exit| !exit_may_be_a_panic(&exit))
    {
        return false;
    }
    (!has_native || aborted_by_it()) && panic_is_recent(evidence, &info)
}

/// Whether the way an exit observer saw the process end is one a Rust panic ends
/// in: an exit code, `SIGABRT` or (Windows) the fast fail of `abort()`. A kill for
/// memory, a hang or by request, another signal, heap corruption or an unhandled
/// Windows exception (which has no signal) is some other death.
fn exit_may_be_a_panic(exit: &ExitRecord) -> bool {
    match exit.class() {
        ExitClass::Unknown | ExitClass::ExitCode => true,
        ExitClass::FastFail => exit.exit_code != Some(STATUS_HEAP_CORRUPTION),
        ExitClass::Signaled => exit.signal == Some(SIGABRT),
        _ => false,
    }
}

/// A fatal uncaught **unwinding** panic, recovered on the next launch. Same
/// managed shape as the aborting-panic path ([`build_correlated`]) — the two
/// differ only in how the process died, which the contract does not encode for
/// a managed variant.
fn build_fatal_panic(
    evidence: &ResolvedEvidence,
    info: PanicInfo,
    timestamp: i64,
) -> RecoveredReport {
    build_managed_panic(evidence, info, timestamp, Vec::new())
}

fn read_modules_of(evidence: &ResolvedEvidence) -> Vec<ModuleEntry> {
    evidence
        .modules
        .as_deref()
        .map(read_modules)
        .unwrap_or_default()
}

fn read_signal_info(evidence: &ResolvedEvidence) -> Option<SignalInfo> {
    let path = evidence.crash_info.as_ref()?;
    // Read as bytes: a thread name cut mid-character by the handler is not valid
    // UTF-8, and that must cost the name, not the whole marker.
    let bytes = std::fs::read(path).ok()?;
    Some(parse_crash_info(&String::from_utf8_lossy(&bytes)))
}

/// The fault address of a marker (`0x<hex>`), `0` if unreadable.
fn fault_address(info: &SignalInfo) -> usize {
    let hex = info.addr.trim_start_matches("0x");
    usize::from_str_radix(hex, 16).unwrap_or(0)
}

/// The marker's address is not a number: empty or cut short, or `unknown`.
fn address_unreadable(info: &SignalInfo) -> bool {
    usize::from_str_radix(info.addr.trim_start_matches("0x"), 16).is_err()
}

/// The `addr` of the report: the marker's, except that a Windows fault that named no
/// address (the marker says `unknown`) is `0x0`, the one spelling the format has.
fn report_addr(info: &SignalInfo) -> String {
    if info.exception != 0 && address_unreadable(info) {
        "0x0".into()
    } else {
        info.addr.clone()
    }
}

/// The symbolic `si_code` (or, on Windows, the exception code name) of a recovered
/// fault. `None` when the marker says nothing about it.
fn code_name(info: &SignalInfo) -> Option<&'static str> {
    if info.exception != 0 {
        return windows_exception_name(info.exception);
    }
    if info.number == 0 || is_codeless_windows_marker(info) {
        return None;
    }
    let number = if info.native_signal != 0 {
        info.native_signal
    } else {
        info.number
    };
    signal_code_name(number, info.code)
}

/// A Windows marker that names no exception (written before the SDK recorded it,
/// or whose identity append failed): its `code=0` is the fixed "no `si_code`" of
/// Windows, not `SI_USER`, so nothing can be said about the fault.
fn is_codeless_windows_marker(info: &SignalInfo) -> bool {
    cfg!(windows) && info.exception == 0 && info.code == 0
}

/// The short human cause of a recovered fault, if one can honestly be given.
fn cause(info: &SignalInfo) -> Option<&'static str> {
    if (info.number == 0 && info.exception == 0) || is_codeless_windows_marker(info) {
        return None;
    }
    // A partial header can leave the address empty: that is not address zero.
    let real = if info.native_signal != 0 {
        info.native_signal
    } else {
        info.number
    };
    let unreadable = address_unreadable(info);
    if info.exception == 0 && unreadable && matches!(real, 7 | 10 | 11) {
        return None;
    }
    crash_cause(&FaultFacts {
        number: info.number,
        code: info.code,
        native_signal: info.native_signal,
        addr: fault_address(info),
        // Only a Windows marker says so, with an address that is not a number.
        addr_unknown: info.exception != 0 && unreadable,
        sp: info.sp,
        exception: info.exception,
        pc: info.frames.first().copied().unwrap_or(0),
        sent: info.sent,
    })
}

/// A Rust panic that aborted into `SIGABRT` — one managed crash event carrying
/// the panic frames/message, with the signal recorded via the exception
/// `domain` (the contract reserves the `signal` object for the native variant,
/// so a managed variant must not emit it).
fn build_correlated(
    evidence: &ResolvedEvidence,
    options: &BuildOptions,
    info: PanicInfo,
    timestamp: i64,
) -> RecoveredReport {
    build_managed_panic(evidence, info, timestamp, read_minidump(evidence, options))
}

/// The managed panic report both panic branches build: one crash event carrying
/// the panic frames and message. A plain managed crash: `domain` is null
/// (matches the live `build_panic` path and the contract; the SIGABRT of an
/// aborting panic is implied).
fn build_managed_panic(
    evidence: &ResolvedEvidence,
    info: PanicInfo,
    timestamp: i64,
    extra_files: Vec<ExtraFile>,
) -> RecoveredReport {
    let frame_sigs: Vec<String> = info
        .frames
        .iter()
        .filter(|f| !f.hidden)
        .map(|f| f.trace.clone())
        .collect();
    let signature = panic_signature("panic", &info.reason, &frame_sigs, false, None);
    let crash = CrashReport {
        source_sdk: SOURCE_SDK.to_string(),
        source_platform: source_platform().to_string(),
        source_arch: source_arch().to_string(),
        uuid: None,
        timestamp,
        handled: false,
        obfuscated: false,
        ndk_crash: false,
        exception_type: "exception".into(),
        signatures: vec![signature.clone()],
        exception: ExceptionInfo {
            name: "panic".into(),
            reason: reason_with_location(&info),
            domain: None,
            frames: info.frames,
            cause: None,
        },
    };
    RecoveredReport {
        meta: crash_meta(vec![signature], TriggerType::Crash),
        crash_json: crash.to_bytes().unwrap_or_default(),
        extra_files,
        session_app: saved_app(crate::context::SessionContext::read(
            &evidence.generation_dir,
        )),
    }
}

fn reason_with_location(info: &PanicInfo) -> String {
    match &info.file {
        Some(file) => format!("{} ({}:{}:{})", info.reason, file, info.line, info.column),
        None => info.reason.clone(),
    }
}

/// Whether the minidump in `evidence` may be bundled. A dump from a dump
/// directory is gated by the level its writer recorded and the recovering
/// process's own; a root-level one is not.
fn dump_allowed(evidence: &ResolvedEvidence, options: &BuildOptions) -> bool {
    match &evidence.dump {
        Some(src) => src.level == DumpLevel::Stacks && options.dump_level == DumpLevel::Stacks,
        None => true,
    }
}

fn read_minidump(evidence: &ResolvedEvidence, options: &BuildOptions) -> Vec<ExtraFile> {
    let mut extra = Vec::new();
    if !dump_allowed(evidence, options) {
        return extra;
    }
    if let Some(dump) = &evidence.minidump {
        if let Ok(data) = std::fs::read(dump) {
            extra.push(ExtraFile {
                filename: format!("{}.minidump", crate::util::random_hex(10)),
                file_type: "minidump".into(),
                data,
            });
        }
    }
    extra
}

/// Attribute keys of the last-known context on an abnormal-exit report. They
/// live in the report's attributes (the crash document has no place for them),
/// under a prefix a host's own attributes do not use.
pub const EXIT_ATTR_PREFIX: &str = "bugsee.exit.";

/// The domain that enters the grouping signature of an abnormal-exit report: the
/// exit reason, so each reason is its own issue. Grouping is by reason ONLY: the
/// exit code and the signal number are report attributes and never enter the
/// signature (every code of one reason groups together). `Unknown` gives the
/// value every abnormal exit had before the reasons were told apart, so the
/// signature of an `Unknown` exit is the one existing issues already hold and
/// they do not split.
fn signature_domain(class: ExitClass) -> String {
    class.domain()
}

/// The application identity the dead session saved, for every kind of report: a
/// recovered crash belongs to the release that died, which after an update is not
/// the one now running. An identity with neither a version nor a build says
/// nothing.
fn saved_app(
    context: Option<crate::context::SessionContext>,
) -> Option<crate::model::environment::App> {
    context
        .map(|c| c.app)
        .filter(|a| a.version.is_some() || a.build.is_some())
}

/// An abnormal termination: the process just stopped. The crash document and its
/// signature depend on the exit reason only (a reason is one issue); what the
/// dead session left on disk rides alongside, as report attributes (when it
/// started, how long it ran, what its capture window held, its last handled
/// errors, each as a scalar) and as the application identity of the release that died.
fn build_abnormal_exit(evidence: &ResolvedEvidence, timestamp: i64) -> RecoveredReport {
    // What an exit observer recorded enriches the report: its class is the
    // domain, and the exit code and signal, when it knows them, are attributes. The
    // signature is by reason only, see [`signature_domain`].
    let exit = evidence.exit.as_deref().and_then(read_exit);
    let class = exit
        .as_ref()
        .map(|e| e.class())
        .unwrap_or(ExitClass::Unknown);
    let domain = class.domain();
    let signature = panic_signature(
        "AppExit",
        "Application terminated abnormally",
        &[],
        true,
        Some(&signature_domain(class)),
    );
    let crash = CrashReport {
        source_sdk: SOURCE_SDK.to_string(),
        source_platform: source_platform().to_string(),
        source_arch: source_arch().to_string(),
        uuid: None,
        timestamp,
        handled: true,
        obfuscated: false,
        ndk_crash: false,
        exception_type: "exception".into(),
        signatures: vec![signature.clone()],
        exception: ExceptionInfo {
            name: "AppExit".into(),
            reason: "Application terminated abnormally".into(),
            domain: Some(domain),
            frames: Vec::new(),
            cause: None,
        },
    };
    // The context lives in the generation directory; the capture readers take
    // `parts/`, never the generation directory (they would find no part folders).
    let context = crate::context::SessionContext::read(&evidence.generation_dir);
    let counts = crate::capture::export::channel_counts(&evidence.parts_dir());
    let mut meta = crash_meta(vec![signature], TriggerType::Crash);
    // Scalars only: nothing nested, so no consumer has to guess at the shape.
    let mut put = |key: String, value: serde_json::Value| {
        meta.attrs.insert(format!("{EXIT_ATTR_PREFIX}{key}"), value);
    };
    // How the process ended, as numbers and only when known. `code` is the OS exit
    // code as an UNSIGNED decimal (a Windows status such as 0xC0000409 is
    // 3221226505, never a negative number), `signal` the Unix signal number.
    if let Some(e) = &exit {
        if let Some(code) = e.exit_code {
            put("code".into(), serde_json::Value::from(code));
        }
        // The class only counts a positive number as a signal; so does this.
        if let Some(signal) = e.signal.filter(|s| *s > 0) {
            put("signal".into(), serde_json::Value::from(signal));
        }
    }
    // The newest thing the session captured is the last sign of life. Without a
    // single record `timestamp` is just when recovery ran, so say nothing.
    let captured = !counts.is_empty();
    if captured {
        put("last_activity".into(), serde_json::Value::from(timestamp));
    }
    if let Some(ctx) = &context {
        if ctx.started_at > 0 {
            put(
                "session_started".into(),
                serde_json::Value::from(ctx.started_at),
            );
            if captured {
                put(
                    "session_duration_ms".into(),
                    serde_json::Value::from(timestamp.saturating_sub(ctx.started_at).max(0)),
                );
            }
        }
        for (i, e) in ctx.errors.iter().enumerate() {
            let n = i + 1;
            put(
                format!("last_error.{n}"),
                serde_json::Value::from(e.summary.clone()),
            );
            put(
                format!("last_error.{n}.timestamp"),
                serde_json::Value::from(e.ts),
            );
        }
    }
    for (channel, n) in counts {
        put(format!("capture.{channel}"), serde_json::Value::from(n));
    }
    RecoveredReport {
        meta,
        crash_json: crash.to_bytes().unwrap_or_default(),
        extra_files: Vec::new(),
        session_app: saved_app(context),
    }
}

fn build_native(
    evidence: &ResolvedEvidence,
    options: &BuildOptions,
    timestamp: i64,
) -> RecoveredReport {
    // Thin native variant: the report carries module-relative addresses;
    // full thread data would come from a minidump. When the crash handler
    // captured the crashing thread's frames, we ALSO compute a stable client-side dedup signature from module-relative
    // offsets (mirroring the other native feeds) — this is what lets the
    // local blacklist suppress a native crash-on-launch loop.
    let signal = read_signal_info(evidence);
    let modules = read_modules_of(evidence);
    let signature = native_frame_signature(&modules, signal.as_ref());
    let signatures: Vec<String> = signature.clone().into_iter().collect();

    let mut crash = serde_json::json!({
        // Same self-describing marker the managed variants carry — this document
        // is hand-built rather than serialized from `CrashReport`, so it must be
        // set explicitly here too.
        "source_sdk": SOURCE_SDK,
        "source_platform": source_platform(),
        "source_arch": source_arch(),
        "uuid": serde_json::Value::Null,
        "timestamp": timestamp,
        "handled": false,
        "obfuscated": false,
        "ndkCrash": true,
        "exception_type": "native",
        "signatures": signatures,
    });

    // The loaded-module map + the crashing thread's module-relative frames. This
    // is what makes symbolication possible: each module is looked up by
    // `code_id` (Mach-O LC_UUID / GNU build-id) and `reladdr` resolved
    // within it. Modules without a code id are still reported (they
    // give the crash address context) but can never resolve — an ELF needs
    // `-Wl,--build-id` to be symbolicatable.
    if !modules.is_empty() {
        crash["modules"] = serde_json::Value::Array(
            modules
                .iter()
                .map(|m| {
                    let mut entry = serde_json::json!({
                        "base_addr": format!("0x{:x}", m.base),
                        "filename": m.name,
                    });
                    if m.size != usize::MAX {
                        entry["end_addr"] = serde_json::Value::from(format!(
                            "0x{:x}",
                            m.base.saturating_add(m.size)
                        ));
                    }
                    if !m.code_id.is_empty() {
                        entry["code_id"] = serde_json::Value::from(m.code_id.clone());
                    }
                    entry
                })
                .collect(),
        );
    }
    if let Some(info) = signal.as_ref() {
        if !info.frames.is_empty() {
            crash["frames"] = serde_json::Value::Array(
                info.frames
                    .iter()
                    .map(|&pc| {
                        let mut frame = serde_json::json!({ "addr": format!("0x{pc:x}") });
                        if let Some((name, offset)) = resolve_module_offset(pc, &modules) {
                            frame["module"] = serde_json::Value::from(name);
                            frame["reladdr"] = serde_json::Value::from(offset);
                        }
                        frame
                    })
                    .collect(),
            );
        }
    }
    // The native variant always carries a `signal` object (part of its thin
    // shape). If no crash-info marker was written (e.g. a minidump-only session),
    // emit it with unknown/nulled fields rather than omitting it entirely.
    let number = signal.as_ref().map(|s| s.number).unwrap_or(0);
    crash["signal"] = serde_json::json!({
        "number": number,
        "name": signal_name(number),
        "code": signal.as_ref().map(|s| s.code).unwrap_or(0),
        "addr": signal.as_ref().map(report_addr).unwrap_or_else(|| "0x0".into()),
        "code_name": signal.as_ref().and_then(code_name),
        "abort_message": signal
            .as_ref()
            .and_then(|s| s.abort_message.clone().or_else(|| cxx_exception_text(s)))
            .map_or(serde_json::Value::Null, serde_json::Value::from),
        "cause": signal.as_ref().and_then(cause),
    });
    let crash_json = serde_json::to_vec(&crash).unwrap_or_default();

    let meta = crash_meta(signature.into_iter().collect(), TriggerType::Crash);
    RecoveredReport {
        meta,
        crash_json,
        extra_files: read_minidump(evidence, options),
        session_app: saved_app(crate::context::SessionContext::read(
            &evidence.generation_dir,
        )),
    }
}

/// The text a native report carries in its existing `signal.abort_message`
/// field for an uncaught C++ exception: `<type>: <what()>`, the type alone when
/// there is no message, the message alone when the type could not be read.
/// `None` for any other crash.
fn cxx_exception_text(signal: &SignalInfo) -> Option<String> {
    let name = signal.cxx_type.as_deref().map(msvc_type_name);
    match (name, signal.cxx_what.as_deref()) {
        (Some(name), Some(what)) => Some(format!("{name}: {what}")),
        (Some(name), None) => Some(name),
        (None, Some(what)) => Some(what.to_string()),
        (None, None) => None,
    }
}

/// Compute a native crash dedup signature from the crashing thread's frame PCs
/// resolved to `(module, offset)` via the install-time module map. Returns `None`
/// when no frames or module map are available (recovery then sends no client
/// signature rather than a too-coarse one).
fn native_frame_signature(modules: &[ModuleEntry], signal: Option<&SignalInfo>) -> Option<String> {
    let signal = signal?;
    if signal.frames.is_empty() {
        return None;
    }
    if modules.is_empty() {
        return None;
    }
    // Absolute PC → (module, pc - base); frames in a module the list does not
    // hold resolve to nothing and are skipped.
    let frames: Vec<(String, u64)> = signal
        .frames
        .iter()
        .filter_map(|&pc| resolve_module_offset(pc, modules))
        .collect();
    if frames.is_empty() {
        return None;
    }
    Some(crate::signature::native_signature(
        signal_name(signal.number),
        &frames,
    ))
}

/// The module whose loaded range `[base, base + size)` contains `pc` (the one
/// with the largest such base), and the offset within it. A PC outside every
/// module's range yields `None` — it is SKIPPED rather than misattributed to the
/// nearest-below module with a bogus, ASLR-unstable offset that would defeat the
/// crash-loop blacklist (F25).
fn resolve_module_offset(pc: usize, modules: &[ModuleEntry]) -> Option<(String, u64)> {
    modules
        .iter()
        .filter(|m| m.base <= pc && pc - m.base < m.size)
        .max_by_key(|m| m.base)
        .map(|m| (m.name.clone(), (pc - m.base) as u64))
}

/// Max gap (ms) between a native crash and a panic snapshot for them to be
/// treated as the same event. Prevents a stale `panic_info.bgsfile` (from a caught /
/// foreign-contained panic) from being welded onto an unrelated later crash.
const CORRELATION_WINDOW_MS: i64 = 10_000;

/// Whether a panic snapshot is fresh enough (vs. the crash time) to correlate.
fn is_fresh(signal: &SignalInfo, info: &PanicInfo) -> bool {
    signal.time != 0
        && info.timestamp != 0
        && (signal.time - info.timestamp).abs() <= CORRELATION_WINDOW_MS
}

fn crash_meta(signatures: Vec<String>, trigger: TriggerType) -> ReportMeta {
    ReportMeta {
        issue_type: IssueType::Crash,
        summary: None,
        description: None,
        labels: Vec::new(),
        severity: Severity::default(),
        email: None,
        signatures,
        source: Source {
            trigger,
            origin: None,
        },
        attrs: Map::new(),
        attachments: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_report_delegates_to_build_report_with() {
        let dir = std::env::temp_dir().join(format!(
            "bugsee-build-{}-{}",
            std::process::id(),
            crate::util::random_hex(6)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let pending = PendingSession {
            generation: bugsee_evidence::layout::GenerationId::new(1, 1),
            generation_dir: dir.clone(),
            minidump: None,
            crash_info: None,
            panic_info: None,
        };
        let a = build_report(&pending, 7);
        let b = build_report_with(&resolve(&pending), 7, &BuildOptions::default());
        assert_eq!(a.crash_json, b.crash_json);
        assert_eq!(a.meta.signatures, b.meta.signatures);
        assert!(String::from_utf8_lossy(&a.crash_json).contains("AppExit"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every doubt reports: only the very panic noted, dead of that panic and
    /// with nothing more to attach, is skipped.
    #[test]
    fn a_panic_is_skipped_only_when_nothing_would_be_lost() {
        use crate::panic_info::{PANIC_INFO_NAME, PANIC_REPORTED_NAME};
        let generation_dir =
            std::env::temp_dir().join(format!("bugsee-reported-{}", crate::util::random_hex(8)));
        let crash = bugsee_evidence::layout::crash_dir(&generation_dir);
        std::fs::create_dir_all(&crash).unwrap();
        let info = PanicInfo {
            reason: "boom".into(),
            file: Some("a.rs".into()),
            line: 1,
            column: 2,
            timestamp: 5_000,
            frames: Vec::new(),
        };
        info.write_to(&crash.join(PANIC_INFO_NAME)).unwrap();
        let marker = crash.join("crash_info.bgsfile");
        let pending = |native: bool, dump: bool| PendingSession {
            generation: bugsee_evidence::layout::GenerationId::new(1, 1),
            generation_dir: generation_dir.clone(),
            minidump: dump.then(|| crash.join("minidump.bgsfile")),
            crash_info: native.then(|| marker.clone()),
            panic_info: Some(crash.join(PANIC_INFO_NAME)),
        };
        let skipped = |native: bool, dump: bool| {
            panic_already_reported(&resolve(&pending(native, dump)), &BuildOptions::default())
        };

        assert!(!skipped(false, false), "no note");
        let note = crash.join(PANIC_REPORTED_NAME);
        std::fs::write(&note, b"{torn").unwrap();
        assert!(!skipped(false, false), "unreadable note");
        let other = PanicInfo {
            timestamp: 4_999,
            ..info.clone()
        };
        other.write_to(&note).unwrap();
        assert!(!skipped(false, false), "another panic's note");
        info.write_to(&note).unwrap();
        assert!(skipped(false, false), "the noted panic");

        for (signal, time, want) in [(6, 5_100, true), (11, 5_100, false), (6, 60_000, false)] {
            std::fs::write(&marker, format!("signal={signal}\ntime={time}\n")).unwrap();
            let parsed = read_signal_info(&resolve(&pending(true, false))).unwrap();
            assert_eq!(
                (parsed.number, parsed.time),
                (signal, time),
                "marker format"
            );
            assert_eq!(skipped(true, false), want, "signal {signal} at {time}");
        }
        for (extra, want) in [
            ("cxx_type=std::runtime_error", false),
            ("cxx_what=bad", false),
            ("abort_message=assertion failed: p != NULL", false),
            ("abort_message=panicked at a.rs:1:2: boom", true),
        ] {
            std::fs::write(&marker, format!("signal=6\ntime=5100\n{extra}\n")).unwrap();
            assert_eq!(skipped(true, false), want, "{extra}");
        }

        // What an exit observer saw, with no native marker.
        let exit = crash.join(bugsee_evidence::layout::CRASH_EXIT_NAME);
        // In the forms an observer writes (a Windows one gives the exit code
        // only), and with an explicit class.
        for (record, want) in [
            ("exit_code=101\n", true),
            // abort() on Windows, then heap corruption.
            ("exit_code=3221226505\n", true),
            ("exit_code=3221226356\n", false),
            ("signal=6\n", true),
            ("signal=9\n", false),
            ("class=Signaled\n", false),
            ("class=LowMemory\n", false),
            ("class=UserRequested\n", false),
            ("class=NotResponding\n", false),
            ("signal=15\n", false),
            // An access violation: a Windows exception status, and on Unix just
            // a number a program can exit with.
            ("exit_code=3221225477\n", !cfg!(windows)),
        ] {
            std::fs::write(&exit, record).unwrap();
            assert!(resolve(&pending(false, false)).exit.is_some(), "not read");
            assert_eq!(skipped(false, false), want, "{record}");
        }
        std::fs::remove_file(&exit).unwrap();

        std::fs::write(&marker, "signal=6\ntime=5100\n").unwrap();
        // A root-level dump would be attached to recovery's report and no other.
        std::fs::write(crash.join("minidump.bgsfile"), b"MDMP").unwrap();
        assert!(!skipped(true, true), "a dump to attach");
        let _ = std::fs::remove_dir_all(&generation_dir);
    }
}
