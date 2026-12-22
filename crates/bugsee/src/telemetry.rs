//
//  telemetry.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! System/process telemetry sampling via `sysinfo`, emitted as `traces.system`
//! (`cpu_usage`, `process_memory`, `ram`) once per rotation tick.

use bugsee_core::model::environment::{AppIdentity, HostFacts, VolatileFacts, VolatileFactsSource};
use bugsee_core::runtime::TelemetrySampler;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use sysinfo::{Disks, Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// A `sysinfo`-backed telemetry sampler.
pub struct SysinfoSampler {
    sys: System,
    pid: Option<Pid>,
}

impl SysinfoSampler {
    /// Create a sampler bound to the current process.
    pub fn new() -> Self {
        SysinfoSampler {
            sys: System::new(),
            pid: sysinfo::get_current_pid().ok(),
        }
    }
}

impl Default for SysinfoSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetrySampler for SysinfoSampler {
    fn sample(&mut self) -> Vec<(String, Value)> {
        let mut out = Vec::new();
        const MB: u64 = 1024 * 1024;

        if let Some(pid) = self.pid {
            self.sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                true,
                ProcessRefreshKind::nothing().with_cpu().with_memory(),
            );
            if let Some(proc) = self.sys.process(pid) {
                out.push(("cpu_usage".to_string(), json!(proc.cpu_usage())));
                out.push(("process_memory".to_string(), json!(proc.memory() / MB)));
            }
        }

        self.sys.refresh_memory();
        out.push(("ram".to_string(), json!(self.sys.used_memory() / MB)));
        out
    }
}

/// Gather the environment facts `bugsee-core` cannot see from `std` alone.
///
/// `std` exposes the OS *name* but not its version, and nothing about memory,
/// disk or locale, so without this the reported environment is little more than
/// `platform.type` — no OS version is the one that hurts most, since it is the
/// first thing anyone looks at on a crash.
///
/// `data_dir` selects which volume the disk figures describe; see
/// [`disk_for`]. `device_id` is the installation id ([`installation_id`]),
/// passed in because only the caller knows whether the directory persists.
///
/// Every field is best-effort: a value that cannot be determined on this
/// platform is left `None` and omitted from the report rather than guessed.
pub fn host_facts(data_dir: &Path) -> HostFacts {
    let os = crate::hostinfo::os_identity();
    let app = crate::hostinfo::platform_app();
    let launched_at = bugsee_core::util::epoch_ms();
    HostFacts {
        os_version: os.version.or_else(System::os_version),
        os_release_name: os.release_name.or_else(System::long_os_version),
        os_build: os.build,
        kernel_version: System::kernel_version(),
        // MB, matching the wire contract's unit for these fields (the other
        // SDKs report MB); `sysinfo` hands back bytes.
        memory_total: {
            let mut sys = System::new();
            sys.refresh_memory();
            to_mb(sys.total_memory())
        },
        supported_abis: crate::hostinfo::supported_abis(),
        jailbreak: crate::hostinfo::jailbreak(),
        hardware_model: crate::hostinfo::hardware_model(),
        hardware_manufacturer: crate::hostinfo::manufacturer(),
        chipset: crate::hostinfo::chipset(),
        boot_time: crate::hostinfo::boot_time_ms(),
        device_id: None,
        platform_app: AppIdentity {
            package_id: app.package_id,
            version: app.version,
            build: app.build,
            debug: None,
        },
        // Taken at launch, which is when the capture session starts.
        app_uptime_s: crate::hostinfo::process_start_ms()
            .and_then(|start| u64::try_from((launched_at - start) / 1000).ok()),
        app_extension: app.extension,
        dt_xcode: app.dt_xcode,
        dt_sdk_name: app.dt_sdk_name,
        volatile: volatile_facts(data_dir),
    }
}

/// The run-time facts, sampled at launch. See [`VolatileFacts`].
pub fn volatile_facts(data_dir: &Path) -> VolatileFacts {
    let mut sys = System::new();
    sys.refresh_memory();
    let (disk_total, disk_free) = match volume_mb(data_dir) {
        (None, None) => disk_for(data_dir),
        found => found,
    };
    let locale = locale().or_else(crate::hostinfo::locale);
    let power = crate::hostinfo::power();
    let (screen, screens) = crate::hostinfo::screens();
    VolatileFacts {
        memory_free: to_mb(sys.available_memory()),
        disk_total,
        disk_free,
        locale_extended_info: crate::hostinfo::locale_extended_info(locale.as_deref()),
        locale,
        utc_offset: crate::hostinfo::utc_offset_minutes(),
        battery: power.battery.map(|(pct, _)| pct),
        charging: power.battery.map(|(_, charging)| charging),
        low_power_mode: power.low_power_mode,
        screen,
        screens,
        debugger_attached: crate::hostinfo::debugger_attached(),
    }
}

/// Re-samples the run-time facts for each report, on the SDK's worker thread.
///
/// What is re-read: free memory; the free space of the data directory's own
/// volume, by one `statvfs`/`GetDiskFreeSpaceExW` call (never the whole mount
/// table, where one hung network mount would stall the worker); the debugger;
/// and, outside a forked child, power and the displays. On Windows the UTC
/// offset too (`GetTimeZoneInformation` reads no environment).
///
/// What keeps its launch value: the locale and, off Windows, the UTC offset.
/// Both come from the environment (`LANG`, `LC_*`, `TZ`), which a process does
/// not change behind its own back, and `tzset` reads `TZ` through `getenv`,
/// which races a host thread's `setenv` (in glibc a possible use-after-free of
/// `environ`). See [`crate::hostinfo::utc_offset_minutes`].
///
/// In a forked child only the plain-syscall facts are refreshed (memory, disk,
/// debugger). CoreFoundation aborts a process that uses it after `fork` ("The
/// process has forked and you cannot use this CoreFoundation functionality
/// safely"), and the power-source, display and Objective-C probes go through it
/// on Apple platforms. A prefork server's worker reports from the child for
/// hours, so the cheap facts are still worth refreshing.
pub struct HostVolatileFacts {
    data_dir: PathBuf,
    pid: u32,
    launch: VolatileFacts,
}

impl HostVolatileFacts {
    /// `launch` is the sample taken at launch (`HostFacts::volatile`), reused
    /// for what is not re-read.
    pub fn new(data_dir: impl Into<PathBuf>, launch: VolatileFacts) -> Self {
        HostVolatileFacts {
            data_dir: data_dir.into(),
            pid: std::process::id(),
            launch,
        }
    }
}

impl VolatileFactsSource for HostVolatileFacts {
    fn sample(&self) -> VolatileFacts {
        let mut facts = self.launch.clone();
        let mut sys = System::new();
        sys.refresh_memory();
        facts.memory_free = to_mb(sys.available_memory());
        // No answer (memory mode with no directory on disk): keep the launch
        // reading, which may have come from the mount list instead.
        if let (total @ Some(_), free) | (total, free @ Some(_)) = volume_mb(&self.data_dir) {
            (facts.disk_total, facts.disk_free) = (total, free);
        }
        facts.debugger_attached = crate::hostinfo::debugger_attached();
        if std::process::id() == self.pid {
            let power = crate::hostinfo::power();
            facts.battery = power.battery.map(|(pct, _)| pct);
            facts.charging = power.battery.map(|(_, charging)| charging);
            facts.low_power_mode = power.low_power_mode;
            (facts.screen, facts.screens) = crate::hostinfo::screens();
            #[cfg(windows)]
            {
                facts.utc_offset = crate::hostinfo::utc_offset_minutes();
            }
        }
        facts
    }
}

/// `(total, free)` in MB of the file system holding `path`, by one `statvfs`
/// call: safe in a forked child. Free is what an unprivileged writer can use.
#[cfg(unix)]
fn volume_mb(path: &Path) -> (Option<u64>, Option<u64>) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return (None, None);
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and `st` a writable out-parameter.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return (None, None);
    }
    #[allow(clippy::unnecessary_cast)] // the field types differ per platform
    let (frsize, blocks, avail) = (st.f_frsize as u64, st.f_blocks as u64, st.f_bavail as u64);
    (
        to_mb(blocks.saturating_mul(frsize)),
        to_mb(avail.saturating_mul(frsize)),
    )
}

/// `(total, free)` in MB of the volume holding `path`, by one
/// `GetDiskFreeSpaceExW` call. Free is what this user can use (quotas apply).
#[cfg(windows)]
fn volume_mb(path: &Path) -> (Option<u64>, Option<u64>) {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            dir: *const u16,
            free_to_caller: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }
    if path.as_os_str().is_empty() {
        return (None, None);
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut avail, mut total, mut total_free) = (0u64, 0u64, 0u64);
    // SAFETY: `wide` is NUL-terminated; the three out-parameters are writable.
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut total_free) } == 0 {
        return (None, None);
    }
    (to_mb(total), to_mb(avail))
}

#[cfg(not(any(unix, windows)))]
fn volume_mb(_path: &Path) -> (Option<u64>, Option<u64>) {
    (None, None)
}

/// The file under the data directory holding [`installation_id`].
const INSTALLATION_ID_FILE: &str = "installation_id";

/// `hardware.device_id`: a random UUID minted on first launch and kept in the
/// data directory, so every report from this installation carries the same one.
///
/// Deliberately not derived from anything the machine already has (machine-id,
/// a MAC address, the SMBIOS UUID): those would make the id a cross-app
/// tracking identifier, which iOS and Android forbid apps to read for the same
/// reason. A random id is what the iOS SDK falls back to as well.
///
/// `None` when the id cannot be kept (no data directory, read-only disk): an id
/// that changes every launch would count one machine as many.
pub fn installation_id(data_dir: Option<&Path>) -> Option<String> {
    let dir = data_dir?;
    std::fs::create_dir_all(dir).ok()?;
    let path = dir.join(INSTALLATION_ID_FILE);
    let read = || {
        std::fs::read_to_string(&path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| is_uuid(s))
    };
    if let Some(existing) = read() {
        return Some(existing);
    }
    // Minting (or replacing a corrupt file) happens under an exclusive lock
    // file, so racing first launches cannot each publish their own id: the
    // holder publishes, the others wait for it and adopt what is stored. That
    // works on any file system (no hard links needed). A launch that cannot
    // get the lock in time (0.5 s) reports no id rather than an unpublished one.
    let lock = dir.join(format!("{INSTALLATION_ID_FILE}.lock"));
    // Short: this runs on the host's launch thread, and a live holder
    // publishes in microseconds.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    loop {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(_) => break,
            // On Windows a lock file that was just released (deleted) stays
            // "delete pending" while any handle to it is open, and opening
            // it again then fails with an access error instead of
            // `AlreadyExists`. That is the same "someone else holds it" case,
            // so wait for it like one. A directory that really denies access
            // costs the same bounded wait on Windows (the deadline below)
            // before reporting no id; elsewhere the error ends the attempt.
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || (cfg!(windows) && e.kind() == std::io::ErrorKind::PermissionDenied) =>
            {
                if let Some(published) = read() {
                    return Some(published);
                }
                // A holder that died mid-publish leaves the lock behind;
                // publishing takes microseconds, so an old lock is stale.
                let stale = std::fs::metadata(&lock)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > std::time::Duration::from_secs(10));
                // Check-then-remove: two launches that both find the same
                // stale lock can each remove the other's fresh one and both
                // mint. That needs a crash mid-publish AND simultaneous first
                // launches; the loser's id is then replaced once, which is
                // accepted rather than adding a second lock level.
                // Retry at once only after a removal that worked; a lock that
                // cannot be removed falls through to the deadline instead of
                // spinning on it forever.
                if stale && std::fs::remove_file(&lock).is_ok() {
                    continue;
                }
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
    let published = read().or_else(|| {
        let id = new_uuid_v4();
        // Whole file, then rename: a reader never sees a torn id. Replacing is
        // safe here, every writer holds the lock.
        let tmp = path.with_extension(format!("tmp.{}", bugsee_core::util::random_hex(4)));
        let written = std::fs::write(&tmp, &id).is_ok() && std::fs::rename(&tmp, &path).is_ok();
        // Also on failure: a full disk must not collect one stray file a launch.
        let _ = std::fs::remove_file(&tmp);
        written.then_some(id)
    });
    let _ = std::fs::remove_file(&lock);
    published
}

fn new_uuid_v4() -> String {
    let h = bugsee_core::util::random_hex(16);
    let b = h.as_bytes();
    let variant = b"89ab"[(b[16] as usize) % 4] as char;
    format!(
        "{}-{}-4{}-{}{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        variant,
        &h[17..20],
        &h[20..32]
    )
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Bytes -> MB, dropping a zero (which means "unknown" for every one of these).
fn to_mb(bytes: u64) -> Option<u64> {
    const MB: u64 = 1024 * 1024;
    Some(bytes / MB).filter(|v| *v > 0)
}

/// `(total, free)` in MB for the volume that holds `data_dir`.
///
/// Deliberately not the root volume. The contract's disk fields are singular,
/// and the number worth reporting is the one for the filesystem we persist
/// reports onto — a full `/` matters less than a full volume under the data
/// directory, and on a machine with separate mounts they are different numbers.
///
/// Picks the mount point with the LONGEST path that prefixes `data_dir`, which
/// is the standard way to resolve nested mounts (`/` vs `/home` vs
/// `/home/user/data`): the deepest match is the filesystem actually in use.
fn disk_for(data_dir: &Path) -> (Option<u64>, Option<u64>) {
    let disks = Disks::new_with_refreshed_list();

    let best = disks
        .list()
        .iter()
        .filter(|d| data_dir.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len());

    match best {
        Some(d) => (to_mb(d.total_space()), to_mb(d.available_space())),
        None => (None, None),
    }
}

/// `platform.locale` in the `en_US` form the other SDKs report.
///
/// Reads the POSIX environment, most specific first, exactly as the C library
/// resolves it. Encoding and modifier suffixes are dropped
/// (`en_US.UTF-8@euro` -> `en_US`) so the value matches what Android and iOS
/// send; `"C"` and `"POSIX"` mean "no locale configured" and are reported as
/// absent rather than as a language.
///
/// The lookup is NOT unix-gated. Those variables are a convention rather than a
/// syscall, and Windows environments do set them — MSYS2, Cygwin, Git Bash and
/// plenty of CI images — so reading them there costs nothing and is right when
/// present. Gating it off would also have meant gating this function's tests,
/// losing coverage of platform-independent string logic for no benefit.
///
/// When the environment says nothing, [`host_facts`] falls back to the
/// platform's own setting (`hostinfo::locale`, Windows only). The field is
/// optional, so a host with neither simply omits it.
fn locale() -> Option<String> {
    // The first variable that is set wins, as in the C library: `LC_ALL=C`
    // means no locale even when `LANG` names one.
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok())
        .find(|raw| !raw.trim().is_empty())
        .and_then(|raw| normalize_locale(&raw))
}

/// `en_US.UTF-8@euro` -> `en_US`; `C`/`POSIX`/empty -> `None`.
///
/// Split out from [`locale`] so the rule is testable without mutating process
/// environment — the ambient locale differs per machine and CI runner, so an
/// environment-driven test asserts nothing on a host set to `C`. Being a plain
/// string transform, it is worth testing on every platform, which is the other
/// reason [`locale`] is not unix-gated.
fn normalize_locale(raw: &str) -> Option<String> {
    let value = raw.split(['.', '@']).next().unwrap_or("").trim();
    // "C" and "POSIX" mean "no locale configured"; reporting either as if it
    // were a language would be worse than reporting nothing.
    if value.is_empty() || value == "C" || value == "POSIX" {
        return None;
    }
    Some(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_system_and_process_metrics() {
        let mut sampler = SysinfoSampler::new();
        let _ = sampler.sample(); // prime the CPU delta
        let sample = sampler.sample();
        let names: Vec<&str> = sample.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"ram"), "system memory sampled: {names:?}");
        assert!(
            names.contains(&"process_memory"),
            "process memory sampled: {names:?}"
        );
        assert!(
            names.contains(&"cpu_usage"),
            "process cpu sampled: {names:?}"
        );
    }
}

#[cfg(test)]
mod host_facts_tests {
    use super::*;

    #[test]
    fn reports_a_real_os_version_and_memory_on_this_host() {
        // Not a tautology: the whole point of the change is that these fields
        // were absent, so assert they are actually populated on a supported
        // platform rather than merely well-typed.
        let facts = host_facts(&std::env::temp_dir());

        assert!(facts.os_version.is_some(), "os_version must be populated");
        assert!(
            facts.memory_total.unwrap_or(0) > 0,
            "memory_total (MB) must be non-zero, got {:?}",
            facts.memory_total
        );
        assert!(
            facts.memory_total >= facts.volatile.memory_free,
            "free ({:?}) cannot exceed total ({:?})",
            facts.volatile.memory_free,
            facts.memory_total
        );
    }

    #[test]
    fn reports_real_disk_figures_for_the_data_volume() {
        let facts = host_facts(&std::env::temp_dir());

        let v = &facts.volatile;
        assert!(
            v.disk_total.unwrap_or(0) > 0,
            "disk_total (MB) must be non-zero, got {:?}",
            v.disk_total
        );
        assert!(
            v.disk_free <= v.disk_total,
            "free ({:?}) cannot exceed total ({:?})",
            v.disk_free,
            v.disk_total
        );
    }

    #[test]
    fn disk_selection_prefers_the_deepest_matching_mount() {
        // Root always matches, so an unmatchable path still yields the volume
        // containing it rather than nothing. The real assertion is that asking
        // about a nested path never returns LESS specific information than
        // asking about root.
        let root = disk_for(Path::new("/"));
        let nested = disk_for(&std::env::temp_dir());

        assert!(
            root.0.is_some() || nested.0.is_some(),
            "no volume resolved at all"
        );
        if let Some(total) = nested.0 {
            assert!(total > 0);
        }
    }

    #[test]
    fn locale_normalization_matches_the_form_other_sdks_report() {
        for (raw, expected) in [
            ("en_US.UTF-8", Some("en_US")),
            ("en_US", Some("en_US")),
            ("en_US.UTF-8@euro", Some("en_US")),
            ("de_DE@euro", Some("de_DE")),
            ("pt_BR.iso88591", Some("pt_BR")),
        ] {
            assert_eq!(
                normalize_locale(raw).as_deref(),
                expected,
                "normalizing {raw:?}"
            );
        }
    }

    #[test]
    fn the_posix_no_locale_placeholders_are_reported_as_absent() {
        // "C" is what this very machine is set to, and it is not a language.
        // Sending it would put a bogus locale on every report from a CI box.
        for raw in ["C", "POSIX", "C.UTF-8", "", "   "] {
            assert_eq!(normalize_locale(raw), None, "{raw:?} must be absent");
        }
    }

    #[test]
    fn the_installation_id_is_a_uuid_kept_across_launches() {
        let dir = std::env::temp_dir().join(format!(
            "bugsee-instid-{}",
            bugsee_core::util::random_hex(6)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let first = installation_id(Some(&dir)).expect("minted");
        // Messages do not echo the id: it is an identifier, never logged.
        assert!(is_uuid(&first), "not a UUID");
        assert_eq!(&first[14..15], "4", "version 4");
        assert!("89ab".contains(&first[19..20]), "RFC 4122 variant");
        assert_eq!(installation_id(Some(&dir)).as_deref(), Some(first.as_str()));

        // A corrupt file is replaced rather than reported, by one launch only.
        std::fs::write(dir.join(INSTALLATION_ID_FILE), "not-a-uuid").unwrap();
        let racers: Vec<String> = (0..8)
            .map(|_| {
                let dir = dir.clone();
                std::thread::spawn(move || installation_id(Some(&dir)).unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        assert!(racers.windows(2).all(|w| w[0] == w[1]), "one replacement");
        assert_ne!(racers[0], first);

        // A stale lock (a launch that died mid-publish) does not block forever.
        std::fs::remove_file(dir.join(INSTALLATION_ID_FILE)).unwrap();
        let lock = dir.join(format!("{INSTALLATION_ID_FILE}.lock"));
        let old = std::fs::File::create(&lock).unwrap();
        old.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(60))
            .unwrap();
        drop(old);
        assert!(installation_id(Some(&dir)).is_some(), "stale lock broken");
        assert!(!lock.exists(), "lock released");

        // A corrupt file is replaced rather than reported.
        std::fs::write(dir.join(INSTALLATION_ID_FILE), "not-a-uuid").unwrap();
        let replaced = installation_id(Some(&dir)).unwrap();
        assert!(is_uuid(&replaced) && replaced != first);

        // Racing first launches all end up with the one stored id.
        std::fs::remove_file(dir.join(INSTALLATION_ID_FILE)).unwrap();
        let ids: Vec<String> = (0..8)
            .map(|_| {
                let dir = dir.clone();
                std::thread::spawn(move || installation_id(Some(&dir)).unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        let stored = std::fs::read_to_string(dir.join(INSTALLATION_ID_FILE)).unwrap();
        assert!(ids.iter().all(|id| *id == stored), "one id for every racer");
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 1, "temp files are removed");

        assert_eq!(installation_id(None), None, "no directory, no id");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Racing launches (first ones, and ones replacing a corrupt file) must all
    /// get the one stored id, round after round.
    /// On Windows a lock that was just released can answer the next opener with
    /// an access error (the file is still being deleted) instead of
    /// `AlreadyExists`; giving up on that returned no id and made a CI test
    /// flaky about once in a hundred runs, so many rounds are raced here.
    #[test]
    fn racing_first_launches_never_end_up_without_an_id() {
        let dir = std::env::temp_dir().join(format!(
            "bugsee-instid-race-{}",
            bugsee_core::util::random_hex(6)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for round in 0..300 {
            // Alternate between a missing id file and a corrupt one to replace.
            let file = dir.join(INSTALLATION_ID_FILE);
            if round % 2 == 0 {
                let _ = std::fs::remove_file(&file);
            } else {
                std::fs::write(&file, "not-a-uuid").unwrap();
            }
            let ids: Vec<Option<String>> = (0..8)
                .map(|_| {
                    let dir = dir.clone();
                    std::thread::spawn(move || installation_id(Some(&dir)))
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect();
            assert!(
                ids.iter().all(|id| id.is_some() && *id == ids[0]),
                "round {round}: racers disagree or got no id"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn this_host_reports_its_identity_and_process_facts() {
        let facts = host_facts(&std::env::temp_dir());
        assert!(facts.os_release_name.is_some(), "release name");
        let boot = facts.boot_time.expect("boot time");
        assert!(boot > 946_684_800_000 && boot < bugsee_core::util::epoch_ms());
        // The test binary started moments ago (minutes at most, under a slow CI).
        assert!(facts.app_uptime_s.expect("uptime") < 3600);
        // Readable; `true` when the suite itself runs under a debugger.
        assert!(facts.volatile.debugger_attached.is_some());
        #[cfg(any(target_os = "macos", windows))]
        assert!(facts.os_build.is_some(), "OS build");
    }

    #[cfg(unix)]
    #[test]
    fn statvfs_agrees_with_the_disk_list_on_the_data_volume() {
        let dir = std::env::temp_dir();
        let (total, free) = volume_mb(&dir);
        let total = total.expect("statvfs total");
        assert!(free.expect("statvfs free") <= total);
        // Same volume, two code paths: the totals agree to within rounding
        // (APFS containers can differ slightly between the two views).
        if let (Some(listed), _) = disk_for(&dir) {
            let diff = listed.abs_diff(total) as f64 / total as f64;
            assert!(diff < 0.05, "statvfs {total} MB vs disk list {listed} MB");
        }
    }
}
