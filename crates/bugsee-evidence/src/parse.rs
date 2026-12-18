//! Readers of the crash evidence files, tolerant of unknown keys and of the
//! legacy shapes an earlier build may have left behind.

use std::path::Path;

/// A module from the install-time map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleEntry {
    pub base: usize,
    /// Loaded address extent; `usize::MAX` when unknown (legacy map).
    pub size: usize,
    /// Mach-O `LC_UUID` / GNU build-id, lowercase hex. Empty when the module
    /// carries none — the backend symbol store is keyed on this, so such a
    /// module can never be symbolicated.
    pub code_id: String,
    pub name: String,
}

/// Read the install-time module map from `path`; a missing or unreadable file
/// yields no modules. See [`parse_modules`] for the format.
pub fn read_modules(path: &Path) -> Vec<ModuleEntry> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    parse_modules(&text)
}

/// Parse the install-time module map. Current format is
/// `<base_hex>\t<size_hex>\t<code_id>\t<name>`; two older shapes are still
/// accepted so a marker written by a previous SDK build (and recovered after an
/// upgrade) still yields a report:
/// - `base \t size \t name` — no code id (pre-symbolication builds)
/// - `base \t name`         — no size either; treated as unbounded, preserving
///   the old nearest-module behavior for that entry only.
///
/// A line that does not start with a hex base is skipped.
pub fn parse_modules(text: &str) -> Vec<ModuleEntry> {
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.splitn(4, '\t').collect();
            let base = usize::from_str_radix(parts.first()?.trim(), 16).ok()?;
            let size_of = |s: &str| usize::from_str_radix(s.trim(), 16).unwrap_or(usize::MAX);
            match parts.len() {
                4 => Some(ModuleEntry {
                    base,
                    size: size_of(parts[1]),
                    code_id: parts[2].trim().to_string(),
                    name: parts[3].to_string(),
                }),
                3 => Some(ModuleEntry {
                    base,
                    size: size_of(parts[1]),
                    code_id: String::new(),
                    name: parts[2].to_string(),
                }),
                2 => Some(ModuleEntry {
                    base,
                    size: usize::MAX,
                    code_id: String::new(),
                    name: parts[1].to_string(),
                }),
                _ => None,
            }
        })
        .collect()
}

/// Parsed native crash-info marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalInfo {
    pub number: i32,
    pub code: i32,
    pub addr: String,
    /// Crash time (epoch ms) written by the native handler; `0` if unknown.
    pub time: i64,
    /// Absolute PCs of the crashing thread's frames (resolved to module offsets
    /// at signature time); empty if the handler captured none.
    pub frames: Vec<usize>,
}

/// Parse the async-signal-safe `key=value` crash-info marker.
pub fn parse_crash_info(text: &str) -> SignalInfo {
    let mut number = 0;
    let mut code = 0;
    let mut addr = "0x0".to_string();
    let mut time = 0;
    let mut frames = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "signal" => number = v.trim().parse().unwrap_or(0),
            "code" => code = v.trim().parse().unwrap_or(0),
            "address" | "addr" => addr = v.trim().to_string(),
            "time" => time = v.trim().parse().unwrap_or(0),
            "frame" => {
                let hex = v.trim().trim_start_matches("0x");
                if let Ok(pc) = usize::from_str_radix(hex, 16) {
                    frames.push(pc);
                }
            }
            _ => {}
        }
    }
    SignalInfo {
        number,
        code,
        addr,
        time,
        frames,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_info_full() {
        let text = "signal=11\ncode=1\naddress=0xdeadbeef\ntime=1700000000123\n\
                    frame=0x1000\nframe=0x2abc\n";
        let info = parse_crash_info(text);
        assert_eq!(
            info,
            SignalInfo {
                number: 11,
                code: 1,
                addr: "0xdeadbeef".into(),
                time: 1_700_000_000_123,
                frames: vec![0x1000, 0x2abc],
            }
        );
    }

    #[test]
    fn crash_info_empty_defaults() {
        let info = parse_crash_info("");
        assert_eq!(info.number, 0);
        assert_eq!(info.code, 0);
        assert_eq!(info.addr, "0x0");
        assert_eq!(info.time, 0);
        assert!(info.frames.is_empty());
    }

    #[test]
    fn crash_info_legacy_addr_key_and_negative_code() {
        let info = parse_crash_info("signal=6\ncode=-6\naddr=0x10\n");
        assert_eq!(info.number, 6);
        assert_eq!(info.code, -6);
        assert_eq!(info.addr, "0x10");
    }

    #[test]
    fn crash_info_ignores_unknown_keys_and_garbage() {
        let text = "format=2\nnot a pair\nsignal=4\nfuture=whatever\n\
                    frame=zzzz\nframe=0xff\ntime=notanumber\n";
        let info = parse_crash_info(text);
        assert_eq!(info.number, 4);
        assert_eq!(info.time, 0);
        assert_eq!(info.frames, vec![0xff]);
    }

    #[test]
    fn crash_info_tolerates_whitespace_and_bare_hex_frames() {
        let info = parse_crash_info(" signal = 8 \r\nframe= 10 \r\nframe=0X20\r\n");
        assert_eq!(info.number, 8);
        // `0X20` has no lowercase prefix to strip, so it is not hex and is skipped.
        assert_eq!(info.frames, vec![0x10]);
    }

    #[test]
    fn modules_four_columns() {
        let m = parse_modules("1000\t200\tabcdef\t/usr/lib/libfoo.so\n");
        assert_eq!(
            m,
            vec![ModuleEntry {
                base: 0x1000,
                size: 0x200,
                code_id: "abcdef".into(),
                name: "/usr/lib/libfoo.so".into(),
            }]
        );
    }

    #[test]
    fn modules_four_columns_empty_code_id_and_tab_in_name() {
        let m = parse_modules("1000\t200\t\tname\twith\ttabs\n");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].code_id, "");
        assert_eq!(m[0].name, "name\twith\ttabs");
    }

    #[test]
    fn modules_legacy_three_columns() {
        let m = parse_modules("2000\t100\t/bin/app\n");
        assert_eq!(
            m,
            vec![ModuleEntry {
                base: 0x2000,
                size: 0x100,
                code_id: String::new(),
                name: "/bin/app".into(),
            }]
        );
    }

    #[test]
    fn modules_legacy_two_columns_is_unbounded() {
        let m = parse_modules("3000\t/bin/old\n");
        assert_eq!(
            m,
            vec![ModuleEntry {
                base: 0x3000,
                size: usize::MAX,
                code_id: String::new(),
                name: "/bin/old".into(),
            }]
        );
    }

    #[test]
    fn modules_mixed_and_malformed_lines() {
        let text = "1000\t10\tid\ta\n\
                    zz\t10\tid\tskipped\n\
                    \n\
                    onlyonecolumn\n\
                    2000\tnothex\tb\n\
                    3000\tc\n";
        let m = parse_modules(text);
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].name, "a");
        // An unparsable size reads as unknown, not as a dropped module.
        assert_eq!(m[1].base, 0x2000);
        assert_eq!(m[1].size, usize::MAX);
        assert_eq!(m[1].name, "b");
        assert_eq!(m[2].name, "c");
    }

    #[test]
    fn read_modules_missing_file_is_empty() {
        let p = std::env::temp_dir().join("bugsee-evidence-no-such-modules-file");
        assert!(read_modules(&p).is_empty());
    }

    #[test]
    fn read_modules_reads_a_file() {
        let dir =
            std::env::temp_dir().join(format!("bugsee-evidence-parse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("crash_modules.bgsfile");
        std::fs::write(&p, "10\t20\tid\tn\n").unwrap();
        let m = read_modules(&p);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "n");
    }
}
