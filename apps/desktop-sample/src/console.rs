//
//  console.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The in-app log that every window writes to and the console window reads.
//!
//! The store is a plain process-wide buffer behind a mutex, because the SDK calls
//! back from its own threads (`before_send`, `on_report_dropped`) and the UI polls
//! it on a timer. It is bounded: the oldest lines fall off.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// How many lines are kept.
pub const CAPACITY: usize = 2000;

/// What produced a line; also what the console filters on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The user did something in the sample app.
    Action,
    /// The SDK reported something back (a callback, a status).
    Sdk,
    Warning,
    Error,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Action, Kind::Sdk, Kind::Warning, Kind::Error];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Action => "action",
            Kind::Sdk => "sdk",
            Kind::Warning => "warn",
            Kind::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Wall-clock `HH:MM:SS`, UTC.
    pub time: String,
    pub kind: Kind,
    pub text: String,
}

#[derive(Default)]
pub struct Store {
    lines: VecDeque<Line>,
    /// Bumped on every change, so a poller can tell cheaply whether to redraw.
    version: u64,
}

impl Store {
    pub fn push(&mut self, line: Line) {
        if self.lines.len() == CAPACITY {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
        self.version += 1;
    }

    pub fn clear(&mut self) {
        self.lines.clear();
        self.version += 1;
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn lines(&self) -> Vec<Line> {
        self.lines.iter().cloned().collect()
    }
}

static STORE: Mutex<Store> = Mutex::new(Store {
    lines: VecDeque::new(),
    version: 0,
});

fn store() -> std::sync::MutexGuard<'static, Store> {
    // A poisoned lock only means another thread panicked mid-push (the sample
    // panics on purpose); the buffer is still usable.
    STORE.lock().unwrap_or_else(|e| e.into_inner())
}

/// `HH:MM:SS` (UTC) for a Unix timestamp in seconds.
pub fn format_time(unix_secs: u64) -> String {
    let day = unix_secs % 86_400;
    format!("{:02}:{:02}:{:02}", day / 3600, day % 3600 / 60, day % 60)
}

pub fn log(kind: Kind, text: impl Into<String>) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    store().push(Line {
        time: format_time(now),
        kind,
        text: text.into(),
    });
}

pub fn action(text: impl Into<String>) {
    log(Kind::Action, text);
}

pub fn sdk(text: impl Into<String>) {
    log(Kind::Sdk, text);
}

pub fn warn(text: impl Into<String>) {
    log(Kind::Warning, text);
}

pub fn error(text: impl Into<String>) {
    log(Kind::Error, text);
}

pub fn clear() {
    store().clear();
}

pub fn version() -> u64 {
    store().version()
}

pub fn lines() -> Vec<Line> {
    store().lines()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str) -> Line {
        Line {
            time: "00:00:00".into(),
            kind: Kind::Action,
            text: text.into(),
        }
    }

    #[test]
    fn keeps_order_and_bumps_the_version() {
        let mut store = Store::default();
        store.push(line("a"));
        store.push(line("b"));
        assert_eq!(store.version(), 2);
        let texts: Vec<_> = store.lines().into_iter().map(|l| l.text).collect();
        assert_eq!(texts, ["a", "b"]);
    }

    #[test]
    fn drops_the_oldest_line_at_capacity() {
        let mut store = Store::default();
        for i in 0..CAPACITY + 5 {
            store.push(line(&i.to_string()));
        }
        let lines = store.lines();
        assert_eq!(lines.len(), CAPACITY);
        assert_eq!(lines[0].text, "5");
    }

    #[test]
    fn clear_empties_and_bumps_the_version() {
        let mut store = Store::default();
        store.push(line("a"));
        let before = store.version();
        store.clear();
        assert!(store.lines().is_empty());
        assert!(store.version() > before);
    }

    #[test]
    fn formats_a_unix_time_of_day() {
        assert_eq!(format_time(0), "00:00:00");
        assert_eq!(format_time(86_400 + 3_661), "01:01:01");
    }
}
