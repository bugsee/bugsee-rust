//
//  budget.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! How often a host may restart a monitor that died.
//!
//! The shape the design plans for restarting a quarantined SDK component (not built
//! yet), used here for the monitor: one immediate restart, then at most three in
//! any ten minutes, and past that the monitor stays off for the rest of the run
//! (the in-process handler carries on).
//! Never unbounded: a monitor that dies at start-up must not be respawned in a loop.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The window the later restarts are counted in.
pub const WINDOW: Duration = Duration::from_secs(600);
/// Restarts allowed in one window after the first.
pub const PER_WINDOW: usize = 3;
/// The most monitors a host starts over its whole life, whatever the clock says.
/// The sender keeps one slot per start (see `link`), so this also bounds that.
pub const LIFETIME_STARTS: usize = 8;

/// The restart budget.
#[derive(Debug, Default)]
pub struct RespawnBudget {
    immediate_used: bool,
    recent: VecDeque<Instant>,
    total: usize,
    disabled: bool,
}

impl RespawnBudget {
    /// A fresh budget.
    pub fn new() -> RespawnBudget {
        RespawnBudget::default()
    }

    /// Ask to restart the monitor at `now`. `true` is a permit that is spent.
    pub fn try_acquire(&mut self, now: Instant) -> bool {
        if self.disabled || self.total + 1 >= LIFETIME_STARTS {
            self.disabled = true;
            return false;
        }
        if !self.immediate_used {
            self.immediate_used = true;
            self.total += 1;
            return true;
        }
        while self
            .recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= WINDOW)
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= PER_WINDOW {
            // The fourth within a window: the monitor is not staying up.
            self.disabled = true;
            return false;
        }
        self.recent.push_back(now);
        self.total += 1;
        true
    }

    /// Whether the budget is spent for good.
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_immediate_then_three_per_window_then_off_for_good() {
        let mut b = RespawnBudget::new();
        let t0 = Instant::now();
        assert!(b.try_acquire(t0)); // the immediate one
        assert!(b.try_acquire(t0));
        assert!(b.try_acquire(t0 + Duration::from_secs(1)));
        assert!(b.try_acquire(t0 + Duration::from_secs(2)));
        assert!(!b.try_acquire(t0 + Duration::from_secs(3)));
        assert!(b.is_disabled());
        // Disabled stays disabled, even much later.
        assert!(!b.try_acquire(t0 + WINDOW * 5));
    }

    #[test]
    fn restarts_spread_over_time_are_not_refused() {
        let mut b = RespawnBudget::new();
        let t0 = Instant::now();
        assert!(b.try_acquire(t0));
        // One every eleven minutes: the window never holds more than one.
        for i in 1..6u32 {
            assert!(b.try_acquire(t0 + Duration::from_secs(660) * i), "{i}");
        }
        assert!(!b.is_disabled());
    }

    #[test]
    fn the_lifetime_cap_holds_whatever_the_clock_says() {
        let mut b = RespawnBudget::new();
        let t0 = Instant::now();
        let mut granted = 0;
        for i in 0..100u32 {
            if b.try_acquire(t0 + Duration::from_secs(700) * i) {
                granted += 1;
            }
        }
        assert_eq!(granted, LIFETIME_STARTS - 1);
        assert!(b.is_disabled());
    }
}
