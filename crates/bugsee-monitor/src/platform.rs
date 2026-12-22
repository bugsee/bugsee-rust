//
//  platform.rs
//  bugsee-monitor
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Which targets can run an out-of-process monitor.
//!
//! Linux, macOS and Windows can. Android and iOS (and anything else) compile
//! this crate as an unsupported stub: the SDK there uses the platform's own
//! crash handler, and a host asking for the monitor is told so, never failed.

/// Whether this target can run the monitor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Support {
    /// The monitor can be started on this target.
    Supported,
    /// It cannot; the reason is for the internal log, not for users.
    Unsupported(&'static str),
}

impl Support {
    /// True for [`Support::Supported`].
    pub const fn is_supported(self) -> bool {
        matches!(self, Support::Supported)
    }
}

/// The monitor's support on the target this crate was built for.
pub const fn support() -> Support {
    imp::SUPPORT
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "macos",
    target_os = "windows"
))]
mod imp {
    use super::Support;
    pub(super) const SUPPORT: Support = Support::Supported;
}

#[cfg(not(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "macos",
    target_os = "windows"
)))]
mod imp {
    use super::Support;
    pub(super) const SUPPORT: Support =
        Support::Unsupported("the out-of-process monitor does not run on this target");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_matches_the_desktop_targets() {
        let desktop = cfg!(any(
            all(target_os = "linux", not(target_os = "android")),
            target_os = "macos",
            target_os = "windows"
        ));
        assert_eq!(support().is_supported(), desktop);
    }
}
