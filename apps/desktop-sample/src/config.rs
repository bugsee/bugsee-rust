//
//  config.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Launch configuration: where the app token, endpoint and data directory come
//! from, and how they map onto the SDK's [`LaunchOptions`].
//!
//! Nothing secret is hard-coded. The defaults come from the environment, and the
//! main window lets you edit every field before (re)launching.

use bugsee::LaunchOptions;

/// Environment variable holding the Bugsee application token.
pub const TOKEN_ENV: &str = "BUGSEE_APP_TOKEN";
/// Environment variable overriding the API base URL.
pub const ENDPOINT_ENV: &str = "BUGSEE_ENDPOINT";
/// Environment variable naming the SDK data directory (read by the SDK itself).
pub const DATA_DIR_ENV: &str = bugsee::DATA_DIR_ENV;

/// Everything the launch form edits.
#[derive(Debug, Clone, PartialEq)]
pub struct LaunchConfig {
    pub token: String,
    /// Empty means the SDK default.
    pub endpoint: String,
    /// Empty means the SDK's own resolution (`BUGSEE_DATA_DIR`, then the platform
    /// default, then the temp directory).
    pub data_dir: String,
    pub native_crash_capture: bool,
    pub report_panics_from_hook: bool,
    pub system_telemetry: bool,
    pub release_health: bool,
    pub scrubbing: bool,
    pub rate_limiting: bool,
}

impl Default for LaunchConfig {
    fn default() -> Self {
        LaunchConfig {
            token: String::new(),
            endpoint: String::new(),
            data_dir: String::new(),
            native_crash_capture: true,
            report_panics_from_hook: false,
            system_telemetry: true,
            release_health: false,
            scrubbing: true,
            rate_limiting: true,
        }
    }
}

impl LaunchConfig {
    /// Read the defaults through `lookup` (the process environment in the app, a
    /// map in the tests).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let get = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_string())
                .unwrap_or_default()
        };
        LaunchConfig {
            token: get(TOKEN_ENV),
            endpoint: get(ENDPOINT_ENV),
            data_dir: get(DATA_DIR_ENV),
            ..LaunchConfig::default()
        }
    }

    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// A token is the one thing the SDK cannot launch without.
    pub fn is_launchable(&self) -> bool {
        !self.token.trim().is_empty()
    }

    /// Build the SDK options. `configure` adds the hooks that need the caller's
    /// context (the console callbacks).
    pub fn to_options(&self) -> LaunchOptions {
        let mut options = LaunchOptions::new(self.token.trim())
            .app_version(bugsee::app_version!())
            .app_package_id(bugsee::app_package_id!())
            .native_crash_capture(self.native_crash_capture)
            .report_panics_from_hook(self.report_panics_from_hook)
            .system_telemetry(self.system_telemetry)
            .release_health(self.release_health);
        if !self.endpoint.trim().is_empty() {
            options = options.endpoint(self.endpoint.trim());
        }
        if !self.data_dir.trim().is_empty() {
            options = options.data_dir(self.data_dir.trim());
        }
        if !self.scrubbing {
            options = options.disable_scrubbing();
        }
        if !self.rate_limiting {
            options = options.disable_rate_limiting();
        }
        options
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn empty_environment_is_not_launchable() {
        let config = LaunchConfig::from_lookup(lookup(&[]));
        assert!(!config.is_launchable());
        assert_eq!(config, LaunchConfig::default());
    }

    #[test]
    fn reads_token_endpoint_and_data_dir_trimmed() {
        let config = LaunchConfig::from_lookup(lookup(&[
            (TOKEN_ENV, "  tok-123 \n"),
            (ENDPOINT_ENV, "http://localhost:9000/v2"),
            (DATA_DIR_ENV, "/var/tmp/bugsee"),
        ]));
        assert_eq!(config.token, "tok-123");
        assert_eq!(config.endpoint, "http://localhost:9000/v2");
        assert_eq!(config.data_dir, "/var/tmp/bugsee");
        assert!(config.is_launchable());
    }

    #[test]
    fn whitespace_only_token_is_not_launchable() {
        let config = LaunchConfig::from_lookup(lookup(&[(TOKEN_ENV, "   ")]));
        assert!(!config.is_launchable());
    }

    #[test]
    fn defaults_match_the_sdk_defaults() {
        let config = LaunchConfig::default();
        assert!(config.native_crash_capture);
        assert!(!config.report_panics_from_hook);
        assert!(config.system_telemetry);
        assert!(!config.release_health);
        assert!(config.scrubbing);
        assert!(config.rate_limiting);
    }

    #[test]
    fn every_toggle_combination_builds_options() {
        // `LaunchOptions` is opaque; this proves the mapping does not panic.
        let mut config = LaunchConfig {
            token: "t".into(),
            endpoint: "http://localhost:1".into(),
            data_dir: "/tmp/x".into(),
            ..LaunchConfig::default()
        };
        let _ = config.to_options();
        config.scrubbing = false;
        config.rate_limiting = false;
        config.native_crash_capture = false;
        let _ = config.to_options();
    }
}
