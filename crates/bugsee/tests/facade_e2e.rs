//
//  facade_e2e.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! End-to-end through the public `Bugsee` facade with an injected mock
//! transport. The SDK is a process-global singleton, so this is a single
//! sequential test.

use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bugsee::core::MockTransport;
use bugsee::{Bugsee, LaunchOptions, LogLevel, Severity};
use serde_json::Value;
use zip::ZipArchive;

struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn new() -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "bugsee-facade-{}",
            bugsee::core::util::random_hex(8)
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn full_public_api_flow() {
    // Safe no-op before launch.
    assert!(!Bugsee::is_active());
    Bugsee::event("before_launch_is_ignored");

    let dir = TempDir::new();
    let mock = Arc::new(MockTransport::default());
    let options = LaunchOptions::new("APP_TOKEN_XYZ")
        .data_dir(&dir.path)
        .app_debug(true)
        .with_transport(mock.clone());

    let guard = Bugsee::launch_with(options).expect("launch");
    assert!(Bugsee::is_active());

    Bugsee::set_email("user@example.com");
    Bugsee::set_attribute("tier", "premium");
    Bugsee::event("app_started");
    Bugsee::log(LogLevel::Info, "hello from rust");
    Bugsee::trace("temperature", 21.5);

    // Deferred report: create → populate → upload.
    let mut report = Bugsee::create_report();
    report
        .set_summary("Manual checkpoint")
        .set_severity(Severity::Critical)
        .add_label("beta")
        .add_attachment(b"server-response-body".to_vec(), "resp.txt", "text/plain");
    report.upload();

    assert!(Bugsee::flush(Duration::from_secs(5)), "flush drained");

    // Pause suppresses capture.
    Bugsee::pause();
    assert!(!Bugsee::is_active());
    Bugsee::resume();

    // Inspect what the transport received.
    let bundles = mock.uploaded_bundles.lock().unwrap();
    assert_eq!(bundles.len(), 1, "one report uploaded");
    let mut zip = ZipArchive::new(Cursor::new(bundles[0].clone())).expect("valid zip");

    let names: Vec<String> = (0..zip.len())
        .map(|i| zip.by_index(i).unwrap().name().unwrap().to_string())
        .collect();
    assert!(
        names.iter().any(|n| n.ends_with(".attachment.bgsfile")),
        "attachment present: {names:?}"
    );

    let mut rbytes = Vec::new();
    zip.by_name("request.json")
        .unwrap()
        .read_to_end(&mut rbytes)
        .unwrap();
    let req: Value = serde_json::from_slice(&rbytes).unwrap();
    assert_eq!(req["summary"], "Manual checkpoint");
    assert_eq!(req["severity"], 4, "Critical == 4");
    assert_eq!(req["labels"], serde_json::json!(["beta"]));
    assert_eq!(req["email"], "user@example.com");
    assert_eq!(req["source"]["type"], "code_upload");
    // origin is the caller of create_report() (this test), never an SDK frame
    // or a bare address. Test builds carry debug info, so it must be present.
    let origin = req["source"]["origin"].as_str().expect("origin populated");
    assert!(origin.contains("full_public_api_flow"), "origin: {origin}");
    assert_eq!(
        req["environment"]["sdk"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    // The backend ROUTING contract, asserted end-to-end (not just on the struct):
    // worker/jobs/bundle.py dispatches on environment.sdk.type, so if this field
    // ever stops reaching the wire every Rust report silently falls through to the
    // Apple/Mach-O branch. See DESIGN.md §15.
    assert_eq!(
        req["environment"]["sdk"]["type"], "rust",
        "sdk.type is the backend's routing discriminator and must reach request.json"
    );
    // Rust reports an OS-typed platform (not ios/android); the appserver treats
    // `rust` as an umbrella app type with the OS riding here.
    let platform_type = req["environment"]["platform"]["type"]
        .as_str()
        .expect("platform.type present");
    assert!(
        ["linux", "windows", "macos"].contains(&platform_type),
        "platform.type must be OS-typed, got {platform_type}"
    );

    // The host facts gathered at launch reach the wire under the contract's
    // keys. Only what every desktop host resolves is required everywhere;
    // locale (needs `LANG` on Linux) and model/manufacturer (no DMI in
    // containers) are asserted where the platform guarantees them.
    #[cfg(feature = "telemetry")]
    {
        let platform = &req["environment"]["platform"];
        assert!(platform["utc_offset"].is_i64(), "{platform}");
        assert!(
            platform["memory_total"].as_u64().unwrap_or(0) > 0,
            "{platform}"
        );
        assert!(platform["version"].is_string(), "{platform}");
        #[cfg(target_os = "macos")]
        {
            let hw = &req["environment"]["hardware"];
            assert_eq!(hw["manufacturer"], "Apple", "{hw}");
            assert!(
                hw["model"].as_str().is_some_and(|m| m.contains(',')),
                "{hw}"
            );
            assert!(platform["locale"].is_string(), "{platform}");
        }

        // Parity with the mobile SDKs' environment (see
        // bugsee-core/src/model/environment.rs). Required where every host of
        // the platform resolves them; battery, screens and locale details
        // depend on the machine and are covered by the unit tests.
        let env = &req["environment"];
        let hw = &env["hardware"];
        let app = &env["app"];
        assert!(platform["release_name"].is_string(), "{platform}");
        assert_eq!(platform["jailbreak"], false, "{platform}");
        assert!(hw["boot_time"].as_i64().unwrap_or(0) > 0, "{hw}");
        let device_id = hw["device_id"].as_str().expect("installation id");
        assert_eq!(device_id.len(), 36, "{device_id}");
        assert_eq!(
            std::fs::read_to_string(dir.path.join("installation_id")).unwrap(),
            device_id,
            "the id is the one kept in the data directory"
        );
        assert!(app["uptime_s"].as_u64().is_some_and(|u| u < 3600), "{app}");
        // A Boolean either way: running the suite under a debugger is legitimate.
        assert!(app["debugger_attached"].is_boolean(), "{app}");
        assert_eq!(app["debug"], true, "set by LaunchOptions::app_debug");
        assert_eq!(app["locale"], platform["locale"], "{app}");
        let options = &env["sdk"]["options"];
        assert_eq!(options["custom_transport"], true, "{options}");
        assert_eq!(options["sample_rate"], 1.0, "{options}");
        assert_eq!(options["data_dir_source"], "Explicit", "{options}");
        assert_eq!(options["storage_mode"], "Disk", "{options}");
        #[cfg(any(target_os = "macos", windows))]
        {
            assert!(platform["build"].is_string(), "{platform}");
            assert!(hw["chipset"].is_string(), "{hw}");
        }
        #[cfg(target_os = "macos")]
        assert_eq!(app["extension"], false, "{app}");

        // The session registration carries the same environment (as on iOS and
        // Android, where both are built by the same function).
        let sessions = mock.session_environments.lock().unwrap();
        let session: Value = serde_json::from_slice(sessions.first().expect("registered"))
            .expect("session environment is JSON");
        assert_eq!(session["hardware"]["device_id"], device_id);
        assert_eq!(
            session["platform"]["release_name"],
            platform["release_name"]
        );
        assert_eq!(session["sdk"]["options"], *options);
    }

    let mut mbytes = Vec::new();
    zip.by_name("manifest.json")
        .unwrap()
        .read_to_end(&mut mbytes)
        .unwrap();
    let man: Value = serde_json::from_slice(&mbytes).unwrap();
    assert_eq!(man["attrs"]["tier"], "premium");
    let types: Vec<&str> = man["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["type"].as_str().unwrap())
        .collect();
    assert!(types.contains(&"log"));
    // Manifest `type` is the shared base per contract (events.user → events,
    // traces.user → traces); the user/system split lives in the filename only.
    assert!(types.contains(&"events"));
    assert!(types.contains(&"traces"));
    assert!(
        !types.contains(&"events.user") && !types.contains(&"traces.user"),
        "compound manifest type must not leak: {types:?}"
    );
    assert!(types.contains(&"attachment"));

    drop(bundles);
    drop(guard);
    assert!(!Bugsee::is_active(), "guard drop stopped the SDK");
}
