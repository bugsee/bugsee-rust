//
//  transport.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The default synchronous HTTP transport (ureq). Implements the 3-step
//! delivery: register session → create issue → PUT bundle to the presigned URL.

use std::time::Duration;

use bugsee_core::transport::{Transport, TransportError};
use serde_json::{Map, Value};

/// Default API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.bugsee.com/v2";

/// A ureq-backed [`Transport`].
pub struct HttpTransport {
    base_url: String,
}

impl HttpTransport {
    /// Build a transport against `endpoint` or the default base URL.
    pub fn new(endpoint: Option<String>) -> Self {
        HttpTransport {
            base_url: endpoint.unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
        }
    }

    /// A fresh agent with explicit timeouts, so a stalled connection can never
    /// wedge the single uploader thread forever (the bare `ureq::get/post/put`
    /// helpers use a default agent with NO timeouts). The read/write timeouts are
    /// per-socket-operation, so they trip on a stalled peer without penalising a
    /// slow-but-progressing large-bundle PUT.
    ///
    /// Built per request rather than kept for reuse: a long-lived agent owns a
    /// keep-alive connection pool, and a `fork()` child would inherit those very
    /// sockets (and the pool's lock, if an upload was in flight) and interleave
    /// TLS records with its parent on one connection. Reports are rare, so the
    /// price of a new connection each time is far smaller than that hazard.
    // `ring::default_provider` is deprecated in recent rustls only because it lacks
    // post-quantum key exchange; ring is chosen here precisely to avoid aws-lc.
    #[allow(deprecated)]
    fn agent(&self) -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_recv_response(Some(Duration::from_secs(30)))
            .timeout_recv_body(Some(Duration::from_secs(30)))
            .timeout_send_request(Some(Duration::from_secs(30)))
            .timeout_send_body(Some(Duration::from_secs(30)))
            // Status codes are mapped by `map_response`, not turned into errors.
            .http_status_as_error(false)
            // `ring`, chosen here because ureq's own default is not stable across
            // 3.x releases (3.6 switched to aws-lc-rs, which needs cmake and a C
            // toolchain to cross-build for Android/iOS).
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                        rustls::crypto::ring::default_provider(),
                    ))
                    .build(),
            )
            .build()
            .into()
    }
}

/// Pull `(code, message)` out of a `{"error":{"code":…,"message":…}}` envelope.
fn app_error_parts(v: &Value) -> (Option<i64>, Option<String>) {
    let err = v.get("error");
    let code = err
        .and_then(|e| e.get("code"))
        .and_then(serde_json::Value::as_i64);
    let message = err
        .and_then(|e| e.get("message"))
        .and_then(serde_json::Value::as_str)
        .map(|m| m.trim())
        .filter(|m| !m.is_empty())
        .map(str::to_string);
    (code, message)
}

/// Map an `ok:false` envelope onto a [`TransportError`].
///
/// The API signals APPLICATION errors with an `ok:false` body and — this is the
/// part that matters — an HTTP **200**. `ureq` only yields an error status for
/// 4xx/5xx, so an envelope consulted solely from [`map_response`] is invisible
/// on the status the server actually uses for them. Both paths funnel here.
///
/// The message is carried into the error rather than dropped: a rejected report
/// is deleted from the queue (`runtime.rs`, "Duplicate / permanent — abandon the
/// report"), so whatever the server said here is the only account of why.
fn map_app_error(v: &Value) -> TransportError {
    let (code, message) = app_error_parts(v);
    match code {
        Some(12003) => TransportError::DuplicateDropped,
        Some(12004) => TransportError::TooManySimilar { signatures: vec![] },
        _ => TransportError::Permanent(match (code, message) {
            (Some(c), Some(m)) => format!("server error {c}: {m}"),
            (Some(c), None) => format!("server error {c}"),
            (None, Some(m)) => format!("server error: {m}"),
            (None, None) => "server rejected the request (no code or message)".to_string(),
        }),
    }
}

/// `Err` when the body carries `ok:false`, whatever the HTTP status was.
fn check_envelope(v: &Value) -> Result<(), TransportError> {
    if v.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
        return Err(map_app_error(v));
    }
    Ok(())
}

/// Turn a received response into `Ok` for 2xx/3xx or the matching
/// [`TransportError`] for 4xx/5xx. The agent is built with
/// `http_status_as_error(false)` so the body of an error response stays
/// readable here (ureq 3 would otherwise discard it).
fn map_response(
    mut resp: ureq::http::Response<ureq::Body>,
) -> Result<ureq::http::Response<ureq::Body>, TransportError> {
    let code = resp.status().as_u16();
    if code < 400 {
        return Ok(resp);
    }
    // Inspect the response envelope for Bugsee app error codes.
    let body: Option<Value> = resp.body_mut().read_json().ok();
    let (app_code, message) = body.as_ref().map(app_error_parts).unwrap_or((None, None));
    Err(match (code, app_code) {
        (401, _) => TransportError::SessionExpired,
        (_, Some(12003)) => TransportError::DuplicateDropped,
        (_, Some(12004)) => TransportError::TooManySimilar { signatures: vec![] },
        (429, _) | (500..=599, _) => TransportError::Transient(format!("http {code}")),
        _ => TransportError::Permanent(match message {
            Some(m) => format!("http {code}: {m}"),
            None => format!("http {code}"),
        }),
    })
}

/// Transport/IO failures are retryable.
fn map_ureq_error(err: ureq::Error) -> TransportError {
    TransportError::Transient(err.to_string())
}

impl Transport for HttpTransport {
    fn register_session(
        &self,
        app_token: &str,
        environment_json: &[u8],
    ) -> Result<String, TransportError> {
        let env: Value = serde_json::from_slice(environment_json).unwrap_or(Value::Null);
        let body = serde_json::json!({ "app_token": app_token, "environment": env });
        let mut resp = self
            .agent()
            .post(&format!("{}/sessions", self.base_url))
            .header("Content-Type", "application/json")
            .header("x-client-type", "rust")
            .send_json(body)
            .map_err(map_ureq_error)
            .and_then(map_response)?;
        let v: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| TransportError::Transient(e.to_string()))?;
        // An application error arrives as HTTP 200 + `ok:false`; without this
        // the miss falls through to the opaque "no access_token" below.
        check_envelope(&v)?;
        v.get("result")
            .and_then(|r| r.get("access_token"))
            .and_then(|t| t.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| TransportError::Permanent("no access_token in response".into()))
    }

    fn create_issue(
        &self,
        app_token: &str,
        access_token: Option<&str>,
        request_json: &[u8],
    ) -> Result<String, TransportError> {
        // Merge app_token + access_token into the request.json body.
        let mut body: Map<String, Value> = serde_json::from_slice(request_json)
            .map_err(|e| TransportError::Permanent(e.to_string()))?;
        body.insert("app_token".into(), Value::from(app_token));
        if let Some(t) = access_token {
            body.insert("access_token".into(), Value::from(t));
        }
        let url = format!("{}/issues?app_token={}", self.base_url, app_token);
        let mut resp = self
            .agent()
            .post(&url)
            .header("Content-Type", "application/json")
            .header("x-client-type", "rust")
            .send_json(Value::Object(body))
            .map_err(map_ureq_error)
            .and_then(map_response)?;
        let v: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| TransportError::Transient(e.to_string()))?;
        // The load-bearing one. A rejected issue (e.g. a validation failure on
        // some environment field) comes back 200 + `ok:false`, and without this
        // it degraded to "no endpoint in response" — the report was then dropped
        // with the server's explanation discarded.
        check_envelope(&v)?;
        v.get("result")
            .and_then(|r| r.get("endpoint"))
            .and_then(|e| e.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| TransportError::Permanent("no endpoint in response".into()))
    }

    fn upload_bundle(&self, endpoint: &str, zip: &[u8]) -> Result<(), TransportError> {
        self.agent()
            .put(endpoint)
            .header("Content-Length", zip.len().to_string())
            .send(zip)
            .map_err(map_ureq_error)
            .and_then(map_response)?;
        Ok(())
    }
}
