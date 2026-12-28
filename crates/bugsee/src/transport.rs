//
//  transport.rs
//  bugsee
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The report API over HTTP: register session → create issue → PUT bundle to the
//! presigned URL. [`HttpTransport`] knows the API; an [`HttpClient`] underneath does
//! the requests, so a host can use the network stack of its platform and leaves the
//! API to the SDK. The default client is ureq (feature `net`).

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::Arc;

use bugsee_core::transport::{CreatedIssue, Transport, TransportError, Upload};
use serde_json::{Map, Value};

/// Default API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.bugsee.com/v2";

/// A request of the report API.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct HttpRequest<'a> {
    pub method: &'a str,
    pub url: &'a str,
    /// Names and values. `Content-Length` is up to the client.
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

/// The server's answer, whatever its status.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        HttpResponse { status, body }
    }
}

/// A file to be sent with `PUT`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct UploadRequest<'a> {
    pub url: &'a str,
    /// It stays there until the outcome is known. Its name is unique and names the upload.
    pub file: &'a Path,
}

/// What became of a file given to [`HttpClient::upload_file`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum FileUpload {
    Done(HttpResponse),
    /// It goes on by itself, also without this process. The host tells how it went
    /// with [`Bugsee::upload_finished`](crate::Bugsee::upload_finished), and has to give
    /// up at some time: the SDK waits as long as the upload is in progress.
    Started,
}

/// Does HTTP requests. `Err` is for one that got no answer; it is tried again later.
///
/// Called on a thread of the SDK that does nothing else: it may take its time, but has to
/// come back, so it needs time limits of its own. One call at a time per launch; after a
/// relaunch a call of the launch before may still be going on. A forked child that uses the
/// SDK gets the same client. The flush at the exit of the process or its termination by a
/// signal, if the host has asked for one, calls it too: it has to work for as long as the
/// process may do that. A panic counts as no answer.
///
/// Processes that share a data directory take each other's reports. An outcome is of use only
/// to the process that has the report, so only the one that gets the outcomes should answer
/// [`Started`](FileUpload::Started).
///
/// It sees everything the SDK sends, tokens and upload URLs included: keep certificate
/// checks on, and do not log requests.
pub trait HttpClient: Send + Sync {
    /// Mostly a short request of the API. A report that could not be kept on the disk is
    /// uploaded with it as well: a `PUT` with the whole bundle in the body.
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String>;

    /// PUT a file from the disk. Follow redirects: any other answer than 2xx means that
    /// the storage does not have the file. Only the status of the answer matters.
    fn upload_file(&self, request: UploadRequest) -> Result<FileUpload, String>;

    /// The names of the uploads that were [`Started`](FileUpload::Started), by this
    /// process or an earlier one, and are not over. `None` when that is not known now.
    /// A client that answers `Started` has to implement it: what is not listed counts as
    /// lost and is sent again.
    fn uploads_in_progress(&self) -> Option<Vec<String>> {
        Some(Vec::new())
    }
}

/// The report API on top of an [`HttpClient`].
pub struct HttpTransport {
    base_url: String,
    client: Arc<dyn HttpClient>,
}

impl HttpTransport {
    /// Build a transport against `endpoint` or the default base URL.
    #[cfg(feature = "net")]
    pub fn new(endpoint: Option<String>) -> Self {
        Self::with_client(endpoint, Arc::new(UreqClient))
    }

    /// [`new`](Self::new) with another HTTP client.
    pub fn with_client(endpoint: Option<String>, client: Arc<dyn HttpClient>) -> Self {
        HttpTransport {
            base_url: endpoint.unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
            client,
        }
    }

    fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        contained(|| self.client.send(request)).map_err(TransportError::Transient)
    }

    /// POST `body` to the API and return the `result` of the answer.
    fn post(&self, path: &str, body: &Value, renewing: bool) -> Result<Value, TransportError> {
        let body =
            serde_json::to_vec(body).map_err(|e| TransportError::Permanent(e.to_string()))?;
        let response = self.send(HttpRequest {
            method: "POST",
            url: &format!("{}{path}", self.base_url),
            headers: &[
                ("Content-Type", "application/json"),
                ("X-Client-Type", "rust"),
            ],
            body: &body,
        })?;
        check_status(&response, renewing)?;
        let mut answer: Value = serde_json::from_slice(&response.body)
            .map_err(|e| TransportError::Transient(e.to_string()))?;
        // The load-bearing one: an application error arrives as HTTP 200 + `ok:false`.
        // Without this the report is dropped with the server's explanation discarded.
        check_envelope(&answer, renewing)?;
        Ok(answer
            .get_mut("result")
            .map(Value::take)
            .unwrap_or_default())
    }

    fn post_issue(
        &self,
        app_token: &str,
        access_token: Option<&str>,
        request_json: &[u8],
        renew: Option<(&str, &str)>,
    ) -> Result<CreatedIssue, TransportError> {
        // Merge app_token + access_token into the request.json body.
        let mut body: Map<String, Value> = serde_json::from_slice(request_json)
            .map_err(|e| TransportError::Permanent(e.to_string()))?;
        body.insert("app_token".into(), Value::from(app_token));
        if let Some(t) = access_token {
            body.insert("access_token".into(), Value::from(t));
        }
        if let Some((issue_id, recording_id)) = renew {
            let renew = serde_json::json!({ "issueId": issue_id, "recordingId": recording_id });
            body.insert("uploadDataRenew".into(), renew);
        }
        let result = self.post(
            &format!("/issues?app_token={app_token}"),
            &Value::Object(body),
            renew.is_some(),
        )?;
        let field = |name: &str| {
            let text = result.get(name)?.as_str()?;
            (!text.is_empty()).then(|| text.to_string())
        };
        Ok(CreatedIssue {
            endpoint: field("endpoint")
                .ok_or_else(|| TransportError::Permanent("no endpoint in response".into()))?,
            id: field("issue_id"),
            recording_id: field("recording_id"),
        })
    }
}

/// Call the client. If it panics there is no answer. That is an attempt like any other:
/// uncounted it would never end, and the reports behind this one would not have their turn.
fn contained<T>(call: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(call))
        .unwrap_or_else(|_| Err("the HTTP client has panicked".into()))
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
/// part that matters — an HTTP **200**, so the status alone does not show them.
///
/// The message is carried into the error rather than dropped: a rejected report
/// is deleted from the queue (`runtime.rs`, "Duplicate / permanent — abandon the
/// report"), so whatever the server said here is the only account of why. That is also
/// why an issue is only `renewing` said to be gone: elsewhere there is no issue to make
/// again, and the codes are an error like any other.
fn map_app_error(v: &Value, renewing: bool) -> TransportError {
    let (code, message) = app_error_parts(v);
    match code {
        Some(12003) => TransportError::DuplicateDropped,
        Some(12004) => TransportError::TooManySimilar { signatures: vec![] },
        Some(12001 | 13001) if renewing => TransportError::IssueGone,
        _ => TransportError::Permanent(match (code, message) {
            (Some(c), Some(m)) => format!("server error {c}: {m}"),
            (Some(c), None) => format!("server error {c}"),
            (None, Some(m)) => format!("server error: {m}"),
            (None, None) => "server rejected the request (no code or message)".to_string(),
        }),
    }
}

/// `Err` when the body carries `ok:false`, whatever the HTTP status was.
fn check_envelope(v: &Value, renewing: bool) -> Result<(), TransportError> {
    if v.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
        return Err(map_app_error(v, renewing));
    }
    Ok(())
}

/// `Ok` for 2xx or the matching [`TransportError`].
fn check_status(response: &HttpResponse, renewing: bool) -> Result<(), TransportError> {
    let code = response.status;
    if code < 300 {
        return Ok(());
    }
    if code < 400 {
        return Err(TransportError::Transient(format!("http {code}")));
    }
    // Inspect the response envelope for Bugsee app error codes.
    let body: Option<Value> = serde_json::from_slice(&response.body).ok();
    let (app_code, message) = body.as_ref().map(app_error_parts).unwrap_or((None, None));
    let detail = match (app_code.filter(|c| *c != 0), message) {
        (Some(c), Some(m)) => format!("http {code}: server error {c}: {m}"),
        (Some(c), None) => format!("http {code}: server error {c}"),
        (None, Some(m)) => format!("http {code}: {m}"),
        (None, None) => format!("http {code}"),
    };
    Err(match (code, app_code) {
        (401, _) => TransportError::SessionExpired,
        (_, Some(12003)) => TransportError::DuplicateDropped,
        (_, Some(12004)) => TransportError::TooManySimilar { signatures: vec![] },
        (_, Some(12001 | 13001)) if renewing => TransportError::IssueGone,
        (429, _) | (500..=599, _) => TransportError::Transient(detail),
        _ => TransportError::Permanent(detail),
    })
}

/// What the storage's answer to a PUT means. Only 2xx says that it has the bundle: a
/// redirect that the client did not follow does not. What may pass is tried again with the
/// same URL. 400 is said for a connection that was too slow, but by some storages for an
/// expired URL as well. The other refusals (too large, no such place) would be the same
/// every time.
pub(crate) fn upload_outcome(status: u16) -> Result<(), TransportError> {
    let detail = format!("http {status} from the storage");
    match status {
        200..=299 => Ok(()),
        400 => Err(TransportError::LinkDoubtful(detail)),
        401 | 403 => Err(TransportError::LinkExpired),
        408 | 429 => Err(TransportError::Transient(detail)),
        402..=499 | 501 => Err(TransportError::Permanent(detail)),
        _ => Err(TransportError::Transient(detail)),
    }
}

impl Transport for HttpTransport {
    fn register_session(
        &self,
        app_token: &str,
        environment_json: &[u8],
    ) -> Result<String, TransportError> {
        let env: Value = serde_json::from_slice(environment_json).unwrap_or(Value::Null);
        let body = serde_json::json!({ "app_token": app_token, "environment": env });
        self.post("/sessions", &body, false)?
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| TransportError::Permanent("no access_token in response".into()))
    }

    fn create_issue(
        &self,
        app_token: &str,
        access_token: Option<&str>,
        request_json: &[u8],
    ) -> Result<String, TransportError> {
        self.create_issue_with_id(app_token, access_token, request_json)
            .map(|issue| issue.endpoint)
    }

    fn create_issue_with_id(
        &self,
        app_token: &str,
        access_token: Option<&str>,
        request_json: &[u8],
    ) -> Result<CreatedIssue, TransportError> {
        self.post_issue(app_token, access_token, request_json, None)
    }

    fn renew_link(
        &self,
        app_token: &str,
        access_token: Option<&str>,
        request_json: &[u8],
        issue_id: &str,
        recording_id: &str,
    ) -> Result<CreatedIssue, TransportError> {
        let renew = Some((issue_id, recording_id));
        self.post_issue(app_token, access_token, request_json, renew)
    }

    fn upload_bundle(&self, endpoint: &str, zip: &[u8]) -> Result<(), TransportError> {
        let response = self.send(HttpRequest {
            method: "PUT",
            url: endpoint,
            headers: &[],
            body: zip,
        })?;
        upload_outcome(response.status)
    }

    fn upload_file(&self, endpoint: &str, bundle: &Path) -> Result<Upload, TransportError> {
        let request = UploadRequest {
            url: endpoint,
            file: bundle,
        };
        match contained(|| self.client.upload_file(request)) {
            Ok(FileUpload::Done(response)) => {
                upload_outcome(response.status).map(|()| Upload::Done)
            }
            Ok(FileUpload::Started) => Ok(Upload::Started),
            Err(e) => Err(TransportError::Transient(e)),
        }
    }

    fn uploads_in_progress(&self) -> Option<Vec<String>> {
        catch_unwind(AssertUnwindSafe(|| self.client.uploads_in_progress())).unwrap_or(None)
    }
}

/// The default client.
#[cfg(feature = "net")]
struct UreqClient;

#[cfg(feature = "net")]
impl UreqClient {
    /// A fresh agent with explicit time limits, so a stalled connection can never
    /// wedge the single uploader thread forever (ureq has none by default). The limit
    /// for the body is per write: it trips on a stalled peer, not on a slow connection
    /// that takes minutes for a large bundle.
    ///
    /// Built per request rather than kept for reuse: a long-lived agent owns a
    /// keep-alive connection pool, and a `fork()` child would inherit those very
    /// sockets (and the pool's lock, if an upload was in flight) and interleave
    /// TLS records with its parent on one connection. Reports are rare, so the
    /// price of a new connection each time is far smaller than that hazard.
    // `ring::default_provider` is deprecated in recent rustls only because it lacks
    // post-quantum key exchange; ring is chosen here precisely to avoid aws-lc.
    #[allow(deprecated)]
    fn agent() -> ureq::Agent {
        let limit = Some(std::time::Duration::from_secs(30));
        ureq::Agent::config_builder()
            .timeout_connect(Some(std::time::Duration::from_secs(15)))
            .timeout_send_request(limit)
            .timeout_per_write(limit)
            .timeout_recv_response(limit)
            .timeout_recv_body(limit)
            // Following one would turn the PUT into a GET, whose 200 says nothing about
            // the bundle; ureq does not send a body twice.
            .max_redirects(0)
            // The API maps status codes itself, and the body of an error matters.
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

    fn answer(
        response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
        with_body: bool,
    ) -> Result<HttpResponse, String> {
        let mut response = response.map_err(|e| e.to_string())?;
        let body = if with_body {
            // An answer of the API that is cut short does not parse.
            response.body_mut().read_to_vec().unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(HttpResponse {
            status: response.status().as_u16(),
            body,
        })
    }
}

#[cfg(feature = "net")]
impl HttpClient for UreqClient {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        let mut builder = ureq::http::Request::builder()
            .method(request.method)
            .uri(request.url);
        for (name, value) in request.headers {
            builder = builder.header(*name, *value);
        }
        let http = builder.body(request.body).map_err(|e| e.to_string())?;
        // The status says it all about an upload. The body may be long in coming, and if the
        // process ends meanwhile, a bundle that was stored is sent again.
        Self::answer(Self::agent().run(http), request.method != "PUT")
    }

    fn upload_file(&self, request: UploadRequest) -> Result<FileUpload, String> {
        let file = std::fs::File::open(request.file).map_err(|e| e.to_string())?;
        Self::answer(Self::agent().put(request.url).send(file), false).map(FileUpload::Done)
    }
}
