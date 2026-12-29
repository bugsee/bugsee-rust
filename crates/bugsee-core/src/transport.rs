//
//  transport.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The delivery contract: register session → create issue → PUT bundle to the
//! returned presigned URL (report-bundle spec §2). The trait abstracts the
//! network so the pipeline is testable without a live server; a recording
//! [`MockTransport`] backs the tests.

use std::path::Path;
use std::sync::Mutex;

/// A terminal or retryable delivery failure.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// The held session/access token was rejected; caller should re-register.
    SessionExpired,
    /// Server reported a similar crash already exists — drop silently.
    DuplicateDropped,
    /// Server reported too many similar crashes — blacklist these signatures.
    TooManySimilar { signatures: Vec<String> },
    /// The storage refused the upload URL (it has expired). The issue is fine and
    /// needs a new one.
    LinkExpired,
    /// The storage's answer may mean that the upload URL has expired, or a trouble that
    /// passes (400 is used for both). The same URL is tried once more, then a new one
    /// is asked for.
    LinkDoubtful(String),
    /// The issue to renew an upload URL for is not on the server any more.
    IssueGone,
    /// A transient failure worth retrying (network / 5xx / 429).
    Transient(String),
    /// A permanent failure — abandon the report.
    Permanent(String),
}

/// An issue the server has made for a report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreatedIssue {
    /// The presigned upload URL for the bundle.
    pub endpoint: String,
    /// `None` when the transport does not say.
    pub id: Option<String>,
    /// The recording the bundle becomes; needed to renew the upload URL.
    pub recording_id: Option<String>,
}

/// What became of a bundle file given to [`Transport::upload_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upload {
    /// The storage has it.
    Done,
    /// It is on its way, and may still be when this process is gone. The outcome is
    /// told to [`crate::uploads::finished`], by this process or a later one.
    Started,
}

/// The three server interactions a report delivery needs.
pub trait Transport: Send + Sync {
    /// Exchange the app token for a short-lived access token.
    fn register_session(
        &self,
        app_token: &str,
        environment_json: &[u8],
    ) -> Result<String, TransportError>;

    /// Create the issue (body = `request.json`); returns the presigned upload URL.
    fn create_issue(
        &self,
        app_token: &str,
        access_token: Option<&str>,
        request_json: &[u8],
    ) -> Result<String, TransportError>;

    /// [`create_issue`](Self::create_issue) that also says which issue it made. This
    /// is the one the SDK calls; override it to have an expired upload URL renewed
    /// ([`renew_link`](Self::renew_link)) instead of a second issue made: without both ids
    /// every expired URL makes one more.
    fn create_issue_with_id(
        &self,
        app_token: &str,
        access_token: Option<&str>,
        request_json: &[u8],
    ) -> Result<CreatedIssue, TransportError> {
        let endpoint = self.create_issue(app_token, access_token, request_json)?;
        Ok(CreatedIssue {
            endpoint,
            ..Default::default()
        })
    }

    /// A new upload URL for an issue whose old one has expired. A transport that
    /// cannot do that makes the issue again.
    fn renew_link(
        &self,
        app_token: &str,
        access_token: Option<&str>,
        request_json: &[u8],
        _issue_id: &str,
        _recording_id: &str,
    ) -> Result<CreatedIssue, TransportError> {
        self.create_issue_with_id(app_token, access_token, request_json)
    }

    /// Upload the raw bundle ZIP to the presigned URL.
    fn upload_bundle(&self, endpoint: &str, zip: &[u8]) -> Result<(), TransportError>;

    /// Upload a bundle of the durable queue, which is most of them. The default reads
    /// it into memory for [`upload_bundle`](Self::upload_bundle).
    ///
    /// A transport that outlives the process returns [`Upload::Started`] and names the
    /// upload after the file: that name is unique, and what
    /// [`crate::uploads::finished`] and
    /// [`uploads_in_progress`](Self::uploads_in_progress) go by.
    fn upload_file(&self, endpoint: &str, bundle: &Path) -> Result<Upload, TransportError> {
        let zip = std::fs::read(bundle).map_err(|e| TransportError::Transient(e.to_string()))?;
        self.upload_bundle(endpoint, &zip).map(|()| Upload::Done)
    }

    /// The names of the uploads that are still going on, also those that an earlier
    /// process started. `None` when that is not known right now.
    fn uploads_in_progress(&self) -> Option<Vec<String>> {
        Some(Vec::new())
    }
}

/// Where the bundle of a report is.
#[derive(Debug, Clone, Copy)]
pub enum Bundle<'a> {
    Memory(&'a [u8]),
    File(&'a Path),
}

/// What is known about a report's issue on the server. It is kept with the report, so
/// that another attempt goes on from there and does not make a second issue.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssueLink {
    /// The presigned upload URL; `None` before the issue is made and once it expired.
    pub endpoint: Option<String>,
    pub issue_id: Option<String>,
    pub recording_id: Option<String>,
    /// The last upload to `endpoint` ended with [`TransportError::LinkDoubtful`].
    pub doubtful: bool,
}

impl IssueLink {
    /// Whether an attempt has left anything here to go on from.
    pub(crate) fn is_known(&self) -> bool {
        self.endpoint.is_some() || self.issue_id.is_some()
    }

    /// Take in how an upload to `endpoint` went, and say what it means for the report.
    pub(crate) fn judge<T>(
        &mut self,
        result: Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        let doubted = std::mem::take(&mut self.doubtful);
        let result = match result {
            Err(TransportError::LinkDoubtful(_)) if doubted => Err(TransportError::LinkExpired),
            Err(TransportError::LinkDoubtful(detail)) => {
                self.doubtful = true;
                Err(TransportError::Transient(detail))
            }
            result => result,
        };
        // Only a URL that may still work is worth keeping.
        if !matches!(result, Ok(_) | Err(TransportError::Transient(_))) {
            self.endpoint = None;
        }
        result
    }

    fn adopt(&mut self, issue: CreatedIssue) {
        self.doubtful = false;
        self.endpoint = Some(issue.endpoint);
        // A renewal may leave the ids out: the ones we have are still right.
        self.issue_id = issue.id.or(self.issue_id.take());
        self.recording_id = issue.recording_id.or(self.recording_id.take());
    }
}

/// Deliver one report through `transport`, holding/refreshing the session token in
/// `session`. Registers again once if the session has expired.
///
/// `link` is what earlier attempts have learned about the report's issue; on return it is
/// what the next one needs. With an upload URL in it, delivery resumes at the PUT. An
/// expired one is renewed for the same issue.
///
/// `before_upload` is called with `link` right before each PUT, to be kept: the process
/// may not live to see the end of it.
#[allow(clippy::too_many_arguments)]
pub fn deliver(
    transport: &dyn Transport,
    app_token: &str,
    environment_json: &[u8],
    session: &crate::fork::ForkLock<Option<String>>,
    request_json: &[u8],
    bundle: Bundle,
    link: &mut IssueLink,
    before_upload: &mut dyn FnMut(&IssueLink),
) -> Result<Upload, TransportError> {
    let mut upload = |link: &mut IssueLink, endpoint: &str| {
        before_upload(link);
        let result = match bundle {
            Bundle::Memory(zip) => transport
                .upload_bundle(endpoint, zip)
                .map(|()| Upload::Done),
            Bundle::File(path) => transport.upload_file(endpoint, path),
        };
        link.judge(result)
    };

    if let Some(endpoint) = link.endpoint.clone() {
        match upload(link, &endpoint) {
            Err(e) if !matches!(e, TransportError::Transient(_)) => {
                // The URL has expired: go on to a new one.
            }
            result => return result,
        }
    }

    let mut registered_again = false;
    loop {
        // Ensure we hold an access token, never holding the lock across the
        // (blocking) network call: read under the lock, register outside it, then
        // briefly re-lock to store — so a future second locker of `session` can't
        // stall behind a token refresh.
        let token = {
            let existing = session.lock().clone();
            match existing {
                Some(t) => Some(t),
                None => {
                    let fresh = transport.register_session(app_token, environment_json)?;
                    let mut guard = session.lock();
                    // Another path may have registered while we were unlocked;
                    // keep the existing token if so, else store ours.
                    Some(guard.get_or_insert(fresh).clone())
                }
            }
        };

        let token = token.as_deref();
        let issue = match (&link.issue_id, &link.recording_id) {
            (Some(issue_id), Some(recording_id)) => {
                transport.renew_link(app_token, token, request_json, issue_id, recording_id)
            }
            _ => transport.create_issue_with_id(app_token, token, request_json),
        };
        match issue {
            Ok(issue) => {
                let endpoint = issue.endpoint.clone();
                link.adopt(issue);
                return match upload(link, &endpoint) {
                    // Every other attempt would make one more issue.
                    Err(TransportError::LinkExpired)
                        if link.issue_id.is_none() || link.recording_id.is_none() =>
                    {
                        Err(TransportError::Permanent(
                            "the storage refused a new upload link".into(),
                        ))
                    }
                    result => result,
                };
            }
            Err(TransportError::SessionExpired) if !registered_again => {
                registered_again = true;
                *session.lock() = None;
            }
            Err(TransportError::IssueGone) if link.issue_id.is_some() => {
                *link = IssueLink::default();
            }
            Err(e) => return Err(e),
        }
    }
}

/// A recording transport for tests: captures every created issue body and
/// uploaded bundle.
#[derive(Default)]
pub struct MockTransport {
    pub sessions: Mutex<u32>,
    /// The `environment` body of each session registration, in order.
    pub session_environments: Mutex<Vec<Vec<u8>>>,
    pub created_requests: Mutex<Vec<Vec<u8>>>,
    pub uploaded_bundles: Mutex<Vec<Vec<u8>>>,
}

impl Transport for MockTransport {
    fn register_session(
        &self,
        _app_token: &str,
        environment_json: &[u8],
    ) -> Result<String, TransportError> {
        *self.sessions.lock().unwrap() += 1;
        self.session_environments
            .lock()
            .unwrap()
            .push(environment_json.to_vec());
        Ok("mock-access-token".into())
    }

    fn create_issue(
        &self,
        _app_token: &str,
        _access_token: Option<&str>,
        request_json: &[u8],
    ) -> Result<String, TransportError> {
        self.created_requests
            .lock()
            .unwrap()
            .push(request_json.to_vec());
        Ok("https://uploads.example/mock-presigned".into())
    }

    fn upload_bundle(&self, _endpoint: &str, zip: &[u8]) -> Result<(), TransportError> {
        self.uploaded_bundles.lock().unwrap().push(zip.to_vec());
        Ok(())
    }
}
