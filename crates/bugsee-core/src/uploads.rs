//
//  uploads.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//
//! Uploads that go on without this process: a [`Transport`] that answers
//! [`Upload::Started`] has given the bundle to somebody else, the background
//! transfer service of the system for example.
//!
//! Such a report stays in the durable queue with a mark, and nobody sends it again
//! until its outcome is known. The outcome is posted here by [`finished`], from any
//! thread and at any time, also before a launch or after a stop. The uploader
//! collects it, so it alone changes the queue. When no outcome comes (the process
//! that started the upload is gone, and the outcome with it), the uploader asks the
//! transport what is still in progress; what is not is sent again.
//!
//! [`Transport`]: crate::transport::Transport
//! [`Upload::Started`]: crate::transport::Upload::Started

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use crate::claim::Claim;
use crate::fork::ForkMutex;
use crate::queue::{self, QueuedReport};
use crate::transport::{Transport, TransportError};

type Outcome = Result<(), TransportError>;

/// Outcomes nobody has collected yet, oldest first.
///
/// One for the process, not one per recorder: the system reports what an earlier
/// process started as soon as it is asked, which is before the launch is over.
static FINISHED: ForkMutex<VecDeque<(String, Outcome)>> = ForkMutex::new(VecDeque::new);

/// Outcomes of reports that are in no queue (any more) are never collected.
const MAX_FINISHED: usize = 128;

/// An upload that was [`Started`](crate::transport::Upload::Started) is over. `name`
/// is the file name of the bundle.
///
/// It is kept in memory only. If this process ends before the uploader has collected it,
/// or another one holds the report, the upload looks lost and is started again.
///
/// Say it once for each upload: outcomes go by the name only, so a second one would be taken
/// for that of the report's next upload.
///
/// The running recorder finds out by itself within a few seconds; see
/// [`RecorderHandle::wake_uploader`](crate::RecorderHandle::wake_uploader).
pub fn finished(name: &str, outcome: Outcome) {
    let mut finished = FINISHED.lock();
    if finished.len() >= MAX_FINISHED {
        finished.pop_front();
        static WARNED: AtomicBool = AtomicBool::new(false);
        crate::util::warn_once(
            &WARNED,
            "bugsee: too many upload outcomes before a launch; the oldest are dropped",
        );
    }
    finished.push_back((name.to_string(), outcome));
}

/// Register the mailbox with the fork protocol (see [`ForkMutex::ensure_registered`]).
pub(crate) fn ensure_registered() {
    FINISHED.ensure_registered();
}

/// In a forked child: the outcomes are for the parent, which has the reports.
pub(crate) fn forget_inherited() {
    FINISHED.lock().clear();
}

/// Drop what was posted about `name` so far.
pub(crate) fn forget(name: &str) {
    FINISHED.lock().retain(|(n, _)| n != name);
}

fn collect(name: &str) -> Option<Outcome> {
    let mut finished = FINISHED.lock();
    let at = finished.iter().position(|(n, _)| n == name)?;
    finished.remove(at).map(|(_, outcome)| outcome)
}

fn is_finished(name: &str) -> bool {
    FINISHED.lock().iter().any(|(n, _)| n == name)
}

/// How often the transport is asked about an upload it says it is busy with. Its
/// outcome comes by itself; this is for one that got lost.
const ASK_AGAIN: Duration = Duration::from_secs(300);
/// The same when the transport could not tell.
const ASK_AGAIN_UNKNOWN: Duration = Duration::from_secs(30);

/// A claim as [`queue::try_claim_lenient`] gives it.
type LenientClaim = Option<Claim>;

/// The reports this uploader does not send because somebody else does. It holds their
/// claims, so other processes leave them alone too.
#[derive(Default)]
pub(crate) struct Uploads {
    waiting: HashMap<PathBuf, Waiting>,
    /// Reports whose mark is not true any more but cannot be removed (a directory that
    /// is read-only).
    stale_marks: HashSet<PathBuf>,
}

struct Waiting {
    claim: LenientClaim,
    ask_at: Instant,
}

/// What to do about a queued report.
pub(crate) enum Next {
    /// Send it.
    Send(LenientClaim),
    /// Its upload is over, and this is how it went.
    Settle(LenientClaim, Outcome),
    /// Nothing: it is being uploaded.
    Wait,
    /// Nothing: another process has it.
    Taken,
}

/// What the transport says is in progress. One answer serves a whole pass for the uploads
/// that are in it.
#[derive(Default)]
pub(crate) struct InProgress(Option<Option<Vec<String>>>);

impl Uploads {
    /// The transport has taken `report` over.
    pub(crate) fn started(&mut self, report: &QueuedReport, claim: LenientClaim) {
        self.stale_marks.remove(&report.bundle);
        self.wait(report, claim, ASK_AGAIN);
    }

    /// `report` is not being uploaded any more.
    pub(crate) fn clear_mark(&mut self, report: &QueuedReport) {
        queue::clear_uploading(report);
        if queue::is_uploading(report) {
            self.stale_marks.insert(report.bundle.clone());
        }
    }

    fn wait(&mut self, report: &QueuedReport, claim: LenientClaim, time: Duration) {
        let ask_at = Instant::now() + time;
        self.waiting
            .insert(report.bundle.clone(), Waiting { claim, ask_at });
    }

    pub(crate) fn next(
        &mut self,
        report: &QueuedReport,
        transport: &dyn Transport,
        in_progress: &mut InProgress,
    ) -> Next {
        // A dying process starts nothing, not even with a claim it already has.
        if crate::crash_flush::is_dying() {
            return Next::Wait;
        }
        let name = queue::bundle_name(report);
        let (claim, uploading) = match self.waiting.get(&report.bundle) {
            Some(w) if Instant::now() < w.ask_at && !is_finished(&name) => return Next::Wait,
            Some(_) => {
                let waiting = self.waiting.remove(&report.bundle);
                (waiting.and_then(|w| w.claim), true)
            }
            None => match queue::try_claim_lenient(report) {
                Some(claim) => {
                    let stale = self.stale_marks.contains(&report.bundle);
                    (claim, queue::is_uploading(report) && !stale)
                }
                None => return Next::Taken,
            },
        };
        if let Some(outcome) = collect(&name) {
            return Next::Settle(claim, outcome);
        }
        if !uploading {
            return Next::Send(claim);
        }
        // An answer from before the claim says nothing about an upload that is missing in
        // it: another process may have started it since.
        let known = |names: &Option<Vec<String>>| match names {
            Some(names) => names.contains(&name),
            None => true,
        };
        if !in_progress.0.as_ref().is_some_and(known) {
            // One that panics does not know, or the reports behind this one would never have
            // their turn.
            let ask = std::panic::AssertUnwindSafe(|| transport.uploads_in_progress());
            in_progress.0 = Some(std::panic::catch_unwind(ask).unwrap_or(None));
        }
        // Asking may have brought the outcome, and then the upload is over for the
        // transport: looked at in this order, it cannot be taken for a lost one.
        if let Some(outcome) = collect(&name) {
            return Next::Settle(claim, outcome);
        }
        match in_progress.0.as_ref().and_then(Option::as_ref) {
            None => self.wait(report, claim, ASK_AGAIN_UNKNOWN),
            Some(names) if names.contains(&name) => self.wait(report, claim, ASK_AGAIN),
            // The process that sent it itself died in the middle.
            Some(_) if !queue::is_upload_started(report) => {
                self.clear_mark(report);
                return Next::Send(claim);
            }
            // An attempt like any other, or a host that loses every upload would be
            // given the bundle for ever.
            Some(_) => {
                let lost = TransportError::Transient("the upload was lost".into());
                return Next::Settle(claim, Err(lost));
            }
        }
        Next::Wait
    }

    /// Whether `report` is being uploaded, and needs nothing from this process.
    pub(crate) fn has(&self, report: &QueuedReport) -> bool {
        self.waiting.contains_key(&report.bundle) && !is_finished(&queue::bundle_name(report))
    }

    /// Forget the reports whose files are gone.
    pub(crate) fn forget_lost(&mut self) {
        self.waiting.retain(|bundle, _| Path::exists(bundle));
        self.stale_marks.retain(|bundle| Path::exists(bundle));
    }
}
