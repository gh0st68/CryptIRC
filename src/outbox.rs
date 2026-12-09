//! R4FX-S: messages this server accepted but could not send completely, and a web restart
//! (deploy) while lines are still waiting to go out.
//!
//! The per-connection lane (irc::lane_run) sends a long message's lines paced to the IRC
//! server's flood limits, and every typed line waits its turn in the connection's own send
//! task (main.rs, ConnSender). Both live in this process. When a message cannot be sent
//! completely (the IRC connection dropped, irc-core could not take a line, our nick or host
//! grew, or this process is stopping), it is never lost silently (REVIEW-R4-B R4-1):
//! - the account's browsers get `send_failed` (the row shows "not sent", with Restore draft;
//!   found by the `client_id` the browser put on its Send frame, the wire, or the log id);
//! - a record WITHOUT any message content (network, conversation, row id, log id, how much went
//!   out) is kept for a day, in memory and in `<data>/unsent-sends.json`: when no browser of the
//!   account was connected (a restart, a closed page), the next one to connect gets it, once.
//!
//! On SIGTERM / SIGINT (`shutdown`): new lines are still accepted and sent while the lanes and
//! the send tasks drain, for at most DRAIN_WAIT; whatever is left then is reported as above
//! (CryptIRC restarted while it was being sent) and the process exits. Moving the lanes into
//! irc-core (so a web restart never interrupts them) needs an irc-core restart for every user
//! and is left for later.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::{AppState, ServerEvent};

/// How long a stopping process keeps sending what is queued.
pub(crate) const DRAIN_WAIT: Duration = Duration::from_secs(10);
/// How long a failure record is reported to browsers that connect later.
const RECORD_TTL_SECS: i64 = 24 * 3600;
const RECORDS_PER_USER: usize = 32;
const RECORDS_FILE: &str = "unsent-sends.json";

/// The process-wide state of sending (one per AppState).
#[derive(Default, Debug)]
pub struct Flags {
    aborted: AtomicBool,
    lanes: AtomicUsize,
    queued: AtomicUsize,
}

impl Flags {
    /// The process is stopping and can no longer wait: queued lines are reported, not sent.
    pub(crate) fn aborted(&self) -> bool { self.aborted.load(Ordering::Acquire) }
    fn idle(&self) -> bool { self.lanes.load(Ordering::Acquire) == 0 && self.queued.load(Ordering::Acquire) == 0 }
}

/// A running lane task (counted while it lives).
pub(crate) struct LaneRunning(std::sync::Arc<Flags>);
impl LaneRunning {
    pub(crate) fn new(flags: &std::sync::Arc<Flags>) -> Self { flags.lanes.fetch_add(1, Ordering::AcqRel); LaneRunning(flags.clone()) }
}
impl Drop for LaneRunning { fn drop(&mut self) { self.0.lanes.fetch_sub(1, Ordering::AcqRel); } }

/// A command queued for (or being handled by) a connection's send task, or a typed line
/// waiting for its turn (counted while it lives).
pub(crate) struct Waiting(std::sync::Arc<Flags>);
impl Waiting {
    pub(crate) fn new(flags: &std::sync::Arc<Flags>) -> Self { flags.queued.fetch_add(1, Ordering::AcqRel); Waiting(flags.clone()) }
}
impl Drop for Waiting { fn drop(&mut self) { self.0.queued.fetch_sub(1, Ordering::AcqRel); } }

/// What the browsers are told about a message that was not sent completely
/// (`send_failed`, the R4FX-B contract: the row is found by `client_id`, else by the wire,
/// else by the log id).
pub(crate) struct Failed {
    pub conn_id: String,
    pub target: String,
    /// The browser's row id, echoed from its Send frame.
    pub client_id: Option<String>,
    /// Its log id (0: not known, e.g. still held while the vault is locked).
    pub msg_id: u64,
    pub sent: usize,
    pub total: usize,
    /// "encrypted" | "plain".
    pub kind: &'static str,
    /// What happened, lower case without a period (the browser's wording uses it).
    pub reason: String,
    /// The full notice.
    pub text: String,
    /// What the browser sent (to find the row and restore the draft); never stored.
    pub unsent_wire: Option<String>,
}

/// A failure kept for a browser that connects later: no message content.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct UnsentRecord {
    pub user: String,
    pub conn_id: String,
    pub target: String,
    #[serde(default)]
    pub client_id: Option<String>,
    pub msg_id: u64,
    pub at: i64,
    pub sent: usize,
    pub total: usize,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub reason: String,
    pub text: String,
    /// A browser of the account was told (then it is not reported again).
    pub announced: bool,
}

impl UnsentRecord {
    fn event(&self) -> ServerEvent {
        ServerEvent::SendFailed { conn_id: self.conn_id.clone(), target: self.target.clone(), client_id: self.client_id.clone(),
            msg_id: self.msg_id, sent: self.sent, total: self.total, kind: self.kind.clone(), reason: self.reason.clone(),
            text: self.text.clone(), unsent_wire: None }
    }
}

#[derive(Default)]
struct Store { records: Vec<UnsentRecord>, path: Option<std::path::PathBuf> }

fn store() -> &'static std::sync::Mutex<Store> {
    static S: std::sync::OnceLock<std::sync::Mutex<Store>> = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

fn lock() -> std::sync::MutexGuard<'static, Store> { store().lock().unwrap_or_else(|e| e.into_inner()) }

fn prune(records: &mut Vec<UnsentRecord>, now: i64) {
    records.retain(|r| now.saturating_sub(r.at) < RECORD_TTL_SECS);
}

fn write(path: &std::path::Path, records: &[UnsentRecord]) {
    let tmp = path.with_extension("json.tmp");
    let ok = serde_json::to_vec(records).ok()
        .and_then(|bytes| std::fs::write(&tmp, bytes).ok())
        .and_then(|_| std::fs::rename(&tmp, path).ok());
    if ok.is_none() { warn!("could not save the record of messages that were not sent ({})", path.display()); }
}

/// Write the records now (from a blocking thread when called on the runtime).
fn persist(sync: bool) {
    let (path, records) = { let s = lock(); (s.path.clone(), s.records.clone()) };
    let Some(path) = path else { return };
    if sync { write(&path, &records); } else { tokio::task::spawn_blocking(move || write(&path, &records)); }
}

/// At startup: the records a previous process left.
pub(crate) fn load(data_dir: &str) {
    let path = std::path::Path::new(data_dir).join(RECORDS_FILE);
    let mut records: Vec<UnsentRecord> = std::fs::read(&path).ok()
        .and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    prune(&mut records, chrono::Utc::now().timestamp());
    if !records.is_empty() { info!("{} message(s) not sent completely before the last restart will be reported", records.len()); }
    let mut s = lock();
    s.records = records;
    s.path = Some(path);
}

/// Tell the account's browsers that a message was not sent completely, and keep a record
/// for the case that none of them is connected (a restart, a closed page).
pub(crate) fn report_failed(state: &AppState, username: &str, f: Failed) {
    let announced = state.user_events.get(username).is_some_and(|tx| tx.receiver_count() > 0);
    state.send_to_user(username, ServerEvent::SendFailed {
        conn_id: f.conn_id.clone(), target: f.target.clone(), client_id: f.client_id.clone(), msg_id: f.msg_id, sent: f.sent,
        total: f.total, kind: f.kind.to_string(), reason: f.reason.clone(), text: f.text.clone(), unsent_wire: f.unsent_wire,
    });
    let now = chrono::Utc::now().timestamp();
    {
        let mut s = lock();
        prune(&mut s.records, now);
        let mine = s.records.iter().filter(|r| r.user == username).count();
        if mine >= RECORDS_PER_USER {
            if let Some(i) = s.records.iter().position(|r| r.user == username) { s.records.remove(i); }
        }
        s.records.push(UnsentRecord { user: username.to_owned(), conn_id: f.conn_id, target: f.target, client_id: f.client_id,
            msg_id: f.msg_id, at: now, sent: f.sent, total: f.total, kind: f.kind.to_string(), reason: f.reason, text: f.text, announced });
    }
    if !state.outbox.aborted() { persist(false); }
}

/// For a browser of `username` that connects now: the failures no browser of the account was
/// told about yet (as `send_failed`), each reported once.
pub(crate) fn events_for_connect(username: &str) -> Vec<ServerEvent> {
    let now = chrono::Utc::now().timestamp();
    let events = {
        let mut s = lock();
        prune(&mut s.records, now);
        s.records.iter_mut().filter(|r| r.user == username && !r.announced)
            .map(|r| { r.announced = true; r.event() }).collect::<Vec<_>>()
    };
    if !events.is_empty() { persist(false); }
    events
}

/// The account was deleted: its records go too.
pub(crate) fn forget_user(username: &str) {
    let changed = { let mut s = lock(); let n = s.records.len(); s.records.retain(|r| r.user != username); n != s.records.len() };
    if changed { persist(false); }
}

/// SIGTERM / SIGINT: keep sending for at most `drain`, then report what is left (see the
/// module notes). Returns when the process may exit.
pub(crate) async fn shutdown(flags: &Flags, drain: Duration) {
    let start = tokio::time::Instant::now();
    if !flags.idle() { info!("stopping: sending what is still queued (at most {:?})", drain); }
    while !flags.idle() && start.elapsed() < drain { tokio::time::sleep(Duration::from_millis(100)).await; }
    if !flags.idle() {
        warn!("stopping: lines still queued after {:?} are reported as not sent", drain);
        flags.aborted.store(true, Ordering::Release);
        let stop = tokio::time::Instant::now() + Duration::from_secs(3);
        while !flags.idle() && tokio::time::Instant::now() < stop { tokio::time::sleep(Duration::from_millis(50)).await; }
        // Let the sockets' send tasks write the notices.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    persist(true);
}

#[cfg(test)]
pub(crate) fn records_for_test(username: &str) -> Vec<UnsentRecord> {
    lock().records.iter().filter(|r| r.user == username).cloned().collect()
}
