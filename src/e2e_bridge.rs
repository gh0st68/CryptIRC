use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

use crate::e2e::FetchedBundle;
use crate::irc::IrcConnection;
use crate::{AppState, ServerEvent};
use cryptirc::ircproto::{nick_from_prefix, CaseMapping, IrcLine};
use tokio::sync::Mutex;

pub(crate) const CAP: &str = "cryptirc.com/e2e";
pub(crate) const TAG: &str = "+cryptirc.com/e2e";
/// Sent with a prekey request: this CryptIRC server can take a bundle with a post-quantum
/// (PQXDH) prekey. Only IRC servers with cryptirc-e2e 1.2.0+ relay it; without it the
/// answer is the classic bundle, as before.
pub(crate) const PQ_TAG: &str = "+cryptirc.com/e2e-pq";
pub(crate) const NO_TAGS_NUMERIC: &str = "794";
/// The steps a contact gets automatically when an encryption problem between the two of
/// you needs them to act. Fixed texts chosen by code, so the client cannot send arbitrary
/// plaintext into a protected chat this way; `{me}` is the sender's current nick.
pub(crate) fn encryption_help_notice(code: &str, me: &str) -> Option<String> {
    let text = match code {
        "restart" => format!("CryptIRC: my CryptIRC could not decrypt your last encrypted message to me, so our encrypted chat needs a restart. Run /encrypt restart {me} in our private chat, then send your message again."),
        "verify" => format!("CryptIRC: your encryption identity looks different to my CryptIRC. Please compare our safety phrase with me: run /encrypt verify {me} and read it to me over another channel."),
        "setup" => format!("CryptIRC: I want to send you encrypted private messages. To turn encryption on, run /encrypt enable (or /encrypt on {me} for just our chat), then tell me to try again."),
        "plain" => format!("CryptIRC: I have encryption turned off, so I can't read your encrypted messages. Please run /encrypt off {me} in our private chat and send it again."),
        "update" => "CryptIRC: your CryptIRC could not set up encryption with mine. Please update CryptIRC (reload the page, or update the app), then tell me to try again.".to_string(),
        _ => return None,
    };
    Some(text)
}

pub(crate) const SIGNAL_SUGGESTION: &str = "CryptIRC: I suggest using Signal encryption for our private chat. Open Encryption in our DM to review. This notice does not change your settings.";
const MAX_BUNDLE: usize = 1200;
/// A bundle with a post-quantum prekey (an ML-KEM-768 key is 1184 bytes); the cryptirc-e2e
/// 1.2.0 IRC module allows this much, and only for requests that carried PQ_TAG.
const MAX_BUNDLE_PQ: usize = 3600;
// R1-01 (owner's decision): wait up to 4 s for a first contact's key reply before treating
// them as an ordinary IRC user, so a CryptIRC contact behind a slow IRC link is not sent
// plaintext; an ordinary IRC client never answers and waits this long once.
const REQUEST_TTL: Duration = Duration::from_secs(4);
// IRC flood pacing can delay the answer behind the contact's preceding chat.
// Manual setup and pinned peers can wait longer than first-contact discovery.
const KNOWN_PEER_TTL: Duration = Duration::from_secs(25);
const REPLY_WINDOW: Duration = Duration::from_secs(60);
const SETUP_NOTICE_WINDOW: Duration = Duration::from_secs(600);
/// R1-01: how long a contact that showed it uses CryptIRC encryption is remembered on this
/// connection (in memory), and for how many contacts.
const ENCRYPTING_PEER_TTL: Duration = Duration::from_secs(24 * 3600);
const ENCRYPTING_PEERS_MAX: usize = 128;
/// R1-01: requests that timed out stay recognisable this long, so a late reply is not lost.
const EXPIRED_MAX: usize = 16;
// The existing b frame accepts opaque base64url data. Older clients ignore
// this marker as a non-bundle and retain their discovery timeout behavior.
const SETUP_REQUIRED: &[u8] = b"cryptirc-e2e-setup-required-v1";
const BUNDLE_UNAVAILABLE: &[u8] = b"cryptirc-e2e-unavailable-v1";

struct ExpiredLookup {
    req: String,
    nick: String,
    deadline: Instant,
    plaintext_sent: bool,
}

#[derive(Default)]
pub(crate) struct Bridge {
    pub(crate) advertised: bool,
    pending: Vec<(String, String, Instant)>,
    replies: Vec<(String, Instant)>,
    busy_replies: Vec<(String, Instant)>,
    setup_notices: Vec<(String, Instant)>,
    method_notices: Vec<(String, Instant)>,
    /// R1-01: contacts (folded nick) that showed they use CryptIRC encryption: they asked for
    /// our keys or answered one of our requests. Their
    /// unanswered requests are reported as "unconfirmed-known", so the browser holds the
    /// message and asks instead of sending it in plaintext.
    encrypting: Vec<(String, Instant)>,
    expired: Vec<ExpiredLookup>,
}

impl Bridge {
    fn note_encrypting(&mut self, folded: String) -> bool {
        let newly_known = !self.is_encrypting(&folded);
        self.encrypting.retain(|(nick, at)| at.elapsed() < ENCRYPTING_PEER_TTL && nick != &folded);
        if self.encrypting.len() >= ENCRYPTING_PEERS_MAX { self.encrypting.remove(0); }
        self.encrypting.push((folded, Instant::now()));
        newly_known
    }
    fn forget_encrypting(&mut self, folded: &str) {
        self.encrypting.retain(|(nick, _)| nick != folded);
    }
    fn is_encrypting(&self, folded: &str) -> bool {
        self.encrypting.iter().any(|(nick, at)| nick == folded && at.elapsed() < ENCRYPTING_PEER_TTL)
    }
    fn note_expired(&mut self, req: String, nick: String, deadline: Instant) {
        self.expired.retain(|entry| entry.deadline.elapsed() < REPLY_WINDOW);
        if deadline.elapsed() >= REPLY_WINDOW { return; }
        if self.expired.len() >= EXPIRED_MAX { self.expired.remove(0); }
        self.expired.push(ExpiredLookup { req, nick, deadline, plaintext_sent: false });
    }

    fn pending_reply(&self, mapping: CaseMapping, from: &str, id: &str, now: Instant) -> Option<(usize, bool)> {
        let from = mapping.fold(from);
        self.pending.iter().enumerate().find_map(|(index, (req, nick, deadline))| {
            (req == id && mapping.fold(nick) == from).then_some((index, now >= *deadline))
        })
    }

    fn complete_timeout(&mut self, index: usize, mapping: Option<CaseMapping>) -> (String, &'static str) {
        let (req, nick, deadline) = self.pending.swap_remove(index);
        let Some(mapping) = mapping else { return (req, "unavailable") };
        let known = self.is_encrypting(&mapping.fold(&nick));
        self.note_expired(req.clone(), nick, deadline);
        (req, if known { "unconfirmed-known" } else { "unconfirmed" })
    }

    fn expired_reply_index(&self, mapping: CaseMapping, nick: &str, req: &str) -> Option<usize> {
        let folded = mapping.fold(nick);
        self.expired.iter().position(|entry| {
            entry.req == req && mapping.fold(&entry.nick) == folded && entry.deadline.elapsed() < REPLY_WINDOW
        })
    }

    fn take_late_reply(&mut self, mapping: CaseMapping, from: &str, req: &str, kind: &str, payload: &str) -> Option<(ExpiredLookup, bool)> {
        let index = self.expired_reply_index(mapping, from, req)?;
        let setup_required = match kind {
            "b" => {
                let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
                match bytes.as_slice() {
                    SETUP_REQUIRED => true,
                    BUNDLE_UNAVAILABLE => false,
                    _ => { serde_json::from_slice::<FetchedBundle>(&bytes).ok()?; false }
                }
            }
            "n" => false,
            _ => return None,
        };
        Some((self.expired.swap_remove(index), setup_required))
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn valid_nick(nick: &str) -> bool {
    let mut bytes = nick.bytes();
    nick.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b"[]\\`_^{|}".contains(&b))
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"[]\\`_^{|}-".contains(&b))
}

fn supported(c: &IrcConnection) -> bool {
    c.connected && c.registered && c.message_tags && c.e2e_bridge.advertised
}

pub(crate) fn observed_encrypting(c: &IrcConnection, nick: &str) -> bool {
    supported(c) && c.e2e_bridge.is_encrypting(&c.casemapping.fold(nick))
}

fn observe_encrypting_peer(state: &AppState, username: &str, c: &mut IrcConnection, nick: &str) {
    let mapping = c.casemapping;
    let folded = mapping.fold(nick);
    let newly_known = c.e2e_bridge.note_encrypting(folded.clone());
    if newly_known && c.e2e_bridge.expired.iter().any(|entry| {
        entry.deadline.elapsed() < REPLY_WINDOW && mapping.fold(&entry.nick) == folded
    }) {
        state.send_to_user(username, ServerEvent::E2EBridgePeerKnown { conn_id: c.conn_id.clone(), nick: nick.to_owned() });
    }
}

pub(crate) fn note_timeout_plaintext_sent(c: &mut IrcConnection, nick: &str, req: &str) {
    if let Some(index) = c.e2e_bridge.expired_reply_index(c.casemapping, nick, req) {
        c.e2e_bridge.expired[index].plaintext_sent = true;
    }
}

/// A reply can reach the connection lock after the deadline but before the timer
/// task. Both paths can finish the timeout, under the same lock.
fn finish_timeout(state: &AppState, username: &str, c: &mut IrcConnection, index: usize, registration: u64) {
    let mapping = (supported(c) && c.registration_epoch == registration).then_some(c.casemapping);
    let (req, reason) = c.e2e_bridge.complete_timeout(index, mapping);
    state.send_to_user(username, ServerEvent::E2EBundleMissing { conn_id: c.conn_id.clone(), req, reason });
}

pub(crate) fn cancel_pending(state: &AppState, username: &str, c: &mut IrcConnection) {
    for (req, _, _) in c.e2e_bridge.pending.drain(..) {
        state.send_to_user(username, ServerEvent::E2EBundleMissing {
            conn_id: c.conn_id.clone(), req, reason: "unavailable",
        });
    }
}

pub(crate) fn signal_suggestion(c: &mut IrcConnection, from: &str, target: &str) -> bool {
    if !c.connected || !c.registered || !valid_nick(from) || !valid_nick(target) { return false; }
    let sender = c.casemapping.fold(from);
    let own = c.casemapping.fold(&c.nick);
    if sender == own || c.casemapping.fold(target) != own { return false; }
    let notices = &mut c.e2e_bridge.method_notices;
    notices.retain(|(_, at)| at.elapsed() < REPLY_WINDOW);
    if notices.len() >= 4 || notices.iter().any(|(nick, _)| nick == &sender) { return false; }
    notices.push((sender, Instant::now()));
    true
}

pub(crate) fn notify_setup(
    state: &AppState, username: &str, conn: &mut IrcConnection, from: &str, prefix: Option<&str>,
) {
    if !conn.connected || !conn.registered || !valid_nick(from) { return; }
    let sender = conn.casemapping.fold(from);
    if sender == conn.casemapping.fold(&conn.nick) { return; }
    let notices = &mut conn.e2e_bridge.setup_notices;
    notices.retain(|(_, at)| at.elapsed() < SETUP_NOTICE_WINDOW);
    let recent = notices.iter().filter(|(_, at)| at.elapsed() < REPLY_WINDOW);
    if notices.len() >= 12 || recent.clone().count() >= 4 || recent.clone().any(|(nick, _)| nick == &sender) { return; }
    notices.push((sender, Instant::now()));
    state.send_to_user(username, ServerEvent::E2ESetupNeeded {
        conn_id: conn.conn_id.clone(), from: from.into(), prefix: prefix.map(str::to_owned),
    });
}

pub(crate) async fn request(state: &AppState, username: &str, conn: Arc<Mutex<IrcConnection>>, nick: &str, id: &str, wait_for_peer: bool) -> Result<bool, &'static str> {
    let mut c = conn.lock().await;
    if !c.connected || !c.registered { return Err("unavailable"); }
    if !c.e2e_bridge.advertised { return Ok(false); }
    if !c.message_tags { return Err("unavailable"); }
    if !valid_nick(nick) || !valid_id(id) || c.casemapping.fold(nick) == c.casemapping.fold(&c.nick) {
        return Err("unavailable");
    }
    if c.e2e_bridge.pending.len() >= 16 || c.e2e_bridge.pending.iter().any(|(request_id, _, _)| request_id == id) {
        return Err("unavailable");
    }
    if state.auth.check_ws_kdf_rate_limit(username, "e2e_bundle").is_err() { return Err("rate-limited"); }
    c.send_raw(&format!("@{TAG}=q.{id};{PQ_TAG}=1 TAGMSG {nick}")).await.map_err(|_| "unavailable")?;
    let deadline = Instant::now() + if wait_for_peer { KNOWN_PEER_TTL } else { REQUEST_TTL };
    let registration = c.registration_epoch;
    let req = id.to_owned();
    c.e2e_bridge.pending.push((req.clone(), nick.to_owned(), deadline));
    drop(c);
    let state = state.clone();
    let username = username.to_owned();
    tokio::spawn(async move {
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
        let mut c = conn.lock().await;
        let Some(i) = c.e2e_bridge.pending.iter().position(|(id, _, expires)| id == &req && *expires == deadline) else { return };
        finish_timeout(&state, &username, &mut c, i, registration);
    });
    Ok(true)
}

/// The recipient's UnrealIRCd can confirm that the current connection cannot
/// receive the tags this bridge requires. Silence alone never qualifies.
pub(crate) fn accept_no_tags(state: &AppState, username: &str, c: &mut IrcConnection, line: &IrcLine) {
    if !supported(c) || line.tags.contains_key("batch")
        || !line.prefix.as_deref().is_some_and(|prefix| prefix.contains('.') && !prefix.contains(['!', '@']))
    { return; }
    let [recipient, nick, req, marker] = line.params.as_slice() else { return };
    let mapping = c.casemapping;
    if marker != "CRYPTIRC-NO-TAGS" || !valid_id(req) || !valid_nick(nick) || mapping.fold(recipient) != mapping.fold(&c.nick) {
        return;
    }
    if let Some(index) = c.e2e_bridge.pending.iter().position(|(id, peer, deadline)|
        id == req && mapping.fold(peer) == mapping.fold(nick) && Instant::now() < *deadline)
    {
        let (req, _, _) = c.e2e_bridge.pending.swap_remove(index);
        state.send_to_user(username, ServerEvent::E2EBundleMissing {
            conn_id: c.conn_id.clone(), req, reason: "peer-no-bridge",
        });
    }
}

/// Stop discovery when the live IRC server reports a missing nickname.
pub(crate) fn refuse_offline_lookup(state: &AppState, username: &str, c: &mut IrcConnection, line: &IrcLine) {
    if !supported(c) || line.tags.contains_key("batch")
        || !line.prefix.as_deref().is_some_and(|prefix| !prefix.is_empty() && !prefix.contains(['!', '@']))
    { return; }
    let [recipient, nick, ..] = line.params.as_slice() else { return };
    let mapping = c.casemapping;
    if !valid_nick(nick) || mapping.fold(recipient) != mapping.fold(&c.nick) { return; }
    let target = mapping.fold(nick);
    let now = Instant::now();
    let conn_id = &c.conn_id;
    // A bare 401 identifies the nick, but carries no request ID. Leave all
    // other lookups on this connection untouched.
    c.e2e_bridge.pending.retain(|(req, nick, expires)| {
        if *expires <= now || mapping.fold(nick) != target { return true; }
        state.send_to_user(username, ServerEvent::E2EBundleMissing {
            conn_id: conn_id.clone(), req: req.clone(), reason: "peer-offline",
        });
        false
    });
}

/// Consume the bridge TAGMSG separately from regular messages and history.
pub(crate) async fn receive(state: &AppState, username: &str, conn: &Mutex<IrcConnection>, line: &IrcLine) {
    let Some(value) = line.tags.get(TAG) else { return };
    let Some(target) = line.params.first() else { return };
    let from = nick_from_prefix(&line.prefix);
    if !valid_nick(&from) || line.tags.contains_key("batch") { return; }
    let Some((kind, rest)) = value.split_once('.') else { return };
    let mut c = conn.lock().await;
    if !supported(&c) || c.casemapping.fold(target) != c.casemapping.fold(&c.nick)
        || c.casemapping.fold(&from) == c.casemapping.fold(&c.nick) { return; }

    if kind == "q" && valid_id(rest) {
        // The IRC server supplies the host. The ident can be chosen by the sender.
        let Some((_, host)) = line.prefix.as_deref().and_then(|p| p.rsplit_once('@')) else { return };
        let requester = host.to_ascii_lowercase();
        // R1-01: their CryptIRC asked for our keys, so they use encryption with us.
        observe_encrypting_peer(state, username, &mut c, &from);
        c.e2e_bridge.replies.retain(|(_, at)| at.elapsed() < REPLY_WINDOW);
        let busy = c.e2e_bridge.replies.len() >= 10
            || c.e2e_bridge.replies.iter().filter(|(key, _)| key == &requester).count() >= 2
            || state.auth.check_ws_kdf_rate_limit(username, "e2e_bridge").is_err();
        if busy {
            c.e2e_bridge.busy_replies.retain(|(_, at)| at.elapsed() < REPLY_WINDOW);
            if c.e2e_bridge.busy_replies.len() >= 12 || c.e2e_bridge.busy_replies.iter().any(|(key, _)| key == &requester) { return; }
            c.e2e_bridge.busy_replies.push((requester.clone(), Instant::now()));
        } else {
            c.e2e_bridge.replies.push((requester.clone(), Instant::now()));
        }
        let registration = c.registration_epoch;
        let own_conn = c.conn_id.clone();
        drop(c);
        // Public prekeys can be served with the vault locked. A remote request uses
        // the same target-wide OTPK budget as local requests.
        // Encryption for private messages is opt-in: an account that has not turned it
        // on answers like one without encryption, and is not asked to set it up.
        let opted_out = !state.e2e_store.accepts_encryption_from(username, &crate::dm_peer_key(&own_conn, &from)).await;
        // The post-quantum prekey goes only to a requester that said it can take it (PQ_TAG,
        // relayed by cryptirc-e2e 1.2.0+): an older CryptIRC server or IRC module accepts at
        // most MAX_BUNDLE characters, so everyone else gets the classic bundle.
        let wants_pq = line.tags.get(PQ_TAG).is_some_and(|v| v == "1");
        let bundle = if busy || opted_out { None } else {
            state.e2e_store.fetch_bundle(username, &format!("@irc:{requester}")).await
                .map(|mut b| { if !wants_pq { b.pq_prekey = None; } b })
        };
        let needs_setup = opted_out || (bundle.is_none() && state.e2e_store.needs_bundle_setup(username).await);
        let reply = if busy && !needs_setup {
            format!("n.{rest}")
        } else if let Some(bundle) = bundle {
            let remaining = state.e2e_store.otpk_count(username).await;
            if remaining < 10 && crate::otpk_low_should_notify(username) {
                state.send_to_user(username, ServerEvent::E2EOTPKLow { remaining });
            }
            let mut bundle = bundle;
            let encode = |b: &FetchedBundle| serde_json::to_vec(b).ok().map(|bytes| URL_SAFE_NO_PAD.encode(bytes));
            let Some(mut payload) = encode(&bundle) else { return };
            if bundle.pq_prekey.is_some() && payload.len() > MAX_BUNDLE_PQ {
                // Too large even for a PQ-capable path: the classic bundle still works.
                bundle.pq_prekey = None;
                let Some(classic) = encode(&bundle) else { return };
                payload = classic;
            }
            if payload.len() > if bundle.pq_prekey.is_some() { MAX_BUNDLE_PQ } else { MAX_BUNDLE } { return; }
            format!("b.{rest}.{payload}")
        } else {
            let status = if needs_setup { SETUP_REQUIRED } else { BUNDLE_UNAVAILABLE };
            format!("b.{rest}.{}", URL_SAFE_NO_PAD.encode(status))
        };
        let mut c = conn.lock().await;
        if supported(&c) && c.registration_epoch == registration && c.casemapping.fold(target) == c.casemapping.fold(&c.nick) {
            if needs_setup && !opted_out { notify_setup(state, username, &mut c, &from, line.prefix.as_deref()); }
            let _ = c.send_raw(&format!("@{TAG}={reply} TAGMSG {from}")).await;
        }
    } else if matches!(kind, "b" | "n") {
        let (id, payload) = if kind == "n" { (rest, "") } else {
            let Some(parts) = rest.split_once('.') else { return };
            parts
        };
        // Up to MAX_BUNDLE_PQ: every request of this server says it can take a PQ prekey.
        if !valid_id(id) || payload.len() > MAX_BUNDLE_PQ { return; }
        let index = match c.e2e_bridge.pending_reply(c.casemapping, &from, id, Instant::now()) {
            Some((index, false)) => index,
            expired => {
                if let Some((index, true)) = expired {
                    let registration = c.registration_epoch;
                    finish_timeout(state, username, &mut c, index, registration);
                }
                late_reply(state, username, c, id, &from, kind, payload).await;
                return;
            }
        };
        if kind == "n" {
            let (req, _, _) = c.e2e_bridge.pending.swap_remove(index);
            state.send_to_user(username, ServerEvent::E2EBundleMissing { conn_id: c.conn_id.clone(), req, reason: "peer-busy" });
            return;
        }
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload) else { return };
        if bytes == SETUP_REQUIRED || bytes == BUNDLE_UNAVAILABLE {
            // The nick as this account's browser wrote it (its chat key), not the IRC
            // server's spelling of the reply's sender.
            let (req, pending_nick, _) = c.e2e_bridge.pending.swap_remove(index);
            let reason = if bytes == SETUP_REQUIRED { "peer-setup" } else { "unavailable" };
            let conn_id = c.conn_id.clone();
            if bytes == SETUP_REQUIRED {
                let folded = c.casemapping.fold(&pending_nick);
                c.e2e_bridge.forget_encrypting(&folded);
            }
            // The connection lock is released first: add_peer_plain takes the account's
            // E2E slot lock, and other paths take that lock before a connection lock.
            drop(c);
            // They keep encryption off (or have not set it up): remember it so messages to
            // them go out normally on every device, before the browser hears the answer.
            if bytes == SETUP_REQUIRED {
                let key = format!("@{}:{}", conn_id.to_lowercase(), pending_nick.to_lowercase());
                crate::add_peer_plain(state, username, &key).await;
            }
            state.send_to_user(username, ServerEvent::E2EBundleMissing { conn_id, req, reason });
            return;
        }
        let Ok(bundle) = serde_json::from_slice::<FetchedBundle>(&bytes) else { return };
        let (req, nick, _) = c.e2e_bridge.pending.swap_remove(index);
        // A quiet discovery can receive keys without the browser installing a session or pin.
        observe_encrypting_peer(state, username, &mut c, &nick);
        state.send_to_user(username, ServerEvent::E2EBundle {
            username: nick, bundle, conn_id: Some(c.conn_id.clone()), req: Some(req), bridge: true,
        });
    }
}

/// R1-01: a key reply that arrives after its request timed out. The browser may already
/// have sent that message in plaintext (an unanswered first contact looks like an ordinary
/// IRC user); the contact evidently uses CryptIRC, so remember that and tell the browser,
/// which warns and checks again on the next message. Nothing from the late reply is used as
/// keys. A late "encryption is off" answer changes nothing, as before R1-01 (R8-06): it
/// carries no proof that it is still the contact's choice, so it neither writes the
/// account's peer-plain policy nor clears what is known about the contact.
async fn late_reply(state: &AppState, username: &str, mut c: tokio::sync::MutexGuard<'_, IrcConnection>,
                    id: &str, from: &str, kind: &str, payload: &str) {
    let mapping = c.casemapping;
    let Some((ExpiredLookup { req, nick, plaintext_sent, .. }, setup_required)) =
        c.e2e_bridge.take_late_reply(mapping, from, id, kind, payload) else { return };
    if setup_required { return; }
    let folded = mapping.fold(&nick);
    let conn_id = c.conn_id.clone();
    c.e2e_bridge.note_encrypting(folded);
    drop(c);
    state.send_to_user(username, ServerEvent::E2EBundleLate { conn_id, nick, req, plaintext_sent });
}

#[cfg(test)]
mod help_notice_tests {
    use super::encryption_help_notice;

    #[test]
    fn help_notices_are_fixed_texts_with_the_senders_nick_and_a_command() {
        for (code, command) in [("restart", "/encrypt restart gh0st"), ("verify", "/encrypt verify gh0st"), ("setup", "/encrypt on gh0st"), ("plain", "/encrypt off gh0st")] {
            let text = encryption_help_notice(code, "gh0st").unwrap();
            assert!(text.starts_with("CryptIRC: ") && text.contains(command), "{code}: {text}");
            assert!(!text.contains('\r') && !text.contains('\n') && text.len() < 400);
        }
        assert!(encryption_help_notice("update", "gh0st").unwrap().contains("update CryptIRC"));
        assert!(encryption_help_notice("PRIVMSG #x :spam", "gh0st").is_none());
        assert!(encryption_help_notice("", "gh0st").is_none());
    }
}

#[cfg(test)]
mod r1_01_tests {
    use super::*;

    /// R1-01: contacts seen using encryption are remembered per connection, bounded, and
    /// forgotten when they say encryption is off; timed-out requests stay recognisable briefly.
    #[test]
    fn encrypting_contacts_and_expired_requests_are_bounded() {
        let mut b = Bridge::default();
        for i in 0..(ENCRYPTING_PEERS_MAX + 5) { b.note_encrypting(format!("peer{i}")); }
        assert_eq!(b.encrypting.len(), ENCRYPTING_PEERS_MAX);
        assert!(!b.is_encrypting("peer0"), "the oldest entry makes room");
        assert!(b.is_encrypting(&format!("peer{}", ENCRYPTING_PEERS_MAX + 4)));
        b.note_encrypting("peer10".into());
        b.note_encrypting("peer10".into());
        assert_eq!(b.encrypting.iter().filter(|(n, _)| n == "peer10").count(), 1, "noted once");
        b.forget_encrypting("peer10");
        assert!(!b.is_encrypting("peer10"));
        b.encrypting.push(("stale".into(), Instant::now() - ENCRYPTING_PEER_TTL - Duration::from_secs(1)));
        assert!(!b.is_encrypting("stale"), "expired evidence does not count");

        for i in 0..(EXPIRED_MAX + 3) { b.note_expired(format!("{i:032x}"), format!("nick{i}"), Instant::now()); }
        assert_eq!(b.expired.len(), EXPIRED_MAX);
        assert!(!b.expired.iter().any(|entry| entry.req == format!("{:032x}", 0)));
    }

    #[test]
    fn reply_at_the_deadline_can_finish_timeout_before_the_timer() {
        let mut bridge = Bridge::default();
        let req = format!("{:032x}", 1);
        let mapping = CaseMapping::Rfc1459;
        let deadline = Instant::now();
        bridge.pending.push((req.clone(), "Peer[".into(), deadline));
        assert_eq!(bridge.pending_reply(mapping, "peer{", &req, deadline - Duration::from_millis(1)), Some((0, false)));
        assert_eq!(bridge.pending_reply(mapping, "peer{", &req, deadline), Some((0, true)));
        assert_eq!(bridge.complete_timeout(0, Some(mapping)), (req.clone(), "unconfirmed"));
        assert!(bridge.pending_reply(mapping, "peer{", &req, deadline).is_none());
        assert_eq!(bridge.expired[0].req, req);
        assert_eq!(bridge.expired[0].deadline, deadline);
        assert!(!bridge.expired[0].plaintext_sent);
        bridge.note_expired("old".into(), "peer".into(), deadline - REPLY_WINDOW);
        assert_eq!(bridge.expired.len(), 1);
    }

    /// R8-06: a late "encryption is off" answer is recognised (so it is consumed once) but is
    /// reported as setup_required for late_reply to ignore: it must not clear the evidence.
    #[test]
    fn a_late_off_answer_is_recognised_but_changes_nothing_known() {
        let mut bridge = Bridge::default();
        let req = format!("{:032x}", 2);
        let mapping = CaseMapping::Rfc1459;
        bridge.note_encrypting(mapping.fold("Peer"));
        bridge.note_expired(req.clone(), "Peer".into(), Instant::now());
        let off = URL_SAFE_NO_PAD.encode(SETUP_REQUIRED);
        let (_, setup_required) = bridge.take_late_reply(mapping, "peer", &req, "b", &off).unwrap();
        assert!(setup_required);
        assert!(bridge.is_encrypting(&mapping.fold("Peer")), "the late answer must not clear the evidence");
        let src = include_str!("e2e_bridge.rs");
        let late = &src[src.find(concat!("async fn late_", "reply(")).unwrap()..];
        let late = &late[..late.find("\n}\n").unwrap()];
        assert!(late.contains("if setup_required { return; }") && !late.contains(concat!("add_peer_", "plain")) && !late.contains(concat!("forget_", "encrypting")),
            "a late off answer writes no policy and clears nothing");
    }

    #[test]
    fn only_a_valid_matching_late_reply_consumes_the_lookup() {
        let mut bridge = Bridge::default();
        let req = format!("{:032x}", 1);
        let mapping = CaseMapping::Rfc1459;
        bridge.note_expired(req.clone(), "Peer[".into(), Instant::now());
        assert!(bridge.take_late_reply(mapping, "other", &req, "n", "").is_none());
        assert!(bridge.take_late_reply(mapping, "peer{", &req, "b", "invalid!").is_none());
        let invalid_bundle = URL_SAFE_NO_PAD.encode(b"{}");
        assert!(bridge.take_late_reply(mapping, "peer{", &req, "b", &invalid_bundle).is_none());
        let (entry, setup_required) = bridge.take_late_reply(mapping, "peer{", &req, "n", "").unwrap();
        assert_eq!(entry.nick, "Peer[");
        assert!(!setup_required);
        assert!(bridge.take_late_reply(mapping, "peer{", &req, "n", "").is_none());
    }

    #[test]
    fn first_contact_waits_four_seconds() {
        assert_eq!(REQUEST_TTL, Duration::from_secs(4));
        assert!(REQUEST_TTL < KNOWN_PEER_TTL && REQUEST_TTL < REPLY_WINDOW);
    }
}
