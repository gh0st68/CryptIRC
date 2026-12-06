use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cryptirc::ircproto::IrcLine;

use crate::irc::{incoming_channel_target, IrcConnection};
use crate::{AppState, ServerEvent};

pub(crate) const CAP: &str = "cryptirc.com/reactions";
pub(crate) const DISLIKE_CAP: &str = "cryptirc.com/reactions-dislike";
/// Servers whose reactions module accepts 🖕 (module 1.2.0+) advertise this.
pub(crate) const MIDDLE_CAP: &str = "cryptirc.com/reactions-middle-finger";
/// Servers whose reactions module accepts any single emoji (module 1.2.0+) advertise this.
pub(crate) const ANY_CAP: &str = "cryptirc.com/reactions-any";
const REPLY: &str = "+reply";
const LEGACY_REPLY: &str = "+draft/reply";
const ADD: &str = "+draft/react";
const REMOVE: &str = "+draft/unreact";
const SEALED: &str = "+cryptirc.com/sealed-reaction";
const EMOJI: &[&str] = &["❤️", "👍", "😂", "🎉", "🔥", "👀", "✅", "🙏", "👎", "🖕"];
const MAX_ANCHOR_TARGETS: usize = 48;
const MAX_TARGET_ANCHORS: usize = 256;
const MAX_PENDING: usize = 128;
const ECHO_LIFETIME: Duration = Duration::from_secs(15);
const PENDING_RECEIPT_TTL: Duration = Duration::from_secs(60);
const MAX_RECEIPTS: usize = 128;

#[derive(Default)]
pub(crate) struct Reactions {
    pub(crate) advertised: bool,
    pub(crate) dislike_advertised: bool,
    pub(crate) middle_advertised: bool,
    pub(crate) any_advertised: bool,
    pub(crate) labeled_response: bool,
    anchors: VecDeque<(String, VecDeque<Anchor>)>,
    local_echoes: VecDeque<PendingEcho<u64>>,
    wire_echoes: VecDeque<PendingEcho<String>>,
    /// Reactions just received (folded sender, msgid): their readable fallback line follows
    /// right behind and is hidden (`is_fallback_text`). Servers may strip the reaction tag from
    /// that PRIVMSG, so the pairing with the TAGMSG is what identifies it.
    recent_adds: VecDeque<(String, String, std::time::Instant)>,
}

struct Anchor {
    reference: String,
    encrypted: bool,
}

struct PendingEcho<T> {
    target: String,
    text: String,
    value: T,
    sent_at: Instant,
}

fn token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

pub(crate) fn valid_request_id(value: &str) -> bool {
    value.len() == 36 && uuid::Uuid::parse_str(value).is_ok()
}

/// A reference CryptIRC derives from a message's sender and text when the message has no IRC
/// msgid (older history): `CRt` + 19 base62 characters, shaped like a msgid so IRC servers relay
/// it in `+reply`. Every CryptIRC client computes it the same way (static/reactions.js
/// `textReactionRef`) and finds the message by it, so the reaction shows as a chip there too.
pub(crate) fn is_text_reference(value: &str) -> bool {
    value.len() == 22 && value.starts_with("CRt") && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'+' | b'/' | b'.')
        })
}

fn sealed_token(value: &str) -> bool {
    value.len() >= 12 && value.len() % 4 != 1 && token(value, 900)
}

fn take_echo<T>(entries: &mut VecDeque<PendingEcho<T>>, target: &str, text: &str) -> Option<T> {
    // Each Signal or shared-key send has distinct ciphertext. A paced IRC
    // connection can echo it after the ordinary text window has elapsed.
    entries.retain(|entry| {
        entry.sent_at.elapsed() < ECHO_LIFETIME
            || entry.text.starts_with("[e2edm2]")
            || entry.text.starts_with("sd8~")
    });
    let matching = entries
        .iter()
        .position(|entry| entry.target == target && entry.text == text)?;
    entries.remove(matching).map(|entry| entry.value)
}

fn push_echo<T>(entries: &mut VecDeque<PendingEcho<T>>, target: String, text: &str, value: T) {
    if entries.len() == MAX_PENDING {
        entries.pop_front();
    }
    entries.push_back(PendingEcho {
        target,
        text: text.into(),
        value,
        sent_at: Instant::now(),
    });
}

pub(crate) fn refuse_echo(c: &mut IrcConnection, target: &str) {
    let folded = c.casemapping.fold(target);
    c.reactions
        .local_echoes
        .retain(|entry| entry.target != folded);
    c.reactions
        .wire_echoes
        .retain(|entry| entry.target != folded);
}

fn has_plain_anchor(c: &IrcConnection, target: &str, reference: &str) -> bool {
    let target = c.casemapping.fold(target);
    c.reactions
        .anchors
        .iter()
        .find(|(name, _)| *name == target)
        .is_some_and(|(_, anchors)| {
            anchors
                .iter()
                .any(|a| !a.encrypted && a.reference == reference)
        })
}

pub(crate) fn available(c: &IrcConnection) -> bool {
    c.connected
        && c.registered
        && c.message_tags
        && c.echo_message_enabled
        && c.reactions.advertised
}

/// (reactions, 👎 allowed, 🖕 allowed, any single emoji allowed) on this connection.
pub(crate) fn support(c: &IrcConnection) -> (bool, bool, bool, bool) {
    let enabled = available(c);
    (enabled, enabled && c.reactions.dislike_advertised, enabled && c.reactions.middle_advertised,
     enabled && c.reactions.any_advertised)
}

pub(crate) fn note_capabilities(c: &mut IrcConnection, sub: &str, caps: &str) {
    let has = |name| caps.split_ascii_whitespace().any(|cap| cap == name);
    let reactions = &mut c.reactions;
    match sub {
        "ACK" | "LIST" => {
            if has("labeled-response") { reactions.labeled_response = true; }
            if has("-labeled-response") { reactions.labeled_response = false; }
        }
        "LS" | "NEW" => {
            reactions.advertised |= has(CAP);
            reactions.dislike_advertised |= has(DISLIKE_CAP);
            reactions.middle_advertised |= has(MIDDLE_CAP);
            reactions.any_advertised |= has(ANY_CAP);
        }
        "DEL" => {
            reactions.labeled_response &= !has("labeled-response");
            reactions.dislike_advertised &= !has(DISLIKE_CAP);
            reactions.middle_advertised &= !has(MIDDLE_CAP);
            reactions.any_advertised &= !has(ANY_CAP);
            if has(CAP) {
                *reactions = Reactions {
                    dislike_advertised: reactions.dislike_advertised,
                    middle_advertised: reactions.middle_advertised,
                    any_advertised: reactions.any_advertised,
                    labeled_response: reactions.labeled_response,
                    ..Reactions::default()
                };
            }
        }
        _ => {}
    }
}

fn plain_emoji(c: &IrcConnection, emoji: &str) -> bool {
    if !EMOJI.contains(&emoji) { return c.reactions.any_advertised && is_single_emoji(emoji); }
    match emoji {
        "👎" => c.reactions.dislike_advertised,
        "🖕" => c.reactions.middle_advertised,
        _ => true,
    }
}

/// A reaction CryptIRC understands: one of the original set, or any single emoji.
fn known_emoji(emoji: &str) -> bool {
    EMOJI.contains(&emoji) || is_single_emoji(emoji)
}

/// One emoji (possibly a sequence: skin tone, ZWJ family, flag, keycap), nothing else.
/// The same rule as the IRC server module and the browser (`reactionEmojiValid`).
pub(crate) fn is_single_emoji(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 || s.chars().count() > 10 { return false; }
    let keycap = s.contains('\u{20E3}');
    // Emoji in the value: a new one starts at each base character, except right after a
    // zero-width joiner (one ZWJ sequence) or as the second regional indicator of a flag.
    let (mut emoji, mut after_zwj, mut flag_half) = (0, false, false);
    for ch in s.chars() {
        let c = ch as u32;
        // Variation selector, ZWJ, keycap, flag tags and skin tones only modify an emoji.
        let joiner = matches!(c, 0xFE0F | 0x200D | 0x20E3 | 0xE0020..=0xE007F | 0x1F3FB..=0x1F3FF);
        let ascii = keycap && (ch.is_ascii_digit() || ch == '#' || ch == '*');
        let pictograph = matches!(c, 0xA9 | 0xAE | 0x203C | 0x2049 | 0x2122 | 0x2139 | 0x2194..=0x21AA |
            0x231A..=0x23FF | 0x24C2 | 0x25AA..=0x27BF | 0x2934 | 0x2935 | 0x2B05..=0x2B55 | 0x3030 |
            0x303D | 0x3297 | 0x3299 | 0x1F000..=0x1FAFF) && !joiner;
        if !(joiner || ascii || pictograph) { return false; }
        if pictograph || ascii {
            let indicator = matches!(c, 0x1F1E6..=0x1F1FF);
            if indicator && flag_half { flag_half = false; }
            else {
                flag_half = indicator;
                if !after_zwj { emoji += 1; }
            }
        }
        after_zwj = c == 0x200D;
    }
    emoji == 1
}

pub(crate) fn remember(c: &mut IrcConnection, target: &str, reference: &str, encrypted: bool) {
    // Callers supply a real IRC message target, including users nicknamed status.
    if !available(c) || !valid_reference(reference) {
        return;
    }
    let target = c.casemapping.fold(target);
    let mut anchors = c
        .reactions
        .anchors
        .iter()
        .position(|(name, _)| *name == target)
        .and_then(|index| c.reactions.anchors.remove(index))
        .map(|(_, anchors)| anchors)
        .unwrap_or_default();
    if !anchors.iter().any(|a| a.reference == reference) {
        if anchors.len() == MAX_TARGET_ANCHORS {
            anchors.pop_front();
        }
        anchors.push_back(Anchor {
            reference: reference.into(),
            encrypted,
        });
    }
    if c.reactions.anchors.len() == MAX_ANCHOR_TARGETS {
        c.reactions.anchors.pop_front();
    }
    c.reactions.anchors.push_back((target, anchors));
}

pub(crate) fn encrypted_wire(text: &str) -> bool {
    text.starts_with("sd8~") || text.starts_with("[e2edm")
}

pub(crate) fn anchorable_wire(text: &str) -> bool {
    !text.starts_with("[e2ex3dh]")
}

pub(crate) fn own_local(
    c: &mut IrcConnection,
    target: &str,
    text: &str,
    id: u64,
) -> Option<String> {
    if !available(c) || id == 0 || !anchorable_wire(text) {
        return None;
    }
    let target = c.casemapping.fold(target);
    if let Some(reference) = take_echo(&mut c.reactions.wire_echoes, &target, text) {
        return Some(reference);
    }
    push_echo(&mut c.reactions.local_echoes, target, text, id);
    None
}

pub(crate) fn own_wire(
    c: &mut IrcConnection,
    target: &str,
    text: &str,
    reference: &str,
) -> Option<u64> {
    if !available(c) || !valid_reference(reference) || !anchorable_wire(text) {
        return None;
    }
    remember(c, target, reference, encrypted_wire(text));
    let target = c.casemapping.fold(target);
    if let Some(id) = take_echo(&mut c.reactions.local_echoes, &target, text) {
        return Some(id);
    }
    push_echo(&mut c.reactions.wire_echoes, target, text, reference.into());
    None
}

/// Keep a live anchor for later history loads (logs.rs reaction-anchor sidecar), so the
/// message can still be reacted to after a reload, reconnect or web restart. Detached:
/// the IRC read loop never waits on the disk.
pub(crate) fn persist_anchor(state: &AppState, username: &str, conn_id: &str, target: &str,
                             msg_id: u64, reference: &str, encrypted: bool) {
    // Encrypted messages react through the sealed path (it addresses the ciphertext and
    // needs no IRC anchor), so only plaintext anchors are kept.
    if msg_id == 0 || encrypted || !valid_reference(reference) { return; }
    let (state, username, conn_id, target, reference) =
        (state.clone(), username.to_string(), conn_id.to_string(), target.to_string(), reference.to_string());
    tokio::spawn(async move {
        state.logger.append_reaction_anchor(&username, &conn_id, &target, msg_id, &reference, encrypted).await;
    });
}

/// Record a plaintext reaction in the conversation's reaction log. Detached: the IRC read
/// loop never waits on the disk.
pub(crate) fn persist_reaction(state: &AppState, username: &str, conn_id: &str, target: &str, op: crate::logs::ReactionOp) {
    if !valid_reference(&op.reference) || !known_emoji(&op.emoji) { return; }
    let (state, username, conn_id, target) = (state.clone(), username.to_string(), conn_id.to_string(), target.to_string());
    tokio::spawn(async move {
        state.logger.append_reaction_op(&username, &conn_id, &target, &op).await;
    });
}

pub(crate) fn anchor_event(
    conn_id: &str,
    target: &str,
    msg_id: u64,
    reference: &str,
) -> Option<ServerEvent> {
    (msg_id != 0 && valid_reference(reference)).then(|| {
        ServerEvent::ReactionAnchor {
            conn_id: conn_id.into(),
            target: target.into(),
            msg_id,
            reference: reference.into(),
        }
    })
}

pub(crate) async fn receive(
    state: &AppState,
    username: &str,
    conn: &tokio::sync::Mutex<IrcConnection>,
    line: &IrcLine,
    from: &str,
    replayed: bool,
    backlog: bool,
    received_at: i64,
) -> Option<ServerEvent> {
    let mut c = conn.lock().await;
    // Pair the readable fallback line that follows (see is_fallback_text) — also for lines the
    // core replays after a web restart, which are otherwise skipped below.
    if let (Some(_), Some(reference)) = (line.tags.get(ADD), line.tags.get(REPLY).or_else(|| line.tags.get(LEGACY_REPLY))) {
        if line.params.len() == 1 && !from.is_empty() && valid_reference(reference) {
            let sender = c.casemapping.fold(from);
            let recent = &mut c.reactions.recent_adds;
            recent.retain(|(_, _, at)| at.elapsed() < FALLBACK_PAIRING);
            if recent.len() >= 64 { recent.pop_front(); }
            recent.push_back((sender, reference.clone(), std::time::Instant::now()));
        }
    }
    if (replayed && !backlog) || line.tags.contains_key("batch")
        || line.params.len() != 1
        || from == "*"
        || from.contains('.')
        || from.is_empty()
    {
        return None;
    }
    let target = &line.params[0];
    let own = c.casemapping.fold(from) == c.casemapping.fold(&c.echo_nick(replayed));
    let mut display = !replayed && available(&c);
    if !display && !own { return None; }
    let target = match incoming_channel_target(&c, target) {
        Some((_, true)) => return None,
        Some((channel, false)) => channel,
        None if own => target.clone(),
        None if c.casemapping.fold(target) == c.casemapping.fold(&c.nick) => from.into(),
        None => return None,
    };
    let add = line.tags.get(ADD);
    let remove = line.tags.get(REMOVE);
    let reply = line.tags.get(REPLY);
    let legacy = line.tags.get(LEGACY_REPLY);
    if reply.is_some() && legacy.is_some() {
        return None;
    }
    let reply = reply.or(legacy);
    let sealed = line.tags.get(SEALED);
    let (mut event, wire) = match (add, remove, reply, sealed) {
        (None, None, None, Some(body)) if sealed_token(body) => (ServerEvent::SealedReaction {
            conn_id: c.conn_id.clone(),
            target: target.clone(),
            from: from.into(),
            prefix: line.prefix.clone(),
            body: body.clone(),
            own,
            receipt: None,
        }, sealed_reaction_tags(body)),
        (Some(emoji), None, Some(reference), None) | (None, Some(emoji), Some(reference), None)
            if known_emoji(emoji) && valid_reference(reference) =>
        {
            display &= plain_emoji(&c, emoji) && (has_plain_anchor(&c, &target, reference) || is_text_reference(reference));
            (ServerEvent::IrcReaction {
                conn_id: c.conn_id.clone(),
                target: target.clone(),
                reference: reference.clone(),
                from: from.into(),
                prefix: line.prefix.clone(),
                emoji: emoji.clone(),
                remove: remove.is_some(),
                own,
                receipt: None,
            }, plain_reaction_tags(reference, emoji, remove.is_some()))
        }
        _ => return None,
    };
    // Every device of this account sees it later too (logs.rs reaction log).
    if let ServerEvent::IrcReaction { reference, emoji, remove, .. } = &event {
        let op = crate::logs::ReactionOp {
            reference: reference.clone(), emoji: emoji.clone(),
            actor: if own { String::new() } else { c.casemapping.fold(from) },
            from: from.to_string(), remove: *remove, ts: chrono::Utc::now().timestamp_millis(),
        };
        persist_reaction(state, username, &c.conn_id, &target, op);
    }
    if own {
        let target = c.casemapping.fold(&target);
        let conn_id = c.conn_id.clone();
        drop(c);
        // Only a live echo or an unprocessed core backlog line can settle an
        // outstanding click. Historical replay and IRC history batches cannot.
        match confirm_echo(state, username, &conn_id, &target, &wire, line.tags.get("label").map(String::as_str), received_at).await {
            Ok(Some(confirmation)) if !display => return Some(ServerEvent::ReactionReceipts {
                conn_id, receipts: vec![confirmation], retry_after_ms: None,
            }),
            Ok(Some(confirmation)) => match &mut event {
                ServerEvent::IrcReaction { receipt, .. } | ServerEvent::SealedReaction { receipt, .. } => *receipt = Some(confirmation),
                _ => {}
            },
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "could not save IRC reaction confirmation"),
        }
    }
    display.then_some(event)
}

/// Longest excerpt of the reacted-to message quoted in the readable fallback line.
const FALLBACK_EXCERPT_CHARS: usize = 60;

/// The verb people without CryptIRC read: "* gh0st liked \"…\"".
fn reaction_verb(emoji: &str) -> String {
    match emoji {
        "👍" => "liked".into(),
        "👎" => "disliked".into(),
        "❤️" => "hearted".into(),
        "😂" => "laughed at".into(),
        other => format!("reacted {other} to"),
    }
}

/// A one-line, control-free excerpt (IRC formatting, CTCP and line breaks removed).
pub(crate) fn fallback_excerpt(text: &str) -> String {
    let mut clean = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x03' {
            // mIRC colour: up to two digits, optionally ",NN"
            for _ in 0..2 { if chars.peek().is_some_and(|c| c.is_ascii_digit()) { chars.next(); } }
            if chars.peek() == Some(&',') {
                let mut look = chars.clone(); look.next();
                if look.peek().is_some_and(|c| c.is_ascii_digit()) {
                    chars.next();
                    for _ in 0..2 { if chars.peek().is_some_and(|c| c.is_ascii_digit()) { chars.next(); } }
                }
            }
            continue;
        }
        if ch.is_control() { if ch == '\n' || ch == '\r' || ch == '\t' { clean.push(' '); } continue; }
        clean.push(ch);
    }
    // No links: clients without CryptIRC would preview a quoted image or page a second time.
    let had_words = clean.split_whitespace().next().is_some();
    let mut clean = clean.split_whitespace().filter(|word| !looks_like_link(word)).collect::<Vec<_>>().join(" ");
    if clean.is_empty() && had_words { clean = "[link]".into(); }
    if clean.chars().count() <= FALLBACK_EXCERPT_CHARS { return clean; }
    let mut cut: String = clean.chars().take(FALLBACK_EXCERPT_CHARS - 1).collect();
    cut = cut.trim_end().to_string();
    cut.push('…');
    cut
}

/// A word other IRC clients would turn into a link (and maybe an image preview):
/// anything with a scheme ("https://…"), "www.…", or a domain followed by a path ("imgur.com/x.png").
fn looks_like_link(word: &str) -> bool {
    let word = word.trim_matches(|c: char| matches!(c, '(' | ')' | '<' | '>' | '[' | ']' | '"' | '\'' | ',' | '.' | '!' | '?' | ';' | ':'));
    let lower = word.to_ascii_lowercase();
    if lower.contains("://") || lower.starts_with("www.") { return true; }
    let Some((host, _path)) = lower.split_once('/') else { return false };
    let mut labels = host.split('.').collect::<Vec<_>>();
    if labels.len() < 2 { return false; }
    let tld = labels.pop().unwrap_or_default();
    let tld = tld.split(':').next().unwrap_or_default();
    tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
        && labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// The readable line sent alongside a reaction, for people whose client shows no reactions:
/// an ACTION ("* gh0st hearted \"blah\"") carrying the reaction tags, so CryptIRC (which
/// shows the reaction itself) recognises and hides it (see `is_fallback_text`).
pub(crate) fn fallback_line(tags: &str, target: &str, emoji: &str, excerpt: &str) -> Option<String> {
    let excerpt = fallback_excerpt(excerpt);
    if excerpt.is_empty() || target.contains([' ', '\r', '\n']) { return None; }
    Some(format!("@{tags} PRIVMSG {target} :\x01ACTION {} \"{excerpt}\"\x01", reaction_verb(emoji)))
}

/// A received reaction's readable fallback line: hidden here, because the reaction itself
/// (the TAGMSG with the same msgid) is what CryptIRC shows.
pub(crate) fn is_fallback_text(c: &IrcConnection, from: &str, tags: &std::collections::HashMap<String, String>, text: &str) -> bool {
    let Some(body) = text.strip_prefix("\x01ACTION ") else { return false };
    let Some(reference) = tags.get(REPLY).or_else(|| tags.get(LEGACY_REPLY)) else { return false };
    // Only our own wording, so an ordinary /me reply is never hidden.
    let worded = ["liked \"", "disliked \"", "hearted \"", "laughed at \""].iter().any(|p| body.starts_with(p))
        || body.strip_prefix("reacted ").and_then(|rest| rest.split_once(" to \"")).is_some_and(|(emoji, _)| known_emoji(emoji));
    if !worded { return false; }
    if tags.contains_key(ADD) { return true; }
    let sender = c.casemapping.fold(from);
    c.reactions.recent_adds.iter().any(|(who, r, at)| *who == sender && r == reference && at.elapsed() < FALLBACK_PAIRING)
}

/// How long after a reaction its readable line is still recognised as its fallback.
const FALLBACK_PAIRING: std::time::Duration = std::time::Duration::from_secs(30);

fn plain_reaction_tags(reference: &str, emoji: &str, remove: bool) -> String {
    let action = if remove { REMOVE } else { ADD };
    format!("{REPLY}={reference};{action}={emoji}")
}

fn sealed_reaction_tags(body: &str) -> String {
    format!("{SEALED}={body}")
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct ReactionReceipt {
    request_id: String,
    // Older clients read this wire field to order confirmed toggles. Keep the
    // name when decoding existing files and when talking to those clients.
    #[serde(rename = "expires_at")]
    order: i64,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct StoredReceipt {
    conn_id: String,
    #[serde(flatten)]
    receipt: ReactionReceipt,
}

fn receipt_path(state: &AppState, username: &str) -> PathBuf {
    PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(username)).join("reaction-receipts.json")
}

async fn read_receipts(path: &Path) -> io::Result<Vec<StoredReceipt>> {
    let contents = match tokio::fs::read(path).await {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut receipts: Vec<StoredReceipt> = serde_json::from_slice(&contents)?;
    // A sleeping phone may be the only device with the pending action. Keep
    // the account's most recent confirmations across an idle night or longer.
    if receipts.len() > MAX_RECEIPTS { receipts.drain(..receipts.len() - MAX_RECEIPTS); }
    Ok(receipts)
}

async fn record_receipt_locked(state: &AppState, username: &str, conn_id: &str, id: &str) -> io::Result<ReactionReceipt> {
    if !state.owns_conn(username, conn_id) || !state.auth.account_exists(username).await {
        return Err(io::Error::new(io::ErrorKind::NotFound, "reaction receipt account or network removed"));
    }
    let path = receipt_path(state, username);
    let now = chrono::Utc::now().timestamp_millis();
    let mut receipts = read_receipts(&path).await?;
    if let Some(existing) = receipts.iter().find(|entry| entry.conn_id == conn_id && entry.receipt.request_id == id) {
        return Ok(existing.receipt.clone());
    }
    // A restored confirmation can arrive after a newer live toggle. Continue
    // ordering from the last stored value, including across a web upgrade.
    let order = receipts.last().map_or(now, |entry| now.max(entry.receipt.order.saturating_add(1)));
    let receipt = ReactionReceipt { request_id: id.into(), order };
    receipts.push(StoredReceipt { conn_id: conn_id.into(), receipt: receipt.clone() });
    if receipts.len() > MAX_RECEIPTS {
        receipts.drain(..receipts.len() - MAX_RECEIPTS);
    }
    if let Some(dir) = path.parent() { tokio::fs::create_dir_all(dir).await?; }
    crate::write_secret_json_atomic(&path, &serde_json::to_value(receipts)?).await?;
    Ok(receipt)
}

#[derive(serde::Deserialize, serde::Serialize)]
struct OutstandingReaction {
    conn_id: String,
    request_id: String,
    sent_at: i64,
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

impl OutstandingReaction {
    fn matches_echo(&self, conn_id: &str, digest: &str, label: Option<&str>, received: i64) -> bool {
        self.conn_id == conn_id && self.digest == digest && self.label.as_deref() == label
            && received.saturating_add(999) >= self.sent_at
            && received <= self.sent_at.saturating_add(PENDING_RECEIPT_TTL.as_millis() as i64)
    }
}

fn wire_digest(target: &str, wire: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(target.as_bytes());
    hash.update([0]);
    hash.update(wire.as_bytes());
    format!("{:x}", hash.finalize())
}

async fn outstanding(path: &Path) -> io::Result<Vec<OutstandingReaction>> {
    match tokio::fs::read(path).await {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

async fn save_outstanding(path: &Path, rows: &[OutstandingReaction]) -> io::Result<()> {
    if rows.is_empty() {
        return match tokio::fs::remove_file(path).await {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        };
    }
    if let Some(dir) = path.parent() { tokio::fs::create_dir_all(dir).await?; }
    crate::write_secret_json_atomic(path, &serde_json::to_value(rows)?).await
}

async fn confirm_echo(state: &AppState, username: &str, conn_id: &str, target: &str, wire: &str, label: Option<&str>, recv_ts: i64) -> io::Result<Option<ReactionReceipt>> {
    let lock = state.auth.user_lock(username);
    let _held = lock.lock().await;
    let path = receipt_path(state, username).with_file_name("reaction-pending.json");
    let mut rows = outstanding(&path).await?;
    if rows.is_empty() { return Ok(None); }
    let digest = wire_digest(target, wire);
    // The IRC core timestamps in seconds. Compare when the line really arrived,
    // including when a replacement web process handles it much later.
    let received = if recv_ts > 0 { recv_ts.saturating_mul(1000) } else { chrono::Utc::now().timestamp_millis() };
    let index = rows.iter().position(|row| row.matches_echo(conn_id, &digest, label, received));
    let Some(index) = index else { return Ok(None); };
    let row = rows.remove(index);
    // Commit the confirmation first. Reprocessing after an interruption between
    // these writes is idempotent for the same opaque request ID.
    let receipt = record_receipt_locked(state, username, conn_id, &row.request_id).await?;
    if let Err(error) = save_outstanding(&path, &rows).await {
        tracing::warn!(%error, "could not remove completed reaction request");
    }
    Ok(Some(receipt))
}

pub(crate) async fn clear_receipts(state: &AppState, username: &str) -> io::Result<()> {
    let lock = state.auth.user_lock(username);
    let _held = lock.lock().await;
    let path = receipt_path(state, username);
    for file in [&path, &path.with_file_name("reaction-pending.json")] {
        match tokio::fs::remove_file(file).await {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

pub(crate) async fn refuse_labeled(state: &AppState, username: &str, conn_id: &str, label: &str) -> io::Result<()> {
    if !label.starts_with("cr-") || label.len() != 35 { return Ok(()); }
    let lock = state.auth.user_lock(username);
    let _held = lock.lock().await;
    let path = receipt_path(state, username).with_file_name("reaction-pending.json");
    let mut rows = outstanding(&path).await?;
    if let Some(i) = rows.iter().position(|row| row.conn_id == conn_id && row.label.as_deref() == Some(label)) {
        let request_id = rows.remove(i).request_id;
        save_outstanding(&path, &rows).await?;
        state.send_to_user(username, ServerEvent::ReactionResult { request_id, error: Some("IRC refused this reaction.".into()) });
    }
    Ok(())
}

pub(crate) async fn requested_receipts(state: &AppState, username: &str, conn_id: &str, ids: &[String]) -> Vec<ReactionReceipt> {
    if ids.is_empty() || ids.len() > MAX_RECEIPTS || ids.iter().any(|id| !valid_request_id(id)) ||
        !state.owns_network(username, conn_id).await { return Vec::new(); }
    let path = receipt_path(state, username);
    read_receipts(&path).await.unwrap_or_default().into_iter()
        .filter(|entry| entry.conn_id == conn_id && ids.contains(&entry.receipt.request_id))
        .map(|entry| entry.receipt).collect()
}

#[cfg(test)]
mod receipt_tests {

    fn tag_map(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn fallback_line_reads_naturally_and_is_clean() {
        assert_eq!(fallback_line("+reply=Ab12;+draft/react=❤️", "#chan", "❤️", "pizza tonight?").unwrap(),
            "@+reply=Ab12;+draft/react=❤️ PRIVMSG #chan :\x01ACTION hearted \"pizza tonight?\"\x01");
        for (emoji, verb) in [("👍", "liked"), ("👎", "disliked"), ("😂", "laughed at"), ("🔥", "reacted 🔥 to"), ("🖕", "reacted 🖕 to")] {
            assert!(fallback_line("t", "#c", emoji, "x").unwrap().contains(&format!("ACTION {verb} \"x\"")), "{emoji}");
        }
        assert_eq!(fallback_excerpt("\x02bold\x02 \x0304,12red\x03 a\r\nb\x01 \x0312"), "bold red a b");
        assert_eq!(fallback_excerpt("\x0304,text"), ",text", "a comma without background digits stays");
        // Links are left out (other clients would preview them again); a link alone reads [link].
        assert_eq!(fallback_excerpt("look https://i.imgur.com/cat.png lol"), "look lol");
        assert_eq!(fallback_excerpt("https://i.imgur.com/cat.png"), "[link]");
        assert_eq!(fallback_excerpt("  (https://example.com/a?b=c)  "), "[link]");
        assert_eq!(fallback_excerpt("see www.example.com and imgur.com/a.jpg, ok"), "see and ok");
        assert_eq!(fallback_excerpt("HTTP://X.ORG/Y ftp://h/f irc://irc.twistednet.org/#c"), "[link]");
        assert_eq!(fallback_excerpt("Next.js is great, e.g. node.js... and 3.5/10 or and/or"), "Next.js is great, e.g. node.js... and 3.5/10 or and/or");
        assert_eq!(fallback_excerpt("\x02\x0304"), "", "formatting alone still quotes nothing");
        assert_eq!(fallback_line("t", "#c", "👍", "https://x.org/a.gif").unwrap(), "@t PRIVMSG #c :\x01ACTION liked \"[link]\"\x01");
        let long = fallback_excerpt(&"word ".repeat(40));
        assert!(long.ends_with('…') && long.chars().count() <= FALLBACK_EXCERPT_CHARS, "{long}");
        assert!(fallback_line("t", "#c", "👍", " \x02\x03 ").is_none(), "nothing to quote");
        assert!(fallback_line("t", "#c d", "👍", "x").is_none(), "no injection through the target");
        assert!(!fallback_line("t", "#c", "👍", "a\r\nQUIT :bye").unwrap().contains('\n'));
    }

    #[test]
    fn text_references_are_msgid_shaped_and_distinct() {
        assert!(is_text_reference("CRt0123456789ABCDEFabc"));
        assert!(!is_text_reference("CRt0123456789ABCDEFab"), "21 characters");
        assert!(!is_text_reference("CRt0123456789ABCDEFab."), "msgid characters only");
        assert!(!is_text_reference("LBIzUHw8gHMK47dvK2N9ou"), "an ordinary msgid");
        assert!(valid_reference("CRt0123456789ABCDEFabc"));
    }

    #[test]
    fn any_single_emoji_needs_the_any_capability() {
        for ok in ["🦄", "👍🏽", "👨‍👩‍👧‍👦", "🏳️‍🌈", "🇺🇸", "1️⃣", "#️⃣", "❤️", "🏴󠁧󠁢󠁳󠁣󠁴󠁿", "☺️", "🫠", "©️"] {
            assert!(is_single_emoji(ok), "{ok}");
        }
        for bad in ["👍👍", "🇺🇸🇬🇧", "🇺🇸👍", "1️⃣2️⃣", "", "a", "ok", "👍 ", " 👍", "👍👍👍👍👍👍👍👍👍👍👍", "1", "#", "\u{200D}", "\u{FE0F}", "🏽", "x👍",
                    "👍;", "👍\r\nQUIT", "\u{1F44D}\u{0301}", "日本", "€", "→"] {
            assert!(!is_single_emoji(bad), "{bad:?}");
        }
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        note_capabilities(&mut c, "LS", &format!("{CAP} {DISLIKE_CAP} {MIDDLE_CAP}"));
        assert!(!plain_emoji(&c, "🦄") && plain_emoji(&c, "🖕"), "module 1.2.0 without any: list only");
        note_capabilities(&mut c, "NEW", ANY_CAP);
        assert!(plain_emoji(&c, "🦄") && plain_emoji(&c, "👨‍👩‍👧‍👦") && !plain_emoji(&c, "nope"), "any single emoji");
        assert!(!plain_emoji(&c, "👍👍"), "two emoji are not one reaction");
        assert_eq!(support(&c).3, false, "not available before registration");
        note_capabilities(&mut c, "DEL", ANY_CAP);
        assert!(!plain_emoji(&c, "🦄"));
        assert_eq!(fallback_line("t", "#c", "🦄", "x").unwrap(), "@t PRIVMSG #c :\x01ACTION reacted 🦄 to \"x\"\x01");
        assert!(is_fallback_text(&c, "bob", &tag_map(&[("+reply", "R"), ("+draft/react", "🦄")]), "\x01ACTION reacted 🦄 to \"x\"\x01"));
        assert!(!is_fallback_text(&c, "bob", &tag_map(&[("+reply", "R"), ("+draft/react", "🦄")]), "\x01ACTION reacted lol to \"x\"\x01"),
            "only an emoji in our wording");
    }

    #[test]
    fn middle_finger_needs_the_servers_capability() {
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        assert!(plain_emoji(&c, "👍") && !plain_emoji(&c, "👎") && !plain_emoji(&c, "🖕"), "older modules: neither");
        note_capabilities(&mut c, "LS", &format!("{CAP} {DISLIKE_CAP}"));
        assert!(plain_emoji(&c, "👎") && !plain_emoji(&c, "🖕"), "module 1.1.0 drops 🖕");
        note_capabilities(&mut c, "NEW", MIDDLE_CAP);
        assert!(plain_emoji(&c, "🖕"), "module 1.2.0 (also announced after a rehash)");
        note_capabilities(&mut c, "DEL", MIDDLE_CAP);
        assert!(!plain_emoji(&c, "🖕") && plain_emoji(&c, "👎"), "withdrawn alone");
        note_capabilities(&mut c, "LS", MIDDLE_CAP);
        note_capabilities(&mut c, "DEL", CAP);
        assert!(c.reactions.middle_advertised && !c.reactions.advertised, "kept across a reactions DEL, like 👎");
        assert!(!plain_emoji(&c, "🌮"), "outside the list only with the any-emoji capability");
        // The readable line for people without CryptIRC, and CryptIRC hiding it again.
        assert_eq!(fallback_line("t", "#c", "🖕", "x").unwrap(), "@t PRIVMSG #c :\x01ACTION reacted 🖕 to \"x\"\x01");
        assert!(is_fallback_text(&c, "bob", &tag_map(&[("+reply", "R"), ("+draft/react", "🖕")]), "\x01ACTION reacted 🖕 to \"x\"\x01"));
    }

    #[test]
    fn fallback_line_is_hidden_only_right_after_its_reaction() {
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        let line = "\x01ACTION hearted \"pizza\"\x01";
        let reply = tag_map(&[("+reply", "Ref1")]);
        assert!(!is_fallback_text(&c, "bob", &reply, line), "no reaction seen yet: shown");
        c.reactions.recent_adds.push_back(("bob".into(), "Ref1".into(), std::time::Instant::now()));
        assert!(is_fallback_text(&c, "Bob", &reply, line), "paired with bob's reaction to Ref1 (any nick case)");
        assert!(!is_fallback_text(&c, "carol", &reply, line), "another sender");
        assert!(!is_fallback_text(&c, "bob", &tag_map(&[("+reply", "Other")]), line), "another message");
        assert!(!is_fallback_text(&c, "bob", &reply, "\x01ACTION hugs everyone\x01"), "an ordinary /me reply stays");
        assert!(!is_fallback_text(&c, "bob", &tag_map(&[]), line), "text-only reactions (no msgid) stay visible");
        assert!(is_fallback_text(&c, "dave", &tag_map(&[("+reply", "R"), ("+draft/react", "👍")]), "\x01ACTION liked \"x\"\x01"),
            "a server that keeps the reaction tag on the line");
        c.reactions.recent_adds.clear();
        c.reactions.recent_adds.push_back(("bob".into(), "Ref1".into(), std::time::Instant::now() - FALLBACK_PAIRING));
        assert!(!is_fallback_text(&c, "bob", &reply, line), "too late to be the fallback");
    }

    use super::*;

    #[test]
    fn paced_signal_echo_matches_its_exact_target_and_ciphertext_once() {
        let mut pending = VecDeque::new();
        push_echo(&mut pending, "peer".into(), "[e2edm2]first", 7);
        push_echo(&mut pending, "peer".into(), "hello", 8);
        for entry in &mut pending {
            entry.sent_at = Instant::now() - ECHO_LIFETIME - Duration::from_secs(1);
        }
        assert_eq!(take_echo(&mut pending, "peer", "hello"), None);
        assert_eq!(take_echo(&mut pending, "another", "[e2edm2]first"), None);
        assert_eq!(take_echo(&mut pending, "peer", "[e2edm2]second"), None);
        assert_eq!(take_echo(&mut pending, "peer", "[e2edm2]first"), Some(7));
        assert_eq!(take_echo(&mut pending, "peer", "[e2edm2]first"), None);
    }

    #[test]
    fn delayed_shared_key_echo_anchors_the_exact_send_in_either_arrival_order() {
        // Two channelEncrypt sends of "hi" under the same disposable key.
        let first = "sd8~eyJ2IjoyLCJuIjoiV1NtK01JYmpxZHVDZkFnUyIsImMiOiJvS2RtMC80YTd5QXU1cVVXeW5zOGNVeVAiLCJ0IjoxNzk1Nzg2Nzk5fQ==";
        let second = "sd8~eyJ2IjoyLCJuIjoiand4MGpvNUtodVdsS29jZiIsImMiOiJWYjIxVzhrMlBTMmtodkltSmxSTHBnRWkiLCJ0IjoxNzk1Nzg2Nzk5fQ==";
        let mut conn = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        conn.message_tags = true;
        conn.echo_message_enabled = true;
        conn.reactions.advertised = true;
        let delay = ECHO_LIFETIME + Duration::from_secs(1);

        assert_eq!(own_local(&mut conn, "#Room", first, 7), None);
        conn.reactions.local_echoes[0].sent_at -= delay;
        assert_eq!(own_wire(&mut conn, "#else", first, "other-room"), None);
        assert_eq!(own_wire(&mut conn, "#room", second, "msg-two"), None);
        conn.reactions.wire_echoes.back_mut().unwrap().sent_at -= delay;
        assert_eq!(own_wire(&mut conn, "#room", first, "msg-one"), Some(7));
        assert_eq!(own_local(&mut conn, "#Room", second, 8).as_deref(), Some("msg-two"));
        assert_eq!(own_wire(&mut conn, "#room", first, "msg-one"), None);
        assert_eq!(own_local(&mut conn, "#Room", second, 8), None);
    }

    #[test]
    fn confirmation_requires_the_same_connection_label_wire_and_arrival_window() {
        let digest = wire_digest("#one", "+reply=message;+draft/react=❤️");
        let mut pending = OutstandingReaction { conn_id: "route".into(), request_id: "request".into(),
            sent_at: 10_450, digest: digest.clone(), label: Some("opaque".into()) };
        assert!(pending.matches_echo("route", &digest, Some("opaque"), 10_000));
        assert!(!pending.matches_echo("different route", &digest, Some("opaque"), 11_000));
        assert!(!pending.matches_echo("route", &digest, Some("other"), 11_000));
        assert!(!pending.matches_echo("route", &digest, None, 11_000));
        assert!(!pending.matches_echo("route", &wire_digest("#two", "+reply=message;+draft/react=❤️"), Some("opaque"), 11_000));
        assert!(!pending.matches_echo("route", &digest, Some("opaque"), 9_000));
        assert!(!pending.matches_echo("route", &digest, Some("opaque"), 71_000));
        pending.label = None;
        assert!(pending.matches_echo("route", &digest, None, 11_000));
    }

    #[tokio::test]
    async fn keeps_the_most_recent_confirmations_when_the_account_has_been_idle() {
        let path = std::env::temp_dir().join(format!("cryptirc-receipts-{}", uuid::Uuid::new_v4()));
        let yesterday = chrono::Utc::now().timestamp_millis() - 86_400_000;
        let stored: Vec<_> = (0..MAX_RECEIPTS + 2).map(|i| serde_json::json!({
            "conn_id": "fixture", "request_id": uuid::Uuid::from_u128(i as u128 + 1).to_string(),
            "expires_at": yesterday + i as i64
        })).collect();
        tokio::fs::write(&path, serde_json::to_vec(&stored).unwrap()).await.unwrap();
        let restored = read_receipts(&path).await;
        tokio::fs::remove_file(path).await.unwrap();
        let restored = restored.unwrap();
        assert_eq!(restored.len(), MAX_RECEIPTS);
        assert_eq!(restored[0].receipt.order, yesterday + 2);
        assert_eq!(restored.last().unwrap().receipt.order, yesterday + MAX_RECEIPTS as i64 + 1);
    }
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReactionSend {
    Plain {
        reference: String,
        emoji: String,
        remove: bool,
        /// The reacted-to message's text, for the readable line people without CryptIRC see.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    },
    /// A message with no known IRC msgid (e.g. logged before anchors were kept): only the
    /// readable line can be sent, so everyone sees "* nick liked \"…\"".
    Text {
        emoji: String,
        text: String,
    },
    Sealed {
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        e2e_identity_revision: Option<String>,
    },
}

pub(crate) async fn send(
    state: &AppState,
    username: &str,
    conn_id: &str,
    target: &str,
    request_id: String,
    reaction: ReactionSend,
    outdated_browser: bool,
) -> Result<(), &'static str> {
    const REFUSED: &str = "Reaction could not be sent.";
    if !state.owns_conn(username, conn_id)
        || !crate::is_plausible_target(target)
        || target.contains(',')
        || target.starts_with([':', '$'])
    {
        return Err(REFUSED);
    }
    let conn = state
        .connections
        .get(conn_id)
        .map(|c| c.clone())
        .ok_or(REFUSED)?;
    let user_lock = state.auth.user_lock(username);
    let _held = user_lock.lock().await;
    if !state.auth.account_exists(username).await { return Err(REFUSED); }
    // Sealed Signal and shared-key reactions use distinct wire prefixes.
    // A Signal reaction can wait for its local journal while a sibling rotates.
    let _identity_permit = match &reaction {
        ReactionSend::Sealed { body, e2e_identity_revision } if sealed_token(body) &&
            URL_SAFE_NO_PAD.decode(body).is_ok_and(|wire| wire.starts_with(b"e2r1:")) =>
                Some(state.e2e_store.signal_delivery_permit(username, e2e_identity_revision.as_deref(), outdated_browser).await
                    .map_err(|_| "Reaction not sent. Your encryption identity changed. Reopen the conversation and try again.")?),
        _ => None,
    };
    // Without an identity permit (which already holds the account's slot lock), read
    // the protected names under that lock and keep it through the IRC handoff, so a
    // concurrent protection change is ordered before or after this reaction.
    let (_protection_permit, (channels, peers)) = if _identity_permit.is_some() {
        (None, state.e2e_store.protected_names(username).await.map_err(|_| REFUSED)?)
    } else {
        let (guard, channels, peers) = state.e2e_store.protected_names_permit(username).await.map_err(|_| REFUSED)?;
        (Some(guard), (channels, peers))
    };
    let protected = crate::match_e2e_target(target, conn_id, channels, peers).is_some();
    // A plain reaction to a message whose anchor left this process's memory (bounded
    // per-connection list, or a web restart) is still valid when this account's own log
    // recorded that msgid for this conversation (logs.rs reaction-anchor sidecar).
    let stored = if matches!(reaction, ReactionSend::Plain { .. }) && !protected {
        state.logger.reaction_anchors(username, conn_id, target).await
    } else { Default::default() };
    // The account's user and slot locks are held here: wait for the connection only as long
    // as an ordinary send would (a stalled connection must not hold every E2E write, send
    // and MCP call of the account).
    let Some(mut c) = crate::lock_for_irc_handoff(&conn, true).await else {
        return Err("Reaction not sent: the IRC connection is busy. Try again in a moment.");
    };
    let channel_target = incoming_channel_target(&c, target);
    if !available(&c)
        || !state.owns_conn(username, conn_id)
        || channel_target
            .as_ref()
            .is_some_and(|(_, restricted)| *restricted)
        || (channel_target.is_none() && target.contains('@'))
    {
        return Err(REFUSED);
    }
    // Text-only reaction (no msgid known): just the readable line, which this sender's own
    // view also shows (echoed and logged like a typed /me).
    if let ReactionSend::Text { emoji, text } = &reaction {
        if protected || !plain_emoji(&c, emoji) { return Err(REFUSED); }
        let Some(line) = fallback_line(&format!("{ADD}={emoji}"), target, emoji, text) else { return Err(REFUSED) };
        let action = line.split_once(" :\x01ACTION ").map(|(_, rest)| rest.trim_end_matches('\x01').to_string()).unwrap_or_default();
        let nick = c.nick.clone();
        if c.send_raw(&line).await.is_err() { return Err(REFUSED); }
        drop(c);
        let ts = chrono::Utc::now().timestamp();
        let msg_id = crate::irc::log_own_line(state, username, conn_id, target, ts, &nick, &action, "action").await;
        state.send_to_user(username, crate::ServerEvent::IrcEcho { conn_id: conn_id.into(), from: nick, target: target.into(),
            text: action, ts, kind: crate::MessageKind::Action, msg_id });
        return Ok(());
    }
    let mut fallback: Option<String> = None;
    let tag = match reaction {
        ReactionSend::Plain {
            reference,
            emoji,
            remove,
            text,
        } if !protected && plain_emoji(&c, &emoji) => {
            if !has_plain_anchor(&c, target, &reference) && !is_text_reference(&reference) {
                if !stored.values().any(|(stored_ref, encrypted)| !*encrypted && *stored_ref == reference) {
                    return Err(REFUSED);
                }
                remember(&mut c, target, &reference, false);
            }
            let tags = plain_reaction_tags(&reference, &emoji, remove);
            // Adding (never removing) also tells people without reaction support, in words.
            if !remove { fallback = text.as_deref().and_then(|t| fallback_line(&tags, target, &emoji, t)); }
            tags
        }
        ReactionSend::Sealed { body, .. } if protected && sealed_token(&body) => {
            sealed_reaction_tags(&body)
        }
        _ => return Err(REFUSED),
    };
    let folded = c.casemapping.fold(target);
    let confirmed = receipt_path(state, username);
    if read_receipts(&confirmed).await.map_err(|_| REFUSED)?.iter().any(|row|
        row.conn_id == conn_id && row.receipt.request_id == request_id) { return Ok(()); }
    let path = confirmed.with_file_name("reaction-pending.json");
    let mut pending = outstanding(&path).await.map_err(|_| REFUSED)?;
    let digest = wire_digest(&folded, &tag);
    let now = chrono::Utc::now().timestamp_millis();
    let lifetime = PENDING_RECEIPT_TTL.as_millis() as i64;
    if let Some(prior) = pending.iter().find(|row| row.conn_id == conn_id && row.request_id == request_id) {
        return if prior.digest == digest { Ok(()) } else { Err(REFUSED) };
    }
    if pending.iter().any(|row| row.conn_id == conn_id && row.digest == digest && now.saturating_sub(row.sent_at) <= lifetime) {
        return Err("Waiting for IRC to confirm this reaction.");
    }
    if pending.len() >= MAX_PENDING {
        let expired = pending.iter().position(|row| now.saturating_sub(row.sent_at) > lifetime)
            .ok_or("Waiting for IRC to confirm earlier reactions.")?;
        pending.remove(expired);
    }
    // A negotiated IRCv3 label is echoed only to the sender. The stored tuple
    // binds that unpredictable label to its account, connection and exact wire.
    let label = c.reactions.labeled_response.then(|| format!("cr-{}", uuid::Uuid::new_v4().simple()));
    let line = match &label {
        Some(value) => format!("@label={value};{tag} TAGMSG {target}"),
        None => format!("@{tag} TAGMSG {target}"),
    };
    pending.push(OutstandingReaction { conn_id: conn_id.into(), request_id, sent_at: now, digest, label });
    save_outstanding(&path, &pending).await.map_err(|_| REFUSED)?;
    if c.send_raw(&line).await.is_err() {
        pending.pop();
        let _ = save_outstanding(&path, &pending).await;
        return Err(REFUSED);
    }
    if let Some(text_line) = fallback {
        let _ = c.send_raw(&text_line).await;
    }
    Ok(())
}
