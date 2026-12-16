use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cryptirc::ircproto::IrcLine;

use crate::irc::{incoming_channel_target, IrcConnection};
use crate::{AppState, ServerEvent};

// Reactions need no IRC server module: a plaintext reaction IS a readable ACTION line
// ("* gh0st hearted bob's \"pizza tonight?\"", see reaction_text), which every IRC server
// relays and every client shows; CryptIRC recognises exactly that wording and shows a chip
// instead. Sealed (encrypted) reactions travel as a PRIVMSG carrying the `e2r1:` / `e2r1p:`
// wire. The tag form below (`+draft/react` on a TAGMSG) is only still READ, from older
// CryptIRC versions; it is never sent.
const REPLY: &str = "+reply";
const LEGACY_REPLY: &str = "+draft/reply";
const ADD: &str = "+draft/react";
const REMOVE: &str = "+draft/unreact";
const SEALED: &str = "+cryptirc.com/sealed-reaction";
const EMOJI: &[&str] = &["❤️", "👍", "😂", "🎉", "🔥", "👀", "✅", "🙏", "👎", "🖕"];
const MAX_ANCHOR_TARGETS: usize = 48;
/// How far back a reaction line is matched: the newest this many messages of the conversation
/// (live ones, plus, once per conversation, what its log holds — see `prime_from_logs`).
const MAX_TARGET_ANCHORS: usize = 256;
const MAX_PENDING: usize = 128;
const ECHO_LIFETIME: Duration = Duration::from_secs(15);
const PENDING_RECEIPT_TTL: Duration = Duration::from_secs(60);
const MAX_RECEIPTS: usize = 128;
/// Longest sealed reaction wire accepted as PRIVMSG text (an IRC line is at most 512 bytes; a
/// sender keeps it shorter still, see `privmsg_room`).
const MAX_SEALED_WIRE: usize = 510;

#[derive(Default)]
pub(crate) struct Reactions {
    pub(crate) labeled_response: bool,
    anchors: VecDeque<TargetAnchors>,
    local_echoes: VecDeque<PendingEcho<u64>>,
    wire_echoes: VecDeque<PendingEcho<String>>,
    /// Reactions just received (folded sender, msgid): their readable fallback line follows
    /// right behind and is hidden (`is_fallback_text`). Servers may strip the reaction tag from
    /// that PRIVMSG, so the pairing with the TAGMSG is what identifies it. (Older CryptIRC only.)
    recent_adds: VecDeque<(String, String, std::time::Instant)>,
    /// Reaction lines this connection sent and IRC has not echoed yet: the echo is matched to
    /// the exact message the user reacted to (not only by author and quote).
    own_sent: VecDeque<PendingEcho<OwnSent>>,
    /// /me lines in reaction wording the user typed (see `note_typed`).
    typed: VecDeque<PendingEcho<()>>,
}

struct TargetAnchors {
    name: String,
    anchors: VecDeque<Anchor>,
    /// This conversation's log was read into `anchors` (once; see `prime_from_logs`).
    primed: bool,
}

struct Anchor {
    reference: String,
    encrypted: bool,
    /// `message_key` of who wrote it and its excerpt (0: not known, never matched).
    key: u64,
    /// `text_id` of the message's CryptIRC text reference (0: not known): which message this
    /// is, whether a browser names it by its msgid or by its text reference.
    text: u64,
    /// (IRC time, log id): the newest matching message wins.
    order: (i64, u64),
}

#[derive(Clone)]
struct OwnSent {
    reference: String,
    emoji: String,
    remove: bool,
}

struct PendingEcho<T> {
    target: String,
    text: String,
    value: T,
    sent_at: Instant,
}

/// What a message said, for matching reaction lines to it later.
pub(crate) struct Said<'a> {
    pub(crate) from: &'a str,
    /// The text as shown (an ACTION's body without the CTCP framing).
    pub(crate) text: &'a str,
    /// "privmsg" or "action" (part of its text reference).
    pub(crate) kind: &'a str,
    pub(crate) ts: i64,
    pub(crate) id: u64,
}

fn token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

/// The IRCv3 label `send` puts on a reaction PRIVMSG (`cr-` + 32 hex digits).
pub(crate) fn is_reaction_label(value: &str) -> bool {
    value.len() == 35 && value.strip_prefix("cr-").is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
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

fn target_anchors<'a>(c: &'a IrcConnection, target: &str) -> Option<&'a TargetAnchors> {
    let target = c.casemapping.fold(target);
    c.reactions.anchors.iter().find(|entry| entry.name == target)
}

fn has_plain_anchor(c: &IrcConnection, target: &str, reference: &str) -> bool {
    target_anchors(c, target).is_some_and(|entry| {
        entry.anchors.iter().any(|a| !a.encrypted && a.reference == reference)
    })
}

/// Reactions work on every registered connection: they are ordinary IRC lines.
pub(crate) fn available(c: &IrcConnection) -> bool {
    c.connected && c.registered
}

/// Whether this connection offers reactions (the browser's `reaction_support`).
pub(crate) fn support(c: &IrcConnection) -> bool {
    available(c)
}

pub(crate) fn note_capabilities(c: &mut IrcConnection, sub: &str, caps: &str) {
    let has = |name| caps.split_ascii_whitespace().any(|cap| cap == name);
    let reactions = &mut c.reactions;
    match sub {
        "ACK" | "LIST" => {
            if has("labeled-response") { reactions.labeled_response = true; }
            if has("-labeled-response") { reactions.labeled_response = false; }
        }
        "DEL" => reactions.labeled_response &= !has("labeled-response"),
        _ => {}
    }
}

/// A reaction CryptIRC understands: one of the original set, or any single emoji.
fn known_emoji(emoji: &str) -> bool {
    EMOJI.contains(&emoji) || is_single_emoji(emoji)
}

/// One emoji (possibly a sequence: skin tone, ZWJ family, flag, keycap), nothing else.
/// The same rule as the browser (`reactionEmojiValid`).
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

/// Emoji whose plain character shows as text unless U+FE0F follows ("❤" vs "❤️"): one
/// reaction either way (static/reactions.js `canonicalReactionEmoji`, the same table).
const TEXT_DEFAULT_EMOJI: &[char] = &['\u{203C}', '\u{2049}', '\u{2600}', '\u{2618}', '\u{261D}', '\u{2620}', '\u{2639}', '\u{263A}',
    '\u{2665}', '\u{267B}', '\u{26A0}', '\u{2708}', '\u{270C}', '\u{270D}', '\u{2714}', '\u{2744}', '\u{2763}', '\u{2764}'];

/// The emoji form of a reaction emoji: U+FE0F added after a text-default character that lacks
/// it (not before a skin tone, which already makes the emoji form: "☝🏽").
pub(crate) fn canonical_emoji(emoji: &str) -> String {
    let chars: Vec<char> = emoji.chars().collect();
    let mut out = String::with_capacity(emoji.len() + 3);
    for (i, &ch) in chars.iter().enumerate() {
        out.push(ch);
        let next = chars.get(i + 1).map_or(0, |&n| n as u32);
        if TEXT_DEFAULT_EMOJI.contains(&ch) && next != 0xFE0F && !(0x1F3FB..=0x1F3FF).contains(&next) { out.push('\u{FE0F}'); }
    }
    if out != emoji && is_single_emoji(&out) { out } else { emoji.to_string() }
}

/// Who wrote a message and what it said, as one number: the key a reaction line's author and
/// quote are matched by (`recognize`).
fn message_key(author_folded: &str, excerpt: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new().chain_update(author_folded.as_bytes()).chain_update([0]).chain_update(excerpt.as_bytes()).finalize();
    // 0 means "unknown" in Anchor::key.
    u64::from_le_bytes(digest[..8].try_into().unwrap_or_default()).max(1)
}

/// Remember a message of `target` (by its IRC msgid or CryptIRC text reference) so reactions
/// to it are accepted, and, with `said`, so reaction lines quoting it are recognised.
pub(crate) fn remember(c: &mut IrcConnection, target: &str, reference: &str, encrypted: bool, said: Option<Said>) {
    let (key, text) = said.as_ref().filter(|_| !encrypted).map_or((0, 0), |said| {
        let from = c.casemapping.fold(said.from);
        let excerpt = fallback_excerpt(said.text);
        let key = if excerpt.is_empty() { 0 } else { message_key(&from, &excerpt) };
        (key, text_id(&text_reference(&from, said.kind, said.text)))
    });
    let order = said.as_ref().map_or_else(|| (chrono::Utc::now().timestamp(), 0), |said| (said.ts, said.id));
    keep_anchor(c, target, reference, encrypted, key, text, order);
}

/// A CryptIRC text reference as a number, for `Anchor::text` (never 0).
fn text_id(reference: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(reference.as_bytes());
    u64::from_le_bytes(digest[..8].try_into().unwrap_or_default()).max(1)
}

/// A plaintext message from further back (a "load older" page, a search result, a message
/// reacted to from its stored anchor): reactions to it are accepted, but a reaction line is
/// never matched to it by quote (only the newest messages are, see `recognize`), and it never
/// pushes a newer message out (`order` is where it belongs; older than everything kept in a
/// full list, it is not kept).
pub(crate) fn remember_older(c: &mut IrcConnection, target: &str, reference: &str, order: (i64, u64)) {
    keep_anchor(c, target, reference, false, 0, 0, order);
}

fn keep_anchor(c: &mut IrcConnection, target: &str, reference: &str, encrypted: bool, key: u64, text: u64, order: (i64, u64)) {
    // Callers supply a real IRC message target, including users nicknamed status.
    if !valid_reference(reference) {
        return;
    }
    let target = c.casemapping.fold(target);
    let mut entry = c
        .reactions
        .anchors
        .iter()
        .position(|entry| entry.name == target)
        .and_then(|index| c.reactions.anchors.remove(index))
        .unwrap_or(TargetAnchors { name: target, anchors: VecDeque::new(), primed: false });
    match entry.anchors.iter_mut().find(|a| a.reference == reference) {
        // Learnt again from history or the log: keep it, adding what it said.
        Some(known) => if known.key == 0 && key != 0 { known.key = key; known.text = text; known.order = order; },
        None => {
            // Full: the OLDEST message goes, by when it was said, not by when it was learnt
            // (a history page or search result loaded now is old news).
            let oldest = entry.anchors.iter().enumerate().min_by_key(|(_, a)| a.order).map(|(at, a)| (at, a.order));
            match oldest {
                Some((_, oldest)) if entry.anchors.len() >= MAX_TARGET_ANCHORS && order < oldest => {}
                Some((at, _)) if entry.anchors.len() >= MAX_TARGET_ANCHORS => {
                    entry.anchors.remove(at);
                    entry.anchors.push_back(Anchor { reference: reference.into(), encrypted, key, text, order });
                }
                _ => entry.anchors.push_back(Anchor { reference: reference.into(), encrypted, key, text, order }),
            }
        }
    }
    if c.reactions.anchors.len() == MAX_ANCHOR_TARGETS {
        c.reactions.anchors.pop_front();
    }
    c.reactions.anchors.push_back(entry);
}

/// History rows served to the browser (main.rs `restore_reactions`): each plaintext message
/// becomes a reaction target. Only the newest page (`newest`: the first page of a chat and a
/// catch-up Sync) is learnt for matching reaction lines by quote; "load older" pages and
/// search results are not, so they can never push the newest messages out or be taken for
/// the newest message with those words. Returns (log id, msgid) of each row with a stored
/// IRC msgid, for its anchor event and its recorded reactions.
pub(crate) fn learn_history(c: &mut IrcConnection, target: &str, lines: &[crate::LogLine],
                            stored: &std::collections::HashMap<u64, (String, bool)>, newest: bool) -> Vec<(u64, String)> {
    let mut found = Vec::new();
    for line in lines {
        // Plaintext only: encrypted rows react through the sealed path, never an IRC anchor.
        if !matches!(line.kind.as_str(), "privmsg" | "action") || line.from == "*" { continue; }
        let said = Some(Said { from: &line.from, text: &line.text, kind: &line.kind, ts: line.ts, id: line.id });
        let Some((reference, encrypted)) = stored.get(&line.id) else {
            // No msgid: what it said still lets a reaction line be matched to it. (Reacting to
            // it needs no anchor: its text reference is accepted as it is.)
            if newest && !encrypted_wire(&line.text) && anchorable_wire(&line.text) {
                let reference = text_reference(&c.casemapping.fold(&line.from), &line.kind, &line.text);
                remember(c, target, &reference, false, said);
            }
            continue;
        };
        if *encrypted { continue; }
        if newest { remember(c, target, reference, false, said); }
        else { remember_older(c, target, reference, (line.ts, line.id)); }
        found.push((line.id, reference.clone()));
    }
    found
}

/// The message of `target` a reaction line by author and quote is about: the newest one by
/// that author whose excerpt is that quote, or None.
fn recognize(c: &IrcConnection, target: &str, author: &str, quote: &str) -> Option<String> {
    newest_quoted(c, target, author, quote).map(|a| a.reference.clone())
}

fn newest_quoted<'a>(c: &'a IrcConnection, target: &str, author: &str, quote: &str) -> Option<&'a Anchor> {
    let key = message_key(&c.casemapping.fold(author), quote);
    target_anchors(c, target)?.anchors.iter()
        .filter(|a| !a.encrypted && a.key == key)
        // max_by_key keeps the last of equal orders: the later one learnt.
        .max_by_key(|a| a.order)
}

/// Whether a browser reacting to `reference` reacts to the message `newest` is about. One
/// message can be known by two references: its IRC msgid, and its CryptIRC text reference,
/// which a browser uses when it does not have the msgid (it arrived while the vault was locked,
/// or the browser forgot it) and which the server learns from the log when no msgid was
/// stored for that line. Both name the same message when they say the same thing and were
/// said at the same time (within 2 seconds: our own line is logged when sent, and its echo
/// carries the IRC server's time).
fn same_message(c: &IrcConnection, target: &str, reference: &str, newest: &Anchor) -> bool {
    if newest.reference == reference { return true; }
    if newest.text == 0 { return false; }
    // A text reference names the newest message with that author and text, on every CryptIRC.
    if is_text_reference(reference) { return text_id(reference) == newest.text; }
    target_anchors(c, target).is_some_and(|entry| entry.anchors.iter().any(|a| !a.encrypted
        && a.reference == reference && a.text == newest.text && a.order.0.abs_diff(newest.order.0) <= 2))
}

fn primed(c: &IrcConnection, target: &str) -> bool {
    target_anchors(c, target).is_some_and(|entry| entry.primed)
}

/// Once per conversation (and again only after this connection forgot it), read the newest
/// MAX_TARGET_ANCHORS lines of its log into the anchors, so a reaction line can be matched to a
/// message from before a reconnect or web restart. Plaintext messages only.
async fn prime_from_logs(state: &AppState, username: &str, conn: &tokio::sync::Mutex<IrcConnection>, conn_id: &str, target: &str) {
    let Ok(lines) = state.logger.read_logs(username, conn_id, target, MAX_TARGET_ANCHORS).await else { return };
    let stored = state.logger.reaction_anchors(username, conn_id, target).await;
    let mut c = conn.lock().await;
    for line in &lines {
        if !matches!(line.kind.as_str(), "privmsg" | "action") || line.from == "*" || line.from.is_empty()
            || encrypted_wire(&line.text) || !anchorable_wire(&line.text) { continue; }
        let reference = match stored.get(&line.id) {
            Some((_, true)) => continue,
            Some((reference, false)) => reference.clone(),
            None => text_reference(&c.casemapping.fold(&line.from), &line.kind, &line.text),
        };
        remember(&mut c, target, &reference, false, Some(Said { from: &line.from, text: &line.text, kind: &line.kind, ts: line.ts, id: line.id }));
    }
    let folded = c.casemapping.fold(target);
    match c.reactions.anchors.iter_mut().find(|entry| entry.name == folded) {
        Some(entry) => {
            entry.primed = true;
            // What came from the log goes before what arrived live, oldest first.
            entry.anchors.make_contiguous().sort_by_key(|a| a.order);
        }
        None => {
            if c.reactions.anchors.len() == MAX_ANCHOR_TARGETS { c.reactions.anchors.pop_front(); }
            c.reactions.anchors.push_back(TargetAnchors { name: folded, anchors: VecDeque::new(), primed: true });
        }
    }
}

/// The CryptIRC text reference of a message (see `is_text_reference`): the same value as
/// static/reactions.js `textReactionRef` (cyrb128 over UTF-16 code units, base62).
pub(crate) fn text_reference(from_folded: &str, kind: &str, text: &str) -> String {
    let input = format!("{from_folded}\n{kind}\n{text}");
    let (mut h1, mut h2, mut h3, mut h4): (u32, u32, u32, u32) = (1779033703, 3144134277, 1013904242, 2773480762);
    for k in input.encode_utf16().map(u32::from) {
        h1 = h2 ^ (h1 ^ k).wrapping_mul(597399067);
        h2 = h3 ^ (h2 ^ k).wrapping_mul(2869860233);
        h3 = h4 ^ (h3 ^ k).wrapping_mul(951274213);
        h4 = h1 ^ (h4 ^ k).wrapping_mul(2716044179);
    }
    h1 = (h3 ^ (h1 >> 18)).wrapping_mul(597399067);
    h2 = (h4 ^ (h2 >> 22)).wrapping_mul(2869860233);
    h3 = (h1 ^ (h3 >> 17)).wrapping_mul(951274213);
    h4 = (h2 ^ (h4 >> 19)).wrapping_mul(2716044179);
    h1 ^= h2 ^ h3 ^ h4;
    h2 ^= h1;
    h3 ^= h1;
    h4 ^= h1;
    let mut n = (u128::from(h1) << 96) | (u128::from(h2) << 64) | (u128::from(h3) << 32) | u128::from(h4);
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::from("CRt");
    for _ in 0..19 {
        out.push(DIGITS[(n % 62) as usize] as char);
        n /= 62;
    }
    out
}

pub(crate) fn encrypted_wire(text: &str) -> bool {
    text.starts_with("sd8~") || text.starts_with("[e2edm")
}

pub(crate) fn anchorable_wire(text: &str) -> bool {
    !text.starts_with("[e2ex3dh]")
}

/// The user typed a /me line in exactly the reaction wording: its echo stays the line they
/// wrote (the send handler shows and logs it) instead of becoming a chip in their own view.
pub(crate) fn note_typed(c: &mut IrcConnection, target: &str, action: &str) {
    if parse_reaction_text(action).is_some() {
        let target = c.casemapping.fold(target);
        push_echo(&mut c.reactions.typed, target, action, ());
    }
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
    said: Said,
) -> Option<u64> {
    if !available(c) || !valid_reference(reference) || !anchorable_wire(text) {
        return None;
    }
    remember(c, target, reference, encrypted_wire(text), Some(said));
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

/// When a reaction change is recorded (ms since the epoch), strictly increasing in this web
/// process: of two changes by one person to one emoji, the later always has the later stamp,
/// whatever order their detached writes land in (logs.rs keeps the newest stamp).
pub(crate) fn op_stamp() -> i64 {
    use std::sync::atomic::{AtomicI64, Ordering};
    static LAST: AtomicI64 = AtomicI64::new(0);
    let now = chrono::Utc::now().timestamp_millis();
    let mut last = LAST.load(Ordering::Acquire);
    loop {
        let next = now.max(last + 1);
        match LAST.compare_exchange_weak(last, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return next,
            Err(seen) => last = seen,
        }
    }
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

#[derive(Debug, PartialEq)]
enum TagReaction<'a> {
    Sealed(&'a str),
    Plain { reference: &'a str, emoji: &'a str, remove: bool },
}

/// The reaction an older CryptIRC put in a TAGMSG's tags, or None.
fn read_tag_reaction(tags: &std::collections::HashMap<String, String>) -> Option<TagReaction<'_>> {
    let (add, remove, sealed) = (tags.get(ADD), tags.get(REMOVE), tags.get(SEALED));
    let reply = match (tags.get(REPLY), tags.get(LEGACY_REPLY)) {
        (Some(_), Some(_)) => return None,
        (reply, legacy) => reply.or(legacy),
    };
    match (add, remove, reply, sealed) {
        (None, None, None, Some(body)) if sealed_token(body) => Some(TagReaction::Sealed(body)),
        (Some(emoji), None, Some(reference), None) | (None, Some(emoji), Some(reference), None)
            if known_emoji(emoji) && valid_reference(reference) =>
            Some(TagReaction::Plain { reference, emoji, remove: remove.is_some() }),
        _ => None,
    }
}

/// A tag reaction (TAGMSG with `+draft/react` / `+draft/unreact` or the sealed tag) from an
/// older CryptIRC version or server. Read only: this version never sends them.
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
    let (mut event, wire) = match read_tag_reaction(&line.tags)? {
        TagReaction::Sealed(body) => (ServerEvent::SealedReaction {
            conn_id: c.conn_id.clone(),
            target: target.clone(),
            from: from.into(),
            prefix: line.prefix.clone(),
            body: body.into(),
            own,
            receipt: None,
            msg_id: 0,
            ts: 0,
            history: false,
            irc_recipient: None,
        }, format!("{SEALED}={body}")),
        TagReaction::Plain { reference, emoji, remove } => {
            display &= has_plain_anchor(&c, &target, reference) || is_text_reference(reference);
            (ServerEvent::IrcReaction {
                conn_id: c.conn_id.clone(),
                target: target.clone(),
                reference: reference.into(),
                from: from.into(),
                prefix: line.prefix.clone(),
                emoji: canonical_emoji(emoji),
                remove,
                own,
                receipt: None,
            }, format!("{REPLY}={reference};{}={emoji}", if remove { REMOVE } else { ADD }))
        }
    };
    // Every device of this account sees it later too (logs.rs reaction log).
    if let ServerEvent::IrcReaction { reference, emoji, remove, .. } = &event {
        let op = crate::logs::ReactionOp {
            reference: reference.clone(), emoji: emoji.clone(),
            actor: if own { String::new() } else { c.casemapping.fold(from) },
            from: from.to_string(), remove: *remove, ts: op_stamp(), irc_ts: 0,
        };
        persist_reaction(state, username, &c.conn_id, &target, op);
    }
    if own {
        let target = c.casemapping.fold(&target);
        let conn_id = c.conn_id.clone();
        drop(c);
        // Only a live echo or an unprocessed core backlog line can settle an
        // outstanding click. Historical replay and IRC history batches cannot.
        match confirm_echo(state, username, &conn_id, &target, &wire, line.tags.get("label").map(String::as_str), received_at, 0).await {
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

/// Room for a PRIVMSG's text, so the line IRC relays (with our nick!user@host in front) still
/// fits the 512-byte IRC line and arrives whole.
fn privmsg_room(c: &IrcConnection, target: &str) -> usize {
    let userhost = if c.self_userhost.is_empty() { 80 } else { c.self_userhost.len() };
    510usize.saturating_sub(1 + c.nick.len() + 1 + userhost + " PRIVMSG ".len() + target.len() + " :".len())
}

/// The `e2r1:` / `e2r1p:` wire of a sealed reaction sent as PRIVMSG text, or None.
///
/// The wire is compact so that it fits one IRC line with any emoji (static/e2e.js
/// `_e2eReactionWire`): base64url fields joined by '.', not base64 of a JSON envelope (whose
/// key and ciphertext were base64 already):
/// - Signal: `e2r1:<ratchet key>.<previous chain length>.<message number>.<ciphertext>`
/// - shared key: `e2r1p:<nonce>.<ciphertext>.<time>.<0|1 shared scope>`
///
/// The JSON form (`e2r1:` + base64 of `{…}`), which older CryptIRC carried in a tag, is still
/// recognised. Ordinary text that merely starts with `e2r1:` is neither.
pub(crate) fn sealed_wire(text: &str) -> Option<&str> {
    if text.len() > MAX_SEALED_WIRE { return None; }
    let b64url = |s: &str, min: usize, max: usize| (min..=max).contains(&s.len()) && s.len() % 4 != 1
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let number = |s: &str| (1..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    fn fields(payload: &str) -> Vec<&str> { payload.split('.').collect() }
    let (payload, compact) = if let Some(payload) = text.strip_prefix("e2r1:") {
        (payload, matches!(fields(payload)[..], [d, p, n, c] if b64url(d, 40, 200) && number(p) && number(n) && b64url(c, 22, 480)))
    } else if let Some(payload) = text.strip_prefix("e2r1p:") {
        (payload, matches!(fields(payload)[..], [n, c, t, a] if b64url(n, 16, 16) && b64url(c, 22, 480) && number(t) && (a == "0" || a == "1")))
    } else {
        return None;
    };
    let json = || payload.len() >= 8
        && base64::engine::general_purpose::STANDARD.decode(payload).is_ok_and(|json| json.first() == Some(&b'{'));
    (compact || json()).then_some(text)
}

/// Whether a sealed reaction wire can be a real one in this conversation: only where this
/// account has that kind of encrypted chat (a Signal chat with that person for `e2r1:`, a
/// shared key for `e2r1p:`). Anywhere else it is shown as the ordinary line it is, so nobody
/// can hide text from CryptIRC users behind the prefix.
fn sealed_reaction_fits(wire: &str, conversation: &str, channel: bool, conn_id: &str, channels: Vec<String>, peers: Vec<String>) -> bool {
    if wire.starts_with("e2r1:") {
        !channel && crate::match_e2e_target(conversation, conn_id, Vec::new(), peers).is_some()
    } else {
        crate::match_e2e_target(conversation, conn_id, channels, Vec::new()).is_some()
    }
}

/// Sealed reaction lines this web server already handled (their exact wire, in a conversation
/// of an account; the newest 4096 lines' digests), with the row each was kept as.
fn sealed_copies() -> &'static std::sync::Mutex<(std::collections::HashMap<[u8; 32], u64>, VecDeque<[u8; 32]>)> {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<(std::collections::HashMap<[u8; 32], u64>, VecDeque<[u8; 32]>)>> = std::sync::OnceLock::new();
    SEEN.get_or_init(Default::default)
}
fn sealed_copy_digest(username: &str, conn_id: &str, folded_target: &str, wire: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for part in [username, conn_id, folded_target, wire] { h.update((part.len() as u64).to_be_bytes()); h.update(part.as_bytes()); }
    h.finalize().into()
}
/// A copy of a sealed reaction line handled before (an IRC server or bouncer sending it again):
/// the row it was first kept as (0: not kept). None: new here.
fn sealed_copy(username: &str, conn_id: &str, folded_target: &str, wire: &str) -> Option<u64> {
    let digest = sealed_copy_digest(username, conn_id, folded_target, wire);
    sealed_copies().lock().unwrap_or_else(|e| e.into_inner()).0.get(&digest).copied()
}
/// The conversations whose kept reaction rows this web server has read into sealed_copies since
/// it started: a reaction already kept is known as such also after a restart (codex-rx28).
fn sealed_scanned() -> &'static std::sync::Mutex<std::collections::HashSet<(String, String, String)>> {
    static SCANNED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<(String, String, String)>>> = std::sync::OnceLock::new();
    SCANNED.get_or_init(Default::default)
}
/// Whether this web server knows every reaction row the conversation keeps (read once per
/// conversation after a start: its rows are within RX_BUDGET_BYTES). False when it cannot read
/// them now (vault locked, a read error).
async fn sealed_rows_known(state: &AppState, username: &str, conn_id: &str, target: &str, folded: &str) -> bool {
    let key = (username.to_string(), conn_id.to_string(), folded.to_string());
    if sealed_scanned().lock().unwrap_or_else(|e| e.into_inner()).contains(&key) { return true; }
    if !state.crypto.is_unlocked(username).await { return false; }
    let logged = crate::irc::existing_log_target(state, conn_id, target).await.unwrap_or_else(|| target.to_string());
    let mut after = 0u64;
    loop {
        let Ok(rows) = state.logger.hidden_rows(username, conn_id, &logged, after, None, None).await else { return false };
        let Some(last) = rows.iter().map(|r| r.id).max() else { break };
        for row in rows.iter().filter(|r| r.kind == crate::logs::SEALED_REACTION_KIND) {
            if sealed_copy(username, conn_id, folded, &row.text).is_none() { note_sealed_copy(username, conn_id, folded, &row.text, row.id); }
        }
        if last <= after { break; }
        after = last;
    }
    let mut scanned = sealed_scanned().lock().unwrap_or_else(|e| e.into_inner());
    if scanned.len() >= 4096 { scanned.clear(); }
    scanned.insert(key);
    true
}
#[cfg(test)]
pub(crate) fn forget_sealed_for_tests(username: &str, conn_id: &str, folded_target: &str, wire: &str) {
    let digest = sealed_copy_digest(username, conn_id, folded_target, wire);
    sealed_copies().lock().unwrap_or_else(|e| e.into_inner()).0.remove(&digest);
    sealed_scanned().lock().unwrap_or_else(|e| e.into_inner()).retain(|(u, _, _)| u != username);
}
fn note_sealed_copy(username: &str, conn_id: &str, folded_target: &str, wire: &str, row: u64) {
    let digest = sealed_copy_digest(username, conn_id, folded_target, wire);
    let mut seen = sealed_copies().lock().unwrap_or_else(|e| e.into_inner());
    if seen.0.insert(digest, row).is_none() {
        seen.1.push_back(digest);
        if seen.1.len() > 4096 { if let Some(old) = seen.1.pop_front() { seen.0.remove(&old); } }
    }
}

/// A sealed reaction PRIVMSG (see `sealed_wire`) in an encrypted chat of this account: never a
/// chat line (not shown, counted or pushed). Live from someone else: kept as a hidden row of
/// its conversation (logs.rs SEALED_REACTION_KIND, in arrival order with the messages around
/// it, so a browser that was away opens it in that order) and handed to the open browsers
/// with its log id. Our own echo: settles the click (receipt). Returns None when the line is
/// not one here (`sealed_reaction_fits`): the caller then handles it as an ordinary message.
/// Some(None): hidden, nothing to show (a replayed or STATUSMSG copy).
#[allow(clippy::too_many_arguments)]
/// How old (by its IRC time) a reaction can be and still come live (browsers take an
/// unnumbered one live only within the hour, static/reactions.js).
const REACTION_LIVE_SECS: i64 = 3600;

pub(crate) async fn receive_sealed_line(
    state: &AppState,
    username: &str,
    conn: &tokio::sync::Mutex<IrcConnection>,
    line: &IrcLine,
    from: &str,
    wire: &str,
    replayed: bool,
    backlog: bool,
    playback: bool,
    received_at: i64,
    ts: i64,
    stamped: Option<i64>,
) -> Option<Option<ServerEvent>> {
    if line.params.len() != 2 || from == "*" || from.contains('.') || from.is_empty() { return None; }
    // (Kept and shown with the time it was received here, never the IRC time: an IRC server
    // whose clock runs ahead does not make it look made in the future, which a catch-up would set
    // aside (codex-rx24), nor one whose clock is slow make a reaction just received look too old
    // for a chat not explicitly encrypted (codex-rx40). Whether it is live or a playback still
    // goes by its IRC time, below. Messages keep their IRC time.)
    let receipt_at = if received_at > 0 { received_at } else { chrono::Utc::now().timestamp() };
    // (How old it is: by its own IRC time (`stamped`, as the server sent it — also one more than
    // a week old, which the time it is kept with is not) against its receipt here — the IRC
    // process's, else its arrival here, codex-rx26.)
    let age = receipt_at.saturating_sub(stamped.unwrap_or(ts));
    let ts = receipt_at;
    let c = conn.lock().await;
    let own = c.casemapping.fold(from) == c.casemapping.fold(&c.echo_nick(replayed));
    // (`earlier`: addressed to a nick of ours that is not ours now — only a replay does that: from
    // history, so an older page (0.5.49) never gets it, codex-rx27.)
    let mut earlier = false;
    let (target, channel, statusmsg) = match incoming_channel_target(&c, &line.params[0]) {
        Some((channel, statusmsg)) => (channel, true, statusmsg),
        None if own => (line.params[0].clone(), false, false),
        None if c.casemapping.fold(&line.params[0]) == c.casemapping.fold(&c.nick) => (from.to_string(), false, false),
        // A line of the core's backlog, or of an IRC history playback (a batch, a bouncer's
        // playback), addressed to the nick we had when it came (ours changed since): private
        // from its sender, as messages are (codex-rx15/17). (Also one whose IRC time is over a
        // minute before its receipt: only a playback brings a line to a nick not ours, codex-rx24.)
        None if (backlog || playback || line.tags.contains_key("batch") || age > 60)
            && crate::e2e_bridge::valid_nick(&line.params[0]) => {
            earlier = true;
            (from.to_string(), false, false)
        }
        None => return None,
    };
    // (The nick a private line was addressed to: ours then.)
    let recipient = (!channel && !own).then(|| line.params[0].clone());
    let conn_id = c.conn_id.clone();
    // Our own echo inside the labeled-response batch of the PRIVMSG that sent it (Solanum
    // batches even a single echo): live, with that label. Any other batch is history.
    let reply_label = if own { c.reaction_reply_label(&line.tags) } else { None };
    let batched = line.tags.contains_key("batch") && reply_label.is_none();
    drop(c);
    // An unreadable inventory: not known to be an encrypted chat, so the line is shown.
    let (channels, peers) = state.e2e_store.protected_names(username).await.ok()?;
    if !sealed_reaction_fits(wire, &target, channel, &conn_id, channels, peers) { return None; }
    // The private chat with the user named "status" shares the network console's log: its
    // reactions are as in 0.5.49 — live only, never kept as rows or caught up from history
    // (accepted limit, codex-rx34).
    if !channel && target.eq_ignore_ascii_case("status") {
        if (replayed && !backlog) || batched || statusmsg || earlier { return Some(None); }
        let c = conn.lock().await;
        if !available(&c) { return Some(None); }
        let body = URL_SAFE_NO_PAD.encode(wire);
        if !sealed_token(&body) { return Some(None); }
        let mut receipt = None;
        if own {
            let folded = c.casemapping.fold(&target);
            drop(c);
            match confirm_echo(state, username, &conn_id, &folded, wire, reply_label.as_deref(), received_at, 0).await {
                Ok(found) => receipt = found,
                Err(error) => tracing::warn!(%error, "could not save IRC reaction confirmation"),
            }
        }
        return Some(Some(ServerEvent::SealedReaction { conn_id, target, from: from.into(), prefix: line.prefix.clone(), body, own, receipt,
            msg_id: 0, ts, history: false, irc_recipient: recipient }));
    }
    // An IRC history batch (a bouncer's or chathistory's playback): a reaction it brings that
    // this web server never handled is kept in its place like a live one (the browsers find it
    // in history, beside the messages of the same playback); one handled before, and our own
    // (its place was kept when it was sent), are not.
    if (replayed && !backlog) || statusmsg { return Some(None); }
    if batched && (own || sealed_copy(username, &conn_id, &crate::irc::fold_for(state, &conn_id, &target).await, wire).is_some()) { return Some(None); }
    let c = conn.lock().await;
    // (A line of the core's backlog came while IRC was up, whatever the connection is now: kept
    // as the messages around it are, codex-rx14.)
    if !available(&c) && !backlog { return Some(None); }
    let body = URL_SAFE_NO_PAD.encode(wire);
    if !sealed_token(&body) { return Some(None); }
    let mut receipt = None;
    let msg_id;
    // (Handled before — a copy of a reaction this web server already kept or passed on; known
    // after a restart too, from the rows the conversation keeps, codex-rx28. `known`: whether
    // that could be told.)
    let (already, known);
    if own {
        let folded = c.casemapping.fold(&target);
        drop(c);
        // Our own (IRC's echo): nothing of it is kept in the conversation. What it says reaches
        // the account's other browsers through the account's reaction record, which the
        // browser that sent it updates when IRC confirms it (static/reactions.js).
        msg_id = 0;
        already = sealed_copy(username, &conn_id, &folded, wire).is_some();
        known = true;
        if !already { note_sealed_copy(username, &conn_id, &folded, wire, 0); }
        match confirm_echo(state, username, &conn_id, &folded, wire, reply_label.as_deref(), received_at, 0).await {
            Ok(found) => receipt = found,
            Err(error) => tracing::warn!(%error, "could not save IRC reaction confirmation"),
        }
    } else {
        let folded = c.casemapping.fold(&target);
        drop(c);
        known = sealed_rows_known(state, username, &conn_id, &target, &folded).await;
        already = sealed_copy(username, &conn_id, &folded, wire).is_some();
        // First time this web server handles it (live, or the core's backlog after a restart):
        // kept with its conversation, once. The same ciphertext again (an IRC server or bouncer
        // repeating it) is handed on with the row it was first kept as, so a browser knows it.
        // 0 while held (vault locked) or not kept.
        msg_id = match sealed_copy(username, &conn_id, &folded, wire) {
            None => {
                let id = crate::irc::log_hidden_line(state, username, &conn_id, &target, ts, from, wire,
                    crate::logs::SEALED_REACTION_KIND, recipient.as_deref()).await.unwrap_or(0);
                note_sealed_copy(username, &conn_id, &folded, wire, id);
                id
            }
            // (Still held — the vault was locked — and IRC's replay of it after a reconnect: it
            // takes its held copy's own place in the queue, as a message's copy does, codex-rx21.)
            Some(0) if replayed => match crate::irc::replay_held_hidden(state, username, &conn_id, wire).await {
                Some(id) => { if id > 0 { note_sealed_copy(username, &conn_id, &folded, wire, id); } id }
                None => 0,
            },
            Some(id) => id,
        };
    }
    // Live only when it certainly is a fresh live line: came live on the connection (no IRC
    // batch, no replay, not the core's backlog, not a bouncer's own playback), addressed to the
    // nick we have, never handled or kept here before (as far as could be told), and with an IRC
    // time — if any — that reads and is within the live hour (and not past the server-time
    // window ahead). Anything else is history: it goes only to pages that catch reactions up
    // from history (sealed_event_for), never to an older page (0.5.49), which would open it as
    // live and move the chat's Signal session past it (codex-rx25..28).
    let stamp_ok = match (line.tags.get("time"), stamped) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(_), Some(at)) => receipt_at.saturating_sub(at) <= REACTION_LIVE_SECS && at.saturating_sub(receipt_at) <= 300,
    };
    let fresh = !batched && !replayed && !backlog && !playback && !earlier && !already && known && stamp_ok;
    let history = !fresh;
    // (Someone else's from history that could not be kept — the vault locked, a write that
    // failed: never handed on, so never opened ahead of the chat's older messages; a kept copy
    // comes with history, final review.)
    if history && !own && msg_id == 0 { return Some(None); }
    Some(Some(ServerEvent::SealedReaction { conn_id, target, from: from.into(), prefix: line.prefix.clone(), body, own, receipt, msg_id, ts, history,
        irc_recipient: recipient }))
}

/// A plaintext reaction line (exactly `reaction_text`'s wording, an ACTION) in `target`.
/// Returns None when it is not one (or matches no message here): the line is then an ordinary
/// /me. Some(event) when it is: the caller shows `event` (a chip; None for a line the web
/// already handled before a restart) instead of the line. The line is logged as kind
/// "reaction" (kept as sent, never shown as a message, logs.rs), and the reaction goes into
/// the conversation's reaction log so every device and later history show the chip.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn receive_line(
    state: &AppState,
    username: &str,
    conn: &tokio::sync::Mutex<IrcConnection>,
    line: &IrcLine,
    from: &str,
    target: &str,
    body: &str,
    own: bool,
    ts: i64,
    first_seen: bool,
    received_at: i64,
) -> Option<Option<ServerEvent>> {
    let parsed = parse_reaction_text(body)?;
    let wire = format!("\x01ACTION {body}\x01");
    let mut c = conn.lock().await;
    let conn_id = c.conn_id.clone();
    let folded = c.casemapping.fold(target);
    // Our own echo inside the labeled-response batch of the PRIVMSG that sent it (Solanum):
    // live, with that label (not a bouncer's or chathistory's playback batch).
    let reply_label = if own { c.reaction_reply_label(&line.tags) } else { None };
    // Typed by hand in this CryptIRC (/me): already shown and logged as written by the send
    // handler, on every device of this account; other people's CryptIRC show a chip.
    if own && take_echo(&mut c.reactions.typed, &folded, body).is_some() { return None; }
    // Our own line from this web server: exactly the message the user reacted to.
    let sent = if own {
        take_echo(&mut c.reactions.own_sent, &folded, &wire)
            .filter(|sent| sent.emoji == parsed.emoji && sent.remove == parsed.remove)
    } else { None };
    let reference = match sent.as_ref() {
        Some(sent) => sent.reference.clone(),
        None => match recognize(&c, target, &parsed.author, &parsed.quote) {
            Some(reference) => reference,
            None if primed(&c, target) => return None,
            None => {
                drop(c);
                prime_from_logs(state, username, conn, &conn_id, target).await;
                c = conn.lock().await;
                recognize(&c, target, &parsed.author, &parsed.quote)?
            }
        },
    };
    // The web handled this line before it restarted (its log, reaction log and receipt are
    // written): only keep it hidden.
    if !first_seen { return Some(None); }
    let actor = if own { String::new() } else { c.casemapping.fold(from) };
    let display = available(&c);
    drop(c);
    let mut op = crate::logs::ReactionOp {
        reference: reference.clone(), emoji: parsed.emoji.clone(), actor, from: from.to_string(),
        remove: parsed.remove, ts: op_stamp(), irc_ts: ts,
    };
    // A bouncer's or chathistory's playback (an IRC batch) of a line recorded when it first
    // arrived: only keep it hidden (no second log line or reaction record, no receipt). One
    // this account never saw is recorded at its IRC time, so it never outranks a later change.
    let batch = line.tags.contains_key("batch") && reply_label.is_none();
    if batch {
        if state.logger.has_reaction_op(username, &conn_id, target, &op).await { return Some(None); }
        op.ts = ts.saturating_mul(1000);
    }
    if own { crate::irc::log_own_line(state, username, &conn_id, target, ts, from, body, "reaction").await; }
    else { crate::irc::log_line(state, username, &conn_id, target, ts, from, body, "reaction").await; }
    persist_reaction(state, username, &conn_id, target, op);
    let mut receipt = None;
    if own && !batch {
        match confirm_echo(state, username, &conn_id, &folded, &wire, reply_label.as_deref(), received_at, 0).await {
            Ok(found) => receipt = found,
            Err(error) => tracing::warn!(%error, "could not save IRC reaction confirmation"),
        }
    }
    Some(display.then(|| ServerEvent::IrcReaction {
        conn_id, target: target.into(), reference, from: from.into(), prefix: line.prefix.clone(),
        emoji: parsed.emoji, remove: parsed.remove, own, receipt,
    }))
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

/// A reaction as people read it, the ACTION text sent for it on every network:
/// `hearted bob's "pizza tonight?"` (shown as "* gh0st hearted bob's …") and, taken back,
/// `took back ❤️ from bob's "pizza tonight?"`. `excerpt` is `fallback_excerpt` of the message.
pub(crate) fn reaction_text(emoji: &str, remove: bool, author: &str, excerpt: &str) -> String {
    if remove { format!("took back {emoji} from {author}'s \"{excerpt}\"") }
    else { format!("{} {author}'s \"{excerpt}\"", reaction_verb(emoji)) }
}

#[derive(Debug, PartialEq)]
pub(crate) struct TextReaction {
    pub(crate) emoji: String,
    pub(crate) remove: bool,
    pub(crate) author: String,
    pub(crate) quote: String,
}

/// A nick as quoted in a reaction line: no spaces, quotes or IRC prefix characters.
fn valid_author(author: &str) -> bool {
    !author.is_empty() && author.len() <= 64 && !author.starts_with(['#', '&', '+', '!', '$', ':'])
        && author.chars().all(|c| !c.is_whitespace() && !c.is_control() && !matches!(c, '\'' | '"' | ',' | '!' | '@' | '*' | '?'))
}

/// Exactly the wording `reaction_text` produces (an ordinary /me never matches), or None.
pub(crate) fn parse_reaction_text(body: &str) -> Option<TextReaction> {
    const VERBS: [(&str, &str); 4] = [("liked ", "👍"), ("disliked ", "👎"), ("hearted ", "❤️"), ("laughed at ", "😂")];
    let (emoji, remove, rest) = if let Some(rest) = body.strip_prefix("took back ") {
        let (emoji, rest) = rest.split_once(" from ")?;
        (emoji, true, rest)
    } else if let Some(rest) = body.strip_prefix("reacted ") {
        let (emoji, rest) = rest.split_once(" to ")?;
        // These four have their own verb; "reacted 👍 to" is not our wording.
        if VERBS.iter().any(|(_, e)| *e == emoji) { return None; }
        (emoji, false, rest)
    } else {
        let (verb, emoji) = VERBS.iter().find(|(verb, _)| body.starts_with(verb))?;
        (*emoji, false, &body[verb.len()..])
    };
    if !known_emoji(emoji) { return None; }
    // "❤" and "❤️" are one reaction (a client may drop the U+FE0F).
    let emoji = canonical_emoji(emoji);
    let (author, quoted) = rest.split_once("'s \"")?;
    let quote = quoted.strip_suffix('"')?;
    // A quote is an excerpt as fallback_excerpt makes it (no links, no controls, one line,
    // at most FALLBACK_EXCERPT_CHARS).
    if !valid_author(author) || quote.is_empty() || fallback_excerpt(quote) != quote { return None; }
    Some(TextReaction { emoji, remove, author: author.into(), quote: quote.into() })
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

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct ReactionReceipt {
    request_id: String,
    // Older clients read this wire field to order confirmed toggles. Keep the
    // name when decoding existing files and when talking to those clients.
    #[serde(rename = "expires_at")]
    order: i64,
    /// An encrypted reaction: the hidden row the server kept its place in (logs.rs
    /// SEALED_OWN_KIND). The browser that made it keeps what it said there for the account's
    /// other browsers, also when it learns of the confirmation only from a recovered receipt.
    #[serde(default, skip_serializing_if = "is_zero_row")]
    row: u64,
}
fn is_zero_row(row: &u64) -> bool { *row == 0 }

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

async fn record_receipt_locked(state: &AppState, username: &str, conn_id: &str, id: &str, row: u64) -> io::Result<ReactionReceipt> {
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
    let receipt = ReactionReceipt { request_id: id.into(), order, row };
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

async fn confirm_echo(state: &AppState, username: &str, conn_id: &str, target: &str, wire: &str, label: Option<&str>, recv_ts: i64, hidden_row: u64) -> io::Result<Option<ReactionReceipt>> {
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
    let receipt = record_receipt_locked(state, username, conn_id, &row.request_id, hidden_row).await?;
    if let Err(error) = save_outstanding(&path, &rows).await {
        tracing::warn!(%error, "could not remove completed reaction request");
    }
    Ok(Some(receipt))
}

/// Tests: a reaction this account sent and waits for IRC to echo (as `send` records it).
#[cfg(test)]
pub(crate) async fn expect_echo_for_test(state: &AppState, username: &str, conn_id: &str, folded_target: &str, wire: &str, request_id: &str, sent_at: i64) {
    let path = receipt_path(state, username).with_file_name("reaction-pending.json");
    let mut rows = outstanding(&path).await.unwrap();
    rows.push(OutstandingReaction { conn_id: conn_id.into(), request_id: request_id.into(), sent_at, digest: wire_digest(folded_target, wire), label: None });
    if let Some(dir) = path.parent() { tokio::fs::create_dir_all(dir).await.unwrap(); }
    save_outstanding(&path, &rows).await.unwrap();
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
    fn reaction_line_reads_naturally_and_is_clean() {
        // The owner's wording: verb, author's, quoted excerpt; taken back names the emoji.
        assert_eq!(reaction_text("❤️", false, "bob", "pizza tonight?"), "hearted bob's \"pizza tonight?\"");
        assert_eq!(reaction_text("❤️", true, "bob", "pizza tonight?"), "took back ❤️ from bob's \"pizza tonight?\"");
        for (emoji, verb) in [("👍", "liked"), ("👎", "disliked"), ("😂", "laughed at"), ("🔥", "reacted 🔥 to"), ("🖕", "reacted 🖕 to"), ("🦄", "reacted 🦄 to")] {
            assert_eq!(reaction_text(emoji, false, "Bob", "x"), format!("{verb} Bob's \"x\""), "{emoji}");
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
        let long = fallback_excerpt(&"word ".repeat(40));
        assert!(long.ends_with('…') && long.chars().count() <= FALLBACK_EXCERPT_CHARS, "{long}");
        assert!(!reaction_text("👍", false, "bob", &fallback_excerpt("a\r\nQUIT :bye")).contains(['\r', '\n']));
        // Every excerpt is read back as itself, so the line it is quoted in is recognised.
        for text in ["pizza tonight?", "look https://i.imgur.com/cat.png lol", &"word ".repeat(40), "say \"hi\" to bob's dog", "日本語 ok 👋", "[link]"] {
            let excerpt = fallback_excerpt(text);
            for remove in [false, true] {
                let parsed = parse_reaction_text(&reaction_text("🦄", remove, "Bob", &excerpt)).unwrap();
                assert_eq!(parsed, TextReaction { emoji: "🦄".into(), remove, author: "Bob".into(), quote: excerpt.clone() }, "{text:?}");
            }
        }
    }

    #[test]
    fn only_the_exact_wording_is_a_reaction() {
        let ok = |body: &str| parse_reaction_text(body).map(|r| (r.emoji, r.remove, r.author, r.quote));
        assert_eq!(ok("liked bob's \"pizza\""), Some(("👍".into(), false, "bob".into(), "pizza".into())));
        assert_eq!(ok("laughed at [x]`^{}|_-'s \"a b\""), Some(("😂".into(), false, "[x]`^{}|_-".into(), "a b".into())));
        assert_eq!(ok("took back 👍 from bob's \"pizza\""), Some(("👍".into(), true, "bob".into(), "pizza".into())));
        assert_eq!(ok("reacted 👨‍👩‍👧‍👦 to bob's \"pizza\""), Some(("👨‍👩‍👧‍👦".into(), false, "bob".into(), "pizza".into())));
        for other in [
            "hugs everyone",                         // an ordinary /me
            "liked \"pizza\"",                       // an older CryptIRC's line: no author
            "liked bob's pizza",                     // no quotes
            "liked bob's \"pizza\" a lot",           // more after the quote
            "liked bob's \"\"",                      // nothing quoted
            "liked bob and carol's \"pizza\"",       // not a nick
            "liked #chan's \"pizza\"",
            "Liked bob's \"pizza\"",                 // other capitalisation
            "liked  bob's \"pizza\"",                // other spacing
            "liked bob's \"two  spaces\"",           // not an excerpt CryptIRC makes
            "liked bob's \"see https://x.org/a\"",   // excerpts never carry links
            "liked bob's \"\x02bold\"",
            "reacted lol to bob's \"pizza\"",        // not an emoji
            "reacted 👍👍 to bob's \"pizza\"",       // two emoji
            "reacted 👍 to bob's \"pizza\"",         // 👍 has its own verb
            "took back lol from bob's \"pizza\"",
            "took back 👍 bob's \"pizza\"",
            "hearted bob's \"pizza\" ",
        ] {
            assert_eq!(ok(other), None, "{other:?}");
        }
        assert!(ok(&format!("liked bob's \"{}\"", "x".repeat(FALLBACK_EXCERPT_CHARS + 1))).is_none(), "longer than an excerpt");
    }

    #[test]
    fn text_reference_is_the_browsers() {
        // Vectors from static/reactions.js textReactionRef (node).
        assert_eq!(text_reference("bob", "privmsg", "pizza tonight?"), "CRtJD3ViynC5Cv2Z9MRjBt");
        assert_eq!(text_reference("gh0st", "action", "waves 👋 at everyone"), "CRtrG0GRKPlss5zqCHPZyP");
        assert_eq!(text_reference("alice", "privmsg", "日本語 ok"), "CRtJDZrjAvBotjAO0nixUm");
        assert!(is_text_reference(&text_reference("a", "privmsg", "b")));
    }

    fn said<'a>(from: &'a str, text: &'a str, ts: i64) -> Option<Said<'a>> {
        Some(Said { from, text, kind: "privmsg", ts, id: ts as u64 })
    }

    #[test]
    fn a_reaction_line_lands_on_the_newest_message_by_that_author_with_that_quote() {
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        remember(&mut c, "#Room", "m1", false, said("Bob", "pizza tonight?", 10));
        remember(&mut c, "#room", "m2", false, said("carol", "pizza tonight?", 11));
        remember(&mut c, "#room", "m3", false, said("bob", "something else", 12));
        remember(&mut c, "#room", "sd", true, said("bob", "pizza tonight?", 13));
        assert_eq!(recognize(&c, "#ROOM", "BOB", "pizza tonight?").as_deref(), Some("m1"), "author by nick fold, any case");
        assert_eq!(recognize(&c, "#room", "carol", "pizza tonight?").as_deref(), Some("m2"), "the author decides");
        assert_eq!(recognize(&c, "#room", "dave", "pizza tonight?"), None, "nobody else's");
        assert_eq!(recognize(&c, "#other", "bob", "pizza tonight?"), None, "only in that conversation");
        assert_eq!(recognize(&c, "#room", "bob", "pizza"), None, "the whole quote");
        // The same words again: the newest wins (also when the older one is learnt later, from the log).
        remember(&mut c, "#room", "m4", false, said("bob", "pizza tonight?", 20));
        remember(&mut c, "#room", "m0", false, said("bob", "pizza tonight?", 5));
        assert_eq!(recognize(&c, "#room", "bob", "pizza tonight?").as_deref(), Some("m4"));
        // Matched by the excerpt: links, formatting and long text as the line quotes them.
        let long = "word ".repeat(30);
        remember(&mut c, "#room", "m5", false, said("bob", &long, 21));
        remember(&mut c, "#room", "m6", false, said("bob", "\x02lol\x02 https://x.org/cat.gif", 22));
        assert_eq!(recognize(&c, "#room", "bob", &fallback_excerpt(&long)).as_deref(), Some("m5"));
        assert_eq!(recognize(&c, "#room", "bob", "lol").as_deref(), Some("m6"));
        // Only the newest MAX_TARGET_ANCHORS messages are looked at.
        for n in 0..MAX_TARGET_ANCHORS { remember(&mut c, "#room", &format!("n{n}"), false, said("eve", "spam", 100 + n as i64)); }
        assert_eq!(recognize(&c, "#room", "bob", "lol"), None);
        assert_eq!(recognize(&c, "#room", "eve", "spam").as_deref(), Some(format!("n{}", MAX_TARGET_ANCHORS - 1).as_str()));
    }

    #[test]
    fn sealed_reactions_are_recognised_only_as_their_wire() {
        let psk = format!("e2r1p:{}", base64::engine::general_purpose::STANDARD.encode(br#"{"v":2,"n":"AAAA","c":"BBBB","t":1}"#));
        let dm = format!("e2r1:{}", base64::engine::general_purpose::STANDARD.encode(br#"{"h":{"d":"x","p":0,"n":1},"c":"y"}"#));
        assert_eq!(sealed_wire(&psk), Some(psk.as_str()));
        assert_eq!(sealed_wire(&dm), Some(dm.as_str()));
        for text in ["e2r1: hello there", "e2r1:short", "e2r1p:bm90IGpzb24gYXQgYWxs", "E2R1:eyJ2IjoyfQ==", "say e2r1:eyJ2IjoyfQ==", &format!("{psk} ")] {
            assert_eq!(sealed_wire(text), None, "{text:?}");
        }
        assert_eq!(sealed_wire(&format!("e2r1:{}", base64::engine::general_purpose::STANDARD.encode(format!("{{{}}}", "a".repeat(400))))), None, "longer than an IRC line");
        // What the browser opens: base64url of the wire, as the tag used to carry.
        assert!(sealed_token(&URL_SAFE_NO_PAD.encode(&psk)));
    }

    #[test]
    fn tag_reactions_from_older_versions_are_still_read_but_never_sent() {
        let plain = tag_map(&[("+reply", "Ref1"), ("+draft/react", "🦄")]);
        assert_eq!(read_tag_reaction(&plain), Some(TagReaction::Plain { reference: "Ref1", emoji: "🦄", remove: false }));
        let legacy = tag_map(&[("+draft/reply", "Ref1"), ("+draft/unreact", "🖕")]);
        assert_eq!(read_tag_reaction(&legacy), Some(TagReaction::Plain { reference: "Ref1", emoji: "🖕", remove: true }),
            "any emoji: no capability decides any more");
        let sealed = tag_map(&[("+cryptirc.com/sealed-reaction", "ZTJyMXA6eyJ2IjoyfQ")]);
        assert_eq!(read_tag_reaction(&sealed), Some(TagReaction::Sealed("ZTJyMXA6eyJ2IjoyfQ")));
        for bad in [tag_map(&[("+reply", "R"), ("+draft/reply", "R"), ("+draft/react", "👍")]), tag_map(&[("+reply", "R"), ("+draft/react", "lol")]),
                    tag_map(&[("+reply", "R"), ("+draft/react", "👍"), ("+draft/unreact", "👍")]), tag_map(&[("+draft/react", "👍")]), tag_map(&[("+typing", "active")])] {
            assert_eq!(read_tag_reaction(&bad), None, "{bad:?}");
        }
        // Sending: one PRIVMSG line (the readable line or the sealed wire), never a tag.
        let src = include_str!("reactions.rs");
        let send = &src[src.find(concat!("pub(crate) async fn ", "send(")).unwrap()..];
        assert!(send.contains("PRIVMSG {target} :{wire}"));
        for tag in ["TAGMSG", "+draft/", "sealed-reaction", "{ADD}", "{REMOVE}", "{SEALED}", "{REPLY}", "_reaction_tags"] {
            assert!(!send.contains(tag), "send() mentions {tag}");
        }
    }

    #[test]
    fn a_hand_typed_line_in_the_wording_is_noted_once_and_ordinary_lines_never() {
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        note_typed(&mut c, "#Room", "waves at everyone");
        note_typed(&mut c, "#Room", "liked bob's \"pizza\"");
        assert_eq!(c.reactions.typed.len(), 1, "only the reaction wording");
        assert!(take_echo(&mut c.reactions.typed, "#room", "liked bob's \"pizza\"").is_some());
        assert!(take_echo(&mut c.reactions.typed, "#room", "liked bob's \"pizza\"").is_none(), "once");
    }

    #[test]
    fn reactions_need_no_server_capability() {
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        assert!(support(&c), "any registered connection: plain IRC, no tags, no echo-message");
        note_capabilities(&mut c, "DEL", "cryptirc.com/reactions labeled-response");
        assert!(support(&c));
        c.registered = false;
        assert!(!support(&c));
        // Every emoji the picker offers, everywhere: one emoji, nothing else.
        for ok in ["🦄", "👍🏽", "👨‍👩‍👧‍👦", "🏳️‍🌈", "🇺🇸", "1️⃣", "#️⃣", "❤️", "🏴󠁧󠁢󠁳󠁣󠁴󠁿", "☺️", "🫠", "©️", "🖕", "👎"] {
            assert!(known_emoji(ok), "{ok}");
        }
        for bad in ["👍👍", "🇺🇸🇬🇧", "🇺🇸👍", "1️⃣2️⃣", "", "a", "ok", "👍 ", " 👍", "👍👍👍👍👍👍👍👍👍👍👍", "1", "#", "\u{200D}", "\u{FE0F}", "🏽", "x👍",
                    "👍;", "👍\r\nQUIT", "\u{1F44D}\u{0301}", "日本", "€", "→"] {
            assert!(!known_emoji(bad), "{bad:?}");
        }
        // The line fits on the wire: our nick!user@host and the target are left room for.
        c.nick = "n".repeat(30);
        c.self_userhost = "u".repeat(70);
        assert_eq!(privmsg_room(&c, "#chan"), 510 - (1 + 30 + 1 + 70 + 9 + 5 + 2));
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

    fn log_line(id: u64, from: &str, text: &str) -> crate::LogLine {
        crate::LogLine { id, ts: id as i64, from: from.into(), text: text.into(), kind: "privmsg".into(), irc_recipient: None, irc_network: None, bot: false }
    }

    /// R2-B M1: a "load older" page or search results (hundreds of old lines) never push the
    /// newest messages out of the matching window and are never taken for the newest message
    /// with those words; the user's own reaction to the newest one is not refused.
    #[test]
    fn older_history_never_pushes_out_or_outranks_the_newest_messages() {
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        // bob said "lol" a minute ago (live)...
        remember(&mut c, "#c", "new-lol", false, said("bob", "lol", 1_000_000));
        // ...and yesterday, in a page of 300 older lines the user scrolls up to.
        let mut older: Vec<crate::LogLine> = (1..=300).map(|i| log_line(i, "eve", &format!("old line {i}"))).collect();
        older.push(log_line(301, "bob", "lol"));
        let stored: std::collections::HashMap<u64, (String, bool)> = older.iter()
            .map(|l| (l.id, (if l.id == 301 { "old-lol".to_string() } else { format!("old{}", l.id) }, false))).collect();
        let found = learn_history(&mut c, "#c", &older, &stored, false);
        assert_eq!(found.len(), 301, "every row can still be reacted to");
        assert!(has_plain_anchor(&c, "#c", "new-lol"), "the newest message is kept");
        assert_eq!(recognize(&c, "#c", "bob", "lol").as_deref(), Some("new-lol"), "a reaction line lands on the newest one");
        // The same old lines learnt with what they said (as history pages used to be): the
        // window still keeps the newest messages by when they were said, not when learnt.
        for i in 0..300 { remember(&mut c, "#c", &format!("x{i}"), false, said("eve", &format!("old {i}"), 10 + i)); }
        remember(&mut c, "#c", "older-lol", false, said("bob", "lol", 5));
        assert_eq!(recognize(&c, "#c", "bob", "lol").as_deref(), Some("new-lol"));
        // A full window of newer messages: an older page changes nothing in it.
        let mut full = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        for n in 0..MAX_TARGET_ANCHORS { remember(&mut full, "#c", &format!("n{n}"), false, said("eve", "spam", 1000 + n as i64)); }
        learn_history(&mut full, "#c", &older, &stored, false);
        remember_older(&mut full, "#c", "sidecar", (i64::MIN, 0));
        assert!((0..MAX_TARGET_ANCHORS).all(|n| has_plain_anchor(&full, "#c", &format!("n{n}"))));
        assert!(!has_plain_anchor(&full, "#c", "old-lol") && !has_plain_anchor(&full, "#c", "sidecar"));
        // The newest page (a chat's first page, a catch-up) is what reaction lines match.
        let mut fresh = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        learn_history(&mut fresh, "#c", &older, &stored, true);
        assert_eq!(recognize(&fresh, "#c", "bob", "lol").as_deref(), Some("old-lol"));
        let mut paged = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        learn_history(&mut paged, "#c", &older, &stored, false);
        assert_eq!(recognize(&paged, "#c", "bob", "lol"), None, "an older page alone is never matched by quote");
    }

    /// "The same words were sent again later" on a message said once. One message can be
    /// known by its msgid and by its text reference (a browser without the msgid, or the log
    /// when no msgid was stored for the line); either names it. A real repeat still does not.
    #[test]
    fn a_message_by_msgid_or_text_reference_is_the_same_message() {
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        let same = |c: &IrcConnection, reference: &str| {
            newest_quoted(c, "#c", "peggy", "sure, on it").is_some_and(|newest| same_message(c, "#c", reference, newest))
        };
        let by_text = text_reference("peggy", "privmsg", "sure, on it");
        remember(&mut c, "#c", "M1", false, said("peggy", "sure, on it", 100));
        assert!(same(&c, "M1") && same(&c, &by_text), "by its msgid or by its text reference");
        assert!(!same(&c, &text_reference("peggy", "action", "sure, on it")), "a /me with those words is another message");
        // Learnt again from the log, where no msgid was stored for it: still one message.
        learn_history(&mut c, "#c", &[log_line(100, "peggy", "sure, on it")], &Default::default(), true);
        assert_eq!(recognize(&c, "#c", "peggy", "sure, on it").as_deref(), Some(by_text.as_str()));
        assert!(same(&c, "M1") && same(&c, &by_text));
        // Said again: the first one is another, older message.
        remember(&mut c, "#c", "M2", false, said("peggy", "sure, on it", 200));
        assert!(!same(&c, "M1") && same(&c, "M2"));
        // Its text reference names the newest copy on every CryptIRC (the page stops a
        // reaction to an older copy: reactions.js newerCopyOf).
        assert!(same(&c, &by_text));
        // Learnt from an older page or a stored anchor only (nothing known of what it said).
        remember_older(&mut c, "#c", "M0", (50, 50));
        assert!(!same(&c, "M0"));
        // Our own line: its echo (with the msgid) carries the IRC server's time, the log the
        // time it was sent, a second later here; no msgid was stored for it.
        remember(&mut c, "#c", "E1", false, Some(Said { from: "Alice", text: "brb", kind: "privmsg", ts: 500, id: 0 }));
        learn_history(&mut c, "#c", &[log_line(501, "Alice", "brb")], &Default::default(), true);
        let newest = newest_quoted(&c, "#c", "alice", "brb").unwrap();
        assert!(is_text_reference(&newest.reference) && same_message(&c, "#c", "E1", newest));
        // The same first 60 characters, other words: another message.
        let long = |end: &str| format!("{} {end}", "the quick brown fox jumps over the lazy dog".repeat(2));
        remember(&mut c, "#c", "L1", false, said("peggy", &long("first"), 300));
        remember(&mut c, "#c", "L2", false, said("peggy", &long("second"), 301));
        let newest = newest_quoted(&c, "#c", "peggy", &fallback_excerpt(&long("first"))).map(|a| a.reference.clone());
        assert_eq!(newest.as_deref(), Some("L2"));
        let newest = newest_quoted(&c, "#c", "peggy", &fallback_excerpt(&long("first"))).unwrap();
        assert!(!same_message(&c, "#c", &text_reference("peggy", "privmsg", &long("first")), newest));
        assert!(same_message(&c, "#c", &text_reference("peggy", "privmsg", &long("second")), newest));
    }

    /// R2-B M2: the longest encrypted reaction (the longest emoji the picker offers is 28
    /// bytes; 32 is allowed) fits one IRC line with a 30-character nick, an unknown or long
    /// user@host and a 50-character channel or 30-character nick as target, in a Signal chat
    /// and with a shared key. scripts/test-e2e-r2fx-B.mjs makes these wires with real keys.
    #[test]
    fn a_sealed_reaction_fits_one_irc_line_with_any_emoji_and_long_names() {
        // Every plaintext is padded to 160 bytes (static/reactions.js SEALED_REACTION_PAD: the
        // longest, {"v":1,"ref":"<32 hex>","emoji":-1,"e":"<32 bytes>","remove":1,"s":2147483648,
        // "a":"<16>","p":""}, is 153), so its length tells nothing of the emoji: + 16-byte tag =
        // 176 bytes = 235 base64url characters. A P-256 ratchet key: 65 bytes.
        let b = |n: usize| "A".repeat(n);
        let dm = format!("e2r1:{}.{}.{}.{}", b(87), "9".repeat(9), "9".repeat(9), b(235));
        let psk = format!("e2r1p:{}.{}.{}.1", b(16), b(235), 1_800_000_000u64);
        for wire in [&dm, &psk] { assert_eq!(sealed_wire(wire), Some(wire.as_str()), "{wire}"); }
        let mut c = IrcConnection::for_test("fixture", "Alice", "fixture.invalid", 6667);
        c.nick = "n".repeat(30);
        let (nick, channel) = ("d".repeat(30), format!("#{}", "c".repeat(49)));
        for userhost in [String::new(), format!("{}@{}", "u".repeat(10), "h".repeat(63))] {
            c.self_userhost = userhost;
            assert!(dm.len() <= privmsg_room(&c, &nick), "Signal: {} > {}", dm.len(), privmsg_room(&c, &nick));
            assert!(psk.len() <= privmsg_room(&c, &channel), "shared key: {} > {}", psk.len(), privmsg_room(&c, &channel));
            // (A Signal reaction goes only to a person, never a channel.)
            assert!(psk.len() <= privmsg_room(&c, &nick));
        }
        // The JSON form of the same Signal reaction (base64 of JSON holding base64) did not.
        let json = format!(r#"{{"h":{{"d":"{}=","p":999999999,"n":999999999}},"c":"{}"}}"#, b(87), b(168));
        let old = format!("e2r1:{}", base64::engine::general_purpose::STANDARD.encode(json));
        c.self_userhost.clear();
        assert!(old.len() > privmsg_room(&c, &nick), "{}", old.len());
        // Only the exact shapes.
        for bad in [format!("e2r1:{}.1.2", b(87)), format!("e2r1:{}.1.2.{}.x", b(87), b(40)), format!("e2r1:{}.-1.2.{}", b(87), b(40)),
                    format!("e2r1:{}.1.2.{}", b(20), b(40)), format!("e2r1:{}.1.2.{}+", b(87), b(40)), format!("e2r1p:{}.{}.1.2", b(16), b(40)),
                    format!("e2r1p:{}.{}.1.1", b(12), b(40)), format!("e2r1p:{}.{}..1", b(16), b(40)), format!("e2r1:{}.1.2.{}", b(87), b(600)),
                    "e2r1: lol.1.2.x".to_string(), format!("e2r1p:{}.{}.1.1 ", b(16), b(40))] {
            assert_eq!(sealed_wire(&bad), None, "{bad}");
        }
    }

    /// R2-B L3: an `e2r1:` / `e2r1p:` line is a sealed reaction (hidden) only in a chat this
    /// account encrypts that way; anywhere else it is shown as the ordinary line it is.
    #[test]
    fn a_sealed_reaction_is_hidden_only_in_a_chat_encrypted_that_way() {
        let (conn, other) = ("10000000-0000-4000-8000-000000000001", "10000000-0000-4000-8000-000000000002");
        let (signal, psk) = ("e2r1:x", "e2r1p:x");
        let keys = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert!(!sealed_reaction_fits(psk, "#plain", true, conn, keys(&["#secret"]), keys(&["bob"])), "an unencrypted channel");
        assert!(sealed_reaction_fits(psk, "#Secret", true, conn, keys(&["#secret"]), vec![]));
        assert!(!sealed_reaction_fits(psk, "#secret", true, conn, keys(&[&format!("@{other}:#secret")]), vec![]), "a key for another network");
        assert!(!sealed_reaction_fits(signal, "#secret", true, conn, keys(&["#secret"]), keys(&["#secret"])), "Signal is never a channel's");
        assert!(sealed_reaction_fits(signal, "Bob", false, conn, vec![], keys(&["bob"])));
        assert!(!sealed_reaction_fits(signal, "mallory", false, conn, keys(&["mallory"]), keys(&["bob"])), "no Signal chat with them");
        assert!(!sealed_reaction_fits(psk, "bob", false, conn, vec![], keys(&["bob"])), "a Signal chat is not a shared key");
        assert!(sealed_reaction_fits(psk, "bob", false, conn, keys(&["bob"]), vec![]));
        assert!(!sealed_reaction_fits(signal, "__state__", false, conn, vec![], keys(&["__state__"])));
    }

    /// R2-B note: "❤" (without U+FE0F) and "❤️" are one reaction, in reaction lines (either
    /// way, and taken back either way), in what is sent, and in older CryptIRC's tags.
    #[test]
    fn a_heart_with_or_without_the_emoji_selector_is_one_reaction() {
        assert_eq!(canonical_emoji("❤"), "❤️");
        assert_eq!(canonical_emoji("❤️"), "❤️");
        assert_eq!(canonical_emoji("❤\u{200D}🔥"), "❤️\u{200D}🔥");
        assert_eq!(canonical_emoji("☝🏽"), "☝🏽", "a skin tone already makes the emoji form");
        for same in ["👍", "🦄", "✅", "👨‍👩‍👧‍👦", "1️⃣", "🇺🇸"] { assert_eq!(canonical_emoji(same), same); }
        let heart = |body: &str| parse_reaction_text(body).map(|r| (r.emoji, r.remove));
        assert_eq!(heart("hearted bob's \"x\""), Some(("❤️".into(), false)));
        assert_eq!(heart("reacted ❤ to bob's \"x\""), Some(("❤️".into(), false)));
        assert_eq!(heart("took back ❤ from bob's \"x\""), Some(("❤️".into(), true)));
        assert_eq!(heart("took back ❤️ from bob's \"x\""), Some(("❤️".into(), true)));
        assert_eq!(heart("reacted ❤️ to bob's \"x\""), None, "still not our wording");
        assert_eq!(reaction_text(&canonical_emoji("❤"), false, "bob", "x"), "hearted bob's \"x\"");
    }

    #[test]
    fn reaction_stamps_always_increase() {
        let stamps: Vec<i64> = (0..1000).map(|_| op_stamp()).collect();
        assert!(stamps.windows(2).all(|w| w[0] < w[1]));
    }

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
        let delay = ECHO_LIFETIME + Duration::from_secs(1);

        let said = |text| Said { from: "Alice", text, kind: "privmsg", ts: 1, id: 0 };
        assert_eq!(own_local(&mut conn, "#Room", first, 7), None);
        conn.reactions.local_echoes[0].sent_at -= delay;
        assert_eq!(own_wire(&mut conn, "#else", first, "other-room", said(first)), None);
        assert_eq!(own_wire(&mut conn, "#room", second, "msg-two", said(second)), None);
        conn.reactions.wire_echoes.back_mut().unwrap().sent_at -= delay;
        assert_eq!(own_wire(&mut conn, "#room", first, "msg-one", said(first)), Some(7));
        assert_eq!(own_local(&mut conn, "#Room", second, 8).as_deref(), Some("msg-two"));
        assert_eq!(own_wire(&mut conn, "#room", first, "msg-one", said(first)), None);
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
    /// A reaction in an unencrypted chat: sent as its readable line (`reaction_text`), which
    /// quotes the reacted-to message's text and author.
    Plain {
        reference: String,
        emoji: String,
        remove: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        author: Option<String>,
    },
    /// An encrypted chat's reaction (base64url of its `e2r1:` / `e2r1p:` wire), sent as a PRIVMSG.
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
    from: crate::plain_guard::SendFrom,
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
    // The duplicate-quote check below needs this conversation's messages from before a
    // reconnect or web restart. Read them now, before any account lock is held.
    if matches!(reaction, ReactionSend::Plain { .. }) && !primed(&*conn.lock().await, target) {
        prime_from_logs(state, username, &conn, conn_id, target).await;
    }
    let user_lock = state.auth.user_lock(username);
    let _held = user_lock.lock().await;
    if !state.auth.account_exists(username).await { return Err(REFUSED); }
    // Sealed Signal and shared-key reactions use distinct wire prefixes.
    // A Signal reaction can wait for its local journal while a sibling rotates.
    let identity_permit = match &reaction {
        ReactionSend::Sealed { body, e2e_identity_revision, .. } if sealed_token(body) &&
            URL_SAFE_NO_PAD.decode(body).is_ok_and(|wire| wire.starts_with(b"e2r1:")) =>
                Some(state.e2e_store.signal_delivery_permit(username, e2e_identity_revision.as_deref(), outdated_browser).await
                    .map_err(|_| "Reaction not sent. Your encryption identity changed. Reopen the conversation and try again.")?),
        _ => None,
    };
    // Without an identity permit (which already holds the account's slot lock), read
    // the protected names under that lock and keep it through the IRC handoff, so a
    // concurrent protection change is ordered before or after this reaction.
    // FB2-7-4: a client that is not a CryptIRC page cannot encrypt; it is held to every
    // conversation the server knows is encrypted (`guard_names`), like its `send` lines.
    let (protection_permit, (channels, peers)) = if identity_permit.is_some() {
        (None, crate::plain_guard::names_for(&state.e2e_store, username, from).await.map_err(|_| REFUSED)?)
    } else {
        let (guard, channels, peers) = if from.cannot_encrypt() { state.e2e_store.guard_names_permit(username).await }
            else { state.e2e_store.protected_names_permit(username).await }.map_err(|_| REFUSED)?;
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
    // The PRIVMSG text: the readable line, or the sealed wire.
    let (wire, own_sent) = match reaction {
        ReactionSend::Plain { reference, emoji, remove, text, author } if !protected && known_emoji(&emoji) => {
            let emoji = canonical_emoji(&emoji);
            if !has_plain_anchor(&c, target, &reference) && !is_text_reference(&reference) {
                if !stored.values().any(|(stored_ref, encrypted)| !*encrypted && *stored_ref == reference) {
                    return Err(REFUSED);
                }
                // From further back than this connection keeps: never displaces a newer one.
                remember_older(&mut c, target, &reference, (i64::MIN, 0));
            }
            let (Some(text), Some(author)) = (text, author) else { return Err(REFUSED) };
            if !valid_author(&author) { return Err(REFUSED); }
            let excerpt = fallback_excerpt(&text);
            if excerpt.is_empty() { return Err("This message has no text to react to."); }
            // Every CryptIRC puts the chip on the NEWEST message by this author with this
            // quote, so an older message with the same words cannot be reacted to.
            if newest_quoted(&c, target, &author, &excerpt).is_some_and(|newest| !same_message(&c, target, &reference, newest)) {
                return Err("The same words were sent again later. React to the newer message.");
            }
            (format!("\x01ACTION {}\x01", reaction_text(&emoji, remove, &author, &excerpt)),
             Some(OwnSent { reference, emoji, remove }))
        }
        ReactionSend::Sealed { body, .. } if protected && sealed_token(&body) => {
            let wire = URL_SAFE_NO_PAD.decode(&body).ok().and_then(|wire| String::from_utf8(wire).ok()).ok_or(REFUSED)?;
            if sealed_wire(&wire).is_none() && wire.len() <= MAX_SEALED_WIRE { return Err(REFUSED); }
            (wire, None)
        }
        _ => return Err(REFUSED),
    };
    if wire.len() > privmsg_room(&c, target) { return Err("This reaction is too large to send."); }
    let folded = c.casemapping.fold(target);
    let confirmed = receipt_path(state, username);
    if read_receipts(&confirmed).await.map_err(|_| REFUSED)?.iter().any(|row|
        row.conn_id == conn_id && row.receipt.request_id == request_id) { return Ok(()); }
    let path = confirmed.with_file_name("reaction-pending.json");
    let mut pending = outstanding(&path).await.map_err(|_| REFUSED)?;
    let digest = wire_digest(&folded, &wire);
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
    // Without echo-message IRC never repeats the line back: sending it is the confirmation.
    let echoed = c.echo_message_enabled;
    // A negotiated IRCv3 label is echoed only to the sender. The stored tuple
    // binds that unpredictable label to its account, connection and exact wire.
    let label = (echoed && c.reactions.labeled_response).then(|| format!("cr-{}", uuid::Uuid::new_v4().simple()));
    let line = match &label {
        Some(value) => format!("@label={value} PRIVMSG {target} :{wire}"),
        None => format!("PRIVMSG {target} :{wire}"),
    };
    if echoed {
        pending.push(OutstandingReaction { conn_id: conn_id.into(), request_id: request_id.clone(), sent_at: now, digest, label });
        save_outstanding(&path, &pending).await.map_err(|_| REFUSED)?;
    }
    // R4: counted toward the connection's flood allowance by send_raw (irc::pace_wait).
    let sent = c.send_raw(&line).await;
    // The line is with IRC: the account's encryption-storage lock (the identity or protection
    // permit) is not held any longer, and never while this waits to write its log line below.
    // A Clear History or Clear All Data holds the log's write locks while it takes that lock
    // to clear the reaction records (codex-rx13: each waited for the other, for good).
    drop(identity_permit);
    drop(protection_permit);
    if sent.is_err() {
        if echoed {
            pending.pop();
            let _ = save_outstanding(&path, &pending).await;
        }
        return Err(REFUSED);
    }
    if echoed {
        if let Some(sent) = own_sent { push_echo(&mut c.reactions.own_sent, folded, &wire, sent); }
        return Ok(());
    }
    let (nick, prefix) = (c.nick.clone(), None);
    drop(c);
    let receipt = record_receipt_locked(state, username, conn_id, &request_id, 0).await
        .map_err(|error| tracing::warn!(%error, "could not save a reaction confirmation")).ok();
    let event = match own_sent {
        Some(OwnSent { reference, emoji, remove }) => {
            let body = wire.trim_start_matches("\x01ACTION ").trim_end_matches('\x01');
            crate::irc::log_own_line(state, username, conn_id, target, now / 1000, &nick, body, "reaction").await;
            persist_reaction(state, username, conn_id, target, crate::logs::ReactionOp {
                reference: reference.clone(), emoji: emoji.clone(), actor: String::new(), from: nick.clone(), remove,
                ts: op_stamp(), irc_ts: now / 1000,
            });
            ServerEvent::IrcReaction { conn_id: conn_id.into(), target: target.into(), reference, from: nick, prefix, emoji, remove, own: true, receipt }
        }
        None => ServerEvent::SealedReaction { conn_id: conn_id.into(), target: target.into(), from: nick, prefix,
            body: URL_SAFE_NO_PAD.encode(&wire), own: true, receipt, msg_id: 0, ts: 0, history: false, irc_recipient: None },
    };
    state.send_to_user(username, event);
    Ok(())
}
