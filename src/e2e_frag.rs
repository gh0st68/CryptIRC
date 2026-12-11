//! R4: long end-to-end encrypted messages as "f1" fragments.
//!
//! The browser encrypts a long message ONCE (one Double Ratchet step for Signal, one AES-GCM
//! for a shared key) and cuts the single, compact encoding of the result into fragments, one
//! IRC line each:
//!
//! ```text
//! <prefix>~f1.<id>.<i>.<n>.<chunk>
//!   prefix  [e2edm2] (Signal) | sd8~ (shared key) | [e2ex3dh] (X3DH/PQXDH offer)
//!   id      8 base64url characters, random per message
//!   i, n    index (0-based) and count, decimal, 1 <= n <= 64
//!   chunk   base64url (no padding) of a slice of the binary message
//! ```
//!
//! The browser hands the whole message to this server as ONE line whose text is the
//! fragments in order, separated by single spaces (a "group"). This server sends the
//! fragments as separate IRC lines, paced to the IRC server's flood limits (the [`Lane`]),
//! and logs and echoes the group once. On the receiving side it joins the fragments of one
//! message (same sender, conversation, prefix, id and count) back into the group before
//! anything else sees the line ([`Assembler`]): history, push, PM protection and the browser
//! get one line per message. A message whose fragments do not all arrive in time is passed
//! on with the fragments that did; the browser shows it as an incomplete message.
//!
//! Nothing here is trusted for security: the browser authenticates the whole message (the
//! id and count are AEAD associated data and the concatenation order fixes the ciphertext).
//! This module only bounds memory and keeps the IRC side efficient.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Most fragments in one message.
pub(crate) const FRAG_MAX: usize = 64;
/// Upper bound of a group's text (every fragment is one IRC line).
pub(crate) const GROUP_MAX: usize = FRAG_MAX * 512;
const TAG: &str = "~f1.";
const PREFIXES: [&str; 3] = ["[e2edm2]", "sd8~", "[e2ex3dh]"];

/// One parsed fragment.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Fragment<'a> {
    pub prefix: &'static str,
    pub id: &'a str,
    pub index: usize,
    pub count: usize,
    pub chunk: &'a str,
}

/// Is this text in the f1 namespace (a fragment or a group)? Prefix check only.
pub(crate) fn is_frag_text(text: &str) -> bool {
    PREFIXES.iter().any(|p| text.strip_prefix(p).is_some_and(|rest| rest.starts_with(TAG)))
}

fn small_number(s: &str, zero_ok: bool) -> Option<usize> {
    let ok = (1..=2).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    let v: usize = if ok { s.parse().ok()? } else { return None };
    (zero_ok || v > 0).then_some(v)
}

/// One fragment (no spaces), or None.
pub(crate) fn parse_fragment(token: &str) -> Option<Fragment<'_>> {
    if token.len() > 512 { return None; }
    let (prefix, rest) = PREFIXES.iter().find_map(|p| token.strip_prefix(p).map(|r| (*p, r)))?;
    let rest = rest.strip_prefix(TAG)?;
    let mut parts = rest.splitn(4, '.');
    let (id, i, n, chunk) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let id_ok = id.len() == 8 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let chunk_ok = (1..=500).contains(&chunk.len()) && chunk.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let (index, count) = (small_number(i, true)?, small_number(n, false)?);
    (id_ok && chunk_ok && count <= FRAG_MAX && index < count).then_some(Fragment { prefix, id, index, count, chunk })
}

/// What a group text holds.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct GroupInfo {
    pub prefix: &'static str,
    pub id: String,
    pub count: usize,
    pub have: usize,
    pub complete: bool,
}

/// A group: fragments of one message (one prefix, id and count) in strictly increasing index
/// order, separated by single spaces. None when malformed.
pub(crate) fn parse_group(text: &str) -> Option<GroupInfo> {
    if text.len() > GROUP_MAX || !is_frag_text(text) { return None; }
    let mut info: Option<GroupInfo> = None;
    let mut last: Option<usize> = None;
    for token in text.split(' ') {
        let f = parse_fragment(token)?;
        if last.is_some_and(|l| f.index <= l) { return None; }
        last = Some(f.index);
        match &mut info {
            None => info = Some(GroupInfo { prefix: f.prefix, id: f.id.to_string(), count: f.count, have: 1, complete: false }),
            Some(g) => {
                if g.prefix != f.prefix || g.id != f.id || g.count != f.count { return None; }
                g.have += 1;
            }
        }
    }
    let mut g = info?;
    g.complete = g.have == g.count;
    Some(g)
}

/// The binary message of a complete group (its chunks joined and decoded), or None.
/// REVIEW-R4-A 5: only the canonical encoding — the one the browser's `_e2eFragJoin` makes:
/// canonical base64url (no stray trailing bits) cut into `n` balanced chunks of
/// ceil(len / n) characters, the last one shorter — so one message has exactly one text.
pub(crate) fn group_bytes(text: &str) -> Option<(GroupInfo, Vec<u8>)> {
    let g = parse_group(text)?;
    if !g.complete { return None; }
    let chunks: Vec<&str> = text.split(' ').filter_map(parse_fragment).map(|f| f.chunk).collect();
    let joined: String = chunks.concat();
    let bytes = URL_SAFE_NO_PAD.decode(joined.as_bytes()).ok()?;
    let canonical = URL_SAFE_NO_PAD.encode(&bytes);
    let per = canonical.len().div_ceil(g.count);
    let balanced = canonical == joined && chunks.iter().enumerate().all(|(i, c)| {
        let (a, b) = ((i * per).min(canonical.len()), ((i + 1) * per).min(canonical.len()));
        a < b && *c == &canonical[a..b]
    });
    balanced.then_some((g, bytes))
}

fn varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let (mut v, mut shift) = (0u64, 0u32);
    for _ in 0..8 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        v |= u64::from(b & 127) << shift;
        // REVIEW-R4-A 5: minimal only (no `80 00` for 0).
        if b & 128 == 0 { return (v < (1u64 << 53) && (b != 0 || shift == 0)).then_some(v); }
        shift += 7;
    }
    None
}

/// A complete group whose binary message has the shape its prefix requires (the browser's
/// `_e2eFragDecodeEnv`). Used where the server needs to recognise genuine E2E wire (the
/// protected-target check, push): the browser still authenticates everything itself.
pub(crate) fn group_structure_ok(text: &str) -> bool {
    let Some((g, b)) = group_bytes(text) else { return false };
    // 0.5.49: the compact offer (version 2, `_e2eOfferPack`): flags (no unknown bit, not both
    // used_otpk_id bits), three compressed P-256 keys, then at least spk_id and the signature.
    if g.prefix == "[e2ex3dh]" && b.first() == Some(&2) {
        return b.get(1).is_some_and(|&f| f <= 31 && f & 3 != 3)
            && (0..3).all(|k| b.get(2 + 33 * k).is_some_and(|&p| p == 2 || p == 3))
            && b.len() >= 2 + 3 * 33 + 1 + 64;
    }
    if b.first() != Some(&1) { return false; }
    let mut pos = 1usize;
    match g.prefix {
        "[e2edm2]" => {
            let Some(&dl) = b.get(pos) else { return false };
            pos += 1 + dl as usize;
            (32..=133).contains(&dl) && pos <= b.len() && varint(&b, &mut pos).is_some()
                && varint(&b, &mut pos).is_some() && b.len().saturating_sub(pos) >= 28
        }
        "sd8~" => {
            let Some(&flags) = b.get(pos) else { return false };
            pos += 1 + 12;
            flags <= 1 && pos <= b.len() && varint(&b, &mut pos).is_some() && b.len().saturating_sub(pos) >= 16
        }
        _ => b.get(1).is_some_and(|&n| n > 0 && n <= 64),
    }
}

// ── Receiving: join the fragments of one message ────────────────────────────────────────

/// How long a message may wait for its next fragment. Fragments are sent paced (a long
/// line costs the sender up to ~6 s of the IRC server's flood allowance), so this leaves a
/// wide margin; a message is never held longer than `GROUP_LIFETIME` in all.
pub(crate) const FRAG_IDLE: Duration = Duration::from_secs(120);
pub(crate) const GROUP_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// Messages being joined per sender and conversation, per sender (all conversations), and per
/// connection, and their bytes (per sender, per connection).
const GROUPS_PER_SENDER: usize = 4;
const GROUPS_PER_NICK: usize = 8;
/// FB2-2-2: 128 (was 32). Every stranger holding one lone fragment refused all newcomers at
/// the bound, so ~32 IRC nicks made every new long message arrive incomplete; the byte bound
/// still limits memory, and a stalled message gives way (FRAG_STALL).
const GROUPS_PER_CONN: usize = 128;
/// FB2-2-2: a message that has had no new fragment for this long is not "still arriving"
/// (one pacing gap is at most ~13 s): at the connection bounds it gives way to a newcomer or
/// to a message that is arriving, instead of the newcomer being refused.
const FRAG_STALL: Duration = Duration::from_secs(30);
const BYTES_PER_NICK: usize = 96 * 1024;
const BYTES_PER_CONN: usize = 256 * 1024;
/// Messages refused at the connection bound (remembered so their later fragments are dropped
/// instead of each being handed on as another incomplete message).
const REFUSED_MAX: usize = 64;

/// The line that stands for a joined message: the raw line of its first fragment (index 0
/// when it arrived), whose text is replaced by the group.
#[derive(Debug, Clone)]
pub(crate) struct Carrier {
    pub line: String,
    pub text_len: usize,
    pub index: usize,
    pub recv_ts: i64,
}

#[derive(Debug)]
pub(crate) struct Group {
    key: String,
    /// Folded sender nick and conversation (see `Assembler::rename`).
    sender: String,
    conversation: String,
    prefix: &'static str,
    id: String,
    count: usize,
    parts: Vec<Option<String>>,
    pub carrier: Carrier,
    /// Some fragment arrived live (not from an Attach replay) / from backlog playback.
    pub live: bool,
    pub backlog: bool,
    /// Opened by our own echoed fragment (echo-message): handed on as our own line even when
    /// our nick changed meanwhile (REVIEW-R4-B R4-5).
    pub own: bool,
    /// The daemon lines (IPC link, seq) of fragments only held here: irc-core keeps them
    /// undelivered until the message is handed on (REVIEW-R4-B R4-10), see irc::dispatch_group.
    pub acks: Vec<(u64, u64)>,
    started: Instant,
    last: Instant,
    bytes: usize,
}

fn group_key(sender: &str, conversation: &str, prefix: &str, id: &str, count: usize) -> String {
    format!("{sender}\u{0}{conversation}\u{0}{prefix}\u{0}{id}\u{0}{count}")
}

/// `line` (`[@tags] :nick!user@host VERB target :text`, `text_len` = the length of its last
/// parameter) with the source nick and/or the target replaced; the text is kept as it is.
fn rewrite_line(line: &str, text_len: usize, from: Option<&str>, target: Option<&str>) -> Option<String> {
    let head = line.get(..line.len().checked_sub(text_len)?)?;
    let text = &line[head.len()..];
    let (tags, rest) = match head.strip_prefix('@') {
        Some(_) => { let (t, r) = head.split_once(' ')?; (Some(t), r) }
        None => (None, head),
    };
    let rest = rest.strip_prefix(':')?;
    let (prefix, rest) = rest.split_once(' ')?;
    let (verb, rest) = rest.split_once(' ')?;
    let (old_target, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let prefix = match (from, prefix.split_once('!')) {
        (Some(nick), Some((_, uh))) => format!("{nick}!{uh}"),
        (Some(nick), None) => nick.to_string(),
        (None, _) => prefix.to_string(),
    };
    let mut out = String::with_capacity(line.len() + 16);
    if let Some(t) = tags { out.push_str(t); out.push(' '); }
    out.push(':');
    out.push_str(&prefix);
    out.push(' ');
    out.push_str(verb);
    out.push(' ');
    out.push_str(target.unwrap_or(old_target));
    out.push(' ');
    out.push_str(rest);
    out.push_str(text);
    Some(out)
}

impl Group {
    /// The group text: the fragments that arrived, in index order.
    pub(crate) fn text(&self) -> String {
        self.parts.iter().flatten().cloned().collect::<Vec<_>>().join(" ")
    }
    /// The synthetic line handed on: the carrier with the group as its text.
    pub(crate) fn line(&self) -> String {
        let c = &self.carrier;
        let mut head = c.line[..c.line.len() - c.text_len].to_string();
        if !head.ends_with(':') { head.push(':'); }
        head + &self.text()
    }
    /// The nick of the carrier's source.
    pub(crate) fn from_nick(&self) -> &str {
        let line = self.carrier.line.strip_prefix('@').and_then(|l| l.split_once(' ')).map_or(self.carrier.line.as_str(), |(_, r)| r);
        line.strip_prefix(':').and_then(|l| l.split(' ').next()).map_or("", |p| p.split('!').next().unwrap_or(""))
    }
    /// Hand the message on as from `nick` (our own message after our nick changed).
    pub(crate) fn set_from_nick(&mut self, nick: &str) {
        if let Some(line) = rewrite_line(&self.carrier.line, self.carrier.text_len, Some(nick), None) { self.carrier.line = line; }
    }
    fn complete(&self) -> bool { self.parts.iter().all(Option::is_some) }
    fn deadline(&self) -> Instant { (self.last + FRAG_IDLE).min(self.started + GROUP_LIFETIME) }
    fn expired(&self, now: Instant) -> bool { now >= self.deadline() }
    fn stalled(&self, now: Instant) -> bool { now.saturating_duration_since(self.last) >= FRAG_STALL }
    fn have(&self) -> usize { self.parts.iter().filter(|p| p.is_some()).count() }
}

/// What a received fragment did.
#[derive(Debug, Default)]
pub(crate) struct Step {
    /// Groups ready to be handed on, in order: complete ones, and incomplete ones pushed out
    /// by the bounds (or refused at them).
    pub ready: Vec<Group>,
    /// The fragment is held in an open group (its daemon line is then held too, R4-10).
    pub held: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Assembler {
    groups: Vec<Group>,
    bytes: usize,
    /// Keys of messages refused at the connection bound (see REFUSED_MAX), oldest first.
    refused: VecDeque<String>,
}

/// One fragment as it arrived (see Assembler::add).
pub(crate) struct Arrival<'a> {
    pub sender: &'a str,
    pub conversation: &'a str,
    pub text: &'a str,
    pub line: &'a str,
    pub replayed: bool,
    pub backlog: bool,
    pub recv_ts: i64,
    pub own: bool,
    pub ack: Option<(u64, u64)>,
}

impl Assembler {
    fn held_by(&self, sender: &str) -> (usize, usize) {
        self.groups.iter().filter(|g| g.sender == sender).fold((0, 0), |(n, b), g| (n + 1, b + g.bytes))
    }
    /// The sender holding the most (by groups, or by bytes) — whose oldest message makes room.
    fn largest_holder(&self, by_bytes: bool, except: &str) -> Option<(String, usize, usize)> {
        let mut senders: Vec<&str> = self.groups.iter().filter(|g| g.key != except).map(|g| g.sender.as_str()).collect();
        senders.sort_unstable();
        senders.dedup();
        senders.into_iter().map(|s| { let (n, b) = self.held_by(s); (s.to_string(), n, b) })
            .max_by_key(|(s, n, b)| if by_bytes { (*b, *n, s.clone()) } else { (*n, *b, s.clone()) })
    }

    /// Add one fragment that arrived on `a.line` (whose last parameter is `a.text`) from
    /// `a.sender` (folded) to `a.conversation` (folded).
    ///
    /// Bounds (REVIEW-R4-A 2, REVIEW-R4-B R4-6: fair, never another sender's message for a
    /// newcomer): a sender's own oldest message makes room for its next one (per conversation,
    /// and across conversations); at the connection bound an expired message goes first, then
    /// the oldest message of the sender holding clearly the most, then (FB2-2-2) a message that
    /// has stalled (no fragment for FRAG_STALL) — and when that is nobody (everyone holds about
    /// as much as the newcomer, and every message is still arriving), the NEW message is handed
    /// on at once as incomplete and its later fragments are dropped, so a stranger with many
    /// nicks can never push out a message that is still arriving.
    pub(crate) fn add(&mut self, frag: &Fragment<'_>, a: Arrival<'_>, now: Instant) -> Step {
        let key = group_key(a.sender, a.conversation, frag.prefix, frag.id, frag.count);
        let mut out = Vec::new();
        let mut index = match self.groups.iter().position(|g| g.key == key) {
            Some(i) => i,
            None => {
                if self.refused.contains(&key) { return Step::default(); }
                let pair = |g: &Group| g.sender == a.sender && g.conversation == a.conversation;
                while self.groups.iter().filter(|g| pair(g)).count() >= GROUPS_PER_SENDER {
                    self.evict_oldest(|g| pair(g), &mut out);
                }
                while self.held_by(a.sender).0 >= GROUPS_PER_NICK {
                    self.evict_oldest(|g| g.sender == a.sender, &mut out);
                }
                while self.held_by(a.sender).0 > 0 && self.held_by(a.sender).1 + a.line.len() > BYTES_PER_NICK {
                    self.evict_oldest(|g| g.sender == a.sender, &mut out);
                }
                loop {
                    let by_count = self.groups.len() >= GROUPS_PER_CONN;
                    let by_bytes = self.bytes + a.line.len() > BYTES_PER_CONN;
                    if !(by_count || by_bytes) || self.groups.is_empty() { break; }
                    if self.groups.iter().any(|g| g.expired(now)) {
                        self.evict_oldest(|g| g.expired(now), &mut out);
                        continue;
                    }
                    let (mine_n, mine_b) = self.held_by(a.sender);
                    let victim = self.largest_holder(!by_count, "").filter(|(s, n, b)| s == a.sender
                        || if by_count { *n > mine_n + 1 } else { *b > mine_b + a.line.len() });
                    match victim {
                        Some((s, _, _)) => self.evict_oldest(|g| g.sender == s, &mut out),
                        // FB2-2-2: a stalled message makes room before a newcomer is refused.
                        None if self.groups.iter().any(|g| g.stalled(now)) => self.evict_oldest(|g| g.stalled(now), &mut out),
                        None => {
                            // Refused: handed on at once, incomplete (the browser says so).
                            if self.refused.len() >= REFUSED_MAX { self.refused.pop_front(); }
                            self.refused.push_back(key.clone());
                            let mut g = self.new_group(key, frag, &a, now);
                            g.parts[frag.index] = Some(a.text.to_string());
                            g.live = !a.replayed;
                            g.backlog = a.backlog;
                            out.push(g);
                            return Step { ready: out, held: false };
                        }
                    }
                }
                let g = self.new_group(key.clone(), frag, &a, now);
                self.groups.push(g);
                self.groups.len() - 1
            }
        };
        // A fragment of an open message beyond the byte bound: room from the largest holder
        // (or this sender's other messages); else this message is handed on as it is.
        while self.bytes + a.line.len() > BYTES_PER_CONN && self.groups.len() > 1 {
            let mine_b = self.held_by(a.sender).1;
            let victim = self.largest_holder(true, &key).filter(|(s, _, b)| s == a.sender || *b > mine_b + a.line.len());
            match victim {
                Some((s, _, _)) => {
                    let k = key.clone();
                    self.evict_oldest(|g| g.sender == s && g.key != k, &mut out);
                    index = self.groups.iter().position(|g| g.key == key).unwrap_or(0);
                }
                // FB2-2-2: before this message (still arriving) is cut, a stalled one gives way.
                None if self.groups.iter().any(|g| g.key != key && g.stalled(now)) => {
                    let k = key.clone();
                    self.evict_oldest(|g| g.key != k && g.stalled(now), &mut out);
                    index = self.groups.iter().position(|g| g.key == key).unwrap_or(0);
                }
                None => break,
            }
        }
        if self.bytes + a.line.len() > BYTES_PER_CONN && self.groups.len() > 1 {
            let g = self.groups.remove(index);
            self.bytes -= g.bytes;
            if self.refused.len() >= REFUSED_MAX { self.refused.pop_front(); }
            self.refused.push_back(key);
            out.push(g);
            return Step { ready: out, held: false };
        }
        let g = &mut self.groups[index];
        let mut held = false;
        // A repeated index keeps the fragment that came first (a forged copy that came first
        // makes the message fail to authenticate in the browser: never a mix of both).
        if g.parts[frag.index].is_none() {
            g.parts[frag.index] = Some(a.text.to_string());
            g.bytes += a.line.len();
            self.bytes += a.line.len();
            g.live |= !a.replayed;
            g.backlog |= a.backlog;
            g.last = now;
            if frag.index < g.carrier.index {
                g.carrier = Carrier { line: a.line.to_string(), text_len: a.text.len(), index: frag.index, recv_ts: a.recv_ts };
            }
            held = true;
            if let Some(ack) = a.ack { g.acks.push(ack); }
        }
        debug_assert!(g.count == frag.count);
        if g.complete() {
            let mut g = self.groups.remove(index);
            self.bytes -= g.bytes;
            // The fragment that completes it is handled with the message, not held.
            if held { if let Some(ack) = a.ack { g.acks.retain(|x| *x != ack); } }
            held = false;
            out.push(g);
        }
        Step { ready: out, held }
    }

    fn new_group(&self, key: String, frag: &Fragment<'_>, a: &Arrival<'_>, now: Instant) -> Group {
        Group {
            key, sender: a.sender.to_string(), conversation: a.conversation.to_string(), prefix: frag.prefix,
            id: frag.id.to_string(), count: frag.count, parts: vec![None; frag.count],
            carrier: Carrier { line: a.line.to_string(), text_len: a.text.len(), index: frag.index, recv_ts: a.recv_ts },
            live: false, backlog: false, own: a.own, acks: Vec::new(), started: now, last: now, bytes: 0,
        }
    }

    /// Messages whose wait is over (handed on incomplete).
    pub(crate) fn take_expired(&mut self, now: Instant) -> Vec<Group> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.groups.len() {
            if self.groups[i].expired(now) {
                let g = self.groups.remove(i);
                self.bytes -= g.bytes;
                out.push(g);
            } else { i += 1; }
        }
        out
    }

    /// When the next open message's wait is over (REVIEW-R4-B R4-3: one sweeper per connection
    /// wakes then, so every open message gets its hand-on, however it was opened).
    pub(crate) fn next_deadline(&self) -> Option<Instant> { self.groups.iter().map(Group::deadline).min() }

    /// A nick changed (`old` → `new`, folded; `new_display` as sent): open messages from that
    /// sender, or private ones to it (our own nick), keep collecting under the new nick and are
    /// handed on as from / to it (REVIEW-R4-B R4-5). The browser authenticates the message
    /// whatever its source.
    pub(crate) fn rename(&mut self, old: &str, new: &str, new_display: &str) {
        if old == new { return; }
        for g in &mut self.groups {
            let (s, c) = (g.sender == old, g.conversation == old);
            if !(s || c) { continue; }
            if s { g.sender = new.to_string(); }
            if c { g.conversation = new.to_string(); }
            g.key = group_key(&g.sender, &g.conversation, g.prefix, &g.id, g.count);
            if let Some(line) = rewrite_line(&g.carrier.line, g.carrier.text_len, s.then_some(new_display), c.then_some(new_display)) {
                g.carrier.line = line;
            }
        }
    }

    fn evict_oldest(&mut self, pick: impl Fn(&Group) -> bool, out: &mut Vec<Group>) {
        if let Some(i) = self.groups.iter().enumerate().filter(|(_, g)| pick(g))
            .min_by_key(|(_, g)| (g.last, g.have())).map(|(i, _)| i) {
            let g = self.groups.remove(i);
            self.bytes -= g.bytes;
            out.push(g);
        }
    }

    /// Drop everything (a new IRC session). Returns the held daemon lines to release.
    pub(crate) fn clear(&mut self) -> Vec<(u64, u64)> {
        self.bytes = 0;
        self.refused.clear();
        self.groups.drain(..).flat_map(|g| g.acks).collect()
    }
    #[cfg(test)]
    pub(crate) fn held(&self) -> (usize, usize) { (self.groups.len(), self.bytes) }
}

// ── Sending: the lines of long messages, paced ───────────────────────────────────────────

/// What a message on the lane is (for the wording of a failure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaneKind { Encrypted, Plain }

/// One message waiting on (or going out from) a connection's lane.
#[derive(Debug)]
pub(crate) struct LaneMsg {
    pub serial: u64,
    /// Lines still to send (without CRLF).
    pub lines: VecDeque<String>,
    pub total: usize,
    pub target: String,
    pub epoch: u64,
    /// What the browser sent (the f1 group, or the plain text): handed back on a failure so it
    /// can be restored (REVIEW-R4-C M4).
    pub wire: String,
    pub kind: LaneKind,
    /// The browser's row id (echoed in `send_failed`).
    pub client_id: Option<String>,
    /// Its log id(s), once logged (`ready`): reported with a failure.
    pub msg_ids: Vec<u64>,
    /// Logged and echoed: may start (the lane never sends a message before it is on record,
    /// so a failure always has the log id to report).
    pub ready: bool,
    pub queued: Instant,
    bytes: usize,
    cost: Duration,
}

impl LaneMsg {
    pub(crate) fn sent(&self) -> usize { self.total - self.lines.len() }
}

/// REVIEW-R4-B R4-4: the most a connection's lane holds. A send that would go past it is
/// refused before anything is logged ("Nothing was sent").
pub(crate) const LANE_MAX_LINES: usize = 256;
pub(crate) const LANE_MAX_BYTES: usize = 128 * 1024;

#[derive(Debug, Default)]
pub(crate) struct Lane {
    pub queue: VecDeque<LaneMsg>,
    pub running: bool,
    lines: usize,
    bytes: usize,
    /// The cost of every queued line (running sum, REVIEW-R4-B R4-4), and of the last one.
    cost: Duration,
    tail_cost: Duration,
    serial: u64,
}

impl Lane {
    /// Queue one message's lines; Err = the lane is full (nothing queued).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push(&mut self, lines: &[String], target: &str, epoch: u64, wire: &str, kind: LaneKind,
                       client_id: Option<String>, cost: impl Fn(usize) -> Duration) -> Result<u64, String> {
        let bytes: usize = lines.iter().map(|l| l.len() + 2).sum();
        if self.lines + lines.len() > LANE_MAX_LINES || self.bytes + bytes > LANE_MAX_BYTES {
            return Err(format!("Too much is still waiting to be sent on this network ({} lines). Nothing was sent; try again when the earlier messages are out.", self.lines));
        }
        let line_costs: Vec<Duration> = lines.iter().map(|l| cost(l.len() + 2)).collect();
        let total_cost: Duration = line_costs.iter().sum();
        self.serial += 1;
        self.lines += lines.len();
        self.bytes += bytes;
        self.cost += total_cost;
        if let Some(last) = line_costs.last() { self.tail_cost = *last; }
        self.queue.push_back(LaneMsg {
            serial: self.serial, lines: lines.iter().cloned().collect(), total: lines.len(), target: target.to_string(), epoch,
            wire: wire.to_string(), kind, client_id, msg_ids: Vec::new(), ready: false, queued: Instant::now(), bytes, cost: total_cost,
        });
        Ok(self.serial)
    }
    /// The front message's next line was sent (or given up): take it off the books.
    pub(crate) fn pop_line(&mut self, cost: Duration) -> Option<String> {
        let m = self.queue.front_mut()?;
        let line = m.lines.pop_front()?;
        let b = line.len() + 2;
        m.bytes -= b;
        m.cost = m.cost.saturating_sub(cost);
        self.lines -= 1;
        self.bytes -= b;
        self.cost = self.cost.saturating_sub(cost);
        Some(line)
    }
    /// Take the front message off the lane (done, or failed with its remaining lines).
    pub(crate) fn pop_msg(&mut self) -> Option<LaneMsg> {
        let m = self.queue.pop_front()?;
        self.lines -= m.lines.len();
        self.bytes -= m.bytes;
        self.cost = self.cost.saturating_sub(m.cost);
        if self.queue.is_empty() { self.cost = Duration::ZERO; self.tail_cost = Duration::ZERO; }
        Some(m)
    }
    /// Lines still to send.
    pub(crate) fn pending(&self) -> usize { self.lines }
    /// About how long until its last line is out, with `lag` of the IRC server's lag now and
    /// lines going while the lag is at most `burst`, `gap` apart (no rescan of the queue).
    pub(crate) fn eta(&self, lag: Duration, burst: Duration, gap: Duration) -> Duration {
        if self.lines == 0 { return Duration::ZERO; }
        let by_lag = (lag + self.cost.saturating_sub(self.tail_cost)).saturating_sub(burst);
        let by_gap = gap * u32::try_from(self.lines - 1).unwrap_or(u32::MAX);
        by_lag.max(by_gap)
    }
}

/// Per-connection f1 state.
#[derive(Debug, Default)]
pub(crate) struct ConnFrag {
    pub assembler: Assembler,
    pub lane: Lane,
    /// A sweeper task hands on the open messages whose wait is over (see irc::arm_frag_sweeper).
    pub sweeper: bool,
    /// The user@host the IRC server relays OUR lines with, as shown on this IRC session (our
    /// own JOIN / echoed message / NICK / CHGHOST, 396, a WHO of ourselves). Empty = not known:
    /// lines are sized for the worst case. Reset with the IRC session. Used only for sizing
    /// (never for the #30 spoof guard, which keeps `self_userhost`).
    pub relay_userhost: String,
    /// What the browsers were last told (see `irc::note_relay_userhost`).
    pub told: Option<usize>,
    /// A WHO of ourselves was asked on this session (once) / its reply is still due.
    pub asked_who: bool,
    pub who_self_pending: bool,
    /// R4-7: a VERSION was asked after a web restart (the server software for pacing) / its
    /// reply's ISUPPORT lines that follow it are being consumed.
    pub version_pending: Option<Instant>,
    pub version_tail: bool,
    /// Typed lines waiting for their turn (irc::pace_wait): automatic lines wait for them.
    pub user_waiting: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// The group's fragments as IRC lines `<head><fragment>` — None unless `text` is a
/// complete, well-formed group.
pub(crate) fn group_lines(head: &str, text: &str) -> Option<Vec<String>> {
    let g = parse_group(text)?;
    if !g.complete { return None; }
    Some(text.split(' ').map(|f| format!("{head}{f}")).collect())
}

/// A well-formed group for tests: a Signal (`[e2edm2]`) or shared-key (`sd8~`) message with
/// `body` bytes of ciphertext, cut into `n` fragments.
#[cfg(test)]
pub(crate) fn test_group(prefix: &str, id: &str, n: usize, body: usize) -> String {
    let mut b = vec![1u8];
    if prefix == "sd8~" { b.push(0); b.extend([3u8; 12]); b.extend([0x80, 0x80, 0x01]); }
    else { b.push(65); b.extend([4u8; 65]); b.extend([5, 7]); }
    b.extend(std::iter::repeat_n(9u8, body));
    let s = URL_SAFE_NO_PAD.encode(&b);
    let per = s.len().div_ceil(n);
    (0..n).map(|i| format!("{prefix}~f1.{id}.{i}.{n}.{}", &s[i * per..((i + 1) * per).min(s.len())])).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frag(prefix: &str, id: &str, i: usize, n: usize, chunk: &str) -> String { format!("{prefix}~f1.{id}.{i}.{n}.{chunk}") }

    #[test]
    fn parses_fragments_and_groups() {
        let f = frag("[e2edm2]", "AbCdEf_-", 1, 3, "QUJD");
        assert_eq!(parse_fragment(&f).map(|f| (f.prefix, f.index, f.count)), Some(("[e2edm2]", 1, 3)));
        for bad in [frag("[e2edm2]", "AbCdEf_", 0, 2, "QQ"), frag("[e2edm2]", "AbCdEf_-", 2, 2, "QQ"),
                    frag("[e2edm2]", "AbCdEf_-", 0, 65, "QQ"), frag("[e2edm2]", "AbCdEf_-", 0, 2, "Q+"),
                    "[e2edm2]~f1.AbCdEf_-.01.2.QQ".into(), "[e2edm2]~f1.AbCdEf_-.0.0.QQ".into(),
                    "[e2edm1]~f1.AbCdEf_-.0.1.QQ".into(), frag("sd8~", "AbCdEf_-", 0, 1, "")] {
            assert!(parse_fragment(&bad).is_none(), "{bad}");
        }
        let g = [frag("sd8~", "AbCdEf_-", 0, 3, "QQ"), frag("sd8~", "AbCdEf_-", 2, 3, "QQ")].join(" ");
        assert_eq!(parse_group(&g).map(|g| (g.have, g.count, g.complete)), Some((2, 3, false)));
        // Out of order, repeated, mixed id / prefix / count: not a group.
        for bad in [
            [frag("sd8~", "AbCdEf_-", 1, 3, "QQ"), frag("sd8~", "AbCdEf_-", 0, 3, "QQ")].join(" "),
            [frag("sd8~", "AbCdEf_-", 1, 3, "QQ"), frag("sd8~", "AbCdEf_-", 1, 3, "QQ")].join(" "),
            [frag("sd8~", "AbCdEf_-", 0, 3, "QQ"), frag("sd8~", "AbCdEf_X", 1, 3, "QQ")].join(" "),
            [frag("sd8~", "AbCdEf_-", 0, 3, "QQ"), frag("[e2edm2]", "AbCdEf_-", 1, 3, "QQ")].join(" "),
            [frag("sd8~", "AbCdEf_-", 0, 3, "QQ"), frag("sd8~", "AbCdEf_-", 1, 2, "QQ")].join(" "),
            [frag("sd8~", "AbCdEf_-", 0, 2, "QQ"), frag("sd8~", "AbCdEf_-", 1, 2, "QQ")].join("  "),
        ] { assert!(parse_group(&bad).is_none(), "{bad}"); }
    }

    fn sample_dm(n: usize) -> String {
        let mut b = vec![1u8, 65];
        b.extend([4u8; 65]);
        b.extend([5, 7]);
        b.extend([9u8; 60]);
        let s = URL_SAFE_NO_PAD.encode(&b);
        let per = s.len().div_ceil(n);
        (0..n).map(|i| frag("[e2edm2]", "Zz09azAZ", i, n, &s[i * per..((i + 1) * per).min(s.len())])).collect::<Vec<_>>().join(" ")
    }

    /// REVIEW-R4-A 5: a re-cut group, a flipped unused bit or a padded varint is the same
    /// ciphertext in another text: not accepted as E2E wire.
    #[test]
    fn the_server_accepts_only_the_canonical_f1_encoding() {
        let g = sample_dm(3);
        assert!(group_structure_ok(&g));
        let chunks: Vec<String> = g.split(' ').map(|t| parse_fragment(t).unwrap().chunk.to_string()).collect();
        let joined = chunks.concat();
        // Re-cut (same id / count, other boundaries).
        let recut = format!("{} {} {}", frag("[e2edm2]", "Zz09azAZ", 0, 3, &joined[..5]), frag("[e2edm2]", "Zz09azAZ", 1, 3, &joined[5..20]),
                            frag("[e2edm2]", "Zz09azAZ", 2, 3, &joined[20..]));
        assert!(group_bytes(&recut).is_none() && !group_structure_ok(&recut));
        // The last character's unused bits flipped (a message whose length leaves some).
        let mut b = vec![1u8, 65];
        b.extend([4u8; 65]);
        b.extend([5, 7]);
        b.extend([9u8; 61]);
        let s = URL_SAFE_NO_PAD.encode(&b);
        let per = s.len().div_ceil(3);
        let chunks: Vec<String> = (0..3).map(|i| s[i * per..((i + 1) * per).min(s.len())].to_string()).collect();
        let whole = (0..3).map(|i| frag("[e2edm2]", "Zz09azAZ", i, 3, &chunks[i])).collect::<Vec<_>>().join(" ");
        assert!(group_structure_ok(&whole), "canonical");
        let mut last = chunks[2].clone();
        let c = last.pop().unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let flipped = alphabet.as_bytes()[alphabet.find(c).unwrap() ^ 1] as char;
        last.push(flipped);
        let bits = format!("{} {} {}", frag("[e2edm2]", "Zz09azAZ", 0, 3, &chunks[0]), frag("[e2edm2]", "Zz09azAZ", 1, 3, &chunks[1]), frag("[e2edm2]", "Zz09azAZ", 2, 3, &last));
        assert!(!group_structure_ok(&bits));
        // A non-minimal varint (pn = 5 written as 85 00).
        let mut b = vec![1u8, 65];
        b.extend([4u8; 65]);
        b.extend([0x85, 0x00, 7]);
        b.extend([9u8; 60]);
        let s = URL_SAFE_NO_PAD.encode(&b);
        let padded = frag("[e2edm2]", "Zz09azAZ", 0, 1, &s);
        assert!(group_bytes(&padded).is_some() && !group_structure_ok(&padded));
    }

    /// 0.5.49: the compact offer (version 2) is genuine E2E wire for the server too (a protected
    /// conversation takes it, as it takes the generic form); a malformed one is not.
    #[test]
    fn structure_of_a_compact_offer() {
        let offer = |flags: u8, prefix: u8, len: usize| {
            let mut b = vec![2u8, flags];
            for _ in 0..3 { b.push(prefix); b.extend([7u8; 32]); }
            b.resize(len, 9);
            let s = URL_SAFE_NO_PAD.encode(&b);
            let n = s.len().div_ceil(400);
            let per = s.len().div_ceil(n);
            (0..n).map(|i| frag("[e2ex3dh]", "Of2Of2Of", i, n, &s[i * per..((i + 1) * per).min(s.len())])).collect::<Vec<_>>().join(" ")
        };
        let real = 2 + 99 + 5 + 1 + 5 + 1088 + 64 + 5 + 64;
        assert!(group_structure_ok(&offer(1 | 4 | 8, 2, real)));
        assert!(group_structure_ok(&offer(2 | 4 | 8 | 16, 3, real + 64)));
        assert!(!group_structure_ok(&offer(3, 2, real)), "both one-time-key bits");
        assert!(!group_structure_ok(&offer(32, 2, real)), "an unknown flag");
        assert!(!group_structure_ok(&offer(1, 4, real)), "an uncompressed key marker");
        assert!(!group_structure_ok(&offer(1, 2, 2 + 99 + 10)), "too short for a signature");
        // Version 2 is an offer only.
        let mut b = vec![2u8, 65];
        b.extend([4u8; 65]);
        b.extend([5, 7]);
        b.extend([9u8; 60]);
        assert!(!group_structure_ok(&frag("[e2edm2]", "Zz09azAZ", 0, 1, &URL_SAFE_NO_PAD.encode(&b))));
    }

    #[test]
    fn structure_of_a_complete_signal_group() {
        assert!(group_structure_ok(&sample_dm(1)));
        assert!(group_structure_ok(&sample_dm(3)));
        let partial: Vec<&str> = sample_dm(3).split(' ').map(|s| Box::leak(s.to_string().into_boxed_str()) as &str).collect();
        assert!(!group_structure_ok(&partial[..2].join(" ")));
        assert!(!group_structure_ok(&format!("{} {}", partial[0], partial[2])));
    }

    fn arrive<'a>(sender: &'a str, conversation: &'a str, text: &'a str, line: &'a str, replayed: bool) -> Arrival<'a> {
        Arrival { sender, conversation, text, line, replayed, backlog: false, recv_ts: 0, own: false, ack: None }
    }
    /// Test shorthand: add fragment text `t` from `sender` to `conv` at `now`.
    fn add_at(a: &mut Assembler, sender: &str, conv: &str, t: &str, now: Instant) -> Step {
        let f = parse_fragment(t).unwrap();
        let line = format!(":{sender}!u@h PRIVMSG {conv} :{t}");
        a.add(&f, arrive(sender, conv, t, &line, false), now)
    }

    #[test]
    fn assembler_joins_in_index_order_and_bounds_memory() {
        let mut a = Assembler::default();
        let now = Instant::now();
        let parts: Vec<String> = sample_dm(3).split(' ').map(str::to_string).collect();
        let line = |t: &str| format!(":bob!b@h PRIVMSG alice :{t}");
        let add = |a: &mut Assembler, t: &str, replayed: bool| {
            let f = parse_fragment(t).unwrap();
            let l = line(t);
            a.add(&f, arrive("bob", "alice", t, &l, replayed), now)
        };
        let s = add(&mut a, &parts[2], false);
        assert!(s.held && s.ready.is_empty());
        let s = add(&mut a, &parts[2], false);
        assert!(!s.held && s.ready.is_empty(), "a repeat is ignored");
        assert!(add(&mut a, &parts[0], true).held);
        let done = add(&mut a, &parts[1], true).ready;
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].text(), parts.join(" "));
        assert_eq!(done[0].line(), line(&parts.join(" ")), "the carrier is fragment 0");
        assert!(done[0].live);
        assert_eq!(a.held(), (0, 0));
        // Per sender: the 5th open message pushes out the oldest, incomplete.
        let mut handed = 0;
        for k in 0..5 {
            let id = format!("Idk{k}xxxx");
            let t = frag("[e2edm2]", &id[..8], 0, 2, "QUJD");
            let g = add_at(&mut a, "eve", "alice", &t, now).ready;
            handed += g.len();
            if !g.is_empty() { assert!(!g[0].text().is_empty()); }
        }
        assert_eq!(handed, 1);
        assert_eq!(a.held().0, GROUPS_PER_SENDER);
        // Expiry.
        let gone = a.take_expired(now + FRAG_IDLE);
        assert_eq!(gone.len(), GROUPS_PER_SENDER);
        assert_eq!(a.held(), (0, 0));
    }

    /// REVIEW-R4-B R4-3 (its test, adapted to the per-connection sweeper): a fragment that
    /// starts a new message AND pushes an older one out used to return Ready, so no timer was
    /// armed for the new message, which then stayed held for ever. Now one sweeper per
    /// connection wakes at `next_deadline()`, so every open message is handed on.
    #[test]
    fn review_new_group_that_evicts_still_gets_its_timeout() {
        let mut a = Assembler::default();
        let t0 = Instant::now();
        for k in 0..5u64 {
            let id = format!("Idk{k}xxxx");
            let t = frag("[e2edm2]", &id[..8], 0, 2, "QUJD");
            let _ = add_at(&mut a, "eve", "alice", &t, t0 + Duration::from_millis(k));
        }
        // Run the sweeper as irc::arm_frag_sweeper does (wakes at the earliest deadline).
        let mut guard = 0;
        while let Some(at) = a.next_deadline() {
            guard += 1; assert!(guard < 100);
            let _ = a.take_expired(at);
        }
        assert_eq!(a.held().0, 0, "a message is still held after the sweeper ran: it is never handed on");
    }

    /// REVIEW-R4-A 2 / REVIEW-R4-B R4-6: strangers (8 nicks × 4 one-fragment messages, or more
    /// nicks) cannot push out a message that is still arriving: at the connection bound a
    /// newcomer that holds as much as everyone else is refused (handed on once, incomplete;
    /// its later fragments dropped), and the sender holding the most pays first.
    #[test]
    fn strangers_cannot_evict_a_message_still_arriving() {
        let mut a = Assembler::default();
        let t0 = Instant::now();
        let alice = test_group("[e2edm2]", "Alice001", 4, 900);
        let parts: Vec<&str> = alice.split(' ').collect();
        for p in &parts[..3] { assert!(add_at(&mut a, "alice", "me", p, t0).held); }
        // Many strangers, one or more lone fragments each, 13 s later (one pacing gap).
        let mut handed_alice = false;
        let mut refused: Vec<(String, String)> = Vec::new();
        for nick in 0..40 {
            for k in 0..4 {
                let t = frag("sd8~", &format!("N{nick:02}K{k}xxx")[..8], 0, 2, "QUJD");
                let s = add_at(&mut a, &format!("clone{nick}"), "#chan", &t, t0 + Duration::from_secs(13));
                handed_alice |= s.ready.iter().any(|g| g.id == "Alice001");
                refused.extend(s.ready.iter().filter(|g| g.sender.starts_with("clone")).map(|g| (g.sender.clone(), g.id.clone())));
                assert!(a.held().0 <= GROUPS_PER_CONN && a.held().1 <= BYTES_PER_CONN);
            }
        }
        assert!(!handed_alice, "alice's message was pushed out by strangers");
        assert!(!refused.is_empty(), "the strangers' newcomers were refused");
        let done = add_at(&mut a, "alice", "me", parts[3], t0 + Duration::from_secs(14)).ready;
        assert!(done.iter().any(|g| g.id == "Alice001" && g.complete()), "alice's message completes");
        // A refused message's later fragments are dropped, not handed on again one by one.
        let (nick, id) = refused.last().unwrap().clone();
        let s = add_at(&mut a, &nick, "#chan", &frag("sd8~", &id, 1, 2, "QUJD"), t0 + Duration::from_secs(15));
        assert!(s.ready.is_empty() && !s.held, "a refused message's later fragment is dropped");
        // One sender holding many (8 conversations × 4) pays for a newcomer from someone else.
        let mut b = Assembler::default();
        for conv in 0..8 { for k in 0..4 {
            let t = frag("sd8~", &format!("H{conv}K{k}xxxx")[..8], 0, 2, "QUJD");
            let _ = add_at(&mut b, "hog", &format!("#c{conv}"), &t, t0);
        } }
        assert!(b.held().0 <= GROUPS_PER_NICK, "one nick holds at most {GROUPS_PER_NICK}");
        // (FB2-2-2: the bound is larger now; more nicks, 4 open messages each, fill it.)
        for nick in 0..(GROUPS_PER_CONN - GROUPS_PER_NICK) / 4 { for k in 0..4 {
            let t = frag("sd8~", &format!("F{nick}K{k}xxxx")[..8], 0, 2, "QUJD");
            let _ = add_at(&mut b, &format!("f{nick}"), &format!("#d{k}"), &t, t0);
        } }
        assert_eq!(b.held().0, GROUPS_PER_CONN);
        let s = add_at(&mut b, "bob", "me", &frag("[e2edm2]", "Bob00001", 0, 2, "QUJD"), t0 + Duration::from_secs(1));
        assert!(s.held, "the newcomer gets in: the largest holder made room");
        assert!(s.ready.iter().all(|g| g.sender != "bob"));
    }

    /// REVIEW-R4-B R4-5: a nick change mid-message re-keys the open messages (sender, or a
    /// private conversation with the old nick) and hands them on as from / to the new nick.
    #[test]
    fn a_nick_change_keeps_collecting_the_message() {
        let mut a = Assembler::default();
        let t0 = Instant::now();
        let g = test_group("[e2edm2]", "Nick0001", 4, 900);
        let parts: Vec<&str> = g.split(' ').collect();
        let f = parse_fragment(parts[0]).unwrap();
        let line = format!("@msgid=x :Bob!u@h PRIVMSG Me :{}", parts[0]);
        assert!(a.add(&f, arrive("bob", "me", parts[0], &line, false), t0).held);
        assert!(add_at(&mut a, "bob", "me", parts[1], t0).held);
        a.rename("bob", "bob2", "Bob2");
        a.rename("me", "me2", "Me2");
        assert!(add_at(&mut a, "bob2", "me2", parts[2], t0).held);
        let done = add_at(&mut a, "bob2", "me2", parts[3], t0).ready;
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].line(), format!("@msgid=x :Bob2!u@h PRIVMSG Me2 :{g}"));
        assert_eq!(done[0].from_nick(), "Bob2");
        let mut d = done.into_iter().next().unwrap();
        d.set_from_nick("other");
        assert!(d.line().starts_with("@msgid=x :other!u@h PRIVMSG Me2 :"));
        assert_eq!(rewrite_line(":a PRIVMSG b :x", 1, Some("c"), None).as_deref(), Some(":c PRIVMSG b :x"));
    }

    /// REVIEW-R4-B R4-4: the lane is bounded, and its ETA is a running sum (no rescan).
    #[test]
    fn the_lane_is_bounded_and_keeps_a_running_eta() {
        let mut lane = Lane::default();
        let cost = |len: usize| Duration::from_millis(1000 * (1 + len as u64 / 90));
        let line = "x".repeat(448);
        let lines: Vec<String> = vec![line.clone(); 10];
        let mut n = 0;
        while lane.push(&lines, "bob", 1, "w", LaneKind::Encrypted, None, cost).is_ok() { n += 1; assert!(n < 1000); }
        assert!(lane.pending() <= LANE_MAX_LINES);
        assert!(lane.push(&lines, "bob", 1, "w", LaneKind::Encrypted, None, cost).unwrap_err().contains("Nothing was sent"));
        // ETA: 6 s per line after the first few (lag at most 3 s).
        let eta = lane.eta(Duration::ZERO, Duration::from_secs(3), Duration::from_millis(600));
        let want = Duration::from_secs(6) * (lane.pending() as u32 - 1) - Duration::from_secs(3);
        assert_eq!(eta, want);
        while lane.pop_msg().is_some() {}
        assert_eq!((lane.pending(), lane.eta(Duration::ZERO, Duration::from_secs(3), Duration::ZERO)), (0, Duration::ZERO));
        let s = lane.push(&lines[..2], "bob", 1, "w", LaneKind::Plain, None, cost).unwrap();
        assert_eq!(lane.pop_line(cost(450)).as_deref(), Some(line.as_str()));
        assert_eq!(lane.queue.front().map(|m| (m.serial, m.sent(), m.total)), Some((s, 1, 2)));
    }

    /// FB2-2-2: a full table of strangers' lone fragments (one per nick, refreshed every two
    /// minutes) used to refuse every newcomer: bob's long message was handed on with one
    /// fragment and the rest dropped. Messages that have stalled now give way; strangers that
    /// keep sending still cannot push out a message that is arriving.
    #[test]
    fn fb2_2_2_stalled_strangers_do_not_refuse_a_new_message() {
        let mut a = Assembler::default();
        let t0 = Instant::now();
        for nick in 0..GROUPS_PER_CONN {
            let t = frag("[e2edm2]", &format!("S{nick:03}xxxx")[..8], 0, 2, "QUJD");
            assert!(add_at(&mut a, &format!("stray{nick}"), "me", &t, t0).held);
        }
        assert_eq!(a.held().0, GROUPS_PER_CONN, "the strangers fill the table");
        let bob = test_group("[e2edm2]", "Bob00001", 3, 600);
        let parts: Vec<&str> = bob.split(' ').collect();
        let at = t0 + FRAG_STALL + Duration::from_secs(1);
        let s = add_at(&mut a, "bob", "me", parts[0], at);
        assert!(s.held, "bob's new message is held, not handed on incomplete");
        assert!(s.ready.iter().all(|g| g.sender != "bob"));
        assert!(add_at(&mut a, "bob", "me", parts[1], at).held, "its next fragment is not dropped");
        let done = add_at(&mut a, "bob", "me", parts[2], at).ready;
        assert!(done.iter().any(|g| g.sender == "bob" && g.complete()), "bob's message arrives whole");
        // Strangers that keep their fragments fresh still cannot cut a message that is arriving.
        let mut b = Assembler::default();
        let carol = test_group("[e2edm2]", "Carol001", 3, 600);
        let cparts: Vec<&str> = carol.split(' ').collect();
        assert!(add_at(&mut b, "carol", "me", cparts[0], t0).held);
        for nick in 0..GROUPS_PER_CONN * 2 {
            let t = frag("[e2edm2]", &format!("T{nick:03}xxxx")[..8], 0, 2, "QUJD");
            let s = add_at(&mut b, &format!("fresh{nick}"), "me", &t, t0 + Duration::from_secs(13));
            assert!(s.ready.iter().all(|g| g.sender != "carol"), "carol's arriving message was pushed out");
        }
        assert!(add_at(&mut b, "carol", "me", cparts[1], t0 + Duration::from_secs(14)).held);
        assert!(add_at(&mut b, "carol", "me", cparts[2], t0 + Duration::from_secs(15)).ready.iter().any(|g| g.sender == "carol" && g.complete()));
    }

    /// FB2-2-2 (byte variant): at the byte bound a message that is arriving is not cut while
    /// another one has stalled.
    #[test]
    fn fb2_2_2_a_stalled_message_gives_way_at_the_byte_bound() {
        let mut a = Assembler::default();
        let t0 = Instant::now();
        let chunk = "A".repeat(480);
        // 31 nicks with about 8 kB each (16 fragments of one 64-part message), then quiet.
        for nick in 0..31 {
            for i in 0..16 {
                let t = frag("sd8~", &format!("H{nick:02}xxxxx")[..8], i, 64, &chunk);
                let _ = add_at(&mut a, &format!("hold{nick}"), "#c", &t, t0);
            }
        }
        // dave's message arrives fragment by fragment, a few seconds apart, after they stalled.
        let mut cut = false;
        for i in 0..20 {
            let t = frag("sd8~", "Dave0001", i, 21, &chunk);
            let s = add_at(&mut a, "dave", "#c", &t, t0 + FRAG_STALL + Duration::from_secs(1 + i as u64));
            cut |= s.ready.iter().any(|g| g.sender == "dave");
            assert!(a.held().1 <= BYTES_PER_CONN);
        }
        assert!(!cut, "dave's message was cut although others had stalled");
        let done = add_at(&mut a, "dave", "#c", &frag("sd8~", "Dave0001", 20, 21, &chunk), t0 + FRAG_STALL + Duration::from_secs(30));
        assert!(done.ready.iter().any(|g| g.sender == "dave" && g.complete()));
    }

    #[test]
    fn assembler_bytes_bound_per_connection() {
        let mut a = Assembler::default();
        let now = Instant::now();
        let chunk = "A".repeat(480);
        for k in 0..2000 {
            let t = frag("sd8~", &format!("{k:08}"), 0, 64, &chunk);
            let _ = add_at(&mut a, &format!("n{k}"), "#c", &t, now);
            let (groups, bytes) = a.held();
            assert!(groups <= GROUPS_PER_CONN && bytes <= BYTES_PER_CONN);
        }
    }
}
