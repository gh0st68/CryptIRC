use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

use crate::e2e::FetchedBundle;
use crate::irc::IrcConnection;
use crate::{AppState, ServerEvent};
use cryptirc::ircproto::{nick_from_prefix, CaseMapping, IrcLine};
use tokio::sync::Mutex;

// ─── Key exchange between CryptIRC servers over IRC ─────────────────────────────────────
// Round 2 (owner's decision): CryptIRC never looks for other CryptIRC users on IRC by
// itself. A key request goes out only for a chat encrypted on purpose (/encrypt on) or a
// contact already known to use CryptIRC (pinned identity, saved session), and it travels as
// a CTCP private message, which every IRC server relays. The cryptirc-e2e IRC module is not
// used at all any more: no tag requests are sent and none are answered.

/// The cryptirc-e2e module's "this connection can't receive tags" numeric. Nothing is sent
/// that could cause one; a stray one is consumed without being shown.
pub(crate) const NO_TAGS_NUMERIC: &str = "794";
/// The steps a contact gets automatically when an encryption problem between the two of
/// you needs them to act. Fixed texts chosen by code, so the client cannot send arbitrary
/// plaintext into a protected chat this way; `{me}` is the sender's current nick.
/// Each answers something the contact did in an encrypted chat with us (a message we can't
/// read, a changed identity, their encryption-off notice). R2FX-D: there is no "setup" text
/// any more: asking someone to turn encryption on is a CTCP key request, which their
/// CryptIRC shows as a "Turn on / Not now" prompt, never a visible notice sent by itself.
pub(crate) fn encryption_help_notice(code: &str, me: &str) -> Option<String> {
    let text = match code {
        "restart" => format!("CryptIRC: my CryptIRC could not decrypt your last encrypted message to me, so our encrypted chat needs a restart. Run /encrypt restart {me} in our private chat, then send your message again."),
        "verify" => format!("CryptIRC: your encryption identity looks different to my CryptIRC. Please compare our safety phrase with me: run /encrypt verify {me} and read it to me over another channel."),
        "plain" => format!("CryptIRC: I have encryption turned off, so I can't read your encrypted messages. Please run /encrypt off {me} in our private chat and send it again."),
        "update" => "CryptIRC: your CryptIRC could not set up encryption with mine. Please update CryptIRC (reload the page, or update the app), then tell me to try again.".to_string(),
        _ => return None,
    };
    Some(text)
}

pub(crate) const SIGNAL_SUGGESTION: &str = "CryptIRC: I suggest using Signal encryption for our private chat. Open Encryption in our DM to review. This notice does not change your settings.";
const REPLY_WINDOW: Duration = Duration::from_secs(60);
const SETUP_NOTICE_WINDOW: Duration = Duration::from_secs(600);
/// R1-01: how long a contact that showed it uses CryptIRC encryption is remembered on this
/// connection (in memory), and for how many contacts.
const ENCRYPTING_PEER_TTL: Duration = Duration::from_secs(24 * 3600);
/// DSE-5-6: a key request alone is weaker evidence: any IRC client can send one, so a bare
/// probe must not mark its sender for a whole day. It still covers the conversation it
/// starts (their message, our reply).
const REQUEST_EVIDENCE_TTL: Duration = Duration::from_secs(15 * 60);
const ENCRYPTING_PEERS_MAX: usize = 128;
/// R1-01: requests that timed out stay recognisable this long, so a late reply is not lost.
const EXPIRED_MAX: usize = 16;

// ── CTCP format (version 1) ──
// request  PRIVMSG <nick> :\x01CRYPTIRC 1 Q <id> PQ F1\x01       (PQ: can take a PQ prekey; else -.
//          F1, 0.5.49: this CryptIRC reads f1; 0.5.48 and older send no word after the flags
//          and ignore any)
// keys     NOTICE  <nick> :\x01CRYPTIRC 1 K <id> <i>/<n> <hash> <data>\x01   (i = 1..n)
// status   NOTICE  <nick> :\x01CRYPTIRC 1 S <id> busy|setup|unavailable\x01
// ready    NOTICE  <nick> :\x01CRYPTIRC 1 R <id>\x01   (they turned encryption on after "setup")
// <id> is the requester's random 32-hex request ID; <data> is a piece of the bundle's JSON
// (printable ASCII, no spaces); <hash> is the first 16 base64url characters of the SHA-256
// of the whole JSON: it only checks the reassembly (the bundle itself is signed by the
// contact's identity key, and the identity is pinned on first use). Answers are NOTICEs so
// no client answers them automatically.
// 0.5.49: to a request that says F1, the bundle JSON also carries `"caps":["f1"]`: this
// CryptIRC reads f1 (its server joins f1 fragments, its pages open them, including the
// compact f1 offer). The requester's server passes that on to its browser (`reads_f1` of
// e2e_bundle), which then sends its offer as f1 instead of the legacy fragments. A request
// without F1 (CryptIRC 0.5.48 and older) gets the bundle exactly as before. Unknown JSON
// fields are ignored by every CryptIRC (FetchedBundle), and the flag is not part of what
// the identity signs: it only chooses how the offer is sent, never what it contains.
pub(crate) const CTCP_VERB: &str = "CRYPTIRC";
const CTCP_VERSION: &str = "1";
/// 0.5.49: the request word and bundle capability saying "this CryptIRC reads f1".
const CTCP_F1: &str = "F1";
const CAP_F1: &str = "f1";
/// The bundle JSON (a post-quantum bundle is about 2.5 KB).
const MAX_CTCP_BUNDLE: usize = 2700;
const MAX_CTCP_CHUNKS: usize = 24;
const MAX_CHUNK_DATA: usize = 400;
const MIN_CHUNK_DATA: usize = 120;
const CTCP_HASH_LEN: usize = 16;
/// Room kept free on every line, so it stays well under 512 bytes with any prefix.
const CTCP_LINE_MARGIN: usize = 40;
/// Bytes assumed for our own `user@host` while it is unknown (USERLEN 10 + `~`, `@`, HOSTLEN 63).
const UNKNOWN_USERHOST_LEN: usize = 75;
/// How long a key request waits for the first answer line, how much longer each received
/// piece of the bundle extends the wait, and the longest a request may take in total.
const CTCP_FIRST_TTL: Duration = Duration::from_secs(30);
const CTCP_CHUNK_TTL: Duration = Duration::from_secs(30);
const CTCP_MAX_TTL: Duration = Duration::from_secs(120);
/// "They use CryptIRC but keep encryption off" answers are remembered this long, so their
/// "I turned it on" (R) is recognised.
const ASKED_TTL: Duration = Duration::from_secs(24 * 3600);
const ASKED_MAX: usize = 16;
/// An "unknown CTCP" answer ends a request only if no answer from CryptIRC follows within
/// this time: behind a shared bouncer a plain client can answer before the contact's
/// CryptIRC does.
const ERRMSG_GRACE: Duration = Duration::from_secs(5);

// ── Who gets a key answer (M-1, R2FX-E) ──
// A full key bundle takes the IRC server about half a minute to pass on (see Pacer) and
// may use a one-time prekey (the target-wide budget in e2e.rs: 3 a day per requester host,
// 10 a day over IRC in all; unchanged). The budgets are kept per requester, that is per
// (host, nick): everyone who reaches IRC from one CryptIRC server shares that server's host,
// and a restart with a known contact must not wait five minutes (FINAL-LIVE-R2 P1). Within
// CTCP_KEYS_HOST_WINDOW a requester this account doesn't know gets one full bundle, a known
// contact (a chat encrypted on purpose, or they answered our request) CTCP_KEYS_PER_CONTACT
// (a restart, a new device). A separate, larger cap per host keeps one host from
// monopolising the answers: CTCP_KEYS_PER_HOST bundles in all, of which at most
// CTCP_KEYS_HOST_STRANGERS to requesters this account doesn't know, so strangers sharing a
// host with a known contact can never use up that contact's answers. At most
// CTCP_KEYS_INFLIGHT bundles are sent at a time (two interleaved bundles still arrive within
// the requester's wait), one per requester; only one of them may go to a requester this
// account doesn't know, and a stranger never shares a host's sending with another requester
// from that host, so a stranger can never take both and a known contact is never queued
// behind strangers. Everyone else is told "busy".
const CTCP_KEYS_HOST_WINDOW: Duration = Duration::from_secs(300);
const CTCP_KEYS_PER_CONTACT: usize = 5;
const CTCP_KEYS_PER_HOST: usize = 10;
const CTCP_KEYS_HOST_STRANGERS: usize = 3;
const CTCP_KEYS_INFLIGHT: usize = 2;
// ── New conversations (L-6) ──
// Every answer is a NOTICE to the requester. UnrealIRCd 6 counts NOTICEs, including replies
// to someone who messaged us first, against max-concurrent-conversations (src/user.c
// target_limit_exceeded; defaults: unknown-users 4 targets, known-users 10, a new one every
// 15 s). So answers to requesters this account doesn't know may start at most one new
// conversation per NEW_TARGET_GAP: the user's own new private chats keep most of the
// allowance even while strangers keep asking. Beyond it the request is left unanswered.
const NEW_TARGET_GAP: Duration = Duration::from_secs(30);
// FBL-5-1: that one slot per NEW_TARGET_GAP was shared by all strangers and keyed by nick
// alone, so one IRC user changing nick every 30 s took every slot and everyone else's first
// request was dropped silently. Now one requester host may start at most this many new
// conversations as a stranger per ANSWER_TARGET_WINDOW; the slots it cannot take stay free
// for other hosts. (The gap itself stays: it protects the user's own new-chat allowance on
// the IRC server whoever asks, so many hosts together can still fill it.)
const NEW_TARGETS_PER_HOST: usize = 3;
// ── A hint when someone unknown got the keys (FBL-5-5) ──
// With auto-encrypt on and PM protection off, anyone's key request is
// answered by itself: that is how an encrypted chat starts with someone who is offline. The
// answer carries the account's identity keys, which are the same on every network, so a
// requester who asks on two networks learns that both nicks are one account. The user is
// told when it happens (once per nick a day, a few an hour) and how to stop it.
const KEY_HINTS_PER_HOUR: usize = 4;
const KEY_HINT_WINDOW: Duration = Duration::from_secs(3600);
// ── PM protection (owner's decision, 0.5.49) ──
// With PM protection on, a key request from someone it treats as a stranger gets no answer
// at all: no keys, no "busy", no "setup". To the requester and anyone watching, the user is
// an ordinary IRC user. See `pm_protect_refuses`.
/// Refused requests logged (debug) per IRC session and minute.
const PM_REFUSAL_LOGS: usize = 5;
/// Nicks per account and network remembered as people the user wrote to (see `note_talked`).
const TALKED_MAX: usize = 1024;
/// Looking in the conversation's history for a line of the user's (see `talked_to`): how
/// many of its newest lines, how long an answer is kept, and how many looks a minute.
const TALK_SCAN_LINES: usize = 200;
const TALK_PROBE_TTL: Duration = Duration::from_secs(600);
// FB2-5-5: the looks of a minute were one budget of 6 for every requester together, spent
// before any per-host budget: six fresh nicks a minute from one host left the people the
// user wrote to (before the last restart) unrecognised, so PM protection refused them. Now
// one requester host may use TALK_PROBES_PER_HOST looks a minute, and all hosts together
// TALK_PROBES_PER_MIN (it only bounds the work: a look reads the newest lines of one
// conversation).
const TALK_PROBES_PER_MIN: usize = 16;
const TALK_PROBES_PER_HOST: usize = 2;
const TALK_PROBES_MAX: usize = 160;
// ── Clocks (FB2-5-7) ──
// A key-exchange line counted only when its server-time tag was at most CTCP_FRESH_SECS
// older than the moment it arrived: that keeps old lines a bouncer plays back when we
// connect from being answered. But a tag is the IRC server's clock, so with that clock a
// minute behind this host's, every request and every answer was dropped, without a word.
// Now: an answer (pieces of keys, a status, "ready") needs no fresh tag (it counts only for
// a request of ours that is still waiting, by its random ID, and requests start empty with
// every IRC session); a request (and an "unknown CTCP" reply) with an old tag is dropped
// only during the first CTCP_SETTLE after a live registration, when a bouncer plays back.
// After that an old tag means the clocks differ: the line counts, and the user is told once
// a day per network (`clock_notice`).
const CTCP_FRESH_SECS: i64 = 60;
const CTCP_SETTLE: Duration = Duration::from_secs(120);
const CLOCK_NOTICE_GAP: Duration = Duration::from_secs(24 * 3600);
const CLOCK_NOTICES_MAX: usize = 4096;
const ANSWER_TARGET_WINDOW: Duration = Duration::from_secs(600);
const ANSWER_TARGETS_MAX: usize = 32;

// ── Pacing (UnrealIRCd 6 defaults, src/conf.c and src/modules/targetfloodprot.c) ──
// Fake lag: every command of a user not identified to services ("unknown-users") costs
// (1 + bytes / 90) seconds; commands are processed at once while the lag is under 10 s,
// later ones wait in the receive queue (8000 bytes, then "Excess Flood"). Users that are
// "known-users" pay (1 + bytes / 180) × 0.75 s, so pacing for unknown users suits both.
// target-flood: at most 10 private NOTICEs per 5 s reach one user.
//
// R4FX-S (REVIEW-R4-C M3): three classes of line share one model per connection, with
// separate budgets, so automatic lines never slow the user's chat:
// - a line the user typed (a chat line, a reaction) goes while the modeled lag after it stays
//   at most USER_LAG_CEIL (under the 10 s at which UnrealIRCd / Bahamut / ircu start queueing),
//   or the lag before it is at most PACE_BURST (a line longer than that ceiling still goes);
// - the lines of a long message on the lane (e2e_frag) go while the lag is at most PACE_BURST,
//   at least PACE_MIN_GAP apart (they are the user's too, so nothing else goes before them);
// - automatic lines (CTCP key answers to whoever asks, bot replies) go only while the IRC server
//   holds no lag from us at all and no line of the user is waiting: a stranger's requests use
//   only the time the user leaves unused, and delay a typed line by at most one line's cost.
// Every line handed to IRC counts (IrcConnection::send_raw), paced or not.
const PACE_BYTES_PER_SEC: u64 = 90;
pub(crate) const PACE_BURST: Duration = Duration::from_secs(3);
pub(crate) const PACE_MIN_GAP: Duration = Duration::from_millis(600);
/// The most modeled lag a typed line may leave behind it (see above).
const USER_LAG_CEIL: Duration = Duration::from_secs(9);
/// Line-counting servers: a burst of this many lines (one second each) for typed lines.
const USER_LINES_BURST: Duration = Duration::from_secs(4);

/// R4: how lines are paced on a connection (CTCP key answers, the lines of long messages
/// (e2e_frag), every typed chat line and reaction, bot replies). `Strict` (the default, and
/// while the server software is not known) models the strictest common defaults: UnrealIRCd 6
/// unknown-users (1 + bytes / 90 s per line) and Bahamut / ircd2-style fake lag
/// (2 + bytes / 120 s), both processing at once only under 10 s of lag; `Unreal` is UnrealIRCd
/// alone (REVIEW-R4-C M3: no ircd2 term); `Bahamut` adds a second per line there (see
/// line_cost_for). `Lines` is for servers whose flood limit counts lines, not bytes
/// (ircd-ratbox, Solanum/charybdis, Hybrid, InspIRCd, Ergo): a burst of 4, then 1 a second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PaceProfile { #[default] Strict, Unreal, Bahamut, Lines }

impl PaceProfile {
    /// From the server software's version string (RPL_MYINFO 004, or RPL_VERSION 351 after a
    /// web restart). Only a leading token counts (REVIEW-R4-C L4): a byte-charging server whose
    /// version merely mentions another name keeps the strict model.
    pub(crate) fn from_version(version: &str) -> Self {
        let v = version.trim().to_ascii_lowercase();
        let starts = |k: &str| v.starts_with(k);
        if ["ircd-ratbox", "ratbox", "solanum", "charybdis", "ircd-hybrid", "hybrid", "inspircd", "ergo", "oragono"].iter().any(|k| starts(k)) {
            PaceProfile::Lines
        } else if starts("bahamut") { PaceProfile::Bahamut }
        else if starts("unrealircd") { PaceProfile::Unreal }
        else { PaceProfile::Strict }
    }
}

/// Which budget a line is paced by (see the pacing notes above).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PaceClass { User, Lane, Bulk }

#[derive(Default, Clone, Debug)]
pub(crate) struct Pacer {
    lag_until: Option<Instant>,
    last: Option<Instant>,
    pub(crate) profile: PaceProfile,
    /// The profile was learned on this IRC session (004, or 351 after a web restart).
    pub(crate) known: bool,
}

#[cfg(test)]
fn line_cost(len: usize) -> Duration { line_cost_for(PaceProfile::Strict, len) }

fn line_cost_for(profile: PaceProfile, len: usize) -> Duration {
    match profile {
        PaceProfile::Strict => {
            let unreal = 1000 * (1 + len as u64 / PACE_BYTES_PER_SEC);
            let ircd2 = 1000 * (2 + len as u64 / 120);
            Duration::from_millis(unreal.max(ircd2))
        }
        PaceProfile::Unreal => Duration::from_millis(1000 * (1 + len as u64 / PACE_BYTES_PER_SEC)),
        // Bahamut charges 2 + bytes / 120 s per line, and its own PING/PONG and the
        // client's other commands on top: one more second per line keeps its lag (measured
        // live) well under the 10 s at which it queues, and its 2560-byte queue empty.
        PaceProfile::Bahamut => line_cost_for(PaceProfile::Strict, len).max(Duration::from_millis(1000 * (3 + len as u64 / 120))),
        PaceProfile::Lines => Duration::from_millis(1000),
    }
}

impl Pacer {
    /// What a `len`-byte line costs on this connection's server.
    pub(crate) fn cost(&self, len: usize) -> Duration { line_cost_for(self.profile, len) }
    /// The modeled lag the IRC server holds from us now.
    pub(crate) fn lag(&self, now: Instant) -> Duration {
        self.lag_until.map_or(Duration::ZERO, |until| until.saturating_duration_since(now))
    }
    /// How long a lane line (and a test of the old CTCP model) waits: lag at most PACE_BURST,
    /// PACE_MIN_GAP after the previous paced line.
    pub(crate) fn wait(&self, now: Instant) -> Duration {
        let lag = self.lag(now).saturating_sub(PACE_BURST);
        let gap = self.last.map_or(Duration::ZERO, |last| (last + PACE_MIN_GAP).saturating_duration_since(now));
        lag.max(gap)
    }
    /// How long a typed line of `len` bytes waits (see the pacing notes): the lag after it
    /// stays under USER_LAG_CEIL (USER_LINES_BURST on line-counting servers), or the lag before
    /// it is at most PACE_BURST.
    pub(crate) fn wait_user(&self, now: Instant, len: usize) -> Duration {
        let ceil = if self.profile == PaceProfile::Lines { USER_LINES_BURST } else { USER_LAG_CEIL };
        let lag = self.lag(now);
        let by_ceiling = (lag + self.cost(len)).saturating_sub(ceil);
        let by_burst = lag.saturating_sub(PACE_BURST);
        by_ceiling.min(by_burst)
    }
    /// How long an automatic line (CTCP key answer, bot reply) waits: no modeled lag at all,
    /// PACE_MIN_GAP after the previous paced line (and, see IrcConnection::pace_wait_for, no
    /// typed line or long message waiting).
    pub(crate) fn wait_bulk(&self, now: Instant) -> Duration {
        let gap = self.last.map_or(Duration::ZERO, |last| (last + PACE_MIN_GAP).saturating_duration_since(now));
        self.lag(now).max(gap)
    }
    /// A line of `len` bytes went out, paced: it counts toward the lag and starts the gap
    /// (the models in the tests; the senders count in send_raw and `mark_paced`).
    #[cfg(test)]
    pub(crate) fn note(&mut self, now: Instant, len: usize) {
        self.count(now, len);
        self.last = Some(now);
    }
    /// Count a line toward the lag (every line handed to IRC: IrcConnection::send_raw).
    pub(crate) fn count(&mut self, now: Instant, len: usize) {
        let base = self.lag_until.filter(|until| *until > now).unwrap_or(now);
        self.lag_until = Some(base + line_cost_for(self.profile, len));
    }
    /// A paced line (already counted by send_raw) went out: start the minimum gap.
    pub(crate) fn mark_paced(&mut self, now: Instant) { self.last = Some(now); }
    /// After a web restart that re-attached to a running IRC session (R4-7): the IRC server may
    /// still hold lag from the previous process, so start as if a burst had just been used.
    pub(crate) fn assume_busy(&mut self, now: Instant) {
        let until = now + PACE_BURST;
        if self.lag_until.is_none_or(|u| u < until) { self.lag_until = Some(until); }
    }
    /// Learn the server software (see PaceProfile::from_version).
    pub(crate) fn learn(&mut self, version: &str) {
        self.profile = PaceProfile::from_version(version);
        self.known = true;
    }
}

/// A key bundle being received in pieces.
struct Reassembly { count: usize, hash: String, chunks: Vec<Option<String>>, bytes: usize }

/// One key request of ours that waits for an answer.
struct Lookup {
    req: String,
    nick: String,
    started: Instant,
    deadline: Instant,
    parts: Option<Reassembly>,
    /// A plain client answered "unknown CTCP" (see ERRMSG_GRACE).
    errmsg: bool,
}

struct ExpiredLookup {
    req: String,
    nick: String,
    deadline: Instant,
    plaintext_sent: bool,
}

#[derive(Default)]
pub(crate) struct Bridge {
    pending: Vec<Lookup>,
    /// Key replies served (requester host, folded nick, when): see `answer_busy_at`.
    replies: Vec<(String, String, Instant)>,
    setup_notices: Vec<(String, Instant)>,
    method_notices: Vec<(String, Instant)>,
    /// R1-01: contacts (folded nick) that showed they use CryptIRC encryption: they asked for
    /// our keys or answered one of our requests. (nick, until when it counts)
    encrypting: Vec<(String, Instant)>,
    expired: Vec<ExpiredLookup>,
    /// Busy markers sent (requester host, folded nick, when): bounded too, see `answer_busy_at`.
    busy_replies: Vec<(String, String, Instant)>,
    /// Our requests answered "they keep encryption off" (request ID, folded nick, when).
    asked: Vec<(String, String, Instant)>,
    /// CTCP key answers being sent: (requester host, folded nick, a requester this account knows).
    ctcp_inflight: Vec<(String, String, bool)>,
    /// Full key bundles sent over CTCP (requester host, folded nick, a known requester, when).
    ctcp_keys: Vec<(String, String, bool, Instant)>,
    /// Nicks answered over CTCP (folded nick, when, a requester this account didn't know).
    answer_targets: Vec<(String, Instant, bool)>,
    /// BUG5-B (P16): nicks the user allowed with the server's caller-ID ACCEPT command on this
    /// IRC session (folded nick). They count as known requesters (see `decide`).
    accepted: Vec<String>,
    /// BUG5-B (P15): when the chat was last told that the IRC server refuses private messages
    /// to a nick (folded nick, when): one line per nick and minute, however many lines bounced.
    refusal_notes: Vec<(String, Instant)>,
    /// When a key request refused by PM protection was last logged (see `log_pm_refusal`).
    pm_refusal_logs: Vec<Instant>,
    /// FBL-5-1: new conversations started with strangers (requester host, when), see
    /// NEW_TARGETS_PER_HOST.
    stranger_starts: Vec<(String, Instant)>,
    /// FBL-5-5: nicks the user was told got their keys (folded nick, when).
    key_hints: Vec<(String, Instant)>,
    /// FB2-5-7: when this IRC session registered, as a live 001 showed (None: this web
    /// process attached to a session that was already running). Round 2: the time irc-core
    /// read that line (unix seconds; this process's clock with an irc-core that does not say),
    /// so a web process that is slow to work through a playback does not shorten the window.
    live_since: Option<i64>,
    /// The batch of paced CTCP lines queued last (see `paced_turn`).
    paced_tail: Option<tokio::sync::oneshot::Receiver<()>>,
    pub(crate) pacer: Pacer,
}

/// A batch's place among the paced CTCP lines (T2): it goes out after the batch queued before
/// it (`after` ends when that one is out, or gave up), and `_done` ends when this one is.
/// Without it each batch looked for its turn on its own, so after Turn on the "ready" could
/// leave before the "encryption is off" answer it follows, and the requester's CryptIRC, which
/// counts a "ready" only for a request answered "off", dropped it.
pub(crate) struct PacedTurn { after: Option<tokio::sync::oneshot::Receiver<()>>, _done: tokio::sync::oneshot::Sender<()> }

/// How a key request is answered (see `Bridge::answer_busy`). `RefusedPmProtect`: PM
/// protection treats the requester as a stranger, so nothing at all is sent (see
/// `pm_protect_refuses`); only ever logged, never produced by the budgets.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyAnswer { Serve, Busy, Drop, RefusedPmProtect }

/// What a piece of a CTCP key answer does to its request.
#[derive(Debug, PartialEq, Eq)]
enum ChunkStep { Wait, Done(String), Bad }

impl Bridge {
    fn note_encrypting(&mut self, folded: String) -> bool {
        self.note_encrypting_for(folded, ENCRYPTING_PEER_TTL)
    }
    /// Weaker evidence never shortens what stronger evidence established.
    fn note_encrypting_for(&mut self, folded: String, ttl: Duration) -> bool {
        let now = Instant::now();
        let newly_known = !self.is_encrypting(&folded);
        let until = self.encrypting.iter().filter(|(nick, _)| nick == &folded)
            .fold(now + ttl, |until, (_, known)| until.max(*known));
        self.encrypting.retain(|(nick, until)| now < *until && nick != &folded);
        if self.encrypting.len() >= ENCRYPTING_PEERS_MAX { self.encrypting.remove(0); }
        self.encrypting.push((folded, until));
        newly_known
    }
    fn forget_encrypting(&mut self, folded: &str) {
        self.encrypting.retain(|(nick, _)| nick != folded);
    }
    fn is_encrypting(&self, folded: &str) -> bool {
        let now = Instant::now();
        self.encrypting.iter().any(|(nick, until)| nick == folded && now < *until)
    }
    /// DSE-5-3: how to answer a key request. At most 10 key replies a minute, 2 per
    /// requester (host and nick) and 4 per host (R2FX-E: users of one CryptIRC server share
    /// its host); past that the short busy marker, so a genuine partner caught in a flood
    /// holds its message and retries. The busy markers are bounded as well (20 a minute, 2
    /// per requester, 4 per host): every answer costs this connection send budget on the IRC
    /// server, and answering an unbounded flood would let anyone lag it into an "Excess
    /// Flood" disconnect. Beyond both budgets the request is dropped.
    #[cfg(test)]
    fn answer_busy(&mut self, host: &str, rate_limited: impl FnOnce() -> bool) -> KeyAnswer {
        self.answer_busy_at(host, "requester", Instant::now(), rate_limited)
    }
    fn answer_busy_at(&mut self, host: &str, folded: &str, now: Instant, rate_limited: impl FnOnce() -> bool) -> KeyAnswer {
        self.replies.retain(|(_, _, at)| now.saturating_duration_since(*at) < REPLY_WINDOW);
        self.busy_replies.retain(|(_, _, at)| now.saturating_duration_since(*at) < REPLY_WINDOW);
        let over = |list: &[(String, String, Instant)], total: usize| list.len() >= total
            || list.iter().filter(|(h, n, _)| h == host && n == folded).count() >= 2
            || list.iter().filter(|(h, _, _)| h == host).count() >= 4;
        let busy = over(&self.replies, 10) || rate_limited();
        if !busy { self.replies.push((host.to_owned(), folded.to_owned(), now)); return KeyAnswer::Serve; }
        if over(&self.busy_replies, 20) { return KeyAnswer::Drop; }
        self.busy_replies.push((host.to_owned(), folded.to_owned(), now));
        KeyAnswer::Busy
    }
    /// A contact with strong evidence that they use CryptIRC with us (they answered one of
    /// our requests): a bare request of theirs only marks them for REQUEST_EVIDENCE_TTL.
    fn known_contact(&self, folded: &str) -> bool {
        let strong = Instant::now() + REQUEST_EVIDENCE_TTL;
        self.encrypting.iter().any(|(nick, until)| nick == folded && *until > strong)
    }
    /// How to answer a CTCP key request from `host` (nick `folded`). `known`: a contact this
    /// account knows (encrypts the chat on purpose, or they answered our request); `keys`:
    /// the answer would be a key bundle (not "setup"). A key answer that is served holds a
    /// sending slot from here on (taken under the connection lock, so requests that arrive
    /// together can't all pass), released by `release_keys_slot`.
    fn admit_ctcp(&mut self, host: &str, folded: &str, known: bool, keys: bool, now: Instant, rate_limited: impl FnOnce() -> bool) -> KeyAnswer {
        let age = |at: &Instant| now.saturating_duration_since(*at);
        self.answer_targets.retain(|(_, at, _)| age(at) < ANSWER_TARGET_WINDOW);
        self.ctcp_keys.retain(|(_, _, _, at)| age(at) < CTCP_KEYS_HOST_WINDOW);
        self.stranger_starts.retain(|(_, at)| age(at) < ANSWER_TARGET_WINDOW);
        // L-6: a new conversation with a stranger only now and then (see NEW_TARGET_GAP).
        let fresh = !self.answer_targets.iter().any(|(nick, _, _)| nick == folded);
        if fresh && !known && self.answer_targets.iter().any(|(_, at, stranger)| *stranger && age(at) < NEW_TARGET_GAP) {
            return KeyAnswer::Drop;
        }
        // FBL-5-1: and one host only its share of them, however many nicks it uses.
        if fresh && !known && self.stranger_starts.iter().filter(|(h, _)| h == host).count() >= NEW_TARGETS_PER_HOST {
            return KeyAnswer::Drop;
        }
        // Sending now: at most two, one per requester, one stranger, and a stranger never
        // beside another requester from its host.
        let sending = self.ctcp_inflight.len() >= CTCP_KEYS_INFLIGHT
            || self.ctcp_inflight.iter().any(|(h, n, k)| (h == host && (n == folded || !known)) || (!known && !*k));
        // Sent in the window: per requester, per host, and strangers' share of the host.
        let sent = |same: &dyn Fn(&(String, String, bool, Instant)) -> bool| self.ctcp_keys.iter().filter(|entry| same(entry)).count();
        let window_full = sent(&|(h, n, _, _)| h == host && n == folded) >= if known { CTCP_KEYS_PER_CONTACT } else { 1 }
            || sent(&|(h, _, _, _)| h == host) >= CTCP_KEYS_PER_HOST
            || (!known && sent(&|(h, _, k, _)| h == host && !*k) >= CTCP_KEYS_HOST_STRANGERS);
        let keys_busy = keys && (sending || window_full);
        let answer = self.answer_busy_at(host, folded, now, || keys_busy || rate_limited());
        if answer == KeyAnswer::Drop { return answer; }
        if answer == KeyAnswer::Serve && keys { self.ctcp_inflight.push((host.to_owned(), folded.to_owned(), known)); }
        if fresh {
            if self.answer_targets.len() >= ANSWER_TARGETS_MAX { self.answer_targets.remove(0); }
            self.answer_targets.push((folded.to_owned(), now, !known));
            if !known {
                if self.stranger_starts.len() >= ANSWER_TARGETS_MAX { self.stranger_starts.remove(0); }
                self.stranger_starts.push((host.to_owned(), now));
            }
        }
        answer
    }
    /// FBL-5-5: whether to tell the user now that `folded` (someone they don't know) was
    /// sent their keys: once per nick a day, at most KEY_HINTS_PER_HOUR an hour.
    fn key_hint_due(&mut self, folded: &str, now: Instant) -> bool {
        self.key_hints.retain(|(_, at)| now.saturating_duration_since(*at) < ASKED_TTL);
        if self.key_hints.iter().any(|(nick, _)| nick == folded)
            || self.key_hints.iter().filter(|(_, at)| now.saturating_duration_since(*at) < KEY_HINT_WINDOW).count() >= KEY_HINTS_PER_HOUR
        { return false; }
        if self.key_hints.len() >= 64 { self.key_hints.remove(0); }
        self.key_hints.push((folded.to_owned(), now));
        true
    }
    fn release_keys_slot(&mut self, host: &str, folded: &str) {
        if let Some(i) = self.ctcp_inflight.iter().position(|(h, n, _)| h == host && n == folded) { self.ctcp_inflight.remove(i); }
    }
    fn note_keys_sent(&mut self, host: &str, folded: &str, now: Instant) {
        let known = self.ctcp_inflight.iter().any(|(h, n, k)| h == host && n == folded && *k);
        self.ctcp_keys.retain(|(_, _, _, at)| now.saturating_duration_since(*at) < CTCP_KEYS_HOST_WINDOW);
        if self.ctcp_keys.len() >= 64 { self.ctcp_keys.remove(0); }
        self.ctcp_keys.push((host.to_owned(), folded.to_owned(), known, now));
    }
    /// An "unknown CTCP" answer from `from` (naming request `named`, if it names one): marks
    /// our live request to them that has no answer from CryptIRC yet, and brings its deadline
    /// forward to ERRMSG_GRACE. Returns (request, started, new deadline).
    fn note_errmsg(&mut self, mapping: CaseMapping, from: &str, named: Option<&str>, now: Instant) -> Option<(String, Instant, Instant)> {
        let folded = mapping.fold(from);
        let lookup = self.pending.iter_mut().find(|lookup| mapping.fold(&lookup.nick) == folded && now < lookup.deadline
            && lookup.parts.is_none() && !lookup.errmsg && named.is_none_or(|id| id == lookup.req))?;
        lookup.errmsg = true;
        lookup.deadline = lookup.deadline.min(now + ERRMSG_GRACE);
        Some((lookup.req.clone(), lookup.started, lookup.deadline))
    }
    fn note_expired(&mut self, req: String, nick: String, deadline: Instant) {
        self.expired.retain(|entry| entry.deadline.elapsed() < REPLY_WINDOW);
        if deadline.elapsed() >= REPLY_WINDOW { return; }
        if self.expired.len() >= EXPIRED_MAX { self.expired.remove(0); }
        self.expired.push(ExpiredLookup { req, nick, deadline, plaintext_sent: false });
    }

    /// Our live request `id` to `from`: its index, and whether its deadline has passed.
    fn pending_reply(&self, mapping: CaseMapping, from: &str, id: &str, now: Instant) -> Option<(usize, bool)> {
        let from = mapping.fold(from);
        self.pending.iter().enumerate().find_map(|(index, lookup)| {
            (lookup.req == id && mapping.fold(&lookup.nick) == from).then_some((index, now >= lookup.deadline))
        })
    }

    fn complete_timeout(&mut self, index: usize, mapping: Option<CaseMapping>) -> (String, &'static str) {
        let Lookup { req, nick, deadline, parts, errmsg, .. } = self.pending.swap_remove(index);
        // The IRC session ended meanwhile: nothing could arrive any more.
        let Some(mapping) = mapping else { return (req, "reconnecting") };
        let folded = mapping.fold(&nick);
        // Pieces of their answer arrived: their CryptIRC answered, the rest was held up.
        if parts.is_some() { self.note_encrypting(folded.clone()); }
        else if errmsg {
            // (Still recognised as a late answer if their CryptIRC answers after all.)
            self.forget_encrypting(&folded);
            self.note_expired(req.clone(), nick, deadline);
            return (req, "peer-no-cryptirc");
        }
        let known = self.is_encrypting(&folded);
        self.note_expired(req.clone(), nick, deadline);
        (req, if known { "unconfirmed-known" } else { "unconfirmed" })
    }

    fn expired_reply_index(&self, mapping: CaseMapping, nick: &str, req: &str) -> Option<usize> {
        let folded = mapping.fold(nick);
        self.expired.iter().position(|entry| {
            entry.req == req && mapping.fold(&entry.nick) == folded && entry.deadline.elapsed() < REPLY_WINDOW
        })
    }

    /// Adds one piece of a CTCP key answer to request `index`. Only a live request of ours
    /// gets here, so a stranger can't make this server hold anything; per request at most
    /// MAX_CTCP_CHUNKS pieces and MAX_CTCP_BUNDLE bytes are kept.
    fn add_chunk(&mut self, index: usize, part: usize, count: usize, hash: &str, data: &str) -> ChunkStep {
        if count == 0 || count > MAX_CTCP_CHUNKS || part == 0 || part > count || hash.len() != CTCP_HASH_LEN
            || !hash.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || data.is_empty() || data.len() > MAX_CHUNK_DATA || !data.bytes().all(|b| (0x21..=0x7e).contains(&b))
        { return ChunkStep::Bad; }
        let lookup = &mut self.pending[index];
        let parts = lookup.parts.get_or_insert_with(|| Reassembly { count, hash: hash.to_owned(), chunks: vec![None; count], bytes: 0 });
        if parts.count != count || parts.hash != hash { return ChunkStep::Bad; }
        match &parts.chunks[part - 1] {
            // IRC can deliver a line twice (a bouncer, a resend): the same piece is ignored.
            Some(old) if old == data => return ChunkStep::Wait,
            Some(_) => return ChunkStep::Bad,
            None => {}
        }
        if parts.bytes + data.len() > MAX_CTCP_BUNDLE { return ChunkStep::Bad; }
        parts.bytes += data.len();
        parts.chunks[part - 1] = Some(data.to_owned());
        // Each piece shows the answer is on its way: wait a while longer (within the cap).
        let now = Instant::now();
        lookup.deadline = lookup.deadline.max((now + CTCP_CHUNK_TTL).min(lookup.started + CTCP_MAX_TTL));
        if parts.chunks.iter().any(Option::is_none) { return ChunkStep::Wait; }
        let whole: String = parts.chunks.iter().flatten().map(String::as_str).collect();
        if ctcp_hash(whole.as_bytes()) != parts.hash { return ChunkStep::Bad; }
        ChunkStep::Done(whole)
    }

    /// Whether a key request refused by PM protection may be logged now: at most
    /// PM_REFUSAL_LOGS a minute per IRC session, so a stranger's flood can't fill the log.
    fn log_pm_refusal(&mut self, now: Instant) -> bool {
        self.pm_refusal_logs.retain(|at| now.saturating_duration_since(*at) < REPLY_WINDOW);
        if self.pm_refusal_logs.len() >= PM_REFUSAL_LOGS { return false; }
        self.pm_refusal_logs.push(now);
        true
    }

    /// FB2-5-7: past the time in which a bouncer plays back old lines (see CTCP_SETTLE), for a
    /// line irc-core read at `received` (unix seconds, the same clock as `live_since`).
    fn settled(&self, received: i64) -> bool {
        self.live_since.is_none_or(|since| received.saturating_sub(since) >= CTCP_SETTLE.as_secs() as i64)
    }

    fn note_asked(&mut self, req: String, folded: String) {
        self.asked.retain(|(_, _, at)| at.elapsed() < ASKED_TTL);
        if self.asked.len() >= ASKED_MAX { self.asked.remove(0); }
        self.asked.push((req, folded, Instant::now()));
    }
    /// T2: the next place in the order of paced CTCP lines (taken where the lines are queued).
    fn paced_turn(&mut self) -> PacedTurn {
        let (done, next) = tokio::sync::oneshot::channel();
        PacedTurn { after: self.paced_tail.replace(next), _done: done }
    }
    fn take_asked(&mut self, req: &str, folded: &str) -> bool {
        self.asked.retain(|(_, _, at)| at.elapsed() < ASKED_TTL);
        let Some(index) = self.asked.iter().position(|(id, nick, _)| id == req && nick == folded) else { return false };
        self.asked.remove(index);
        true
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

fn live(c: &IrcConnection) -> bool { c.connected && c.registered }

/// FB2-5-7: the IRC session registered just now (a live 001, read by irc-core at `received`,
/// unix seconds): lines a bouncer plays back arrive in the next CTCP_SETTLE.
pub(crate) fn note_live_registration(c: &mut IrcConnection, received: i64) {
    c.e2e_bridge.live_since = Some(received);
}

pub(crate) fn observed_encrypting(c: &IrcConnection, nick: &str) -> bool {
    live(c) && c.e2e_bridge.is_encrypting(&c.casemapping.fold(nick))
}

fn observe_encrypting_peer(state: &AppState, username: &str, c: &mut IrcConnection, nick: &str, ttl: Duration) {
    let mapping = c.casemapping;
    let folded = mapping.fold(nick);
    let newly_known = c.e2e_bridge.note_encrypting_for(folded.clone(), ttl);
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

/// An answer can reach the connection lock after the deadline but before the timer
/// task. Both paths can finish the timeout, under the same lock.
fn finish_timeout(state: &AppState, username: &str, c: &mut IrcConnection, index: usize, registration: u64) {
    let mapping = (live(c) && c.registration_epoch == registration).then_some(c.casemapping);
    let (req, reason) = c.e2e_bridge.complete_timeout(index, mapping);
    state.send_to_user(username, ServerEvent::E2EBundleMissing { conn_id: c.conn_id.clone(), req, reason });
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

fn ctcp_hash(bytes: &[u8]) -> String {
    let mut hash = URL_SAFE_NO_PAD.encode(Sha256::digest(bytes));
    hash.truncate(CTCP_HASH_LEN);
    hash
}

/// The data bytes that fit in one key line to `to`, so the relayed line
/// (`:nick!user@host NOTICE to :…`) stays CTCP_LINE_MARGIN under the IRC limit.
fn ctcp_chunk_room(own_nick: &str, self_userhost: &str, to: &str) -> usize {
    let uh = if self_userhost.is_empty() { UNKNOWN_USERHOST_LEN } else { self_userhost.len() + 10 };
    let prefix = 1 + own_nick.len() + 1 + uh + 1;
    let fixed = prefix + "NOTICE ".len() + to.len() + " :\x01CRYPTIRC 1 K ".len() + 32 + " 24/24 ".len() + CTCP_HASH_LEN + " \x01".len();
    cryptirc::irc_daemon::OUT_MSG_MAX.saturating_sub(fixed + CTCP_LINE_MARGIN).clamp(MIN_CHUNK_DATA, MAX_CHUNK_DATA)
}

/// The NOTICE lines carrying the bundle JSON `json` (printable ASCII, see `fit_bundle`).
fn ctcp_key_lines(to: &str, id: &str, json: &str, room: usize) -> Vec<String> {
    let hash = ctcp_hash(json.as_bytes());
    let pieces: Vec<&str> = json.as_bytes().chunks(room).map(|piece| std::str::from_utf8(piece).unwrap_or("")).collect();
    let count = pieces.len();
    pieces.iter().enumerate()
        .map(|(i, piece)| format!("NOTICE {to} :\x01{CTCP_VERB} {CTCP_VERSION} K {id} {}/{count} {hash} {piece}\x01", i + 1))
        .collect()
}

fn ctcp_status_line(to: &str, id: &str, status: &str) -> String {
    format!("NOTICE {to} :\x01{CTCP_VERB} {CTCP_VERSION} S {id} {status}\x01")
}

/// A parsed `CRYPTIRC` CTCP body.
#[derive(Debug, PartialEq, Eq)]
enum Ctcp<'a> {
    Request { id: &'a str, pq: bool, f1: bool },
    Chunk { id: &'a str, part: usize, count: usize, hash: &'a str, data: &'a str },
    Status { id: &'a str, status: &'a str },
    Ready { id: &'a str },
    /// Another version or kind, or malformed: consumed and ignored.
    Other,
}

/// The body of a `\x01CRYPTIRC …\x01` CTCP (any case), or None for every other text.
fn ctcp_body(text: &str) -> Option<&str> {
    let body = text.strip_prefix('\x01')?;
    let body = body.strip_suffix('\x01').unwrap_or(body);
    let verb = body.split(' ').next()?;
    verb.eq_ignore_ascii_case(CTCP_VERB).then_some(body)
}

/// An "unknown CTCP" answer to our CRYPTIRC request from a client that isn't CryptIRC.
fn ctcp_errmsg(text: &str) -> bool {
    let Some(body) = text.strip_prefix('\x01') else { return false };
    let (verb, rest) = body.split_once(' ').unwrap_or((body, ""));
    verb.trim_end_matches('\x01').eq_ignore_ascii_case("ERRMSG") && rest.to_ascii_uppercase().contains(CTCP_VERB)
}

/// A line CryptIRC handles itself and never shows, logs or counts.
pub(crate) fn is_ctcp_line(text: &str) -> bool {
    ctcp_body(text).is_some() || ctcp_errmsg(text)
}

/// FBL-5-7: whether a line that `is_ctcp_line` is consumed (never shown, logged or counted).
/// It used to be every PRIVMSG / NOTICE whose text started with the CTCP name, for any
/// target, so `PRIVMSG #chan :\x01CRYPTIRC anything` was invisible to every CryptIRC user in
/// the channel and to their logs. Now only a well-formed key-exchange line that travels
/// between this user and one other person: to our nick, or our own line to someone as the
/// IRC server echoes it back (echo-message); in this version's format a request as PRIVMSG
/// and an answer as NOTICE, or a complete CTCP of a later format version, or an "unknown
/// CTCP" NOTICE answering our request. Everything else is an ordinary line for the caller.
pub(crate) fn swallows_ctcp(c: &IrcConnection, from: &str, target: &str, text: &str, notice: bool, replayed: bool) -> bool {
    let mapping = c.casemapping;
    let own = mapping.fold(&c.echo_nick(replayed));
    let to_us = mapping.fold(target) == own;
    let own_echo = mapping.fold(from) == own && valid_nick(target);
    if !(to_us || own_echo) { return false; }
    if ctcp_errmsg(text) { return notice; }
    let Some(body) = ctcp_body(text).filter(|_| text.len() > 1 && text.ends_with('\x01')) else { return false };
    match parse_ctcp(body) {
        Ctcp::Request { .. } => !notice,
        Ctcp::Chunk { .. } | Ctcp::Status { .. } | Ctcp::Ready { .. } => notice,
        Ctcp::Other => {
            // Another format version: `CRYPTIRC <version> <kind> <request id> …`, printable.
            let mut words = body.split(' ');
            let (_, Some(version), Some(kind), Some(id)) = (words.next(), words.next(), words.next(), words.next()) else { return false };
            version != CTCP_VERSION && (1..=3).contains(&version.len()) && version.bytes().all(|b| b.is_ascii_digit())
                && (1..=8).contains(&kind.len()) && kind.bytes().all(|b| b.is_ascii_alphanumeric())
                && valid_id(id) && body.bytes().all(|b| (0x20..=0x7e).contains(&b))
        }
    }
}

fn parse_ctcp(body: &str) -> Ctcp<'_> {
    let mut words = body.split(' ');
    let (_, Some(CTCP_VERSION), Some(kind), Some(id)) = (words.next(), words.next(), words.next(), words.next()) else { return Ctcp::Other };
    if !valid_id(id) { return Ctcp::Other; }
    let rest: Vec<&str> = words.collect();
    match (kind, rest.as_slice()) {
        // Words after the flags are for later versions of the format: ignored, except F1
        // (0.5.49: the requester reads f1).
        ("Q", [flags, more @ ..]) => Ctcp::Request { id, pq: *flags == "PQ", f1: more.contains(&CTCP_F1) },
        ("K", [position, hash, data]) => {
            let Some((part, count)) = position.split_once('/') else { return Ctcp::Other };
            let (Ok(part), Ok(count)) = (part.parse::<usize>(), count.parse::<usize>()) else { return Ctcp::Other };
            Ctcp::Chunk { id, part, count, hash, data }
        }
        ("S", [status]) => Ctcp::Status { id, status },
        ("R", []) => Ctcp::Ready { id },
        _ => Ctcp::Other,
    }
}

/// Asks `nick` for their keys, over CTCP. `explicit`: the chat is encrypted on purpose, or
/// the contact is already known to use CryptIRC (pinned identity, saved session). Without
/// it nothing is sent (Ok(false): the browser treats the contact as an ordinary IRC user):
/// a CTCP request is visible to people who don't use CryptIRC, so CryptIRC never probes by
/// itself.
pub(crate) async fn request(state: &AppState, username: &str, conn: Arc<Mutex<IrcConnection>>, nick: &str, id: &str, explicit: bool) -> Result<bool, &'static str> {
    if !explicit { return Ok(false); }
    let mut c = conn.lock().await;
    if !live(&c) { return Err("unavailable"); }
    let mapping = c.casemapping;
    if !valid_nick(nick) || !valid_id(id) || mapping.fold(nick) == mapping.fold(&c.nick) {
        return Err("unavailable");
    }
    if c.e2e_bridge.pending.len() >= 16 || c.e2e_bridge.pending.iter().any(|lookup| lookup.req == id) {
        return Err("unavailable");
    }
    // One request per contact at a time (another tab or device of this account may be asking).
    if c.e2e_bridge.pending.iter().any(|lookup| mapping.fold(&lookup.nick) == mapping.fold(nick)) {
        return Err("rate-limited");
    }
    if state.auth.check_ws_kdf_rate_limit(username, "e2e_bundle").is_err() { return Err("rate-limited"); }
    let line = format!("PRIVMSG {nick} :\x01{CTCP_VERB} {CTCP_VERSION} Q {id} PQ {CTCP_F1}\x01");
    // Counted toward the flood allowance by send_raw (a request the user's chat asked for).
    c.send_raw(&line).await.map_err(|_| "unavailable")?;
    let now = Instant::now();
    let deadline = now + CTCP_FIRST_TTL;
    let registration = c.registration_epoch;
    let req = id.to_owned();
    c.e2e_bridge.pending.push(Lookup { req: req.clone(), nick: nick.to_owned(), started: now, deadline, parts: None, errmsg: false });
    // The user started encryption with them: they are no stranger to PM protection's key
    // answers any more (their CryptIRC may ask for ours to answer or restart this chat).
    note_talked(username, &c.conn_id, nick);
    drop(c);
    watch_lookup(state, username, conn, req, now, deadline, registration);
    Ok(true)
}

/// Ends request `req` (started at `started`) once its deadline has passed, unless it was
/// answered first. The deadline can move later (pieces arrive) or earlier (ERRMSG_GRACE).
fn watch_lookup(state: &AppState, username: &str, conn: Arc<Mutex<IrcConnection>>, req: String, started: Instant, wake: Instant, registration: u64) {
    let state = state.clone();
    let username = username.to_owned();
    tokio::spawn(async move {
        let mut wake = wake;
        loop {
            tokio::time::sleep_until(tokio::time::Instant::from_std(wake)).await;
            let mut c = conn.lock().await;
            let Some(i) = c.e2e_bridge.pending.iter().position(|lookup| lookup.req == req && lookup.started == started) else { return };
            // Pieces of the answer arrived: it waits longer.
            let due = c.e2e_bridge.pending[i].deadline;
            if Instant::now() < due { wake = due; continue; }
            finish_timeout(&state, &username, &mut c, i, registration);
            return;
        }
    });
}

/// The IRC session of `c` ended (disconnect, reconnect, or replaced by another one): our key
/// requests on it can't be answered any more. The browser is told at once instead of
/// waiting for the timeout. Call before the session state is reset.
pub(crate) fn abandon_lookups(state: &AppState, username: &str, c: &mut IrcConnection) {
    let reqs: Vec<String> = c.e2e_bridge.pending.drain(..).map(|lookup| lookup.req).collect();
    report_abandoned(state, username, &c.conn_id, reqs);
}

/// The request IDs `c` is waiting on (to report them with `report_abandoned` when a reset
/// happens deeper down).
pub(crate) fn pending_requests(c: &IrcConnection) -> Vec<String> {
    c.e2e_bridge.pending.iter().map(|lookup| lookup.req.clone()).collect()
}

pub(crate) fn report_abandoned(state: &AppState, username: &str, conn_id: &str, reqs: Vec<String>) {
    for req in reqs {
        state.send_to_user(username, ServerEvent::E2EBundleMissing { conn_id: conn_id.to_owned(), req, reason: "reconnecting" });
    }
}

/// Stop a key request when the live IRC server reports a missing nickname.
pub(crate) fn refuse_offline_lookup(state: &AppState, username: &str, c: &mut IrcConnection, line: &IrcLine) {
    let _ = refuse_lookup(state, username, c, line, "peer-offline");
}

/// BUG5-B (P15): the numeric with which an IRC server refuses a private message to a user
/// who blocks it, as the reason a key request to them is reported with: caller ID (+g,
/// ratbox/hybrid/Solanum 716), registered-only private messages (+R: Ergo 477, Solanum and
/// bahamut 486), or another per-user block (531, UnrealIRCd/InspIRCd).
pub(crate) fn blocked_pm_reason(command: &str) -> Option<&'static str> {
    match command {
        "716" => Some("peer-callerid"),
        "477" | "486" => Some("peer-regonly"),
        "531" => Some("peer-refused"),
        _ => None,
    }
}

/// BUG5-B (P15): whether the chat with `nick` should be told about a blocked-PM refusal now
/// (at most once a minute per nick).
pub(crate) fn note_refusal_shown(c: &mut IrcConnection, nick: &str) -> bool {
    let folded = c.casemapping.fold(nick);
    let now = Instant::now();
    let bridge = &mut c.e2e_bridge;
    bridge.refusal_notes.retain(|(_, at)| now.saturating_duration_since(*at) < REPLY_WINDOW);
    if bridge.refusal_notes.iter().any(|(n, _)| n == &folded) { return false; }
    if bridge.refusal_notes.len() >= 64 { bridge.refusal_notes.remove(0); }
    bridge.refusal_notes.push((folded, now));
    true
}

/// BUG5-B (P16): the user sent the server's caller-ID `ACCEPT nick[,nick…]` (`-nick` takes
/// one back): those nicks may message them, so their key requests count as a known contact's.
pub(crate) fn note_accept_command(c: &mut IrcConnection, list: &str) {
    let mapping = c.casemapping;
    for entry in list.split(',').map(str::trim).filter(|e| !e.is_empty() && *e != "*") {
        let (remove, nick) = match entry.strip_prefix('-') { Some(n) => (true, n), None => (false, entry) };
        if !valid_nick(nick) { continue; }
        let folded = mapping.fold(nick);
        let accepted = &mut c.e2e_bridge.accepted;
        accepted.retain(|n| n != &folded);
        if !remove {
            if accepted.len() >= 128 { accepted.remove(0); }
            accepted.push(folded);
        }
    }
}

#[cfg(test)]
pub(crate) fn accepted_for_test(c: &IrcConnection, nick: &str) -> bool { c.e2e_bridge.accepted.contains(&c.casemapping.fold(nick)) }
/// Forgets which requesters were answered (the new-conversation gap), for tests that send
/// several strangers' requests one after the other.
#[cfg(test)]
pub(crate) fn forget_answers_for_test(c: &mut IrcConnection) {
    c.e2e_bridge.answer_targets.clear();
    c.e2e_bridge.stranger_starts.clear();
    c.e2e_bridge.replies.clear();
    c.e2e_bridge.busy_replies.clear();
}

/// Stop our key requests to the nick a live server numeric names (params: our nick, theirs):
/// they are told `reason` at once instead of waiting for the timeout.
/// Returns whether a request ended.
pub(crate) fn refuse_lookup(state: &AppState, username: &str, c: &mut IrcConnection, line: &IrcLine, reason: &'static str) -> bool {
    if !live(c) || line.tags.contains_key("batch")
        || !line.prefix.as_deref().is_some_and(|prefix| !prefix.is_empty() && !prefix.contains(['!', '@']))
    { return false; }
    let [recipient, nick, ..] = line.params.as_slice() else { return false };
    let mapping = c.casemapping;
    if !valid_nick(nick) || mapping.fold(recipient) != mapping.fold(&c.nick) { return false; }
    let before = c.e2e_bridge.pending.len();
    let target = mapping.fold(nick);
    let now = Instant::now();
    let conn_id = &c.conn_id;
    // A bare 401 identifies the nick, but carries no request ID. Leave all
    // other lookups on this connection untouched.
    c.e2e_bridge.pending.retain(|lookup| {
        if lookup.deadline <= now || mapping.fold(&lookup.nick) != target { return true; }
        state.send_to_user(username, ServerEvent::E2EBundleMissing {
            conn_id: conn_id.clone(), req: lookup.req.clone(), reason,
        });
        false
    });
    c.e2e_bridge.pending.len() < before
}

/// BUG5-B (P16): `from` (on `conn_id`) is a contact of `username`'s by what the server
/// stores for the account: a saved Signal session with them, or PM protection's allow list
/// (the synced preferences, as app.js isPmAllowedFor reads them; the push copy of it exists
/// only while push is on). (decide() uses the same tests, with the settings loaded once.)
#[cfg(test)]
pub(crate) async fn requester_is_contact(state: &AppState, username: &str, conn_id: &str, from: &str) -> bool {
    has_saved_session(state, username, conn_id, from).await || pm_allow_listed_any(&pm_copies(state, username).await, conn_id, from)
}

async fn has_saved_session(state: &AppState, username: &str, conn_id: &str, from: &str) -> bool {
    let peer = crate::dm_peer_key(conn_id, from);
    state.e2e_store.session_peers(username).await
        .is_ok_and(|peers| peers.iter().any(|p| crate::e2e::DmPolicy::listed(std::slice::from_ref(p), &peer)))
}

/// The copies of the account's PM protection settings this server has: the push copy
/// (`PUT /push/settings`, filled only while push is on) and the synced preferences, or while
/// the vault is locked what they last showed (notifications::synced_pm_fallback).
pub(crate) async fn pm_copies(state: &AppState, username: &str) -> Vec<crate::notifications::NotifPrefs> {
    let mut copies = vec![state.notifier.load_prefs(username).await];
    // Highlight words only from preferences read within one unlocked session of the vault
    // (not an old unencrypted file read while locked, not a read a lock and unlock overtook).
    let epoch = state.crypto.lock_epoch(username);
    let session = state.notifier.highlight_session(username);
    let was_unlocked = state.crypto.is_unlocked(username).await;
    // (While the vault is locked, preferences::load can still read an old unencrypted
    // preferences file: PM Protection uses it as before; highlight words are never taken from
    // it, see below.)
    match crate::preferences::load(state, username).await {
        Ok(fields) => {
            let synced = crate::notifications::pm_prefs_from_synced(&fields);
            state.notifier.note_synced_pm(username, synced.clone()).await;
            if was_unlocked && state.crypto.is_unlocked(username).await && state.crypto.lock_epoch(username) == epoch {
                state.notifier.note_highlight_words(username, session, &fields);
            }
            copies.push(synced);
        }
        Err(_) => match state.notifier.synced_pm_fallback(username).await {
            Some(last) => copies.push(last),
            // FBL-5-3: the settings exist but can't be read (vault locked) and nothing
            // recorded what they last said. "Unknown" used to count as "off", so a
            // stranger's request was answered although protection was on. Now it counts as
            // on until the settings are readable again (the record is written at every
            // unlock): strangers get no answer meanwhile, people the account knows still do.
            None => copies.push(pm_state_unknown()),
        },
    }
    copies
}

/// PM protection on for every network, nobody on its allow list (see `pm_copies`).
fn pm_state_unknown() -> crate::notifications::NotifPrefs {
    let mut prefs = crate::notifications::NotifPrefs::default();
    prefs.pm_protect.enabled = true;
    prefs
}

fn pm_allow_listed_any(copies: &[crate::notifications::NotifPrefs], conn_id: &str, nick: &str) -> bool {
    copies.iter().any(|p| crate::notifications::pm_allow_listed(p, conn_id, nick))
}

/// Owner's decision (0.5.49): a CTCP key request is left wholly unanswered when PM protection
/// treats the requester as a stranger: protection is on for this network and they are not on
/// its allow list, by the very test private messages are held to
/// (notifications::pm_protect_stranger; deliver-first does not apply, a key request is never
/// the stranger's free first message), in either copy of the settings (`pm_copies`), and
/// nothing else shows that the user knows them (`known`: a chat encrypted on purpose, a saved
/// Signal session, they answered our key request, caller-ID ACCEPT, or the user wrote to them
/// or asked them for keys, see `talked_to`). With protection off nothing changes.
pub(crate) fn pm_protect_refuses(copies: &[crate::notifications::NotifPrefs], conn_id: &str, nick: &str, known: bool) -> bool {
    !known && copies.iter().any(|p| crate::notifications::pm_protect_stranger(p, conn_id, nick))
        && !pm_allow_listed_any(copies, conn_id, nick)
}

/// People the user wrote to in private (their own line logged, see irc::log_line_as) or asked
/// for keys (`request`), per account and network, since this web server started. The
/// conversation's history covers earlier ones (`talked_to`). Keyed by lower-cased nick, as PM
/// protection's allow list is.
#[derive(Default)]
struct TalkBook {
    talked: HashMap<String, Instant>,
    /// Answers from the history (nick, when, a line of the user's was found).
    probed: Vec<(String, Instant, bool)>,
    /// Looks of the last minute (requester host, when): FB2-5-5.
    probe_times: Vec<(String, Instant)>,
}

fn talk_books() -> &'static std::sync::Mutex<HashMap<String, TalkBook>> {
    static BOOKS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, TalkBook>>> = std::sync::OnceLock::new();
    BOOKS.get_or_init(Default::default)
}

fn talk_key(username: &str, conn_id: &str) -> String { format!("{username}\0{conn_id}") }

/// The user wrote to `nick` in private (or asked them for keys) on `conn_id`.
pub(crate) fn note_talked(username: &str, conn_id: &str, nick: &str) {
    if !valid_nick(nick) { return; }
    let Ok(mut books) = talk_books().lock() else { return };
    let book = books.entry(talk_key(username, conn_id)).or_default();
    let now = Instant::now();
    if book.talked.len() >= TALKED_MAX && !book.talked.contains_key(&nick.to_lowercase()) {
        if let Some(oldest) = book.talked.iter().min_by_key(|(_, at)| **at).map(|(n, _)| n.clone()) { book.talked.remove(&oldest); }
    }
    book.talked.insert(nick.to_lowercase(), now);
}

/// What the talk book says about `nick`: Some(answer) when known (the user wrote to them, or a
/// recent look in the history); None: the history should be looked at, and Some(false) also
/// when the looks of the last minute are used up (a flood of strangers stays unanswered):
/// FB2-5-5, those of the requester's `host`, or of everyone.
fn talk_book_says(username: &str, conn_id: &str, nick: &str, host: &str, now: Instant) -> Option<bool> {
    let Ok(mut books) = talk_books().lock() else { return Some(false) };
    let book = books.entry(talk_key(username, conn_id)).or_default();
    let lc = nick.to_lowercase();
    if book.talked.contains_key(&lc) { return Some(true); }
    book.probed.retain(|(_, at, _)| now.saturating_duration_since(*at) < TALK_PROBE_TTL);
    if let Some((_, _, found)) = book.probed.iter().find(|(n, _, _)| n == &lc) { return Some(*found); }
    book.probe_times.retain(|(_, at)| now.saturating_duration_since(*at) < Duration::from_secs(60));
    if book.probe_times.len() >= TALK_PROBES_PER_MIN
        || book.probe_times.iter().filter(|(h, _)| h == host).count() >= TALK_PROBES_PER_HOST { return Some(false); }
    book.probe_times.push((host.to_owned(), now));
    None
}

fn note_probe(username: &str, conn_id: &str, nick: &str, found: bool, now: Instant) {
    let Ok(mut books) = talk_books().lock() else { return };
    let book = books.entry(talk_key(username, conn_id)).or_default();
    if book.probed.len() >= TALK_PROBES_MAX { book.probed.remove(0); }
    book.probed.push((nick.to_lowercase(), now, found));
}

/// Whether the user has talked to `nick` on `conn_id`: wrote to them (or asked them for keys)
/// since this server started, or their private conversation's history holds a line of the
/// user's (needs the vault open; at most TALK_PROBES_PER_MIN looks a minute, TALK_PROBES_PER_HOST
/// of them for the requester host `host`, answers kept TALK_PROBE_TTL).
async fn talked_to(state: &AppState, username: &str, conn_id: &str, nick: &str, host: &str) -> bool {
    let now = Instant::now();
    if let Some(known) = talk_book_says(username, conn_id, nick, host, now) { return known; }
    let found = state.logger.has_user_line(username, conn_id, nick, TALK_SCAN_LINES).await;
    note_probe(username, conn_id, nick, found, now);
    found
}

/// How a key request is answered.
enum Answer { Keys(Box<FetchedBundle>), Busy, Setup, Unavailable }

/// `slot`: a key-sending slot was taken for this request (see `Bridge::admit_ctcp`).
/// `folded`: the requester's nick as the budgets count it (with `requester`, its host).
/// `contact`: someone this account knows (the budgets' `known`) or wrote to (FBL-5-2, FBL-5-5).
struct Decision { answer: Answer, registration: u64, needs_setup: bool, opted_out: bool, slot: bool, folded: String, contact: bool }

/// How to answer a CTCP key request: the budgets (DSE-5-3, M-1, L-6, see `admit_ctcp`), the
/// account's opt-in, and the target-wide one-time prekey budget. None: dropped (beyond every
/// budget, or a new conversation with a stranger too soon).
async fn decide(state: &AppState, username: &str, conn: &Mutex<IrcConnection>, from: &str, requester: &str, wants_pq: bool) -> Option<Decision> {
    let own_conn = conn.lock().await.conn_id.clone();
    let peer = crate::dm_peer_key(&own_conn, from);
    let pm = pm_copies(state, username).await;
    // Public prekeys can be served with the vault locked. A remote request uses
    // the same target-wide OTPK budget as local requests.
    // Encryption for private messages is opt-in: an account that has not turned it
    // on answers like one without encryption, and is not asked to set it up.
    // Their settings can't be read now: no answer at all (no keys, no "setup").
    let opted_out = match state.e2e_store.encryption_admission(username, &peer).await {
        crate::e2e::Admission::Accepted => false,
        crate::e2e::Admission::Declined => true,
        crate::e2e::Admission::Unavailable => return None,
    };
    // A chat this account encrypts on purpose: the requester is someone it knows.
    let explicit = state.e2e_store.dm_policy(username).await.explicit_for(&peer);
    // BUG5-B (P16): so is someone this account already has a saved Signal session with (a
    // chat set up earlier, maybe turned off and on again on their side since), or someone the
    // user allowed to message them (PM protection's allow list). Without this, turning a chat
    // off and on again within CTCP_KEYS_HOST_WINDOW was answered "busy" for five minutes: a
    // requester this account doesn't know gets one key bundle per window.
    let contact = explicit || has_saved_session(state, username, &own_conn, from).await || pm_allow_listed_any(&pm, &own_conn, from);
    let mut c = conn.lock().await;
    let folded = c.casemapping.fold(from);
    let mut known = contact || c.e2e_bridge.known_contact(&folded) || c.e2e_bridge.accepted.contains(&folded);
    // PM protection: a stranger's request gets no answer at all, before anything else is
    // noted or budgeted (see pm_protect_refuses). Someone the user talked to is let through,
    // and counts as known for the budgets too.
    if pm_protect_refuses(&pm, &own_conn, from, known) {
        drop(c);
        let talked = talked_to(state, username, &own_conn, from, requester).await;
        c = conn.lock().await;
        if !talked {
            if c.e2e_bridge.log_pm_refusal(Instant::now()) {
                tracing::debug!(%folded, known, opted_out, answer = ?KeyAnswer::RefusedPmProtect, "CTCP key request");
            }
            return None;
        }
        known = true;
    }
    // R1-01: their CryptIRC asked for our keys, so they use encryption with us
    // (DSE-5-6: for REQUEST_EVIDENCE_TTL only; anyone can send a bare request).
    observe_encrypting_peer(state, username, &mut c, from, REQUEST_EVIDENCE_TTL);
    let answer = c.e2e_bridge.admit_ctcp(requester, &folded, known, !opted_out, Instant::now(),
        || state.auth.check_ws_kdf_rate_limit(username, "e2e_bridge").is_err());
    tracing::debug!(%folded, known, opted_out, ?answer, "CTCP key request");
    if answer == KeyAnswer::Drop { return None; }
    let busy = answer == KeyAnswer::Busy;
    let slot = !busy && !opted_out;
    let registration = c.registration_epoch;
    drop(c);
    // The post-quantum prekey goes only to a requester that said it can take it.
    // FBL-5-4: a requester this account knows draws on its own small reserve of one-time
    // prekeys first (e2e.rs OTPK_KNOWN_RESERVE_PER_TARGET_WINDOW), so strangers who used up
    // the shared IRC budget cannot leave a contact without one.
    let fetched = if busy || opted_out { None }
        else if known { state.e2e_store.fetch_bundle(username, &format!("{}{folded}!{requester}", crate::e2e::OTPK_IRC_KNOWN_PREFIX)).await }
        else { state.e2e_store.fetch_bundle(username, &format!("@irc:{requester}")).await };
    let bundle = fetched.map(|mut b| { if !wants_pq { b.pq_prekey = None; } b });
    // FBL-5-2 / FBL-5-5: someone the user wrote to is a contact too (for the prompt's own
    // budget, and so that no "someone you don't know" hint is shown for them).
    let contact = known || ((opted_out || bundle.is_some()) && talked_to(state, username, &own_conn, from, requester).await);
    let needs_setup = opted_out || (bundle.is_none() && state.e2e_store.needs_bundle_setup(username).await);
    if bundle.is_some() {
        let remaining = state.e2e_store.otpk_count(username).await;
        if remaining < 10 && crate::otpk_low_should_notify(username) {
            state.send_to_user(username, ServerEvent::E2EOTPKLow { remaining });
        }
    }
    let answer = if busy && !needs_setup { Answer::Busy }
        else if let Some(bundle) = bundle { Answer::Keys(Box::new(bundle)) }
        else if needs_setup { Answer::Setup }
        else { Answer::Unavailable };
    Some(Decision { answer, registration, needs_setup, opted_out, slot, folded, contact })
}

/// The bundle encoded by `encode`, without its post-quantum prekey when the result would
/// be too large with it (the classic bundle still works). None: too large either way.
fn fit_bundle(mut bundle: FetchedBundle, encode: impl Fn(&FetchedBundle) -> Option<String>, max_pq: usize, max_classic: usize) -> Option<String> {
    let mut payload = encode(&bundle);
    if bundle.pq_prekey.is_some() && payload.as_ref().is_none_or(|p| p.len() > max_pq) {
        bundle.pq_prekey = None;
        payload = encode(&bundle);
    }
    let limit = if bundle.pq_prekey.is_some() { max_pq } else { max_classic };
    payload.filter(|p| p.len() <= limit)
}

/// The bundle as one line of JSON for the CTCP answer (printable ASCII only: it is split
/// at any byte).
#[cfg(test)]
fn ctcp_json(bundle: &FetchedBundle) -> Option<String> { ctcp_json_caps(bundle, false) }

/// The same, with `"caps":["f1"]` for a requester that said it reads f1 (0.5.49). It counts
/// toward MAX_CTCP_BUNDLE like the rest, so the answer still fits every requester's limits;
/// when only the flag would not fit, it is left out (never the post-quantum prekey for it).
fn ctcp_json_caps(bundle: &FetchedBundle, f1: bool) -> Option<String> {
    let plain = serde_json::to_string(bundle).ok()?;
    let json = if f1 {
        let mut value = serde_json::to_value(bundle).ok()?;
        value.as_object_mut()?.insert("caps".into(), serde_json::json!([CAP_F1]));
        serde_json::to_string(&value).ok().filter(|j| j.len() <= MAX_CTCP_BUNDLE || plain.len() > MAX_CTCP_BUNDLE).unwrap_or(plain)
    } else { plain };
    Some(json).filter(|json| json.bytes().all(|b| (0x21..=0x7e).contains(&b)))
}

/// Whether a key answer's JSON says the contact's CryptIRC reads f1 (`"caps":["f1"]`).
fn bundle_reads_f1(json: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(json).ok()
        .and_then(|v| v.get("caps")?.as_array().map(|caps| caps.iter().any(|c| c.as_str() == Some(CAP_F1))))
        .unwrap_or(false)
}

/// A `CRYPTIRC` CTCP (or an "unknown CTCP" answer to ours): handled here and never shown,
/// logged, counted or answered with an error. `live`: a line the IRC server sent now (not
/// playback of irc-core's buffer, not in a batch); `age`: how many seconds its server-time
/// tag is older than its arrival (FB2-5-7, see CTCP_FRESH_SECS); `received`: when irc-core
/// read it (unix seconds, see `Bridge::live_since`).
pub(crate) async fn receive_ctcp(state: &AppState, username: &str, conn: &Arc<Mutex<IrcConnection>>, line: &IrcLine, notice: bool, live_line: bool, age: i64, received: i64) {
    let (Some(target), Some(text)) = (line.params.first(), line.params.get(1)) else { return };
    let from = nick_from_prefix(&line.prefix);
    // Only from a user (the IRC server vouches for nick and host) to us, never from ourselves.
    let Some((_, host)) = line.prefix.as_deref().filter(|p| p.contains('!')).and_then(|p| p.rsplit_once('@')) else { return };
    if !live_line || !valid_nick(&from) { return; }
    let mut clock_off = None;
    {
        let c = conn.lock().await;
        let mapping = c.casemapping;
        if !live(&c) || mapping.fold(target) != mapping.fold(&c.nick) || mapping.fold(&from) == mapping.fold(&c.nick) { return; }
        // FB2-5-7: an old tag drops a request (or an "unknown CTCP" reply) only while a bouncer
        // may be playing back; an answer counts by its request ID alone.
        if age > CTCP_FRESH_SECS {
            let answer = notice && !ctcp_errmsg(text) && ctcp_body(text).map(parse_ctcp)
                .is_some_and(|ctcp| matches!(ctcp, Ctcp::Chunk { .. } | Ctcp::Status { .. } | Ctcp::Ready { .. }));
            let settled = c.e2e_bridge.settled(received);
            if !answer && !settled { return; }
            if settled { clock_off = Some(c.conn_id.clone()); }
        }
    }
    if let Some(conn_id) = clock_off { clock_notice(state, username, &conn_id, age).await; }
    if notice && ctcp_errmsg(text) {
        peer_not_cryptirc(state, username, conn, &from, text).await;
        return;
    }
    let Some(body) = ctcp_body(text) else { return };
    match (notice, parse_ctcp(body)) {
        (false, Ctcp::Request { id, pq, f1 }) => answer_ctcp(state, username, conn, &from, &host.to_ascii_lowercase(), id, pq, f1, line.prefix.as_deref()).await,
        (true, Ctcp::Chunk { id, part, count, hash, data }) => receive_chunk(state, username, conn, &from, id, part, count, hash, data).await,
        (true, Ctcp::Status { id, status }) => receive_status(state, username, conn, &from, id, status).await,
        (true, Ctcp::Ready { id }) => {
            let mut c = conn.lock().await;
            let folded = c.casemapping.fold(&from);
            let asked = c.e2e_bridge.take_asked(id, &folded);
            tracing::debug!(%folded, asked, "CTCP ready");
            if asked {
                // The request it names, so only the page that asked acts on it (ML-2).
                state.send_to_user(username, ServerEvent::E2EPeerReady { conn_id: c.conn_id.clone(), nick: from.clone(), req: Some(id.to_owned()) });
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn answer_ctcp(state: &AppState, username: &str, conn: &Arc<Mutex<IrcConnection>>, from: &str, requester: &str, id: &str, wants_pq: bool,
                     reads_f1: bool, prefix: Option<&str>) {
    let Some(decision) = decide(state, username, conn, from, requester, wants_pq).await else { return };
    let mut c = conn.lock().await;
    // (A new IRC session starts with a fresh Bridge: no slot to give back.)
    if !live(&c) || c.registration_epoch != decision.registration { return; }
    if decision.needs_setup && !decision.opted_out { notify_setup(state, username, &mut c, from, prefix); }
    // They use CryptIRC and asked to encrypt this chat, but this account keeps encryption off
    // for them: offer to turn it on (one prompt per chat, capped, see PromptBook).
    // FBL-5-2: a contact's prompt has its own budget, so other nicks on the contact's host
    // cannot use it up; and when no prompt could be shown at all, the requester is told
    // "busy" (try again later), not "setup", which their CryptIRC reads as "they were asked".
    let asked = if decision.opted_out {
        let folded = c.casemapping.fold(from);
        let conn_id = c.conn_id.clone();
        let host = if decision.contact { format!("{PROMPT_CONTACT}irc:{requester}!{folded}") } else { format!("irc:{requester}") };
        record_prompt(state, username, &conn_id, from, folded, &host, PromptNotify::Ctcp { id: id.to_owned() }) != PromptOutcome::NotAsked
    } else { true };
    let mut keys = false;
    let lines = match decision.answer {
        Answer::Busy => vec![ctcp_status_line(from, id, "busy")],
        Answer::Setup if !asked => vec![ctcp_status_line(from, id, "busy")],
        Answer::Setup => vec![ctcp_status_line(from, id, "setup")],
        Answer::Unavailable => vec![ctcp_status_line(from, id, "unavailable")],
        Answer::Keys(bundle) => match fit_bundle(*bundle, |b| ctcp_json_caps(b, reads_f1), MAX_CTCP_BUNDLE, MAX_CTCP_BUNDLE) {
            Some(json) => { keys = true; ctcp_key_lines(from, id, &json, ctcp_chunk_room(&c.nick, &c.self_userhost, from)) }
            None => vec![ctcp_status_line(from, id, "unavailable")],
        },
    };
    if keys { c.e2e_bridge.note_keys_sent(requester, &decision.folded, Instant::now()); }
    else if decision.slot { c.e2e_bridge.release_keys_slot(requester, &decision.folded); }
    // FBL-5-5: the keys went to someone this account does not know: say so.
    let hint = keys && !decision.contact && c.e2e_bridge.key_hint_due(&decision.folded, Instant::now());
    let conn_id = c.conn_id.clone();
    let turn = c.e2e_bridge.paced_turn();
    drop(c);
    send_paced(conn.clone(), decision.registration, lines, keys.then(|| (requester.to_owned(), decision.folded)), turn);
    if hint { stranger_keys_hint(state, username, &conn_id, from).await; }
}

/// FBL-5-5: tells the user (in the network's status window, and in its history) that someone
/// they don't know was sent their keys, what that reveals and how to stop it.
async fn stranger_keys_hint(state: &AppState, username: &str, conn_id: &str, nick: &str) {
    let text = format!("🔑 {nick} asked for your encryption keys and CryptIRC sent them: that is how an encrypted chat \
        starts while auto-encrypt is on. You have not talked to {nick} here before. Your keys are the same \
        on all your networks, so someone who asks on two networks can tell that both nicks are you. \
        To answer only people you know, turn on PM protection.");
    let ts = chrono::Utc::now().timestamp();
    let msg_id = crate::irc::log_line(state, username, conn_id, "status", ts, "*", &text, "notice").await;
    state.send_to_user(username, ServerEvent::IrcMessage { history: false,
        replayed: false, conn_id: conn_id.to_owned(), from: "*".into(), target: "status".into(), text, ts,
        kind: crate::MessageKind::Notice, msg_id, prefix: None,
    });
}

/// FB2-5-1: a key request that reaches `account` through this CryptIRC server itself (another
/// account of this server asking with e2e_fetch_bundle) is held to the rule a key request over
/// IRC is held to (`decide`): with PM protection on, someone it treats as a stranger gets
/// nothing, not even "encryption is off". `conn_id`: `account`'s own connection on the network
/// the requester asks from; `from`: the requester's nick there; `requester`: who asks (the
/// history-look budget, FB2-5-5). None: refused. Else whether `from` is someone the account
/// knows (no "🔑" line then, see `local_keys_sent`). Without a network or a nick (an older
/// page, the HTTP route) nobody can be known: refused while PM protection is on anywhere.
pub(crate) async fn local_request_known(state: &AppState, account: &str, conn_id: &str, from: &str, requester: &str) -> Option<bool> {
    let requester = local_look_host(requester);
    let pm = pm_copies(state, account).await;
    if conn_id.is_empty() || !valid_nick(from) {
        let on = pm.iter().any(|p| p.pm_protect.enabled || p.pm_protect_net.values().any(|n| n.enabled));
        return (!on).then_some(false);
    }
    let peer = crate::dm_peer_key(conn_id, from);
    let mut known = state.e2e_store.dm_policy(account).await.explicit_for(&peer)
        || has_saved_session(state, account, conn_id, from).await || pm_allow_listed_any(&pm, conn_id, from);
    if !known {
        if let Some(conn) = state.connections.get(conn_id).map(|c| c.clone()) {
            let c = conn.lock().await;
            let folded = c.casemapping.fold(from);
            known = c.e2e_bridge.known_contact(&folded) || c.e2e_bridge.accepted.contains(&folded);
        }
    }
    if pm_protect_refuses(&pm, conn_id, from, known) {
        if !talked_to(state, account, conn_id, from, requester).await { return None; }
        known = true;
    }
    Some(known)
}

/// Round 2 (FB2-5-5 with FB2-5-1): all accounts of this server together are one requester
/// host for the history looks (TALK_PROBES_PER_HOST a minute): accounts cost nothing to
/// make, and as one host each they could use up the looks that keep the people the user
/// wrote to over IRC recognised.
fn local_look_host(requester: &str) -> &str {
    // (With a space: no IRC host can be named so.)
    if requester.starts_with("local:") { "this server" } else { requester }
}

/// FB2-5-1 / FBL-5-5: `account`'s keys went to `from` through this server (see
/// `local_request_known`, `known` its answer): the user is told when that is someone they
/// don't know, as for a key request over IRC.
pub(crate) async fn local_keys_sent(state: &AppState, account: &str, conn_id: &str, from: &str, requester: &str, known: bool) {
    let requester = local_look_host(requester);
    if known || conn_id.is_empty() || !valid_nick(from) || talked_to(state, account, conn_id, from, requester).await { return; }
    let Some(conn) = state.connections.get(conn_id).map(|c| c.clone()) else { return };
    let due = {
        let mut c = conn.lock().await;
        let folded = c.casemapping.fold(from);
        live(&c) && c.e2e_bridge.key_hint_due(&folded, Instant::now())
    };
    if due { stranger_keys_hint(state, account, conn_id, from).await; }
}

/// FB2-5-7: a key-exchange line arrived with a server-time `age` seconds old, after the time in
/// which a bouncer plays back: the IRC server's clock and this server's differ. The user is
/// told in the network's status window, once a day per network.
/// Whether the clock notice for `key` (user and connection) is due, and noted as shown if so.
fn clock_notice_due(shown: &mut HashMap<String, Instant>, key: String, now: Instant) -> bool {
    shown.retain(|_, at| now.saturating_duration_since(*at) < CLOCK_NOTICE_GAP);
    if shown.contains_key(&key) { return false; }
    // Round 2: full, the oldest entry gives way (refusing new ones let many accounts hide the
    // notice from everyone else for a day; at worst someone is told twice that day).
    if shown.len() >= CLOCK_NOTICES_MAX {
        if let Some(oldest) = shown.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone()) { shown.remove(&oldest); }
    }
    shown.insert(key, now);
    true
}

async fn clock_notice(state: &AppState, username: &str, conn_id: &str, age: i64) {
    static SHOWN: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Instant>>> = std::sync::OnceLock::new();
    {
        let Ok(mut shown) = SHOWN.get_or_init(Default::default).lock() else { return };
        if !clock_notice_due(&mut shown, talk_key(username, conn_id), Instant::now()) { return; }
    }
    let minutes = ((age + 30) / 60).max(1);
    let text = format!("🕒 Encryption key requests on this network arrive with a time about {minutes} minute(s) old: the clock \
        of this IRC network and the clock of your CryptIRC server differ. Encrypted chats still start, but for two minutes \
        after each connect CryptIRC cannot tell new key requests from old ones and does not answer them. If you see this on \
        every network, the CryptIRC server's clock is wrong: tell whoever runs it.");
    let ts = chrono::Utc::now().timestamp();
    let msg_id = crate::irc::log_line(state, username, conn_id, "status", ts, "*", &text, "notice").await;
    state.send_to_user(username, ServerEvent::IrcMessage { history: false,
        replayed: false, conn_id: conn_id.to_owned(), from: "*".into(), target: "status".into(), text, ts,
        kind: crate::MessageKind::Notice, msg_id, prefix: None,
    });
}

/// Sends CTCP lines at the pace of the IRC server's flood limits (see Pacer). Only answers
/// get here, within the budgets of `decide`; a dropped connection ends the task. `slot`: the
/// requester (host, folded nick) whose key-sending slot is given back at the end, however it ends.
fn send_paced(conn: Arc<Mutex<IrcConnection>>, registration: u64, lines: Vec<String>, slot: Option<(String, String)>, turn: PacedTurn) {
    tokio::spawn(async move {
        // T2: after the lines queued before these (in order, whatever wakes first).
        let PacedTurn { after, _done } = turn;
        if let Some(after) = after { let _ = after.await; }
        'lines: for line in lines {
            loop {
                let mut c = conn.lock().await;
                if !live(&c) || c.registration_epoch != registration { break 'lines; }
                let now = Instant::now();
                // R4FX-S (REVIEW-R4-C M3): an automatic line: only in the gaps the user's own
                // lines leave (never ahead of a typed line or a long message being sent).
                let wait = c.pace_wait_for(PaceClass::Bulk, now, line.len());
                if wait.is_zero() {
                    let _ = c.send_raw(&line).await;
                    c.e2e_bridge.pacer.mark_paced(now);
                    // (The kind of line and to whom, never its content.)
                    let words: Vec<&str> = line.split_ascii_whitespace().take(5).collect();
                    tracing::debug!(to = words.get(1).copied().unwrap_or(""), kind = words.get(4).copied().unwrap_or(""), "CTCP line sent");
                    break;
                }
                drop(c);
                tokio::time::sleep(wait.min(crate::irc::PACE_POLL)).await;
            }
        }
        if let Some((host, folded)) = slot {
            let mut c = conn.lock().await;
            if c.registration_epoch == registration { c.e2e_bridge.release_keys_slot(&host, &folded); }
        }
    });
}

/// The contact's client answered our CRYPTIRC request with "unknown CTCP": they probably
/// don't use CryptIRC. It counts only for a request with no answer from CryptIRC so far,
/// only for the request it names (when it names one), and only if no answer from CryptIRC
/// follows within ERRMSG_GRACE: behind a shared bouncer, a plain client attached to the same
/// account answers too.
async fn peer_not_cryptirc(state: &AppState, username: &str, conn: &Arc<Mutex<IrcConnection>>, from: &str, text: &str) {
    let named = text.split(|ch: char| !ch.is_ascii_alphanumeric()).find(|word| valid_id(word));
    let mut c = conn.lock().await;
    let mapping = c.casemapping;
    let Some((req, started, deadline)) = c.e2e_bridge.note_errmsg(mapping, from, named, Instant::now()) else { return };
    let registration = c.registration_epoch;
    drop(c);
    watch_lookup(state, username, conn.clone(), req, started, deadline, registration);
}

/// Our live request `id` to `from`, or None. An answer to a request that already timed out
/// finishes that timeout and counts as a late reply (`setup`: it says "encryption off").
fn live_lookup(state: &AppState, username: &str, c: &mut IrcConnection, from: &str, id: &str, setup: bool) -> Option<usize> {
    match c.e2e_bridge.pending_reply(c.casemapping, from, id, Instant::now()) {
        Some((index, false)) => return Some(index),
        Some((index, true)) => {
            let registration = c.registration_epoch;
            finish_timeout(state, username, c, index, registration);
        }
        None => {}
    }
    late_reply(state, username, c, from, id, setup);
    None
}

/// R1-01: an answer that arrives after its request timed out. The contact evidently uses
/// CryptIRC, so remember that and tell the browser; nothing from the late answer is used as
/// keys. A late "encryption is off" answer changes nothing (R8-06): it carries no proof that
/// it is still the contact's choice, so it neither writes the account's peer-plain policy
/// nor clears what is known about the contact.
fn late_reply(state: &AppState, username: &str, c: &mut IrcConnection, from: &str, id: &str, setup: bool) {
    let Some(index) = c.e2e_bridge.expired_reply_index(c.casemapping, from, id) else { return };
    let ExpiredLookup { req, nick, plaintext_sent, .. } = c.e2e_bridge.expired.swap_remove(index);
    if setup { return; }
    let folded = c.casemapping.fold(&nick);
    c.e2e_bridge.note_encrypting(folded);
    state.send_to_user(username, ServerEvent::E2EBundleLate { conn_id: c.conn_id.clone(), nick, req, plaintext_sent });
}

#[allow(clippy::too_many_arguments)]
async fn receive_chunk(state: &AppState, username: &str, conn: &Mutex<IrcConnection>, from: &str, id: &str, part: usize, count: usize, hash: &str, data: &str) {
    let mut c = conn.lock().await;
    let Some(index) = live_lookup(state, username, &mut c, from, id, false) else { return };
    let json = match c.e2e_bridge.add_chunk(index, part, count, hash, data) {
        ChunkStep::Wait => {
            // 0.5.49: how far the answer is (the browser's setup progress).
            let lookup = &c.e2e_bridge.pending[index];
            if let Some(parts) = &lookup.parts {
                let have = parts.chunks.iter().filter(|chunk| chunk.is_some()).count();
                state.send_to_user(username, ServerEvent::E2EBundleProgress { conn_id: c.conn_id.clone(), req: lookup.req.clone(), have, count: parts.count });
            }
            return;
        }
        ChunkStep::Done(json) => Some(json),
        ChunkStep::Bad => None,
    };
    let reads_f1 = json.as_deref().is_some_and(bundle_reads_f1);
    let bundle = json.and_then(|json| serde_json::from_str::<FetchedBundle>(&json).ok());
    let Lookup { req, nick, .. } = c.e2e_bridge.pending.swap_remove(index);
    let Some(bundle) = bundle else {
        // A broken answer from their CryptIRC: hold the message rather than guess.
        state.send_to_user(username, ServerEvent::E2EBundleMissing { conn_id: c.conn_id.clone(), req, reason: "unavailable" });
        return;
    };
    // A quiet discovery can receive keys without the browser installing a session or pin.
    observe_encrypting_peer(state, username, &mut c, &nick, ENCRYPTING_PEER_TTL);
    state.send_to_user(username, ServerEvent::E2EBundle {
        username: nick, bundle, conn_id: Some(c.conn_id.clone()), req: Some(req), bridge: true, reads_f1,
    });
}

async fn receive_status(state: &AppState, username: &str, conn: &Mutex<IrcConnection>, from: &str, id: &str, status: &str) {
    let mut c = conn.lock().await;
    tracing::debug!(status, "CTCP status");
    let Some(index) = live_lookup(state, username, &mut c, from, id, status == "setup") else { return };
    // The nick as this account's browser wrote it (its chat key), not the IRC
    // server's spelling of the reply's sender.
    let Lookup { req, nick: pending_nick, .. } = c.e2e_bridge.pending.swap_remove(index);
    let conn_id = c.conn_id.clone();
    // Their CryptIRC answered (busy, or keys unavailable): they use CryptIRC.
    if status != "setup" { let folded = c.casemapping.fold(&pending_nick); c.e2e_bridge.note_encrypting(folded); }
    let reason = match status {
        "busy" => "peer-busy",
        "setup" => "peer-setup",
        _ => "unavailable",
    };
    if reason == "peer-setup" {
        let folded = c.casemapping.fold(&pending_nick);
        c.e2e_bridge.forget_encrypting(&folded);
        // They were asked; their "I turned it on" names this request.
        c.e2e_bridge.note_asked(req.clone(), folded);
        // The connection lock is released first: add_peer_plain takes the account's
        // E2E slot lock, and other paths take that lock before a connection lock.
        drop(c);
        // They keep encryption off: remember it so messages to them go out normally on
        // every device (a chat encrypted on purpose stays encrypted, C-NEW-1).
        let key = format!("@{}:{}", conn_id.to_lowercase(), pending_nick.to_lowercase());
        crate::add_peer_plain(state, username, &key).await;
    } else {
        drop(c);
    }
    state.send_to_user(username, ServerEvent::E2EBundleMissing { conn_id, req, reason });
}

/// After "Turn on": tell the requester's CryptIRC that this chat can be encrypted now.
/// False: it can't be sent (not connected now).
pub(crate) async fn send_ready(conn: Arc<Mutex<IrcConnection>>, nick: &str, id: &str) -> bool {
    let (registration, turn) = {
        let mut c = conn.lock().await;
        if !live(&c) || !valid_nick(nick) || !valid_id(id) { return false; }
        // BUG5-B (P16): the user pressed Turn on, which invites their CryptIRC to ask again
        // at once: the "setup" answer just given must not make that request "busy" (two
        // answers per requester a minute, see answer_busy_at).
        let folded = c.casemapping.fold(nick);
        c.e2e_bridge.replies.retain(|(_, n, _)| n != &folded);
        c.e2e_bridge.busy_replies.retain(|(_, n, _)| n != &folded);
        (c.registration_epoch, c.e2e_bridge.paced_turn())
    };
    send_paced(conn, registration, vec![format!("NOTICE {nick} :\x01{CTCP_VERB} {CTCP_VERSION} R {id}\x01")], None, turn);
    true
}

// ─── "<nick> wants to encrypt this chat" prompts ───────────────────────────────────────
// A contact who uses CryptIRC asked to encrypt a chat with this account, which keeps
// encryption off for them. The account's devices offer once, in that chat: Turn on / Not
// now. Kept in memory, per account and small: at most one open prompt per chat, 16 open,
// 3 new ones per requester host and 20 per account a day; "Not now" silences that chat for
// a day. A stranger can't use it to spam.

/// How the requester learns that the contact turned encryption on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PromptNotify {
    /// Over IRC: a CTCP "ready" naming their request.
    Ctcp { id: String },
    /// Same CryptIRC server: their account directly (`req`: their request).
    Local { username: String, conn_id: String, nick: String, req: String },
}

#[derive(Clone, Debug)]
pub(crate) struct EncryptPrompt {
    pub(crate) conn_id: String,
    pub(crate) nick: String,
    folded: String,
    host: String,
    pub(crate) notify: PromptNotify,
    at: Instant,
}

const PROMPT_TTL: Duration = Duration::from_secs(24 * 3600);
const PROMPTS_OPEN_MAX: usize = 16;
const PROMPTS_PER_HOST_DAY: usize = 3;
const PROMPTS_PER_DAY: usize = 20;
/// FBL-5-2: the caps above are per requester host, so three other nicks on a contact's host
/// (a shared CryptIRC server, a bouncer, a gateway) used up that host's prompts and the
/// contact's own request showed nothing for a day. A requester the account knows or wrote
/// to is counted under this prefix with its own nick (`contact:irc:<host>!<nick>`), and may
/// use this many prompts beyond the open and daily caps that strangers can fill.
pub(crate) const PROMPT_CONTACT: &str = "contact:";
const PROMPTS_CONTACT_RESERVE: usize = 8;

/// What `record_prompt` did with a request to encrypt a chat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PromptOutcome {
    /// A new prompt was shown on the account's devices (or waits for one to connect).
    Shown,
    /// The chat already has an open prompt.
    Open,
    /// The user answered "Not now" for this chat within the last day.
    Dismissed,
    /// Over the caps: the user was not and will not be asked for this request.
    NotAsked,
}

#[derive(Default)]
struct PromptBook {
    open: Vec<EncryptPrompt>,
    dismissed: Vec<(String, String, Instant)>,
    created: Vec<(String, Instant)>,
}

impl PromptBook {
    fn prune(&mut self) {
        self.open.retain(|p| p.at.elapsed() < PROMPT_TTL);
        self.dismissed.retain(|(_, _, at)| at.elapsed() < PROMPT_TTL);
        self.created.retain(|(_, at)| at.elapsed() < PROMPT_TTL);
    }
    /// True when this is a new prompt to show.
    fn add(&mut self, prompt: EncryptPrompt) -> bool {
        self.prune();
        let same = |conn: &str, folded: &str| conn == prompt.conn_id && folded == prompt.folded;
        if self.dismissed.iter().any(|(conn, folded, _)| same(conn, folded)) { return false; }
        if let Some(open) = self.open.iter_mut().find(|p| same(&p.conn_id, &p.folded)) {
            // The newest request is the one to answer; still one prompt.
            open.notify = prompt.notify;
            return false;
        }
        let reserve = if prompt.host.starts_with(PROMPT_CONTACT) { PROMPTS_CONTACT_RESERVE } else { 0 };
        if self.open.len() >= PROMPTS_OPEN_MAX + reserve || self.created.len() >= PROMPTS_PER_DAY + reserve
            || self.created.iter().filter(|(host, _)| host == &prompt.host).count() >= PROMPTS_PER_HOST_DAY
        { return false; }
        self.created.push((prompt.host.clone(), prompt.at));
        self.open.push(prompt);
        true
    }
    /// `ignored`: a device didn't show it (the sender is ignored or may not send private
    /// messages). Like "Not now", and it doesn't count toward the caps (L-5), so ignored
    /// senders can't crowd out real contacts.
    fn take(&mut self, conn_id: &str, folded: &str, accept: bool, ignored: bool) -> Option<EncryptPrompt> {
        self.prune();
        let index = self.open.iter().position(|p| p.conn_id == conn_id && p.folded == folded);
        if !accept && !self.dismissed.iter().any(|(conn, f, _)| conn == conn_id && f == folded) {
            if self.dismissed.len() >= 64 { self.dismissed.remove(0); }
            self.dismissed.push((conn_id.to_owned(), folded.to_owned(), Instant::now()));
        }
        let taken = index.map(|i| self.open.remove(i));
        if let Some(prompt) = taken.as_ref().filter(|_| ignored && !accept) {
            if let Some(i) = self.created.iter().position(|(host, at)| host == &prompt.host && *at == prompt.at) { self.created.remove(i); }
        }
        taken
    }
}

fn prompt_books() -> &'static std::sync::Mutex<HashMap<String, PromptBook>> {
    static BOOKS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, PromptBook>>> = std::sync::OnceLock::new();
    BOOKS.get_or_init(Default::default)
}

/// Records a prompt for `account` and shows it on its devices if it is new. Says what
/// became of it (FBL-5-2: a requester must not be told "they were asked" when they weren't).
pub(crate) fn record_prompt(state: &AppState, account: &str, conn_id: &str, nick: &str, folded: String, host: &str, notify: PromptNotify) -> PromptOutcome {
    let prompt = EncryptPrompt { conn_id: conn_id.to_owned(), nick: nick.to_owned(), folded: folded.clone(), host: host.to_owned(), notify, at: Instant::now() };
    let outcome = {
        let mut books = prompt_books().lock().unwrap_or_else(|e| e.into_inner());
        let book = books.entry(account.to_owned()).or_default();
        if book.add(prompt) { PromptOutcome::Shown }
        else if book.open.iter().any(|p| p.conn_id == conn_id && p.folded == folded) { PromptOutcome::Open }
        else if book.dismissed.iter().any(|(conn, f, _)| conn == conn_id && f == &folded) { PromptOutcome::Dismissed }
        else { PromptOutcome::NotAsked }
    };
    if outcome == PromptOutcome::Shown {
        state.send_to_user(account, ServerEvent::E2EEncryptRequest { conn_id: conn_id.to_owned(), nick: nick.to_owned() });
    }
    outcome
}

/// The answer to a prompt (any device). `Not now` silences the chat for a day.
pub(crate) fn take_prompt(account: &str, conn_id: &str, folded: &str, accept: bool, ignored: bool) -> Option<EncryptPrompt> {
    let mut books = prompt_books().lock().unwrap_or_else(|e| e.into_inner());
    let book = books.entry(account.to_owned()).or_default();
    let taken = book.take(conn_id, folded, accept, ignored);
    if book.open.is_empty() && book.dismissed.is_empty() && book.created.is_empty() { books.remove(account); }
    taken
}

/// The account's open prompts, for a device that connects (it shows each in its chat).
pub(crate) fn open_prompts(account: &str) -> Vec<(String, String)> {
    let mut books = prompt_books().lock().unwrap_or_else(|e| e.into_inner());
    let Some(book) = books.get_mut(account) else { return Vec::new() };
    book.prune();
    book.open.iter().map(|p| (p.conn_id.clone(), p.nick.clone())).collect()
}

// FBL group F: FBL-5-1 reproduced (also runs against the release before the fix), and the
// budgets and filters as they are now.
#[cfg(test)]
mod fbl_f_tests;
#[cfg(test)]
mod fbl_f_fix_tests;
// Second Fable audit, area 5: the history-look budget per host and the clock rule.
#[cfg(test)]
mod fb2_m_fix_tests;

#[cfg(test)]
mod help_notice_tests {
    use super::encryption_help_notice;

    #[test]
    fn help_notices_are_fixed_texts_with_the_senders_nick_and_a_command() {
        for (code, command) in [("restart", "/encrypt restart gh0st"), ("verify", "/encrypt verify gh0st"), ("plain", "/encrypt off gh0st")] {
            let text = encryption_help_notice(code, "gh0st").unwrap();
            assert!(text.starts_with("CryptIRC: ") && text.contains(command), "{code}: {text}");
            assert!(!text.contains('\r') && !text.contains('\n') && text.len() < 400);
        }
        assert!(encryption_help_notice("update", "gh0st").unwrap().contains("update CryptIRC"));
        assert!(encryption_help_notice("PRIVMSG #x :spam", "gh0st").is_none());
        assert!(encryption_help_notice("", "gh0st").is_none());
    }

    /// R2FX-D: a contact who keeps encryption off is asked with a CTCP key request (their
    /// CryptIRC shows Turn on / Not now), never with an automatic visible "setup" notice.
    #[test]
    fn no_setup_notice_is_sent_to_someone_who_keeps_encryption_off() {
        assert!(encryption_help_notice("setup", "gh0st").is_none());
        let src = include_str!("e2e_bridge.rs");
        assert!(!src.contains(concat!("I want to send you encrypted ", "private messages")));
    }
}

#[cfg(test)]
mod r1_01_tests {
    use super::*;

    fn lookup(req: &str, nick: &str, deadline: Instant) -> Lookup {
        Lookup { req: req.into(), nick: nick.into(), started: deadline - CTCP_FIRST_TTL, deadline, parts: None, errmsg: false }
    }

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
        bridge.pending.push(lookup(&req, "Peer[", deadline));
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

    /// R8-06: a late "encryption is off" answer is consumed once but writes no policy and
    /// clears nothing known about the contact.
    #[test]
    fn a_late_off_answer_changes_nothing_known() {
        let src = include_str!("e2e_bridge.rs");
        let late = &src[src.find(concat!("fn late_", "reply(")).unwrap()..];
        let late = &late[..late.find("\n}\n").unwrap()];
        assert!(late.contains("if setup { return; }") && !late.contains(concat!("add_peer_", "plain")) && !late.contains(concat!("forget_", "encrypting")),
            "a late off answer writes no policy and clears nothing");
        let status = &src[src.find(concat!("async fn receive_", "status(")).unwrap()..];
        assert!(status.contains("live_lookup(state, username, &mut c, from, id, status == \"setup\")"));
    }
}

#[cfg(test)]
mod dse_c_tests {
    use super::*;

    /// DSE-5-3: a flood of key requests makes us busy before it makes us silent, and the
    /// answers themselves stay bounded (a flood must not lag this connection off IRC).
    #[test]
    fn key_requests_get_keys_then_busy_then_nothing_within_bounded_budgets() {
        let mut bridge = Bridge::default();
        let mut served = 0;
        for i in 0..5 { for _ in 0..2 { if bridge.answer_busy(&format!("flood{i}.example"), || false) == KeyAnswer::Serve { served += 1; } } }
        assert_eq!(served, 10, "the first ten requests get keys");
        assert_eq!(bridge.answer_busy("partner.example", || false), KeyAnswer::Busy, "a genuine partner gets the busy marker, not silence");
        let answered = (0..200).filter(|i| bridge.answer_busy(&format!("bot{i}.example"), || false) != KeyAnswer::Drop).count();
        assert_eq!(answered, 19, "busy markers are capped at 20 a minute in total");
        assert_eq!(bridge.answer_busy("partner.example", || false), KeyAnswer::Drop, "past the cap: dropped");
        assert_eq!(bridge.replies.len(), 10, "only served requests are recorded");
        let fresh = &mut Bridge::default();
        assert_eq!(fresh.answer_busy("partner.example", || true), KeyAnswer::Busy, "a rate-limited account answers busy");
        assert_eq!(fresh.answer_busy("partner.example", || true), KeyAnswer::Busy);
        assert_eq!(fresh.answer_busy("partner.example", || true), KeyAnswer::Drop, "at most 2 busy markers per host a minute");
        // Past the decision, neither transport has a way left to end without an answer.
        let src = include_str!("e2e_bridge.rs");
        let decide = &src[src.find(concat!("let busy = answer == KeyAnswer::", "Busy;")).unwrap()..];
        let decide = &decide[..decide.find("\n}\n").unwrap()];
        assert!(!decide.contains("return"), "no silent return after the busy decision");
    }

    /// DSE-5-6: a bare key request (anyone can send one) marks its sender as using
    /// encryption only briefly; a key reply still counts for a day, and a later request
    /// never shortens that.
    #[test]
    fn a_bare_key_request_is_short_lived_evidence() {
        let mut b = Bridge::default();
        assert!(b.note_encrypting_for("prober".into(), REQUEST_EVIDENCE_TTL));
        assert!(b.is_encrypting("prober"));
        let until = b.encrypting.iter().find(|(n, _)| n == "prober").unwrap().1;
        assert!(until <= Instant::now() + REQUEST_EVIDENCE_TTL && REQUEST_EVIDENCE_TTL <= Duration::from_secs(15 * 60));
        b.encrypting[0].1 = Instant::now() - Duration::from_secs(1);
        assert!(!b.is_encrypting("prober"), "the request's evidence expires");
        b.note_encrypting("peer".into());
        b.note_encrypting_for("peer".into(), REQUEST_EVIDENCE_TTL);
        let until = b.encrypting.iter().find(|(n, _)| n == "peer").unwrap().1;
        assert!(until > Instant::now() + Duration::from_secs(23 * 3600), "a reply's day is kept");
        let src = include_str!("e2e_bridge.rs");
        assert!(src.contains(concat!("observe_encrypting_peer(state, username, &mut c, from, REQUEST_", "EVIDENCE_TTL);")));
        assert!(src.contains(concat!("observe_encrypting_peer(state, username, &mut c, &nick, ENCRYPTING_", "PEER_TTL);")));
    }
}

#[cfg(test)]
mod r2_f_ctcp_tests {
    use super::*;
    use crate::e2e::{OneTimePrekey, SignedPrekey};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    /// A bundle as large as a real post-quantum one (SPKI P-256 keys, ML-KEM-768).
    pub(super) fn pq_bundle() -> FetchedBundle {
        let b64 = |n: usize, c: char| std::iter::repeat_n(c, n).collect::<String>();
        FetchedBundle {
            identity_sign_key: b64(124, 'A'), identity_dh_key: b64(124, 'B'),
            signed_prekey: SignedPrekey { key_id: 4_000_000_000, public_key: b64(124, 'C'), signature: b64(88, 'D') },
            one_time_prekey: Some(OneTimePrekey { key_id: 4_000_000_001, public_key: b64(124, 'E') }),
            pq_prekey: Some(SignedPrekey { key_id: 4_000_000_002, public_key: b64(1580, 'F') + "+/=", signature: b64(88, 'G') }),
        }
    }

    pub(super) fn body(line: &str) -> &str { &line[line.find(" :").unwrap() + 2..] }

    /// Item 1: the format round-trips, every line stays well under 512 bytes even with the
    /// longest nicks and an unknown host, and the bundle is reassembled whole.
    #[test]
    fn a_pq_bundle_travels_in_short_lines_and_reassembles() {
        let json = fit_bundle(pq_bundle(), ctcp_json, MAX_CTCP_BUNDLE, MAX_CTCP_BUNDLE).expect("a PQ bundle fits");
        assert!(serde_json::from_str::<FetchedBundle>(&json).unwrap().pq_prekey.is_some(), "the PQ prekey is kept");
        let long = "N".repeat(64);
        for (me, uh, to) in [("gh0st", "u@host.example", "bob"), (long.as_str(), "", long.as_str())] {
            let room = ctcp_chunk_room(me, uh, to);
            let lines = ctcp_key_lines(to, ID, &json, room);
            assert!(lines.len() <= MAX_CTCP_CHUNKS);
            for line in &lines {
                let relayed = format!(":{me}!{}  {line}\r\n", if uh.is_empty() { "u".repeat(UNKNOWN_USERHOST_LEN) } else { uh.to_string() });
                assert!(relayed.len() <= 512 - 30, "{} bytes: {relayed}", relayed.len());
            }
            let mut bridge = Bridge::default();
            let now = Instant::now();
            bridge.pending.push(Lookup { req: ID.into(), nick: to.into(), started: now, deadline: now + CTCP_FIRST_TTL, parts: None, errmsg: false });
            let mut done = None;
            for line in &lines {
                let text = body(line);
                assert!(is_ctcp_line(text));
                let Ctcp::Chunk { id, part, count, hash, data } = parse_ctcp(ctcp_body(text).unwrap()) else { panic!("{text}") };
                assert_eq!(id, ID);
                match bridge.add_chunk(0, part, count, hash, data) { ChunkStep::Done(j) => done = Some(j), ChunkStep::Wait => {}, ChunkStep::Bad => panic!("bad chunk") }
            }
            assert_eq!(done.as_deref(), Some(json.as_str()));
        }
        assert_eq!(parse_ctcp("CRYPTIRC 1 Q 0123456789abcdef0123456789abcdef PQ"), Ctcp::Request { id: ID, pq: true, f1: false });
        assert_eq!(parse_ctcp("CRYPTIRC 1 S 0123456789abcdef0123456789abcdef setup"), Ctcp::Status { id: ID, status: "setup" });
        assert_eq!(parse_ctcp("CRYPTIRC 1 R 0123456789abcdef0123456789abcdef"), Ctcp::Ready { id: ID });
        assert_eq!(parse_ctcp("CRYPTIRC 2 Q 0123456789abcdef0123456789abcdef PQ"), Ctcp::Other, "another version is ignored");
        assert_eq!(parse_ctcp("CRYPTIRC 1 Q not-an-id PQ"), Ctcp::Other);
        assert!(body(&ctcp_status_line("bob", ID, "busy")).len() < 100);
    }

    /// Item 1: out-of-order and duplicate pieces are handled, a different piece or a wrong
    /// hash fails the request, and nothing grows past the caps.
    #[test]
    fn reassembly_is_bounded_and_rejects_inconsistent_pieces() {
        let json = "{\"a\":\"".to_string() + &"x".repeat(500) + "\"}";
        let lines = ctcp_key_lines("bob", ID, &json, 200);
        let pieces: Vec<(usize, usize, String, String)> = lines.iter().map(|l| {
            let Ctcp::Chunk { part, count, hash, data, .. } = parse_ctcp(ctcp_body(body(l)).unwrap()) else { panic!() };
            (part, count, hash.to_string(), data.to_string())
        }).collect();
        let fresh = || { let mut b = Bridge::default(); let now = Instant::now();
            b.pending.push(Lookup { req: ID.into(), nick: "bob".into(), started: now, deadline: now + CTCP_FIRST_TTL, parts: None, errmsg: false }); b };
        // Reverse order, with a duplicate: still whole.
        let mut b = fresh();
        let mut result = ChunkStep::Wait;
        for (part, count, hash, data) in pieces.iter().rev().chain(pieces.iter().rev().take(1)) {
            let step = b.add_chunk(0, *part, *count, hash, data);
            if step != ChunkStep::Wait { result = step; }
        }
        assert_eq!(result, ChunkStep::Done(json.clone()));
        let (part, count, hash, data) = &pieces[0];
        let mut b = fresh();
        assert_eq!(b.add_chunk(0, *part, *count, hash, data), ChunkStep::Wait);
        assert_eq!(b.add_chunk(0, *part, *count, hash, "different"), ChunkStep::Bad, "a different piece in the same place");
        assert_eq!(fresh().add_chunk(0, *part, *count + 1, hash, data), ChunkStep::Wait);
        let mut b = fresh();
        b.add_chunk(0, 1, *count, hash, data);
        assert_eq!(b.add_chunk(0, 2, *count + 1, hash, data), ChunkStep::Bad, "the count can't change");
        assert_eq!(b.add_chunk(0, 2, *count, "AAAAAAAAAAAAAAAA", data), ChunkStep::Bad, "nor the hash");
        for (p, n, d) in [(0, 3, "x"), (4, 3, "x"), (1, MAX_CTCP_CHUNKS + 1, "x"), (1, 3, ""), (1, 3, "a b"), (1, 3, "\u{1}")] {
            assert_eq!(fresh().add_chunk(0, p, n, hash, d), ChunkStep::Bad, "{p}/{n} {d:?}");
        }
        assert_eq!(fresh().add_chunk(0, 1, 3, hash, &"x".repeat(MAX_CHUNK_DATA + 1)), ChunkStep::Bad);
        // A wrong hash over the whole is caught once complete.
        let mut b = fresh();
        let wrong = ctcp_hash(b"something else");
        assert_eq!(b.add_chunk(0, 1, 1, &wrong, "{}"), ChunkStep::Bad);
        // In total at most MAX_CTCP_BUNDLE bytes.
        let mut b = fresh();
        let piece = "y".repeat(MAX_CHUNK_DATA);
        let steps: Vec<ChunkStep> = (1..=MAX_CTCP_CHUNKS).map(|i| b.add_chunk(0, i, MAX_CTCP_CHUNKS, hash, &piece)).collect();
        assert!(steps.contains(&ChunkStep::Bad));
        assert!(b.pending[0].parts.as_ref().unwrap().bytes <= MAX_CTCP_BUNDLE);
    }

    /// Item 2: each piece extends the wait, never past CTCP_MAX_TTL from the request.
    #[test]
    fn pieces_extend_the_wait_up_to_the_cap() {
        let mut b = Bridge::default();
        let started = Instant::now() - CTCP_MAX_TTL + Duration::from_secs(5);
        b.pending.push(Lookup { req: ID.into(), nick: "bob".into(), started, deadline: started + CTCP_FIRST_TTL, parts: None, errmsg: false });
        b.add_chunk(0, 1, 3, "AAAAAAAAAAAAAAAA", "{");
        assert_eq!(b.pending[0].deadline, started + CTCP_MAX_TTL);
        let mut b = Bridge::default();
        let now = Instant::now();
        b.pending.push(Lookup { req: ID.into(), nick: "bob".into(), started: now, deadline: now + CTCP_FIRST_TTL, parts: None, errmsg: false });
        b.add_chunk(0, 1, 3, "AAAAAAAAAAAAAAAA", "{");
        assert!(b.pending[0].deadline >= now + CTCP_CHUNK_TTL && b.pending[0].deadline <= now + CTCP_MAX_TTL);
        assert!(CTCP_FIRST_TTL < CTCP_MAX_TTL && CTCP_MAX_TTL <= Duration::from_secs(120));
    }

    /// Item 2: paced like UnrealIRCd 6's defaults for unidentified users: no line is ever
    /// sent while the modeled fake lag is 10 s or more (it would wait in the server's queue),
    /// at most 10 NOTICEs reach the contact in any 5 s, and a PQ bundle still arrives within
    /// the requester's wait.
    #[test]
    fn a_pq_bundle_is_paced_within_default_unrealircd_limits() {
        let json = fit_bundle(pq_bundle(), ctcp_json, MAX_CTCP_BUNDLE, MAX_CTCP_BUNDLE).unwrap();
        let lines = ctcp_key_lines("bob", ID, &json, ctcp_chunk_room("alice", "alice@host.example.org", "bob"));
        let start = Instant::now();
        let mut pacer = Pacer::default();
        let mut now = start;
        // The server's own fake-lag clock (src/parse.c parse_addlag / client_lagged_up).
        let mut server_lag = start;
        let mut sent_at = Vec::new();
        for line in &lines {
            now += pacer.wait(now);
            if server_lag < now { server_lag = now; }
            assert!(server_lag.duration_since(now) < Duration::from_secs(10), "processed at once, never queued");
            server_lag += Duration::from_millis(1000 * (1 + line.len() as u64 / 90));
            pacer.note(now, line.len());
            sent_at.push(now);
        }
        for (i, at) in sent_at.iter().enumerate() {
            let window = sent_at[i..].iter().filter(|t| t.duration_since(*at) < Duration::from_secs(5)).count();
            assert!(window <= 10, "target-flood: {window} NOTICEs within 5 s");
        }
        let total = now.duration_since(start);
        assert!(total + CTCP_FIRST_TTL / 3 < CTCP_MAX_TTL, "a PQ bundle takes {total:?}");
        assert!(total < Duration::from_secs(60), "{total:?} for {} lines", lines.len());
    }

    /// Item 3 + the owner's round-2 decisions: nothing is sent without an explicit request,
    /// and the cryptirc-e2e IRC module is not used at all (no tag requests, no tag answers).
    #[test]
    fn no_automatic_probe_and_no_tag_requests() {
        let src = include_str!("e2e_bridge.rs");
        let request = &src[src.find(concat!("pub(crate) async fn ", "request(")).unwrap()..];
        let first = request.lines().nth(1).unwrap().trim();
        assert_eq!(first, "if !explicit { return Ok(false); }", "no CTCP or anything else without an explicit request");
        let code = &src[..src.find("#[cfg(test)]").unwrap()];
        assert!(!code.contains(concat!("TAG", "MSG")) && !code.contains(concat!("cryptirc.com/", "e2e")), "no tag request or answer");
        assert!(!code.contains(concat!("async fn ", "receive(")), "older CryptIRCs' tag requests are not answered either");
        for other in [include_str!("main.rs"), include_str!("irc.rs"), include_str!("avatar.rs")] {
            assert!(!other.contains("TAG}=q.") && !other.contains("+cryptirc.com/e2e=q"));
            assert!(!other.contains(concat!("e2e_bridge::", "receive(")) && !other.contains(concat!("e2e_bridge.", "advertised")));
        }
    }

    /// Item 4: CRYPTIRC CTCPs and "unknown CTCP" replies to them are recognised (and so
    /// consumed by irc.rs before anything is shown, logged or counted); others are not.
    #[test]
    fn cryptirc_ctcp_lines_are_recognised() {
        for text in ["\u{1}CRYPTIRC 1 Q 0123456789abcdef0123456789abcdef PQ\u{1}", "\u{1}cryptirc\u{1}", "\u{1}CRYPTIRC junk",
                     "\u{1}ERRMSG CRYPTIRC 1 Q 0123 PQ :Unknown CTCP\u{1}", "\u{1}errmsg cryptirc: unknown\u{1}"] {
            assert!(is_ctcp_line(text), "{text:?}");
        }
        for text in ["CRYPTIRC 1 Q x", "\u{1}VERSION\u{1}", "\u{1}ACTION waves\u{1}", "\u{1}CRYPTIRCX 1\u{1}", "\u{1}ERRMSG VERSION\u{1}", ""] {
            assert!(!is_ctcp_line(text), "{text:?}");
        }
        let irc = include_str!("irc.rs");
        let privmsg = &irc[irc.find("\"PRIVMSG\" => {").unwrap()..];
        let hook = privmsg.find("e2e_bridge::is_ctcp_line(&text)").unwrap();
        assert!(hook < privmsg.find("log_").unwrap() && hook < privmsg.find("ctcp_request(&text)").unwrap(), "consumed before logging or the CTCP event");
        let notice = &irc[irc.find("\"NOTICE\" => {").unwrap()..];
        assert!(notice.find("e2e_bridge::is_ctcp_line(&text)").unwrap() < notice.find("log_line_as").unwrap());
    }

    /// Item 6: one prompt per chat, a small open list, a per-host and per-day cap, and "Not
    /// now" silences the chat.
    #[test]
    fn prompts_are_capped_and_one_per_chat() {
        let prompt = |conn: &str, nick: &str, host: &str| EncryptPrompt {
            conn_id: conn.into(), nick: nick.into(), folded: nick.to_lowercase(), host: host.into(),
            notify: PromptNotify::Ctcp { id: ID.into() }, at: Instant::now() };
        let mut book = PromptBook::default();
        assert!(book.add(prompt("n1", "Bob", "irc:a")));
        assert!(!book.add(prompt("n1", "bob", "irc:a")), "one open prompt per chat");
        assert_eq!(book.open.len(), 1);
        assert!(book.add(prompt("n2", "bob", "irc:a")), "the same nick on another network is another chat");
        assert!(book.add(prompt("n1", "carol", "irc:a")));
        assert!(!book.add(prompt("n1", "dave", "irc:a")), "3 new prompts per requester host a day");
        assert!(book.take("n1", "carol", false, false).is_some());
        assert!(!book.add(prompt("n1", "carol", "irc:b")), "Not now: no new prompt for that chat");
        assert!(book.take("n1", "bob", true, false).is_some_and(|p| p.notify == PromptNotify::Ctcp { id: ID.into() }));
        assert!(book.take("n1", "bob", true, false).is_none(), "answered once");
        let mut book = PromptBook::default();
        let added = (0..40).filter(|i| book.add(prompt("n1", &format!("u{i}"), &format!("irc:h{i}")))).count();
        assert_eq!(added, PROMPTS_OPEN_MAX, "at most {PROMPTS_OPEN_MAX} open");
        let mut book = PromptBook::default();
        let added = (0..40).filter(|i| { let ok = book.add(prompt("n1", &format!("u{i}"), &format!("irc:h{i}"))); book.open.clear(); ok }).count();
        assert_eq!(added, PROMPTS_PER_DAY, "at most {PROMPTS_PER_DAY} new prompts a day");
        // Shown only for an explicit request that met "encryption off" (CTCP or same server).
        let src = include_str!("e2e_bridge.rs");
        let answer = &src[src.find(concat!("async fn answer_", "ctcp(")).unwrap()..];
        assert!(answer[..answer.find("\n}\n").unwrap()].contains("if decision.opted_out {"));
    }

    #[test]
    fn asked_requests_are_bounded_and_matched_by_id_and_nick() {
        let mut b = Bridge::default();
        for i in 0..(ASKED_MAX + 4) { b.note_asked(format!("{i:032x}"), "bob".into()); }
        assert_eq!(b.asked.len(), ASKED_MAX);
        let last = format!("{:032x}", ASKED_MAX + 3);
        assert!(!b.take_asked(&last, "carol"), "another nick can't use it");
        assert!(b.take_asked(&last, "bob"));
        assert!(!b.take_asked(&last, "bob"), "once");
        assert!(!b.take_asked(&format!("{:032x}", 0), "bob"), "the oldest made room");
    }
}

#[cfg(test)]
mod r2fx_a_tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const ID2: &str = "fedcba9876543210fedcba9876543210";

    fn serve(b: &mut Bridge, host: &str, nick: &str, known: bool, keys: bool, now: Instant) -> KeyAnswer {
        b.admit_ctcp(host, nick, known, keys, now, || false)
    }

    /// M-1: one requester can't keep the key answers to itself: one full bundle per
    /// stranger in CTCP_KEYS_HOST_WINDOW, one being sent per requester, at most two at a
    /// time, and a stranger never holds both, so a known contact is served while a
    /// stranger's bundle is still going out. Each served bundle holds its slot until it is
    /// given back.
    #[test]
    fn one_host_cannot_hold_the_key_answers() {
        let mut b = Bridge::default();
        let t0 = Instant::now();
        assert_eq!(serve(&mut b, "evil.example", "evil", false, true, t0), KeyAnswer::Serve);
        assert_eq!(serve(&mut b, "evil.example", "evil", false, true, t0), KeyAnswer::Busy, "one bundle per requester at a time");
        // A different stranger a minute later (past the new-conversation gap): the stranger slot is taken.
        let t1 = t0 + Duration::from_secs(61);
        assert_eq!(serve(&mut b, "other.example", "other", false, true, t1), KeyAnswer::Busy, "a stranger never takes both slots");
        assert_eq!(serve(&mut b, "friend.example", "friend", true, true, t1), KeyAnswer::Serve, "a known contact still gets keys");
        assert_eq!(serve(&mut b, "friend2.example", "friend2", true, true, t1), KeyAnswer::Busy, "at most two bundles at a time");
        assert_eq!(b.ctcp_inflight.len(), CTCP_KEYS_INFLIGHT);
        // "Keeps encryption off" answers are one short line: no key slot needed.
        assert_eq!(serve(&mut b, "setup.example", "setup", true, false, t1), KeyAnswer::Serve);
        assert_eq!(b.ctcp_inflight.len(), CTCP_KEYS_INFLIGHT);
        // The evil bundle went out; that stranger still waits CTCP_KEYS_HOST_WINDOW for another.
        b.note_keys_sent("evil.example", "evil", t0);
        b.release_keys_slot("evil.example", "evil");
        let t2 = t0 + Duration::from_secs(150);
        assert_eq!(serve(&mut b, "evil.example", "evil", false, true, t2), KeyAnswer::Busy, "one full bundle per stranger per 5 minutes");
        assert_eq!(serve(&mut b, "other.example", "other", false, true, t2), KeyAnswer::Serve, "the stranger slot is free again");
        b.release_keys_slot("other.example", "other");
        let t3 = t0 + CTCP_KEYS_HOST_WINDOW + Duration::from_secs(1);
        b.release_keys_slot("friend.example", "friend");
        assert_eq!(serve(&mut b, "evil.example", "evil", false, true, t3), KeyAnswer::Serve, "and again after the window");
        // A flood from one requester: per 5 minutes one bundle, the rest "busy", then nothing.
        let mut b = Bridge::default();
        let answers: Vec<KeyAnswer> = (0..30).map(|i| serve(&mut b, "flood.example", "flood", false, true, t0 + Duration::from_secs(i * 10))).collect();
        assert_eq!(answers.iter().filter(|a| **a == KeyAnswer::Serve).count(), 1, "{answers:?}");
        assert!(answers.iter().filter(|a| **a == KeyAnswer::Busy).count() <= 2 * 5, "busy markers stay bounded");
        // The slot is taken in the same call that admits the request (under the connection
        // lock), so requests that arrive together can't all pass (nit), and the sending task
        // gives it back however it ends (no early return before that).
        let src = include_str!("e2e_bridge.rs");
        let paced = &src[src.find(concat!("fn send_", "paced(")).unwrap()..];
        let paced = &paced[..paced.find("\n}\n").unwrap()];
        assert!(!paced.contains("return") && paced.contains("release_keys_slot(&host, &folded)"));
    }

    /// BUG5-B (P16): "setup" (they were asked: Turn on / Not now), then the user presses Turn on
    /// and their CryptIRC asks again at once: served, although that is the requester's third
    /// answer within a minute.
    #[tokio::test]
    async fn turn_on_lets_the_invited_request_through() {
        let mut c = crate::irc::IrcConnection::for_test("c-ready", "me", "irc.example", 6667);
        let now = Instant::now();
        for _ in 0..2 { assert_eq!(c.e2e_bridge.admit_ctcp("h.example", "alice", true, false, now, || false), KeyAnswer::Serve); }
        assert_eq!(c.e2e_bridge.admit_ctcp("h.example", "alice", true, true, now, || false), KeyAnswer::Busy, "two answers a minute");
        let conn = Arc::new(Mutex::new(c));
        assert!(send_ready(conn.clone(), "Alice", ID).await);
        assert_eq!(conn.lock().await.e2e_bridge.admit_ctcp("h.example", "alice", true, true, now, || false), KeyAnswer::Serve);
    }

    /// Serves a key request and completes it (the bundle went out, its slot is given back),
    /// as answer_ctcp and send_paced do.
    fn bundle(b: &mut Bridge, host: &str, nick: &str, known: bool, now: Instant) -> KeyAnswer {
        let answer = serve(b, host, nick, known, true, now);
        if answer == KeyAnswer::Serve { b.note_keys_sent(host, nick, now); b.release_keys_slot(host, nick); }
        answer
    }

    /// R2FX-E (FINAL-LIVE-R2 P1): the budgets are per requester (host and nick), with a
    /// separate, larger cap per host. A restart with a known contact soon after their last
    /// bundle is served; two users of one CryptIRC server (one host) don't block each other;
    /// one host still can't take more than CTCP_KEYS_PER_HOST bundles in the window, and
    /// strangers on that host can't use up a known contact's answers. Before the fix every
    /// second request from a host within 5 minutes was "busy".
    #[test]
    fn restarts_and_users_sharing_a_host_are_served_per_requester() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // A known contact: the first bundle, then `/encrypt restart` 40 s later and again a
        // minute after that. All served at once.
        let mut b = Bridge::default();
        assert_eq!(bundle(&mut b, "cryptirc.example", "alice", true, at(0)), KeyAnswer::Serve);
        assert_eq!(bundle(&mut b, "cryptirc.example", "alice", true, at(40)), KeyAnswer::Serve, "a restart with a known contact is served promptly");
        assert_eq!(bundle(&mut b, "cryptirc.example", "alice", true, at(100)), KeyAnswer::Serve);
        // Bounded per contact: CTCP_KEYS_PER_CONTACT in the window (spaced past the DSE-5-3 minute).
        let mut served = 3;
        for s in [170, 240] { if bundle(&mut b, "cryptirc.example", "alice", true, at(s)) == KeyAnswer::Serve { served += 1; } }
        assert_eq!(served, CTCP_KEYS_PER_CONTACT);
        assert_eq!(bundle(&mut b, "cryptirc.example", "alice", true, at(290)), KeyAnswer::Busy, "past the per-contact budget: busy");
        assert_eq!(bundle(&mut b, "cryptirc.example", "alice", true, at(301)), KeyAnswer::Serve, "and served again once the first left the window");

        // Two users of one CryptIRC server (same host) whom this account doesn't know yet:
        // each gets their bundle (one after the other: a stranger never shares the sending).
        let mut b = Bridge::default();
        assert_eq!(bundle(&mut b, "cryptirc.example", "bob", false, at(0)), KeyAnswer::Serve);
        assert_eq!(bundle(&mut b, "cryptirc.example", "carol", false, at(45)), KeyAnswer::Serve, "users sharing a host don't block each other");
        assert_eq!(bundle(&mut b, "cryptirc.example", "bob", false, at(100)), KeyAnswer::Busy, "a stranger still gets one bundle per window");
        // And while a stranger's bundle is being sent, a known contact from the same host is served.
        let mut b = Bridge::default();
        assert_eq!(serve(&mut b, "cryptirc.example", "bob", false, true, at(0)), KeyAnswer::Serve);
        assert_eq!(serve(&mut b, "cryptirc.example", "carol", false, true, at(31)), KeyAnswer::Busy, "a stranger never beside another requester of its host");
        assert_eq!(serve(&mut b, "cryptirc.example", "alice", true, true, at(32)), KeyAnswer::Serve, "a known contact on that host is not queued behind it");

        // Many strangers from one host (new nicks, past the new-conversation gap): at most
        // CTCP_KEYS_HOST_STRANGERS bundles in the window, and a known contact on the same
        // host is still served.
        let mut b = Bridge::default();
        let strangers = (0..10u64).filter(|i| bundle(&mut b, "flood.example", &format!("s{i}"), false, at(i * 31)) == KeyAnswer::Serve).count();
        assert_eq!(strangers, CTCP_KEYS_HOST_STRANGERS);
        assert_eq!(bundle(&mut b, "flood.example", "friend", true, at(290)), KeyAnswer::Serve, "strangers can't use up a known contact's answers");

        // One host can't monopolise the answers: CTCP_KEYS_PER_HOST in the window, whoever asks.
        let mut b = Bridge::default();
        let mut host_served = 0;
        for i in 0..20u64 {
            let s = i * 14;
            if bundle(&mut b, "big.example", &format!("k{i}"), true, at(s)) == KeyAnswer::Serve { host_served += 1; }
        }
        assert_eq!(host_served, CTCP_KEYS_PER_HOST);
        assert_eq!(bundle(&mut b, "elsewhere.example", "dave", true, at(280)), KeyAnswer::Serve, "other hosts are unaffected");
        assert!(CTCP_KEYS_HOST_STRANGERS < CTCP_KEYS_PER_HOST && CTCP_KEYS_PER_CONTACT < CTCP_KEYS_PER_HOST);
    }

    /// DSE-5-3 per requester as well: two users of one host each get their two answers a
    /// minute, and the host as a whole at most four.
    #[test]
    fn the_minute_budget_is_per_requester_with_a_host_cap() {
        let mut b = Bridge::default();
        let now = Instant::now();
        let serve = |b: &mut Bridge, nick: &str| b.answer_busy_at("shared.example", nick, now, || false);
        assert_eq!(serve(&mut b, "a"), KeyAnswer::Serve);
        assert_eq!(serve(&mut b, "a"), KeyAnswer::Serve);
        assert_eq!(serve(&mut b, "a"), KeyAnswer::Busy, "two a minute per requester");
        assert_eq!(serve(&mut b, "b"), KeyAnswer::Serve, "another user of the same host is not blocked");
        assert_eq!(serve(&mut b, "b"), KeyAnswer::Serve);
        assert_eq!(serve(&mut b, "c"), KeyAnswer::Busy, "four a minute per host");
        assert_eq!(b.answer_busy_at("other.example", "a", now, || false), KeyAnswer::Serve);
    }

    /// The OTPK side of M-1 stays with the round-1 budgets (owner's decision 6): CTCP answers
    /// fetch with the requester `@irc:<host>`, which e2e.rs limits to 3 one-time prekeys a day
    /// per host and 10 a day over IRC (see e2e.rs `otpk_consume_allowed` and its tests).
    #[test]
    fn key_answers_use_the_irc_prekey_budget() {
        let src = include_str!("e2e_bridge.rs");
        assert!(src.contains(concat!("fetch_bundle(username, &format!(\"@irc:", "{requester}\"))")));
    }

    /// UnrealIRCd 6.2.7.1 `target_limit_exceeded` (src/user.c) for one user: `users` targets,
    /// a new one every `every` seconds. True: the message is refused (ERR_TARGETTOOFAST).
    struct Unreal { users: usize, every: i64, targets: Vec<String>, next: i64 }
    impl Unreal {
        fn new(users: usize, every: i64) -> Self { Unreal { users, every, targets: Vec::new(), next: 0 } }
        fn refused(&mut self, now: i64, target: &str) -> bool {
            if let Some(i) = self.targets.iter().position(|t| t == target) {
                let t = self.targets.remove(i);
                self.targets.insert(0, t);
                return false;
            }
            if now < self.next { self.next += 2; return true; }
            if now > self.next + self.users as i64 * self.every { self.next = now - (self.users as i64 - 1) * self.every; }
            self.next += self.every;
            self.targets.insert(0, target.to_owned());
            self.targets.truncate(self.users);
            false
        }
    }

    /// L-6: every answer is a NOTICE, and UnrealIRCd counts NOTICEs (even to someone who
    /// messaged us first) against max-concurrent-conversations. With its defaults for users
    /// not identified to services (4 targets, a new one every 15 s), a stranger every 5 s
    /// for 10 minutes must not stop the user from starting a new private chat once a minute.
    /// Answering every stranger did.
    #[test]
    fn strangers_cannot_use_up_the_users_new_conversations() {
        let start = Instant::now();
        let run = |gap_rule: bool| {
            let mut b = Bridge::default();
            let mut ircd = Unreal::new(4, 15);
            let mut refused = 0;
            for second in 0..600i64 {
                let now = start + Duration::from_secs(second as u64);
                if second % 5 == 0 {
                    let nick = format!("stranger{second}");
                    let answer = if gap_rule { serve(&mut b, &format!("h{second}.example"), &nick, false, false, now) } else { KeyAnswer::Serve };
                    if answer != KeyAnswer::Drop { ircd.refused(second, &nick); }
                }
                if second % 60 == 30 && ircd.refused(second, &format!("friend{second}")) { refused += 1; }
            }
            refused
        };
        assert!(run(false) > 0, "answering every stranger blocks the user's own new chats");
        assert_eq!(run(true), 0, "with the new-conversation gap the user's own new chats get through");
        // Known contacts and nicks already answered are not new conversations.
        let mut b = Bridge::default();
        let t0 = Instant::now();
        assert_eq!(serve(&mut b, "a.example", "a", false, false, t0), KeyAnswer::Serve);
        assert_eq!(serve(&mut b, "b.example", "b", false, false, t0), KeyAnswer::Drop, "a second stranger within NEW_TARGET_GAP is left unanswered");
        assert_eq!(serve(&mut b, "c.example", "c", true, false, t0), KeyAnswer::Serve, "a known contact is answered");
        assert_eq!(serve(&mut b, "a.example", "a", false, false, t0), KeyAnswer::Serve, "the same stranger again: no new conversation");
        assert_eq!(serve(&mut b, "b.example", "b", false, false, t0 + NEW_TARGET_GAP), KeyAnswer::Serve);
    }

    /// The pacing after M-1: the line after a send leaves the modeled lag under 10 s (the
    /// user's own next line is processed at once), and two bundles sent at the same time
    /// (the most CTCP_KEYS_INFLIGHT allows) both finish within the requester's wait, each
    /// piece well within CTCP_CHUNK_TTL of the one before.
    #[test]
    fn two_bundles_at_a_time_arrive_within_the_wait() {
        let json = "x".repeat(2500);
        let a = ctcp_key_lines("bob", ID, &json, ctcp_chunk_room("alice", "alice@host.example.org", "bob"));
        let b = ctcp_key_lines("carol", ID2, &json, ctcp_chunk_room("alice", "alice@host.example.org", "carol"));
        let start = Instant::now();
        let mut pacer = Pacer::default();
        let mut now = start;
        let (mut last_a, mut last_b) = (start, start);
        let mut server_lag = start;
        for (i, line) in a.iter().zip(&b).flat_map(|(x, y)| [x, y]).enumerate() {
            now += pacer.wait(now);
            if server_lag < now { server_lag = now; }
            assert!(server_lag.duration_since(now) <= PACE_BURST, "sent only while the lag is small");
            server_lag += line_cost(line.len());
            assert!(server_lag.duration_since(now) < Duration::from_secs(10), "the user's next line still goes at once");
            pacer.note(now, line.len());
            let last = if i % 2 == 0 { &mut last_a } else { &mut last_b };
            assert!(now.duration_since(*last) < CTCP_CHUNK_TTL, "each piece extends the wait in time");
            *last = now;
        }
        assert!(now.duration_since(start) + Duration::from_secs(5) < CTCP_MAX_TTL, "{:?}", now.duration_since(start));
    }

    /// REVIEW-R4-C M3: key answers (automatic) use only the gaps the user's typed lines leave.
    /// With strangers asking non-stop, a typed line waits at most for the residue of one
    /// answer line, and its own next line is not delayed further; answers still go out.
    #[test]
    fn a_strangers_key_requests_do_not_slow_the_users_chat() {
        for profile in [PaceProfile::Strict, PaceProfile::Unreal, PaceProfile::Bahamut, PaceProfile::Lines] {
            let start = Instant::now();
            let mut pacer = Pacer { profile, ..Default::default() };
            let step = Duration::from_millis(50);
            let (mut typed, mut worst, mut answers) = (Vec::new(), Duration::ZERO, 0);
            let mut server_lag = start;
            for k in 0..(120_000 / 50) {
                let now = start + step * k;
                // The user types a 300-byte encrypted line every 7 s.
                if k % 140 == 0 { typed.push(now); }
                let user_waiting = !typed.is_empty();
                let sent = if let Some(&at) = typed.first().filter(|_| pacer.wait_user(now, 300).is_zero()) {
                    worst = worst.max(now.duration_since(at));
                    typed.remove(0);
                    Some(300)
                } else if !user_waiting && pacer.wait_bulk(now).is_zero() {
                    answers += 1;
                    Some(450)
                } else { None };
                if let Some(len) = sent {
                    if server_lag < now { server_lag = now; }
                    assert!(server_lag.duration_since(now) < Duration::from_secs(10), "{profile:?}: never queued by the server");
                    server_lag += line_cost_for(profile, len);
                    pacer.note(now, len);
                }
            }
            let one_answer = line_cost_for(profile, 450);
            assert!(worst <= one_answer.saturating_sub(Duration::from_secs(2)), "{profile:?}: a typed line waited {worst:?}");
            assert!(answers >= 5, "{profile:?}: answers still go out ({answers})");
        }
    }

    /// REVIEW-R4-C M3: short typed lines go at once up to the IRC server's own allowance (lag
    /// under 10 s), not only while the lag is under 3 s; long ones as before.
    #[test]
    fn typed_lines_use_the_servers_allowance() {
        let now = Instant::now();
        let burst = |profile, len| {
            let mut pacer = Pacer { profile, ..Default::default() };
            let mut n = 0;
            while pacer.wait_user(now, len).is_zero() && n < 50 { pacer.note(now, len); n += 1; }
            n
        };
        assert_eq!(burst(PaceProfile::Unreal, 40), 9, "UnrealIRCd: 1 s per short line, 9 at once");
        assert_eq!(burst(PaceProfile::Strict, 40), 4);
        assert_eq!(burst(PaceProfile::Lines, 40), 4);
        assert_eq!(burst(PaceProfile::Strict, 450), 1, "a long line: then lag at most 3 s before the next");
        let lane = |profile| { let mut p = Pacer { profile, ..Default::default() }; let mut n = 0; while p.wait(now).is_zero() && n < 50 { p.count(now, 40); n += 1; } n };
        assert_eq!(lane(PaceProfile::Strict), 2, "lane and bulk lines keep the 3 s burst");
    }

    /// REVIEW-R4-C L4 / M3: the profile comes from the leading token of the version only.
    #[test]
    fn the_pacing_profile_is_read_from_the_leading_version_token() {
        for (v, p) in [("UnrealIRCd-6.2.7.1", PaceProfile::Unreal), ("bahamut-2.2.4(07)", PaceProfile::Bahamut),
                       ("ircd-ratbox-3.0.10", PaceProfile::Lines), ("solanum-1.0-dev", PaceProfile::Lines), ("InspIRCd-4", PaceProfile::Lines),
                       ("ergo-v2.14.0", PaceProfile::Lines), ("ircd-hybrid-8.2.43", PaceProfile::Lines), ("charybdis-4.1.2", PaceProfile::Lines),
                       ("u2.10.12.19", PaceProfile::Strict), ("ngircd-26.1", PaceProfile::Strict),
                       ("fooircd-1.0 (hybrid compatible)", PaceProfile::Strict), ("", PaceProfile::Strict)] {
            assert_eq!(PaceProfile::from_version(v), p, "{v}");
        }
        let mut pacer = Pacer::default();
        pacer.learn("bahamut-2.2.4");
        assert!(pacer.known && pacer.profile == PaceProfile::Bahamut);
    }

    /// Two bundles sent at once with the automatic (gap-only) rule still arrive in time.
    #[test]
    fn two_bundles_in_the_gaps_arrive_within_the_wait() {
        let json = "x".repeat(2500);
        let a = ctcp_key_lines("bob", ID, &json, ctcp_chunk_room("alice", "alice@host.example.org", "bob"));
        let b = ctcp_key_lines("carol", ID2, &json, ctcp_chunk_room("alice", "alice@host.example.org", "carol"));
        for profile in [PaceProfile::Strict, PaceProfile::Bahamut] {
            let start = Instant::now();
            let mut pacer = Pacer { profile, ..Default::default() };
            let mut now = start;
            let mut last = start;
            for line in a.iter().zip(&b).flat_map(|(x, y)| [x, y]) {
                now += pacer.wait_bulk(now);
                assert!(now.duration_since(last) < CTCP_CHUNK_TTL);
                last = now;
                pacer.note(now, line.len());
            }
            assert!(now.duration_since(start) + Duration::from_secs(5) < CTCP_MAX_TTL, "{profile:?}: {:?}", now.duration_since(start));
        }
    }

    /// ML-1 / L-3: a request whose answer had started arriving is evidence that the contact
    /// uses CryptIRC ("unconfirmed-known", never "doesn't use CryptIRC"); a session that
    /// ended reports "reconnecting".
    #[test]
    fn partial_answers_and_resets_are_reported_honestly() {
        let mapping = CaseMapping::Rfc1459;
        let now = Instant::now();
        let mut b = Bridge::default();
        b.pending.push(Lookup { req: ID.into(), nick: "bob".into(), started: now, deadline: now + CTCP_FIRST_TTL, parts: None, errmsg: false });
        assert_eq!(b.add_chunk(0, 1, 3, "AAAAAAAAAAAAAAAA", "{"), ChunkStep::Wait);
        assert_eq!(b.complete_timeout(0, Some(mapping)), (ID.to_string(), "unconfirmed-known"));
        assert!(b.known_contact("bob"), "remembered as a contact who answered");
        b.pending.push(Lookup { req: ID2.into(), nick: "erin".into(), started: now, deadline: now, parts: None, errmsg: false });
        assert_eq!(b.complete_timeout(0, None), (ID2.to_string(), "reconnecting"));
        // The reset paths tell the browser before the state is dropped.
        let ipc = include_str!("ipc_client.rs");
        assert_eq!(ipc.matches("crate::e2e_bridge::abandon_lookups(state, &username, &mut c);").count(), 3, "Disconnected, Connecting, Reconnecting");
        for site in ["abandon_lookups(state, &username, &mut c);\n                c.e2e_bridge = Default::default();",
                     "abandon_lookups(state, &username, &mut c);\n                        c.reset_irc_session();"] {
            assert!(ipc.contains(site), "before the reset: {site}");
        }
        assert!(ipc.contains("let lookups = crate::e2e_bridge::pending_requests(&c);\n                    if apply_session_registration("));
        assert!(ipc.contains("crate::e2e_bridge::report_abandoned(state, &username, &conn_id, lookups);"));
    }

    /// L-3: an "unknown CTCP" answer counts only for a request with no answer from CryptIRC
    /// yet, only for the request it names, and only if CryptIRC doesn't answer within
    /// ERRMSG_GRACE (a plain client on a shared bouncer answers too).
    #[test]
    fn an_unknown_ctcp_answer_only_ends_an_unanswered_matching_request() {
        let mapping = CaseMapping::Rfc1459;
        let now = Instant::now();
        let fresh = || { let mut b = Bridge::default();
            b.pending.push(Lookup { req: ID.into(), nick: "bob".into(), started: now, deadline: now + CTCP_FIRST_TTL, parts: None, errmsg: false }); b };
        assert!(fresh().note_errmsg(mapping, "bob", Some(ID2), now).is_none(), "another request ID");
        assert!(fresh().note_errmsg(mapping, "carol", None, now).is_none(), "another nick");
        let mut b = fresh();
        b.add_chunk(0, 1, 3, "AAAAAAAAAAAAAAAA", "{");
        assert!(b.note_errmsg(mapping, "bob", Some(ID), now).is_none(), "CryptIRC already answered");
        let mut b = fresh();
        let (req, _, deadline) = b.note_errmsg(mapping, "BOB", Some(ID), now).unwrap();
        assert_eq!((req.as_str(), deadline), (ID, now + ERRMSG_GRACE));
        assert!(b.note_errmsg(mapping, "bob", None, now).is_none(), "once");
        // CryptIRC's answer arrives within the grace: their CryptIRC wins.
        let mut won = Bridge { pending: std::mem::take(&mut b.pending), ..Bridge::default() };
        won.add_chunk(0, 1, 3, "AAAAAAAAAAAAAAAA", "{");
        assert_eq!(won.complete_timeout(0, Some(mapping)).1, "unconfirmed-known");
        let mut b = fresh();
        b.note_errmsg(mapping, "bob", None, now).unwrap();
        assert_eq!(b.complete_timeout(0, Some(mapping)).1, "peer-no-cryptirc");
        assert_eq!(b.expired.len(), 1, "a late answer of theirs is still recognised");
    }

    /// Nit: a later version's request with more words is still answered (not taken for "not
    /// CryptIRC").
    #[test]
    fn a_request_with_more_words_is_still_a_request() {
        assert_eq!(parse_ctcp(&format!("CRYPTIRC 1 Q {ID} PQ future=1 x")), Ctcp::Request { id: ID, pq: true, f1: false });
        assert_eq!(parse_ctcp(&format!("CRYPTIRC 1 Q {ID} -")), Ctcp::Request { id: ID, pq: false, f1: false });
        assert_eq!(parse_ctcp(&format!("CRYPTIRC 1 Q {ID}")), Ctcp::Other);
    }

    /// 0.5.49: the request says F1 (after the flags, where 0.5.47 / 0.5.48 ignore any word),
    /// and only then does the answer's bundle carry `"caps":["f1"]`. It still fits with the
    /// post-quantum prekey, reassembles within every version's limits, reads as an ordinary
    /// bundle where the field is unknown, and tells the requester's server "reads f1".
    #[test]
    fn f1_capability_in_the_request_and_the_answer() {
        use super::r2_f_ctcp_tests::{body, pq_bundle};
        let ours = format!("PRIVMSG bob :\x01{CTCP_VERB} {CTCP_VERSION} Q {ID} PQ {CTCP_F1}\x01");
        let text = body(&ours);
        assert_eq!(parse_ctcp(ctcp_body(text).unwrap()), Ctcp::Request { id: ID, pq: true, f1: true });
        // The 0.5.47 / 0.5.48 parser: `("Q", [flags, ..])` with flags == "PQ" (the same request).
        let words: Vec<&str> = ctcp_body(text).unwrap().split(' ').collect();
        assert_eq!(&words[..5], ["CRYPTIRC", "1", "Q", ID, "PQ"]);
        assert_eq!(parse_ctcp(&format!("CRYPTIRC 1 Q {ID} - F1 x")), Ctcp::Request { id: ID, pq: false, f1: true });
        assert_eq!(parse_ctcp(&format!("CRYPTIRC 1 Q {ID} F1")), Ctcp::Request { id: ID, pq: false, f1: false }, "F1 is no PQ flag");

        let plain = fit_bundle(pq_bundle(), |b| ctcp_json_caps(b, false), MAX_CTCP_BUNDLE, MAX_CTCP_BUNDLE).unwrap();
        assert_eq!(plain, fit_bundle(pq_bundle(), ctcp_json, MAX_CTCP_BUNDLE, MAX_CTCP_BUNDLE).unwrap(), "unchanged without F1");
        assert!(!bundle_reads_f1(&plain));
        let json = fit_bundle(pq_bundle(), |b| ctcp_json_caps(b, true), MAX_CTCP_BUNDLE, MAX_CTCP_BUNDLE).expect("fits with caps");
        assert!(json.len() <= MAX_CTCP_BUNDLE && json.contains(r#""caps":["f1"]"#), "{json}");
        let parsed = serde_json::from_str::<FetchedBundle>(&json).expect("an older CryptIRC reads the bundle");
        assert!(parsed.pq_prekey.is_some(), "the PQ prekey is kept");
        assert!(bundle_reads_f1(&json));
        assert!(!bundle_reads_f1(r#"{"caps":"f1"}"#) && !bundle_reads_f1(r#"{"caps":["f2"]}"#) && !bundle_reads_f1("not json"));
        // A bundle that fits only without the flag keeps its post-quantum prekey and loses the flag.
        let mut big = pq_bundle();
        let room = MAX_CTCP_BUNDLE - ctcp_json(&big).unwrap().len();
        if let Some(pq) = big.pq_prekey.as_mut() { pq.public_key.insert_str(0, &"H".repeat(room - 4)); }
        let fitted = fit_bundle(big, |b| ctcp_json_caps(b, true), MAX_CTCP_BUNDLE, MAX_CTCP_BUNDLE).expect("fits without the flag");
        assert!(!bundle_reads_f1(&fitted) && serde_json::from_str::<FetchedBundle>(&fitted).unwrap().pq_prekey.is_some());
        // Reassembled like any answer, within MAX_CTCP_CHUNKS / MAX_CTCP_BUNDLE (the same in 0.5.47 / 0.5.48).
        let lines = ctcp_key_lines("bob", ID, &json, ctcp_chunk_room("gh0st", "", "bob"));
        assert!(lines.len() <= MAX_CTCP_CHUNKS);
        let mut bridge = Bridge::default();
        let now = Instant::now();
        bridge.pending.push(Lookup { req: ID.into(), nick: "bob".into(), started: now, deadline: now + CTCP_FIRST_TTL, parts: None, errmsg: false });
        let mut done = None;
        for line in &lines {
            let Ctcp::Chunk { part, count, hash, data, .. } = parse_ctcp(ctcp_body(body(line)).unwrap()) else { panic!("{line}") };
            if let ChunkStep::Done(j) = bridge.add_chunk(0, part, count, hash, data) { done = Some(j); }
        }
        assert_eq!(done.as_deref(), Some(json.as_str()));
    }

    /// L-5: a prompt that a device didn't show (ignored sender) is closed like "Not now" and
    /// doesn't count toward the per-host or per-day caps.
    #[test]
    fn ignored_prompts_do_not_count_toward_the_caps() {
        let prompt = |nick: &str, host: &str| EncryptPrompt { conn_id: "n1".into(), nick: nick.into(), folded: nick.into(),
            host: host.into(), notify: PromptNotify::Ctcp { id: ID.into() }, at: Instant::now() };
        let mut book = PromptBook::default();
        for i in 0..10 {
            assert!(book.add(prompt(&format!("spam{i}"), "irc:spam")), "{i}: the ignored ones gave their place back");
            assert!(book.take("n1", &format!("spam{i}"), false, true).is_some());
        }
        assert!(book.created.is_empty());
        assert!(!book.add(prompt("spam0", "irc:spam")), "an ignored chat stays silent for a day");
        for nick in ["a", "b", "c"] { assert!(book.add(prompt(nick, "irc:real"))); }
        assert!(book.take("n1", "a", false, false).is_some());
        assert_eq!(book.created.len(), 3, "Not now still counts");
    }
}

#[cfg(test)]
mod pm_protect_key_tests {
    use super::*;
    use crate::notifications::{pm_prefs_from_synced, NotifPrefs, PmProtect};

    fn protect(enabled: bool, deliver_first: bool, allow: &[&str]) -> NotifPrefs {
        let mut p = NotifPrefs::default();
        p.pm_protect = PmProtect { enabled, cooldown_hours: 24, deliver_first, allow: allow.iter().map(|s| s.to_string()).collect(), off: false };
        p
    }

    /// Owner's decision (0.5.49): PM protection's own stranger test decides; deliver-first
    /// does not make a key request the stranger's free first message; allow-listed and known
    /// requesters are served; with protection off nothing is refused.
    #[test]
    fn pm_protection_refuses_strangers_key_requests() {
        let off = [protect(false, true, &[])];
        assert!(!pm_protect_refuses(&off, "c1", "stranger", false), "protection off: nothing changes");
        for deliver_first in [true, false] {
            let on = [protect(true, deliver_first, &["friend"])];
            assert!(pm_protect_refuses(&on, "c1", "Stranger", false), "a stranger (deliver_first={deliver_first})");
            assert!(!pm_protect_refuses(&on, "c1", "FRIEND", false), "on the allow list");
            assert!(!pm_protect_refuses(&on, "c1", "stranger", true), "a known contact");
        }
        // A network's own settings override the global ones (app.js getPmSettings / isPmAllowedFor).
        let mut p = protect(true, true, &["pal"]);
        p.pm_protect_net.insert("c-off".into(), PmProtect { enabled: false, ..PmProtect::default() });
        p.pm_protect_net.insert("c-own".into(), PmProtect { enabled: true, allow: vec!["other".into()], ..PmProtect::default() });
        let p = [p];
        assert!(!pm_protect_refuses(&p, "c-off", "x", false));
        assert!(pm_protect_refuses(&p, "c-own", "pal", false), "the network's own list replaces the global one");
        assert!(!pm_protect_refuses(&p, "c-own", "other", false));
        assert!(!pm_protect_refuses(&p, "c1", "pal", false));
        // Two copies (push copy, synced preferences): on in either refuses, listed in either serves.
        let push_off = protect(false, true, &[]);
        let synced_on = protect(true, true, &["bob"]);
        assert!(pm_protect_refuses(&[push_off.clone(), synced_on.clone()], "c1", "eve", false));
        assert!(!pm_protect_refuses(&[push_off, synced_on], "c1", "bob", false));
        let push_listed = protect(true, true, &["carol"]);
        assert!(!pm_protect_refuses(&[push_listed, protect(true, true, &[])], "c1", "carol", false));
    }

    /// The synced preferences, as app.js stores them, read like the push copy.
    #[test]
    fn synced_preferences_give_the_same_settings() {
        let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(r#"{"pmBlock":true,"pmCooldown":"12","pmDeliverFirst":false,
            "pmAllow":["Frank"],"pmNet":{"c-own":{"override":true,"enabled":true,"allowList":["Gina"]},"c-off":{"override":true,"enabled":false},
            "c-none":{"override":false,"enabled":false}}}"#).unwrap();
        let p = pm_prefs_from_synced(&fields);
        assert_eq!(p.pm_protect, PmProtect { enabled: true, cooldown_hours: 12, deliver_first: false, allow: vec!["frank".into()], off: false });
        assert_eq!(p.pm_protect_net.get("c-own").unwrap().allow, vec!["gina".to_string()]);
        assert!(!p.pm_protect_net.get("c-off").unwrap().enabled);
        assert_eq!(p.pm_protect_net.get("c-off").unwrap().allow, vec!["frank".to_string()], "no list of its own: the global one");
        assert!(!p.pm_protect_net.contains_key("c-none"), "not overriding: the global settings apply");
        let s = [p];
        assert!(pm_protect_refuses(&s, "c-none", "eve", false) && !pm_protect_refuses(&s, "c-none", "frank", false));
        assert!(!pm_protect_refuses(&s, "c-off", "eve", false));
        assert!(pm_protect_refuses(&s, "c-own", "frank", false) && !pm_protect_refuses(&s, "c-own", "gina", false));
        assert!(!pm_protect_refuses(&[pm_prefs_from_synced(&serde_json::Map::new())], "c1", "eve", false), "no preferences: off");
    }

    /// Someone the user wrote to, or asked for keys, is remembered; looks into the history are
    /// remembered and limited, so a flood of strangers can't make the server read the logs.
    #[test]
    fn the_talk_book_remembers_and_limits_history_looks() {
        let (user, conn) = ("talk-book-user", "c-talk");
        let now = Instant::now();
        note_talked(user, conn, "Pal");
        assert_eq!(talk_book_says(user, conn, "pal", "h", now), Some(true));
        assert_eq!(talk_book_says(user, conn, "pal", "h", now), Some(true), "never a look for them");
        note_talked(user, conn, "#chan");
        assert_eq!(talk_book_says(user, conn, "#chan", "h0", now), None, "a channel is nobody");
        note_probe(user, conn, "#chan", false, now);
        assert_eq!(talk_book_says(user, conn, "#chan", "h0", now), Some(false), "a look's answer is kept");
        // (FB2-5-5: each look from its own host; one host has a smaller share, see fb2_m tests.)
        for i in 1..TALK_PROBES_PER_MIN { assert_eq!(talk_book_says(user, conn, &format!("s{i}"), &format!("h{i}"), now), None); }
        assert_eq!(talk_book_says(user, conn, "one-more", "h-more", now), Some(false), "looks are limited");
        assert_eq!(talk_book_says(user, conn, "one-more", "h-more", now + Duration::from_secs(61)), None);
        assert_eq!(talk_book_says(user, "c-other", "pal", "h", now), None, "per network");
    }

    /// A refused request is logged at most PM_REFUSAL_LOGS times a minute.
    #[test]
    fn refusals_are_logged_rate_limited() {
        let mut b = Bridge::default();
        let t0 = Instant::now();
        assert_eq!((0..20).filter(|_| b.log_pm_refusal(t0)).count(), PM_REFUSAL_LOGS);
        assert!(b.log_pm_refusal(t0 + REPLY_WINDOW));
    }
}
