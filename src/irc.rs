//! irc.rs — IRC connection handler
//!
//! Fixes this pass:
//!   B1/B2 — removed unused imports (AtomicBool, Ordering, SaslConfig)
//!   S3    — names_buf bounded (max 512 channels × 4096 entries each)
//!   S4    — nick collision aborts after MAX_NICK_RETRIES attempts
//!   L1    — auto_reconnect flag respected in outer connect() loop
//!   L3    — stale IrcConnection removed from map on run_loop exit

use anyhow::Result;
use std::{collections::{HashMap, HashSet, VecDeque}, sync::Arc, time::{Duration, Instant}};
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, warn};

use crate::{network_config_lock, AppState, MessageKind, NetworkConfig, ServerEvent};
use cryptirc::ipc::IpcMessage;
use cryptirc::ircproto::{
    channel_key_from_modes, channel_key_lookup_cm, nick_from_prefix, params_from, CaseMapping, ChanModes,
    parse_irc, statusmsg_from_isupport, statusmsg_target, strip_crlf, strip_pfx, userhost_from_prefix,
};

// ─── Constants ────────────────────────────────────────────────────────────────

/// S3: maximum total channels in names_buf
pub(crate) const NAMES_BUF_MAX_CHANNELS: usize = 512;
/// S3: maximum entries per channel in names_buf
const NAMES_BUF_MAX_PER_CHAN: usize = 4096;
/// codex P2 irc.rs:824: the S3 caps bounded counts, not bytes — an 8 KB "nick" fits the
/// daemon's 8 KiB line limit, so 512 × 4096 entries could pin gigabytes in the web
/// process. A member-list entry (prefix chars + nick) longer than this is not a real
/// nick on any network (NICKLEN is 9-50; the daemon already refuses >64-byte nicks for
/// itself) and is skipped.
const NAMES_ENTRY_MAX_BYTES: usize = 96;
/// ...and every connection's in-flight NAMES buffers together hold at most this many
/// entries (≈ 3 MiB at the entry cap). A real NAMES burst fills one channel's buffer at
/// a time (353…366), so this only bites a server that withholds 366 on purpose.
const NAMES_BUF_MAX_TOTAL: usize = 32_768;
/// Member lists of all tracked channels of one connection together (366 / JOIN / NICK
/// can't grow them past this; ≈ 17 MiB at the entry cap — far above any real client,
/// e.g. 100 big Libera channels are ~50k entries).
const MEMBERS_MAX_TOTAL: usize = 131_072;

fn members_total(chans: &HashMap<String, ChannelState>) -> usize {
    chans.values().map(|ch| ch.names.len()).sum()
}
/// #43: cap the number of channels a single connection will track. A malicious
/// server can forge unlimited `:<ournick> JOIN #chanN` lines to grow c.channels,
/// create per-channel log dirs, and amplify outbound NAMES requests without bound.
pub(crate) const MAX_CHANNELS_PER_CONN: usize = 256;
/// F5: hard cap on persisted per-channel auto-rejoin keys. A malicious server can't be
/// allowed to grow the on-disk channel_keys map without bound (each add re-encrypts +
/// rewrites the whole config). Sized well above MAX_CHANNELS_PER_CONN so real users who
/// cycle through many keyed channels over a session keep working; only pathological
/// growth is refused.
const MAX_CHANNEL_KEYS: usize = 1024;
// ─── Public types ─────────────────────────────────────────────────────────────
// (ConnCleanup — the old RAII remove-on-drop guard for `state.connections`/
// `conn_owners` — is gone. It existed because run_loop's task was recreated on
// every reconnect attempt, so a fresh entry needed reclaiming on every exit. In
// the daemon-split architecture, IrcConnection is a STABLE per-conn_id record:
// the daemon owns reconnect/backoff and the web side just updates the same
// entry in place (nick/channels/connected/registered) as SessionSync/RawLine
// arrive. The entry is only ever removed when the user actually removes the
// network (ClientMessage::RemoveNetwork), not on every disconnect/reconnect.

pub struct ChannelState {
    /// #92: display name as the server first announced it. `IrcConnection.channels` is
    /// keyed by `irc_lower(name)` so a PART/KICK/MODE echoed in a different case than the
    /// JOIN still resolves (previously a case mismatch left a stale channel that the WHO
    /// ticker kept polling — the "one channel spamming /who" symptom). This preserves the
    /// original casing for everything user-facing.
    pub name:  String,
    pub topic: String,
    pub names: Vec<String>,
    /// Last +k key we've learned for this channel (from MODE/324), used purely as an
    /// in-memory dedup so a server that streams identical 324/MODE echoes can't force a
    /// disk read+decrypt (get_network_config) + re-encrypt+rewrite (save_network) per line.
    /// `None` = key unknown/keyless; we only touch persist_channel_key when this changes.
    pub key:   Option<String>,
}

const LIST_REQUEST_IDLE: Duration = Duration::from_secs(60);
// IRC can burst 1,024 lines into a 128-event WebSocket ring. Batch directory
// rows so a large LIST does not displace earlier rows or unrelated chat events.
const LIST_BATCH_ROWS: usize = 64;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ChannelListEntry {
    channel: String,
    users: u32,
    topic: String,
}

pub(crate) struct ChannelListRequest {
    request_id: Option<String>,
    last_activity: Instant,
    entries: Vec<ChannelListEntry>,
    total: usize,
    incomplete: Option<&'static str>,
}

impl ChannelListRequest {
    fn new(request_id: Option<String>) -> Self {
        Self { request_id, last_activity: Instant::now(), entries: Vec::new(), total: 0, incomplete: None }
    }
}

pub struct IrcConnection {
    pub conn_id:   String,
    pub nick:      String,
    pub connected: bool,
    pub lag_ms:    Option<u64>,
    pub channels:  HashMap<String, ChannelState>,
    /// There is no real socket here anymore — the daemon owns it. Sending a
    /// line means handing an `IpcMessage::RawSend` to whatever IPC connection
    /// is CURRENTLY up. Shares the identical cell `AppState.ipc_out` holds
    /// (cloned in at construction) rather than a frozen sender, so a daemon
    /// reconnect (which mints a brand-new mpsc pair) transparently keeps every
    /// existing IrcConnection able to send — mirrors how the daemon's own
    /// `Daemon::forward_live` looks up "whatever's current" fresh each call.
    pub ipc_out: Arc<tokio::sync::Mutex<Option<mpsc::UnboundedSender<IpcMessage>>>>,
    pub message_tags: bool,
    pub(crate) e2e_bridge: crate::e2e_bridge::Bridge,
    pub(crate) reactions: crate::reactions::Reactions,
    pub(crate) recent_encrypted_targets: VecDeque<(String, Instant)>,
    /// Plain private lines handed to the server in the last 30 s: (folded target, when, the
    /// text). A refusal numeric for the target (401, or BUG5-B P15 a blocked-PM numeric)
    /// takes the oldest one, so the row it belongs to can be marked not delivered.
    pub(crate) recent_plain_targets: VecDeque<(String, Instant, String)>,
    pub(crate) signal_deliveries: VecDeque<SignalDelivery>,
    pub(crate) signal_reply_batches: HashMap<String, String>,
    pub(crate) signal_expiry_running: bool,
    pub(crate) keepnick_retry: crate::keepnick::Retry,
    /// R4: f1 fragments of long encrypted messages (joining received ones, pacing sent
    /// ones) and the user@host our lines are relayed with (see e2e_frag::ConnFrag).
    pub(crate) frag: crate::e2e_frag::ConnFrag,
    pub self_userhost: String,
    /// Web-side idempotency guard for a replayed/duplicate 001 (mirrors the old
    /// run_loop-local `registered` bool, now persisted on the connection so it
    /// survives across separate `dispatch_line` calls).
    pub registered: bool,
    /// One unlabelled IRC LIST stream per connection. Browser requests have an ID.
    pub(crate) list_request: Option<ChannelListRequest>,
    /// Was a run_loop-local var; now persists across per-line calls.
    pub echo_message_enabled: bool,
    /// Was a run_loop-local var; accumulates 353 lines until 366 flushes.
    pub names_buf: HashMap<String, Vec<String>>,
    /// Case-folded channel keys with an in-flight self-triggered WHO (JOIN-time only now).
    pub who_pending: HashSet<String>,
    /// Accumulates away nicks per channel for the in-flight WHO.
    pub who_away: HashMap<String, Vec<String>>,
    /// codex P2 ipc_client.rs:294: at most ONE paced SessionSync resync job per
    /// connection at a time (every SessionSync used to spawn another for every still-
    /// memberless channel — the daemon sends one per JOIN/PART/NICK and per 30 s PONG).
    pub resync_busy: bool,
    /// Bumped on every Reconnecting/Disconnected: a running resync job whose generation
    /// no longer matches stops sending (its socket is gone).
    pub resync_gen: u64,
    /// When each channel (irc_lower) was last scheduled for a resync, so a channel whose
    /// server never answers NAMES isn't re-burst on every heartbeat.
    pub resync_recent: HashMap<String, std::time::Instant>,
    /// codex P2 irc_daemon.rs:144 (web side): the server's CASEMAPPING, from a 005 line
    /// or the daemon's SessionSync. Every channel-keyed map here is keyed by its fold.
    pub casemapping: CaseMapping,
    /// The CASEMAPPING the server ANNOUNCED (any 005, or a SessionSync token), None while
    /// unknown. Unlike `casemapping` — which stays rfc1459 under an older irc_core so its
    /// SessionSync names keep matching — this is the server's real rule, used to decide
    /// whether two saved channel-key spellings are the same channel (codex P2 irc.rs:206).
    pub server_casemapping: Option<CaseMapping>,
    /// The endpoint this connection really dials: the daemon's SessionSync report, else
    /// what this web process sent in its Dial, else the config as first seen. E2E network
    /// identity is taken from this, never from `cfg` (which UpdateNetwork refreshes while
    /// the connection runs) — codex P2 main.rs:6834 / agy P2.
    pub dial_endpoint: Option<(String, u16)>,
    /// r4: the server's ISUPPORT STATUSMSG prefixes (from a 005 line), None while unknown
    /// (then ircproto::DEFAULT_STATUSMSG applies) — see `incoming_channel_target`.
    pub statusmsg: Option<String>,
    /// r4 V3I-N1: the channel list of the daemon's latest SessionSync for this connection
    /// (see ipc_client::deferred_membership_check).
    pub daemon_channels: Vec<String>,
    /// r6 (codex P2 irc.rs:366): channels this web asked to JOIN on this connection (folded;
    /// every user /join, Join dialog and the Send path go through send_raw). With the saved
    /// auto-join list they are the channels the user chose — a tracked channel outside both
    /// (a server-forced or spoofed self-JOIN) is not exempt from the log-target budget.
    /// Bounded by USER_JOINS_MAX.
    pub user_joins: HashSet<String>,
    /// A JOIN refused by the server's connect-delay rule (UnrealIRCd restrict-commands:
    /// "You must be connected for at least N seconds") is retried once that time has
    /// passed — see `schedule_join_delay_retry`. Reset with the IRC session.
    pub(crate) join_delay: JoinDelayRetry,
    /// r7 (codex P2 ircproto.rs:490): the server's CHANMODES / PREFIX from its 005 lines —
    /// which mode letters carry a parameter (see ircproto::ChanModes).
    pub chanmodes: ChanModes,
    /// Avatars: nicks this connection's server returned in a WHOIS reply recently — they
    /// count as "seen by the viewer" for avatar discovery (avatar::discover).
    pub whois_seen: crate::avatar::SeenNicks,
    /// Avatars: the user@host this connection's server showed for each nick (avatar::observe_line).
    pub seen_userhosts: crate::avatar::SeenHosts,
    /// Avatars: the irc-core link generation of the latest SessionSync for this connection
    /// (ipc_client::current_link) — its live flags are trusted only on that same link.
    pub synced_link: u64,
    /// Avatars: this connection's CAP LS listing was seen (negotiation completed) / one of its
    /// CAP or ISUPPORT lines was a bouncer's (avatar::note_cap_line). Reset on reconnect.
    pub cap_ls_done: bool,
    pub behind_bouncer: bool,
    /// Retained daemon facts are available for attach recovery (never gate live input).
    pub daemon_registration: bool,
    /// Last daemon IRC session whose facts we adopted; zero for older daemons.
    pub registration_epoch: u64,
    /// Live 001 may precede a coalesced snapshot. Adopt its next epoch without
    /// clearing live evidence, but only on this IPC link (never across an outage).
    pub live_registration_link: Option<u64>,
    /// A bouncer's playback that it marks itself without a batch (see BouncerPlayback).
    pub(crate) bouncer_playback: BouncerPlayback,
    /// During an Attach replay only: the (nick, user@host) we had when each replayed line
    /// arrived, as 069f376 tracked it in `nick` — set from the snapshot, moved by replayed
    /// self NICK / JOIN / CHGHOST lines under the same ident rule, cleared at AttachComplete.
    /// Used ONLY to tell which REPLAYED lines are ours — echoes among PRIVMSG / NOTICE, our
    /// own JOIN / PART / KICK / typing, where 069f376 read its moving `nick`; the real
    /// identity (`nick`, `self_userhost`) never follows replayed lines (adopt_self_nick).
    /// Known residual, pre-existing and accepted: the view starts from the CURRENT nick (the
    /// snapshot), not the nick we had when the ring began, so lines from someone who held our
    /// current nick earlier in the ring (before we took it) count as ours — 069f376's `nick`
    /// started and moved exactly the same way.
    pub replay_view: Option<(String, String)>,
    /// Remote avatars (avatar::remote): announces other CryptIRC servers' users made on this
    /// connection, and what it negotiated for them. Reset with the IRC session (ipc_client).
    pub avx: crate::avatar::remote::ConnState,
    /// Cached at connection-creation time (Dial or Attach-rehydration) so
    /// `dispatch_line` never needs a disk read per IRC line — the original
    /// single-process code kept this as a stable in-memory variable for the
    /// whole session; this preserves that instead of re-fetching per line.
    /// Refreshed by whichever handler already updates the on-disk config
    /// (UpdateNetwork) — see main.rs.
    pub cfg: NetworkConfig,
}

/// Cap on IrcConnection::user_joins (a real client never nears it; past it, a new channel's
/// first log directory simply counts against the day's channel budget).
const USER_JOINS_MAX: usize = 1024;

pub(crate) fn with_delivery_label(line: &str, label: &str) -> Option<String> {
    let Some((tags, command)) = line.strip_prefix('@').and_then(|line| line.split_once(' ')) else {
        return Some(format!("@label={label} {line}"));
    };
    if tags.len() + label.len() + "label=;".len() > CLIENT_TAG_DATA_MAX ||
        tags.split(';').any(|tag| tag == "label" || tag.starts_with("label="))
    {
        return None;
    }
    Some(format!("@label={label};{tags} {command}"))
}

/// BUG5-B (P15): what a blocked-PM numeric means for the person who wrote to `nick`.
pub(crate) fn blocked_pm_text(command: &str, nick: &str) -> String {
    match command {
        "716" => format!("{nick} only accepts private messages from people they have allowed (caller ID, user mode +g). \
            The IRC network discarded it; {nick} can allow you with /quote ACCEPT <your nick>."),
        "477" | "486" => format!("{nick} only accepts private messages from users logged in to a registered nick (user mode +R). \
            The IRC network discarded it; log in with the network's services (NickServ) to message them."),
        _ => format!("The IRC network refused private messages to {nick}."),
    }
}

const SIGNAL_DELIVERY_TIMEOUT: Duration = Duration::from_secs(30);
const SIGNAL_DELIVERY_UNKNOWN: &str = "IRC did not confirm delivery of a recent encrypted message. Check with the recipient before resending.";

pub(crate) struct SignalDelivery {
    pub(crate) label: String,
    pub(crate) target: String,
    pub(crate) wire: String,
    pub(crate) sent: Instant,
}

fn signal_delivery_unknown(state: &AppState, username: &str, conn_id: &str, target: String) {
    state.send_to_user(username, ServerEvent::IrcDeliveryWarning {
        conn_id: conn_id.to_owned(), target, text: SIGNAL_DELIVERY_UNKNOWN.into(), unsent_wire: None,
    });
}

impl IrcConnection {
    pub(crate) fn track_signal_delivery(&mut self, delivery: SignalDelivery, state: &AppState, username: &str, conn: &Arc<Mutex<Self>>) {
        if self.signal_deliveries.len() == 64 {
            if let Some(item) = self.signal_deliveries.pop_front() {
                signal_delivery_unknown(state, username, &self.conn_id, item.target);
            }
        }
        self.signal_deliveries.push_back(delivery);
        if self.signal_expiry_running { return; }
        self.signal_expiry_running = true;
        let state = state.clone();
        let username = username.to_owned();
        let conn = conn.clone();
        tokio::spawn(async move {
            loop {
                let until = {
                    let mut c = conn.lock().await;
                    let mut targets = HashSet::new();
                    while c.signal_deliveries.front().is_some_and(|item| item.sent.elapsed() >= SIGNAL_DELIVERY_TIMEOUT) {
                        if let Some(item) = c.signal_deliveries.pop_front() { targets.insert(item.target); }
                    }
                    for target in targets { signal_delivery_unknown(&state, &username, &c.conn_id, target); }
                    if let Some(item) = c.signal_deliveries.front() {
                        item.sent + SIGNAL_DELIVERY_TIMEOUT
                    } else {
                        c.signal_expiry_running = false;
                        return;
                    }
                };
                tokio::time::sleep_until(tokio::time::Instant::from_std(until)).await;
            }
        });
    }

    pub(crate) fn warn_pending_signal_deliveries(&self, state: &AppState, username: &str) {
        let targets: HashSet<_> = self.signal_deliveries.iter().map(|item| &item.target).collect();
        for target in targets { signal_delivery_unknown(state, username, &self.conn_id, target.clone()); }
    }

    pub(crate) fn clear_signal_deliveries(&mut self) {
        self.signal_deliveries.clear();
        self.signal_reply_batches.clear();
    }

    // Return only labels attached to this live response or to its own
    // labeled-response batch. Never use the label of a history batch.
    fn signal_reply_label(&mut self, line: &cryptirc::ircproto::IrcLine) -> Option<String> {
        if line.command == "BATCH" {
            let id = line.params.first()?;
            if let Some(id) = id.strip_prefix('-') {
                self.signal_reply_batches.remove(id);
            } else if let Some(id) = id.strip_prefix('+') {
                if line.params.get(1).is_some_and(|kind| kind == "labeled-response") &&
                    !line.tags.contains_key("batch") && self.signal_reply_batches.len() < 64 {
                    // BUG5-A: our reaction labels too. Solanum (Libera) answers a labeled
                    // PRIVMSG to a person with its echo inside a labeled-response batch, even
                    // when the echo is the only reply.
                    if let Some(label) = line.tags.get("label").filter(|label|
                        label.strip_prefix("crs-").is_some_and(crate::e2e_bridge::valid_id)
                            || crate::reactions::is_reaction_label(label))
                    {
                        self.signal_reply_batches.insert(id.to_owned(), label.clone());
                    }
                }
            }
            return None;
        }
        if let Some(batch) = line.tags.get("batch") {
            self.signal_reply_batches.get(batch).cloned()
        } else {
            line.tags.get("label").cloned()
        }
    }

    /// The label of one of our reaction PRIVMSGs this line answers: its own `label` tag, or the
    /// label of the labeled-response batch it arrives in (`signal_reply_label` records those
    /// batches as they open). None for anything else, including every history batch.
    pub(crate) fn reaction_reply_label(&self, tags: &HashMap<String, String>) -> Option<String> {
        match tags.get("batch") {
            Some(batch) => self.signal_reply_batches.get(batch).filter(|label| crate::reactions::is_reaction_label(label)).cloned(),
            None => tags.get("label").cloned(),
        }
    }

    fn take_signal_delivery(&mut self, label: &str, target: &str) -> Option<SignalDelivery> {
        let index = self.signal_deliveries.iter().position(|item|
            item.label == label && self.casemapping.fold(target) == self.casemapping.fold(&item.target))?;
        self.signal_deliveries.remove(index)
    }

    pub(crate) fn note_encrypted_send(&mut self, target: &str) {
        Self::note_recent_send(&mut self.recent_encrypted_targets, self.casemapping.fold(target));
    }

    pub(crate) fn note_plain_send(&mut self, target: &str, text: &str) {
        let target = self.casemapping.fold(target);
        self.recent_plain_targets.retain(|(_, at, _)| at.elapsed() < Duration::from_secs(30));
        if self.recent_plain_targets.len() == 64 { self.recent_plain_targets.pop_front(); }
        self.recent_plain_targets.push_back((target, Instant::now(), text.to_owned()));
    }

    /// The newest plain line sent to `target` in the last 30 s (taken: one numeric, one line).
    /// Newest first: a block usually starts between lines, so the lines it refused are the
    /// latest ones (the earlier ones were delivered).
    pub(crate) fn take_recent_plain(&mut self, target: &str) -> Option<String> {
        let target = self.casemapping.fold(target);
        self.recent_plain_targets.retain(|(_, at, _)| at.elapsed() < Duration::from_secs(30));
        let index = self.recent_plain_targets.iter().rposition(|(other, _, _)| other == &target)?;
        self.recent_plain_targets.remove(index).map(|(_, _, text)| text)
    }

    fn take_recent_encrypted_send(&mut self, target: &str) -> bool {
        Self::take_recent_send(&mut self.recent_encrypted_targets, self.casemapping.fold(target))
    }

    fn note_recent_send(recent: &mut VecDeque<(String, Instant)>, target: String) {
        recent.retain(|(other, at)| other != &target && at.elapsed() < Duration::from_secs(30));
        if recent.len() == 64 { recent.pop_front(); }
        recent.push_back((target, Instant::now()));
    }

    fn take_recent_send(recent: &mut VecDeque<(String, Instant)>, target: String) -> bool {
        let Some(index) = recent.iter().position(|(other, _)| other == &target) else { return false };
        recent.remove(index).is_some_and(|(_, at)| at.elapsed() < Duration::from_secs(30))
    }
    /// Shared reset for lifecycle reconnects and replacements discovered on Attach.
    pub(crate) fn reset_irc_session(&mut self) {
        self.connected = false;
        self.registered = false;
        self.list_request = None;
        self.join_delay = Default::default();
        self.e2e_bridge = Default::default();
        self.reactions = Default::default();
        self.recent_encrypted_targets.clear();
        self.recent_plain_targets.clear();
        self.clear_signal_deliveries();
        self.keepnick_retry = Default::default();
        // R4: a new IRC session: fragments being joined belong to the old one, and our
        // user@host must be learned again (the lane ends itself: its lines carry the epoch).
        crate::ipc_client::release_held(&self.frag.assembler.clear());
        self.frag.relay_userhost.clear();
        self.frag.asked_who = false;
        self.frag.who_self_pending = false;
        self.frag.told = None;
        self.frag.version_pending = None;
        self.frag.version_tail = false;
        self.who_pending.clear();
        self.whois_seen.clear();
        self.seen_userhosts.clear();
        self.cap_ls_done = false;
        self.behind_bouncer = false;
        self.daemon_registration = false;
        self.registration_epoch = 0;
        self.live_registration_link = None;
        self.avx.reset();
        self.resync_gen = self.resync_gen.wrapping_add(1);
        self.resync_busy = false;
    }

    pub(crate) fn note_live_registration(&mut self) {
        self.live_registration_link = Some(crate::ipc_client::current_link());
    }

    /// True when retained state belonged to a different IRC session. A live 001
    /// already establishes the new session even if its snapshot was coalesced.
    pub(crate) fn adopt_registration_epoch(&mut self, epoch: u64) -> bool {
        if epoch == 0 { return false; }
        let replaced = self.registration_epoch != 0 && self.registration_epoch != epoch
            && self.live_registration_link != Some(crate::ipc_client::current_link());
        if replaced { self.reset_irc_session(); }
        self.registration_epoch = epoch;
        self.live_registration_link = None;
        replaced
    }

    /// A registered, connected test connection dialing `server:port` as `nick`.
    #[cfg(test)]
    pub(crate) fn for_test(conn_id: &str, nick: &str, server: &str, port: u16) -> IrcConnection {
        IrcConnection {
            conn_id: conn_id.into(), nick: nick.into(), connected: true, lag_ms: None,
            channels: HashMap::new(), ipc_out: Arc::new(tokio::sync::Mutex::new(None)), message_tags: false, e2e_bridge: Default::default(), reactions: Default::default(), recent_encrypted_targets: Default::default(), recent_plain_targets: Default::default(), signal_deliveries: Default::default(), signal_reply_batches: Default::default(), signal_expiry_running: false, keepnick_retry: Default::default(), frag: Default::default(),
            self_userhost: String::new(), registered: true, list_request: None, echo_message_enabled: false,
            names_buf: HashMap::new(), who_pending: HashSet::new(), who_away: HashMap::new(),
            resync_busy: false, resync_gen: 0, resync_recent: HashMap::new(),
            casemapping: CaseMapping::default(), server_casemapping: None,
            dial_endpoint: Some((server.to_string(), port)),
            statusmsg: None, daemon_channels: Vec::new(), user_joins: HashSet::new(), join_delay: Default::default(), chanmodes: ChanModes::default(),
            whois_seen: Default::default(), seen_userhosts: Default::default(), synced_link: 1, cap_ls_done: true, behind_bouncer: false, daemon_registration: false, registration_epoch: 0, live_registration_link: None, bouncer_playback: Default::default(), replay_view: None, avx: Default::default(), cfg: NetworkConfig::default(),
        }
    }

    /// Our own identity (nick, user@host) from a NICK / JOIN / CHGHOST line. A REPLAYED line
    /// never changes it: the attach snapshot (SessionSync, sent before any replayed line) is
    /// the current state, and a historical line could otherwise make this connection "be"
    /// whoever held its nick earlier — e.g. replaying `:Old!u@victim NICK Victim` on the
    /// connection that holds Old NOW (codex re-check H avatar.rs:1005; it fed avatar
    /// discovery, E2E nick resolution, self-echo suppression and the #30 spoof guard).
    /// Live lines keep the #30 rule: the source must carry the ident we recorded (or ours is
    /// not known yet). Returns whether the nick changed.
    pub(crate) fn adopt_self_nick(&mut self, old: &str, new: &str, src_userhost: &str, replayed: bool) -> bool {
        // A bare `:ournick NICK x` source is how the server addresses our own nick change
        // (UnrealIRCd / Twisted-IRCd send exactly that); another client's line always
        // carries its relayed nick!user@host, so only a full prefix needs the ident check.
        if replayed || !same_nick(old, &self.nick)
            || !(self.self_userhost.is_empty() || src_userhost.is_empty()
                 || cryptirc::irc_daemon::same_ident(src_userhost, &self.self_userhost))
        {
            return false;
        }
        self.nick = strip_crlf(new);
        self.keepnick_retry.clear_pending();
        if !src_userhost.is_empty() { self.self_userhost = src_userhost.to_string(); }
        true
    }
    /// Replayed self NICK: move the replay-only view (see `replay_view`) like 069f376 moved
    /// `nick` — the old nick is ours and the source carries our ident (or ours is unknown).
    pub(crate) fn replay_follow_nick(&mut self, old: &str, new: &str, src_userhost: &str) {
        if let Some((nick, uh)) = self.replay_view.as_mut() {
            if same_nick(old, nick) && (uh.is_empty() || cryptirc::irc_daemon::same_ident(src_userhost, uh)) {
                *nick = strip_crlf(new);
                if !src_userhost.is_empty() { *uh = src_userhost.to_string(); }
            }
        }
    }
    /// Replayed self JOIN / guarded CHGHOST: the replay-only view's user@host.
    pub(crate) fn replay_follow_userhost(&mut self, nick: &str, src_userhost: &str, new_userhost: &str, guarded: bool) {
        if let Some((vn, uh)) = self.replay_view.as_mut() {
            if !same_nick(nick, vn) || new_userhost.is_empty() { return; }
            if guarded && !(uh.is_empty() || cryptirc::irc_daemon::same_ident(src_userhost, uh)) { return; }
            *uh = new_userhost.to_string();
        }
    }
    /// The nick we had when this line arrived — what our own lines (echoes, self JOIN / PART
    /// / KICK) carry: during an Attach replay the replay-only view, otherwise the real nick.
    pub(crate) fn echo_nick(&self, replayed: bool) -> String {
        match (&self.replay_view, replayed) {
            (Some((n, _)), true) => n.clone(),
            _ => self.nick.clone(),
        }
    }

    /// Our own user@host from a live self-JOIN (see adopt_self_nick).
    /// R4: the user@host the IRC server relays our lines with (sizing only, see ConnFrag).
    pub(crate) fn learn_relay_userhost(&mut self, userhost: &str) {
        if let Some(uh) = cryptirc::irc_daemon::clean_userhost(userhost) { self.frag.relay_userhost = uh; }
    }
    pub(crate) fn adopt_self_join_userhost(&mut self, nick: &str, userhost: &str, replayed: bool) {
        if !replayed && same_nick(nick, &self.nick) && !userhost.is_empty() { self.self_userhost = userhost.to_string(); }
    }
    /// Update our own user@host from a live, guarded CHGHOST (see adopt_self_nick).
    pub(crate) fn adopt_self_chghost(&mut self, nick: &str, src_userhost: &str, user: &str, host: &str, replayed: bool) -> bool {
        if replayed || !same_nick(nick, &self.nick) { return false; }
        if !(self.self_userhost.is_empty() || cryptirc::irc_daemon::same_ident(src_userhost, &self.self_userhost)) { return false; }
        let Some(userhost) = cryptirc::irc_daemon::clean_userhost(&format!("{}@{}", user, host)) else { return false };
        if self.self_userhost == userhost { return false; }
        self.self_userhost = userhost;
        true
    }

    /// r6: remember the channels of an outgoing `JOIN` (see `user_joins`).
    fn note_user_join(&mut self, line: &str) {
        let mut rest = line.trim_end_matches(['\r', '\n']).trim_start_matches(' ');
        if rest.starts_with('@') { rest = rest.split_once(' ').map_or("", |(_, t)| t).trim_start_matches(' '); }
        let mut it = rest.split(' ').filter(|t| !t.is_empty());
        if !it.next().is_some_and(|v| v.eq_ignore_ascii_case("JOIN")) { return; }
        let Some(chans) = it.next() else { return };
        for ch in chans.trim_start_matches(':').split(',') {
            if !ch.starts_with(['#', '&', '+', '!']) { continue; }
            let k = self.casemapping.fold(ch);
            if self.user_joins.len() < USER_JOINS_MAX || self.user_joins.contains(&k) { self.user_joins.insert(k); }
        }
    }

    /// r6: a channel the user chose on this connection — joined through this web, or on the
    /// saved auto-join list (which the daemon joins at registration without a web JOIN).
    pub fn user_chose_channel(&self, channel: &str) -> bool {
        let k = self.casemapping.fold(channel);
        self.user_joins.contains(&k) || self.cfg.auto_join.iter().any(|a| self.casemapping.fold(a) == k)
    }

    /// Record the CASEMAPPING irc_core reports for this connection (see `server_casemapping`):
    /// its working rule, which until the network's 005 is irc_core's own default. Never
    /// saved as the network's rule (codex-rx14: a fresh dial's default replaced the ASCII rule
    /// the network had announced, and Clear History then erased another chat).
    pub fn note_server_casemapping(&mut self, cm: CaseMapping) {
        self.server_casemapping = Some(cm);
    }

    /// Record the CASEMAPPING the network ANNOUNCED (an ISUPPORT token: a 005 line, or the
    /// 005 tokens irc_core kept for this session): the rule history, clears and reaction
    /// records go by, kept across restarts (known_casemappings).
    pub fn note_announced_casemapping(&mut self, cm: CaseMapping) {
        self.server_casemapping = Some(cm);
        if known_casemappings().insert(self.conn_id.clone(), cm) != Some(cm) { save_known_casemappings(); }
    }

    /// Adopt a (new) CASEMAPPING and re-key every channel-keyed map under it. Channels
    /// keep their display spelling, from which the new key is derived.
    pub fn set_casemapping(&mut self, cm: CaseMapping) {
        if cm == self.casemapping { return; }
        let spelling: HashMap<String, String> = self.channels.iter()
            .map(|(k, ch)| (k.clone(), ch.name.clone())).collect();
        self.casemapping = cm;
        for (_, ch) in std::mem::take(&mut self.channels) {
            self.channels.entry(cm.fold(&ch.name)).or_insert(ch);
        }
        let refold = |k: &str| cm.fold(spelling.get(k).map_or(k, |s| s.as_str()));
        self.names_buf = std::mem::take(&mut self.names_buf).into_iter().map(|(k, v)| (refold(&k), v)).collect();
        self.who_away = std::mem::take(&mut self.who_away).into_iter().map(|(k, v)| (refold(&k), v)).collect();
        self.who_pending = std::mem::take(&mut self.who_pending).into_iter().map(|k| refold(&k)).collect();
        self.resync_recent = std::mem::take(&mut self.resync_recent).into_iter().map(|(k, v)| (refold(&k), v)).collect();
        self.user_joins = std::mem::take(&mut self.user_joins).into_iter().map(|k| refold(&k)).collect();
    }

    /// Hand one line to the daemon. codex P2 irc.rs:102: this returned Ok even with no
    /// IPC link (or a dead writer), so the Send handler logged + echoed a message that
    /// never left this process. Err now means "definitely not handed to irc-core".
    /// (Ok still can't promise delivery — the daemon may be reconnecting — which is why
    /// Send also checks connected/registered.)
    pub async fn send_raw(&mut self, line: &str) -> Result<()> {
        let mut fields = line.split_ascii_whitespace().peekable();
        if fields.peek().is_some_and(|f| f.starts_with('@')) { fields.next(); }
        if fields.peek().is_some_and(|f| f.starts_with(':')) { fields.next(); }
        let verb = fields.next().unwrap_or("");
        if verb.eq_ignore_ascii_case("LIST") {
            return self.send_list(line, None).await;
        }
        if verb.eq_ignore_ascii_case("NICK") { self.keepnick_retry.clear_pending(); }
        self.note_user_join(line);
        self.send_to_daemon(line).await?;
        // R4 / R4FX-S: every line handed to IRC counts toward the connection's flood
        // allowance (e2e_bridge::Pacer), paced or not (REVIEW-R4-C L3).
        self.e2e_bridge.pacer.count(Instant::now(), line.trim_end_matches(['\r', '\n']).len() + 2);
        Ok(())
    }

    pub(crate) async fn send_list(&mut self, line: &str, request_id: Option<String>) -> Result<()> {
        anyhow::ensure!(self.connected && self.registered, "This network is offline.");
        // Some servers reject a request without sending a terminal numeric.
        // Release an idle slot on retry, but keep it while replies are arriving.
        anyhow::ensure!(self.list_request.as_ref().is_none_or(|list| list.last_activity.elapsed() >= LIST_REQUEST_IDLE),
            "A channel list is already in progress on this connection.");
        self.send_to_daemon(line).await?;
        let mut list = ChannelListRequest::new(request_id);
        if self.list_request.is_some() {
            // An unlabelled server might still return the old reply after a stall.
            // Show the received rows, but do not cache this ambiguous response.
            list.incomplete = Some("An earlier IRC channel list did not finish. Refresh again to cache a fresh list.");
        }
        self.list_request = Some(list);
        Ok(())
    }

    fn note_list_reply(&mut self) -> &mut ChannelListRequest {
        let list = self.list_request.get_or_insert_with(|| ChannelListRequest::new(None));
        list.last_activity = Instant::now();
        list
    }

    async fn send_to_daemon(&self, line: &str) -> Result<()> {
        match self.ipc_out.lock().await.as_ref() {
            Some(tx) => tx
                .send(IpcMessage::RawSend { conn_id: self.conn_id.clone(), line: line.to_string() })
                .map_err(|_| anyhow::anyhow!("irc-core link is down")),
            None => Err(anyhow::anyhow!("irc-core link is down")),
        }
    }
}

// ─── Entry point: reconnect loop ─────────────────────────────────────────────

/// Extract the +k key from a 324-style "<+modes> <param…>" string (the currently-set
/// Persist a learned channel key into the network config's channel_keys (under the
/// per-config lock, mirroring the JoinChannel/PartChannel writers) so auto-rejoin — and
/// a fresh connect after a full server restart — can re-enter a keyed channel whose +k
/// was set/changed AFTER we joined. key=Some(k) saves; key=None removes (-k). Only writes
/// when the value actually changes, so repeated 324s/MODE echoes don't churn the disk.
async fn persist_channel_key(state: &AppState, username: &str, conn_id: &str, channel: &str, key: Option<&str>, cm: Option<CaseMapping>) {
    let lock = network_config_lock(username, conn_id);
    let _guard = lock.lock().await;
    if let Some(mut cfg) = state.get_network_config(conn_id, username).await {
        // Storage form is to_lowercase() (same as main.rs's JOIN/JoinChannel writers). If
        // the server spells the channel in a different RFC1459 fold than the stored entry
        // (`#key{x}` vs a stored `#key[x]`) AND folds specials itself, update THAT entry
        // rather than adding a second, stale-able one next to it.
        let lc = existing_key_slot(&cfg.channel_keys, channel, cm);
        let mut changed = false;
        match key {
            Some(k) if !k.is_empty() && k != "*" => {
                let is_new = !cfg.channel_keys.contains_key(&lc);
                // F5: refuse to grow the persisted map past the cap when this would add a
                // NEW entry; updating an existing channel's key stays allowed.
                if is_new && cfg.channel_keys.len() >= MAX_CHANNEL_KEYS {
                    // bounded — drop silently, mirrors the c.channels cap behavior
                } else if cfg.channel_keys.get(&lc).map(|s| s.as_str()) != Some(k) {
                    cfg.channel_keys.insert(lc, strip_crlf(k));
                    changed = true;
                }
            }
            _ => {
                if cfg.channel_keys.remove(&lc).is_some() { changed = true; }
            }
        }
        if changed { let _ = state.save_network(&cfg, username).await; }
    }
}

/// The `channel_keys` map key to read/update/delete for `channel`: its exact
/// to_lowercase() storage form if present; else an existing entry that is the same
/// channel under the server's CASEMAPPING `cm` (rfc1459: `#a{b}` = `#a[b]`; ascii: only
/// letter case); else the to_lowercase() form (a new entry). codex P2 irc.rs:206 / w-srv
/// #14: this used to fold rfc1459 unconditionally, so on an ascii-casemapping server
/// (ergo, UnrealIRCd 6, InspIRCd 4) parting keyless `#x{y}` deleted `#x[y]`'s key and
/// +k on `#x{y}` overwrote it. With the mapping unknown (`None`) only the exact spelling
/// is touched — leaving a stale key is harmless, deleting another channel's is not.
pub(crate) fn existing_key_slot(keys: &HashMap<String, String>, channel: &str, cm: Option<CaseMapping>) -> String {
    let lc = channel.to_lowercase();
    if keys.contains_key(&lc) { return lc; }
    let Some(cm) = cm else { return lc };
    let folded = cm.fold(channel);
    keys.keys().find(|k| cm.fold(k) == folded).cloned().unwrap_or(lc)
}

/// The last CASEMAPPING each connection's server announced, so a part while the connection is
/// down still decides key slots by the server's rule. Kept across restarts (codex-rx12: a
/// network offline when this server starts still clears a chat's reaction record by its own
/// rule): `known-casemappings.json` in the data directory (network ids and rule names only).
fn known_casemappings() -> &'static dashmap::DashMap<String, CaseMapping> {
    static M: std::sync::OnceLock<dashmap::DashMap<String, CaseMapping>> = std::sync::OnceLock::new();
    M.get_or_init(dashmap::DashMap::new)
}
static CASEMAPPING_FILE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
fn casemapping_token(cm: CaseMapping) -> &'static str {
    match cm { CaseMapping::Rfc1459 => "rfc1459", CaseMapping::StrictRfc1459 => "strict-rfc1459", CaseMapping::Ascii => "ascii" }
}
/// At start: the rules learnt before (see known_casemappings).
pub(crate) fn load_known_casemappings(data_dir: &str) {
    let path = std::path::PathBuf::from(data_dir).join("known-casemappings.json");
    if let Ok(bytes) = std::fs::read(&path) {
        if let Ok(map) = serde_json::from_slice::<std::collections::BTreeMap<String, String>>(&bytes) {
            for (conn, token) in map { known_casemappings().entry(conn).or_insert(CaseMapping::from_token(&token)); }
        }
    }
    let _ = CASEMAPPING_FILE.set(path);
}
fn save_known_casemappings() {
    let Some(path) = CASEMAPPING_FILE.get() else { return };
    let map: std::collections::BTreeMap<String, &str> = known_casemappings().iter().map(|e| (e.key().clone(), casemapping_token(*e.value()))).collect();
    let Ok(bytes) = serde_json::to_vec(&map) else { return };
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, bytes).is_ok() { let _ = std::fs::rename(&tmp, path); }
}
pub(crate) fn known_casemapping(conn_id: &str) -> Option<CaseMapping> {
    known_casemappings().get(conn_id).map(|v| *v)
}

/// CHGHOST from someone else: did the host change at all? Not when the line's own source prefix
/// already carries the new host. An unknown source host counts as a change (as before).
fn chghost_host_changed(src_userhost: &str, new_host: &str) -> bool {
    let old = src_userhost.rsplit_once('@').map_or("", |(_, h)| h);
    old.is_empty() || !old.eq_ignore_ascii_case(new_host)
}

/// The join-time key seed for `channel` from the cached config: exact spelling first,
/// then the server's fold (exact-only while its CASEMAPPING is unknown). A still-
/// encrypted value (the cfg was read while the vault was locked) is no key — judged with
/// the validated blob check, so a real key that merely starts with "enc:" still counts
/// (codex P2 ipc_client.rs:857 / agy P2).
fn seed_channel_key(keys: &HashMap<String, String>, channel: &str, cm: Option<CaseMapping>) -> Option<String> {
    channel_key_lookup_cm(keys, channel, cm.unwrap_or(CaseMapping::Ascii))
        .filter(|k| !crate::AppState::is_enc_blob(k))
        .cloned()
}

// ─── Lines that arrive while the owner's vault is locked (codex P2 ipc_server.rs:979) ──
// The logger cannot encrypt without the vault key, so such a line used to be dropped from
// history for good — notably the whole Attach-replay backlog right after a web restart,
// when every vault starts locked (and the daemon then counts those lines as delivered).
// They are now HELD in memory (bounded) and written at the next unlock, with their
// original timestamps. r4 (w3-irc V3I-C2-5 partial): EVERY such line is held, also one a
// connected session already displayed (id-less) — that used to be dropped from history when
// a tab was open while the vault was locked. The browser now stamps the id-less row with the
// id when the flushed line comes back from history (r4/web IRC-H2: an id'd history line
// whose ts|from|text matches an id-less row stamps it), so it is not shown twice.

/// Per-account and process-wide bounds on held lines.
const HELD_LINES_PER_USER: usize = 4000;
const HELD_BYTES_PER_USER: usize = 2 * 1024 * 1024;
const HELD_BYTES_TOTAL: usize = 32 * 1024 * 1024;
static HELD_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// `ack`: the daemon line this was (IPC link generation, RawLine.seq) when it came from an
/// irc_core that keeps such a line undelivered until we say it was logged (r5, see AckCtx).
struct HeldLine {
    conn_id: String, target: String, ts: i64, from: String, text: String, kind: String,
    irc_recipient: Option<String>, irc_network: Option<String>, pm_prefix: Option<String>, ack: Option<(u64, u64)>,
    /// R4-10: the daemon lines of the other fragments of a long message this line stands
    /// for: held, and released, with it.
    extra: Vec<(u64, u64)>,
}
impl HeldLine {
    /// Every daemon line this held line keeps undelivered.
    fn acks(&self) -> impl Iterator<Item = (u64, u64)> + '_ { self.ack.into_iter().chain(self.extra.iter().copied()) }
    fn weight(&self) -> usize {
        144 + self.conn_id.len() + self.target.len() + self.from.len() + self.text.len() + self.kind.len() +
            self.irc_recipient.as_ref().map_or(0, String::len) + self.irc_network.as_ref().map_or(0, String::len) + self.pm_prefix.as_ref().map_or(0, String::len)
    }
    fn same(&self, conn_id: &str, target: &str, ts: i64, from: &str, text: &str, kind: &str, irc_recipient: Option<&str>) -> bool {
        self.ts == ts && self.conn_id == conn_id && self.target == target && self.from == from &&
            self.text == text && self.kind == kind && self.irc_recipient.as_deref() == irc_recipient
    }
}

// ─── r5 (codex P2 ipc_client.rs:293): hold-aware acknowledgements ─────────────────────
// A line held in memory (vault locked) is not durable: a web restart before the unlock loses
// it. With a proc_ack irc_core every processed line is acknowledged, so the daemon counted
// such a line as delivered and a later replay treated it as already logged — lost for good.
// Now ipc_client dispatches each numbered line inside ACK_CTX; when log_line queues it, it
// tells a `hold_ack` daemon (IpcMessage::Held, r8: at that moment, see announce_held) to keep
// it undelivered until flush_held_logs has written it (IpcMessage::Released). A web that dies before the unlock
// therefore gets those lines again, as backlog, from the daemon's ring.
// Across an IPC link reset (same daemon) the ring replays them: a replayed copy of a line
// still held is matched by content and only re-pointed at the new link's seq (written once);
// lines of an earlier link that the replay did not bring back (the daemon restarted) are
// released from that link at AttachComplete (settle_stale_held) and written normally.

/// The numbered daemon line being dispatched (see above).
#[derive(Default, Clone, Copy)]
pub(crate) struct AckCtx { pub link: u64, pub seq: u64, pub replay: bool }
tokio::task_local! { pub(crate) static ACK_CTX: std::cell::Cell<AckCtx>; }

/// `epoch` (r5, agy P1 main.rs:326): the account generation (AuthManager::account_epoch) the
/// lines were held for. held_logs is keyed by username, so lines held for an account that was
/// deleted since must never be written to — or counted against — a later same-name account.
#[derive(Default)]
struct HeldLogs { lines: std::collections::VecDeque<HeldLine>, bytes: usize, dropped: u64, epoch: u64 }

fn held_logs() -> &'static dashmap::DashMap<String, HeldLogs> {
    static M: std::sync::OnceLock<dashmap::DashMap<String, HeldLogs>> = std::sync::OnceLock::new();
    M.get_or_init(dashmap::DashMap::new)
}

/// r5 (codex P2 irc.rs:865 HIGH, backstop; security-hook follow-up): every NEW log target is
/// a new directory + daily file (src/logs.rs), so a hostile server streaming lines for unique
/// nicks / channels could exhaust the shared disk's space or inodes. Targets that already
/// exist are never limited: "status", a tracked channel the user chose (r6: joined through
/// this web or on the saved auto-join list — not one a server JOINed us to), and any target
/// with a log directory already (an earlier conversation — including everything the user
/// wrote: their own lines are logged with log_own_line, which creates the directory within
/// its own budget, NEW_OWN_TARGETS_PER_CONN_DAY). Only
/// NEW targets count, per connection and UTC day, in two budgets (DM partners; other channel
/// names); past a
/// budget a line is not dropped but written to ONE per-connection overflow target
/// (`*overflow*`, open it with /query *overflow*), prefixed with its real target, and the
/// user gets one status notice per connection and day.
const NEW_DM_TARGETS_PER_CONN_DAY: usize = 256;
const NEW_CHAN_TARGETS_PER_CONN_DAY: usize = 64;
/// P2-FILE-LG1: the user's OWN lines (log_own_line) to a target with no log directory yet
/// have a separate, generous budget per connection and UTC day — far above any manual use;
/// past it they go to *overflow* too (prefixed with their target), with one status notice.
/// They were never budgeted, so a script sending to unique names (or labelled echoes a
/// server sends back for them) made one new directory each without limit.
const NEW_OWN_TARGETS_PER_CONN_DAY: usize = 1024;
pub(crate) const OVERFLOW_TARGET: &str = "*overflow*";

#[derive(Default)]
struct TargetBudget { day: i64, dms: HashSet<String>, chans: HashSet<String>, noticed: bool, own: HashSet<String>, own_noticed: bool }

fn log_targets() -> &'static dashmap::DashMap<String, TargetBudget> {
    static M: std::sync::OnceLock<dashmap::DashMap<String, TargetBudget>> = std::sync::OnceLock::new();
    M.get_or_init(dashmap::DashMap::new)
}

/// Budget check for a NEW target (see above): Ok(()) = counted / already counted today;
/// Err(first) = over budget (first = the first refusal today for this connection).
/// The key is exactly what names the directory logger.append creates — the encoded,
/// case-PRESERVING path component — so every distinct directory costs one slot (a flood of
/// case variants `Bob`/`BOB`/`bOb`… used to cost one slot but create a directory each).
fn new_target_budget(conn_id: &str, target: &str) -> Result<(), bool> {
    let day = chrono::Utc::now().timestamp().div_euclid(86_400);
    let key = crate::logs::encode_path_component(target).unwrap_or_else(|_| target.to_string());
    let mut b = log_targets().entry(conn_id.to_string()).or_default();
    if b.day != day { *b = TargetBudget { day, ..Default::default() }; }
    let is_chan = target.starts_with(['#', '&', '+', '!']);
    let (set, cap) = if is_chan { (&mut b.chans, NEW_CHAN_TARGETS_PER_CONN_DAY) } else { (&mut b.dms, NEW_DM_TARGETS_PER_CONN_DAY) };
    if set.contains(&key) { return Ok(()); }
    if set.len() < cap { set.insert(key); return Ok(()); }
    let first = !b.noticed;
    b.noticed = true;
    Err(first)
}

/// P2-FILE-LG1: the budget for the user's own lines (NEW_OWN_TARGETS_PER_CONN_DAY), keyed
/// like new_target_budget, with the same Ok / Err(first) contract and its own notice flag.
/// A target either budget already counted today costs nothing.
fn new_own_target_budget(conn_id: &str, target: &str) -> Result<(), bool> {
    let day = chrono::Utc::now().timestamp().div_euclid(86_400);
    let key = crate::logs::encode_path_component(target).unwrap_or_else(|_| target.to_string());
    let mut b = log_targets().entry(conn_id.to_string()).or_default();
    if b.day != day { *b = TargetBudget { day, ..Default::default() }; }
    if b.own.contains(&key) || b.dms.contains(&key) || b.chans.contains(&key) { return Ok(()); }
    if b.own.len() < NEW_OWN_TARGETS_PER_CONN_DAY { b.own.insert(key); return Ok(()); }
    let first = !b.own_noticed;
    b.own_noticed = true;
    Err(first)
}

/// r9 (astra P2 irc.rs:412): per connection, the spelling each chosen channel's lines are
/// logged under (by the connection's case fold) — fixed the first time and kept across
/// PART/JOIN: a self-PART drops the ChannelState and the next self-JOIN may come back in
/// another capitalization, which would otherwise be a new exempt directory. At most
/// USER_JOINS_MAX per connection.
fn log_spellings() -> &'static dashmap::DashMap<String, HashMap<String, String>> {
    static M: std::sync::OnceLock<dashmap::DashMap<String, HashMap<String, String>>> = std::sync::OnceLock::new();
    M.get_or_init(dashmap::DashMap::new)
}

/// If `target` is an existing log target of `conn_id` (never limited, see above): the exact
/// name to log it under.
/// r7 (codex P2 irc.rs:404): a channel the user chose is matched under the connection's case
/// fold, but its lines are logged under the ONE spelling it is tracked with — the logger's
/// directories are case-preserving, so logging each incoming spelling (`#Chan`, `#CHAN`,
/// `#cHaN`…) made a new exempt directory per variant. One chosen channel = one directory.
pub(crate) async fn existing_log_target(state: &AppState, conn_id: &str, target: &str) -> Option<String> {
    if target == "status" || target == OVERFLOW_TARGET { return Some(target.to_string()); }
    let conn = state.connections.get(conn_id).map(|c| c.clone());
    if let Some(conn) = conn {
        let c = conn.lock().await;
        let k = c.casemapping.fold(target);
        // r9 (astra P2 irc.rs:412): a chosen channel keeps the spelling it was first logged
        // under — also across a self-PART + self-JOIN in another capitalization.
        if let Some(name) = log_spellings().get(conn_id).and_then(|m| m.get(&k).cloned()) { return Some(name); }
        // r6 (codex P2 irc.rs:366): tracked is not enough — a hostile server's
        // `:me JOIN #uniqueN` / `:me PART #uniqueN` churn keeps the tracked set small while
        // every JOIN would make a new directory. Exempt only a channel the user chose.
        if let Some(ch) = c.channels.get(&k) {
            if c.user_chose_channel(target) {
                let mut m = log_spellings().entry(conn_id.to_string()).or_default();
                if m.len() < USER_JOINS_MAX { m.insert(k, ch.name.clone()); }
                return Some(ch.name.clone());
            }
        }
    }
    log_dir_exists(state, conn_id, target).await.then(|| target.to_string())
}

/// Whether `target` of `conn_id` already has its log directory (an earlier conversation).
async fn log_dir_exists(state: &AppState, conn_id: &str, target: &str) -> bool {
    if target == "status" || target == OVERFLOW_TARGET { return true; }
    let canon = crate::auth::validate_uuid(conn_id);
    let (Ok(enc_conn), Ok(enc_target)) = (crate::logs::encode_path_component(canon.as_deref().unwrap_or(conn_id)),
                                          crate::logs::encode_path_component(target)) else { return false };
    let dir = std::path::Path::new(state.logger.data_dir()).join("logs").join(enc_conn).join(enc_target);
    tokio::fs::metadata(&dir).await.map(|m| m.is_dir()).unwrap_or(false)
}

/// P2-FILE-LG1: where the user's OWN line for `target` is logged — under `target` itself, as
/// before, when its directory exists or today's own-line budget allows a new one; past that
/// budget, *overflow* with the target in front of the text (one status notice per day).
async fn route_own_log_target<'a>(state: &AppState, username: &str, conn_id: &str, target: &'a str, text: &'a str)
    -> (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>) {
    use std::borrow::Cow;
    if log_dir_exists(state, conn_id, target).await {
        return (Cow::Borrowed(target), Cow::Borrowed(text));
    }
    match new_own_target_budget(conn_id, target) {
        Ok(()) => (Cow::Borrowed(target), Cow::Borrowed(text)),
        Err(first) => {
            if first {
                warn!("[{}] own lines to new log targets over today's budget — further ones go to {}", conn_id, OVERFLOW_TARGET);
                state.send_to_user(username, ServerEvent::IrcMessage { history: false,
                    replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: "status".into(),
                    text: format!("⚠ Logging limited: you wrote to too many new names on this network today. Your further lines to new names are saved under {} — open it with /query {}. Nothing is lost; known conversations and your channels are logged as usual.", OVERFLOW_TARGET, OVERFLOW_TARGET),
                    ts: chrono::Utc::now().timestamp(), kind: MessageKind::Notice, msg_id: 0, prefix: None,
                });
            }
            (Cow::Borrowed(OVERFLOW_TARGET), Cow::Owned(format!("[{}] {}", target, text)))
        }
    }
}

/// Where a line for `target` is logged: itself, or — a new target past today's budget —
/// the overflow target with the real target in front of the text.
async fn route_log_target<'a>(state: &AppState, username: &str, conn_id: &str, target: &'a str, text: &'a str)
    -> (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>) {
    use std::borrow::Cow;
    if let Some(name) = existing_log_target(state, conn_id, target).await {
        return (if name == target { Cow::Borrowed(target) } else { Cow::Owned(name) }, Cow::Borrowed(text));
    }
    match new_target_budget(conn_id, target) {
        Ok(()) => (Cow::Borrowed(target), Cow::Borrowed(text)),
        Err(first) => {
            if first {
                warn!("[{}] new log targets over today's budget — further new conversations go to {}", conn_id, OVERFLOW_TARGET);
                state.send_to_user(username, ServerEvent::IrcMessage { history: false,
                    replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: "status".into(),
                    text: format!("⚠ Logging limited: too many new conversations from this network today. Further private messages from new nicks (and lines for unknown channels) are saved under {} — open it with /query {}. Nothing is lost; known conversations and your channels are logged as usual.", OVERFLOW_TARGET, OVERFLOW_TARGET),
                    ts: chrono::Utc::now().timestamp(), kind: MessageKind::Notice, msg_id: 0, prefix: None,
                });
            }
            (Cow::Borrowed(OVERFLOW_TARGET), Cow::Owned(format!("[{}] {}", target, text)))
        }
    }
}

/// A line is pushed only while it is news: not bouncer or chathistory playback (a batch) and not
/// older than this by its server time, measured now (a line the web process gets late, e.g. after
/// a restart, is not news either) (seconds).
const LIVE_PUSH_MAX_AGE: i64 = 120;
/// A line whose server time is more than this before it arrived (playback a bouncer sends
/// without a batch, say) is marked `history` for the browser: shown as usual, but not read out
/// to a screen reader as new (seconds). Measured here, between the server's clock and ours.
const LIVE_ANNOUNCE_MAX_AGE: i64 = 60;
/// A bouncer's playback that it marks itself without a batch: ZNC (without the batch cap)
/// brackets each conversation's buffer with "Buffer Playback..." and "Playback Complete." from
/// `***!znc@znc.in`. The conversations being played back now, and since when; a bracket never
/// closed counts for at most PLAYBACK_MAX_SECS. (Batched playback, chathistory and
/// znc.in/playback, carries its batch tag and is history already.)
#[derive(Default, Debug, Clone)]
pub(crate) struct BouncerPlayback { open: HashSet<String>, since: i64 }
const PLAYBACK_MAX_SECS: i64 = 300;
/// The bouncer's own sender on a line: ZNC's playback marks (`***`) and modules (`*status`,
/// `*playback`, …). A lone `*` is this app's own status sender, not a bouncer.
fn bouncer_sender(p: &cryptirc::ircproto::IrcLine) -> bool {
    matches!(p.command.as_str(), "PRIVMSG" | "NOTICE")
        && p.prefix.as_deref().and_then(|s| s.split('!').next()).is_some_and(|n| n.len() > 1 && n.starts_with('*'))
}
/// r7: the window around the receive time in which a server-time tag is believed (see
/// dispatch_line).
const SERVER_TIME_MAX_PAST: i64 = 7 * 86_400;
const SERVER_TIME_MAX_FUTURE: i64 = 5 * 60;

/// Write one chat/status line to `username`'s history — or, while the vault is locked,
/// hold it for the next unlock (see above). Returns the log id (0 = not written now).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn log_line(state: &AppState, username: &str, conn_id: &str, target: &str, ts: i64, from: &str, text: &str, kind: &str) -> u64 {
    log_line_as(state, username, conn_id, target, ts, from, text, kind, false, None, None).await
}

/// r5 (agy P2 main.rs:6036): the user's OWN outgoing line (Send handler). It used to go to
/// logger.append directly, which writes nothing while the vault is locked (the user's side
/// of the conversation was lost) and, right after an unlock, could be written before the
/// lines still held from the locked period. Now it takes the same hold path as every other
/// line — held while locked, flushed in arrival order; written only after what is held — and
/// what the user wrote lands in its own conversation. P2-FILE-LG1: a NEW conversation costs
/// a slot of the separate, generous own-line budget (route_own_log_target); only past it does
/// the line go to *overflow*. Returns the log id (0 while held: the browser's id-less echo
/// row is stamped when the flushed line comes back from history, r4/web IRC-H2).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn log_own_line(state: &AppState, username: &str, conn_id: &str, target: &str, ts: i64, from: &str, text: &str, kind: &str) -> u64 {
    log_line_as(state, username, conn_id, target, ts, from, text, kind, true, Some(target), None).await
}

/// `name` folded under the connection's case rules (ASCII when it is gone).
/// The network's case rule as its server announced it in ISUPPORT (on this connection, or
/// before — kept across restarts), or None when it never was. Never irc_core's working
/// default before the 005 of a fresh dial (codex-rx14).
pub(crate) async fn casemapping_for(_state: &AppState, conn_id: &str) -> Option<CaseMapping> {
    known_casemapping(conn_id)
}

pub(crate) async fn fold_for(state: &AppState, conn_id: &str, name: &str) -> String {
    match state.connections.get(conn_id).map(|c| c.clone()) {
        Some(conn) => conn.lock().await.casemapping.fold(name),
        None => name.to_ascii_lowercase(),
    }
}

/// Whether a line of this conversation (any ASCII case of its name) is still held.
fn held_spelling(username: &str, conn_id: &str, target: &str) -> Option<String> {
    held_logs().get(username)?.lines.iter().find(|l| l.conn_id == conn_id && l.target.eq_ignore_ascii_case(target)
        && !crate::logs::is_hidden_kind(&l.kind)).map(|l| l.target.clone())
}

/// Whether a line of this conversation is still held that a new line of `kind` waits behind: any
/// for a hidden row; an ordinary line only for an ordinary one — it never waits for an encrypted
/// reaction (rule 0: messages are saved as in 0.5.49, whatever happens to reactions).
fn conversation_held(username: &str, conn_id: &str, target: &str, kind: &str) -> bool {
    let hidden = crate::logs::is_hidden_kind(kind);
    held_logs().get(username).is_some_and(|h| h.lines.iter().any(|l| l.conn_id == conn_id && l.target.eq_ignore_ascii_case(target)
        && (hidden || !crate::logs::is_hidden_kind(&l.kind))))
}

/// Whether the directory a hidden row of `target` is written to exists (exactly that spelling).
async fn hidden_dir_exists(state: &AppState, conn_id: &str, target: &str) -> bool {
    state.logger.logged_spelling(conn_id, target).await.is_some_and(|name| name == target)
}

/// A hidden row (logs::is_hidden_kind: an encrypted reaction, or a browser's result for one)
/// in the conversation it belongs to, through the same path as its messages: the same id
/// sequence, in arrival order, held while the vault is locked (written at the next unlock,
/// before anything newer). Only where the conversation is already logged (under the spelling
/// it is logged with): a hidden row never starts one. None: not kept (no such conversation);
/// Some(0): held for now; Some(id): written.
#[allow(clippy::too_many_arguments)]
/// (`recipient`: the nick a private row was addressed to on IRC — ours then, which may not be
/// ours now: a shared-key reaction is opened with it, codex-rx15.)
#[allow(clippy::too_many_arguments)]
pub(crate) async fn log_hidden_line(state: &AppState, username: &str, conn_id: &str, target: &str, ts: i64, from: &str, text: &str, kind: &str,
                                    recipient: Option<&str>) -> Option<u64> {
    if !crate::logs::is_hidden_kind(kind) || target == OVERFLOW_TARGET { return None; }
    let preferred = existing_log_target(state, conn_id, target).await.unwrap_or_else(|| target.to_string());
    // Under the network's own case rules (`[bob]` and `{bob}` are one nick on most networks).
    let mapping = match state.connections.get(conn_id).map(|c| c.clone()) {
        Some(conn) => conn.lock().await.casemapping,
        None => cryptirc::ircproto::CaseMapping::default(),
    };
    let name = match state.logger.logged_spelling_as(conn_id, &preferred, |s: &str| mapping.fold(s)).await {
        Some(name) => name,
        // Its messages only in a directory of an older format: kept under its name, in the
        // current one (codex-rx16).
        None if state.logger.has_history(conn_id, &preferred).await => preferred.clone(),
        // No directory yet, but the chat's first message is held (the vault is locked): the
        // reaction is held behind it, under its spelling, and written after it at the flush.
        None => match held_spelling(username, conn_id, &preferred) {
            Some(name) => name,
            None => {
                // (Neither: a flush may be writing that message right now — out of the queue, not
                // yet on disk. Once it is done, looked for again, codex-rx22.)
                { let lock = flush_lock(username); let _done = lock.lock().await; }
                match state.logger.logged_spelling_as(conn_id, &preferred, |s: &str| mapping.fold(s)).await {
                    Some(name) => name,
                    None if state.logger.has_history(conn_id, &preferred).await => preferred.clone(),
                    None => held_spelling(username, conn_id, &preferred)?,
                }
            }
        },
    };
    // A flood fills a conversation's hidden rows at most once a day (logs::RX_BUDGET_BYTES).
    if !state.logger.hidden_budget_ok(conn_id, &name).await { return None; }
    Some(log_line_as(state, username, conn_id, &name, ts, from, text, kind, false, recipient, None).await)
}

#[allow(clippy::too_many_arguments)]
async fn log_line_as(state: &AppState, username: &str, conn_id: &str, target: &str, ts: i64, from: &str, text: &str, kind: &str, own: bool, wire_target: Option<&str>, pm_prefix: Option<&str>) -> u64 {
    // A message the user wrote in private: PM protection answers that person's key requests
    // (e2e_bridge::talked_to). Not a notice: PM protection's own automatic reply is one.
    if own && matches!(kind, "privmsg" | "action") && !target.starts_with(['#', '&', '+', '!']) {
        crate::e2e_bridge::note_talked(username, conn_id, target);
    }
    let (target, text) = if own {
        route_own_log_target(state, username, conn_id, target, text).await
    } else {
        route_log_target(state, username, conn_id, target, text).await
    };
    let (target, text): (&str, &str) = (target.as_ref(), text.as_ref());
    // (A shared-key line, or a shared-key reaction: opened with the nick it was addressed to and
    // the network it came on.)
    let shared = text.starts_with("sd8~") || text.starts_with("e2r1p:");
    let irc_recipient = wire_target.filter(|name| shared && !target.starts_with(['#','&','+','!']) && !name.is_empty());
    let irc_network = shared.then(|| crate::e2e::network_name(conn_id)).flatten();
    let ctx = ACK_CTX.try_with(|c| c.get()).ok();
    let replay = ctx.map_or(false, |c| c.replay);
    if state.crypto.is_unlocked(username).await {
        if held_logs().contains_key(username) {
            // r5: the daemon's replayed copy of a line still held from an earlier link is
            // written now, once — in the held copy's own place in the queue (codex-rx21: taken
            // out and written after the rest, a reaction held behind a chat's first message was
            // written before the chat existed, and dropped).
            if replay {
                let ack = ctx.filter(|c| c.seq > 0).map(|c| (c.link, c.seq));
                let (c, t, f, x, k, r) = (conn_id.to_string(), target.to_string(), from.to_string(), text.to_string(), kind.to_string(), irc_recipient.map(str::to_string));
                let same = move |l: &HeldLine| l.same(&c, &t, ts, &f, &x, &k, r.as_deref());
                if let Some(id) = replay_in_place(state, username, same, ack).await { return id; }
            }
            // Anything held from a locked period first, so ids follow arrival order.
            flush_held_logs(state, username).await;
        }
        // r7 (codex P2 / agy P1 irc.rs:483): the vault may have been locked again while this
        // line waited for the flush (or during the write itself) — then it is held like any
        // line arriving while locked, never handed to a logger that writes nothing.
        // A line of this conversation still held after the flush (its write failed): this one
        // waits behind it, so the conversation's lines get their ids in arrival order.
        if state.crypto.is_unlocked(username).await && !conversation_held(username, conn_id, target, kind) {
            let id = state.logger.append_irc_line(username, conn_id, target, ts, from, text, kind, irc_recipient, irc_network.as_deref(), pm_prefix).await;
            if id > 0 { return id; }
            // A hidden row whose conversation is gone (cleared meanwhile) is not kept at all.
            if crate::logs::is_hidden_kind(kind) && !hidden_dir_exists(state, conn_id, target).await { return 0; }
            // r8 (codex P2 irc.rs:505): a write that failed with the vault still open (disk
            // full, I/O error) is held like a locked-vault line — retried by the next flush,
            // its daemon copy kept unacknowledged — not acknowledged as processed and lost.
            // A name the logger can never write is not held.
            if crate::logs::encode_path_component(target).is_err() || crate::logs::encode_path_component(conn_id).is_err() { return 0; }
        }
    }
    // r5 (srv-a): nothing is held for an account whose deletion is running (its lines can
    // never be written; purge_account discards what was held before). Not marked held: the
    // daemon may count it delivered.
    if state.auth.is_being_deleted(username) { return 0; }
    // Not durable from here on. r7 (agy P1 irc.rs:492): the line is reported `held` to
    // ipc_client (see AckCtx: the daemon then keeps it until released) only once it is really
    // in the queue — a line the process-wide hold budget drops is acknowledged normally, never
    // parked in irc-core with no one left to release it.
    let ack = ctx.filter(|c| c.seq > 0).map(|c| (c.link, c.seq));
    // r8 (codex P2 ipc_client.rs:339): Held goes out the moment the line is queued — under the
    // queue's lock, on the same IPC channel as any later Released — so a flush can never
    // release it before the daemon knows it is held.
    let mark_held = || { if let Some((link, seq)) = ack { crate::ipc_client::announce_held(link, seq); } };
    if replay {
        // A replayed copy of a line already held (an earlier link): re-point it, don't add —
        // unless what is held belongs to an earlier account of this name (cleared below).
        let epoch = state.auth.account_epoch(username);
        if let Some(mut h) = held_logs().get_mut(username) {
            if h.epoch == epoch {
                if let Some(l) = h.lines.iter_mut().find(|l| l.same(conn_id, target, ts, from, text, kind, irc_recipient)) {
                    l.ack = ack;
                    l.extra = take_frag_acks();
                    mark_held();
                    return 0;
                }
            }
        }
    }
    let line = HeldLine { conn_id: conn_id.into(), target: target.into(), ts, from: from.into(), text: text.into(), kind: kind.into(),
        irc_recipient: irc_recipient.map(str::to_string), irc_network, pm_prefix: pm_prefix.map(str::to_string), ack, extra: take_frag_acks() };
    let w = line.weight();
    if HELD_BYTES.fetch_add(w, std::sync::atomic::Ordering::AcqRel) + w > HELD_BYTES_TOTAL {
        HELD_BYTES.fetch_sub(w, std::sync::atomic::Ordering::AcqRel);
        // At most one warning a minute (this path runs per line while the budget is full).
        static LAST_WARN: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
        let now = chrono::Utc::now().timestamp();
        let prev = LAST_WARN.load(std::sync::atomic::Ordering::Acquire);
        if now - prev >= 60 && LAST_WARN.compare_exchange(prev, now, std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Acquire).is_ok() {
            warn!("vault-locked lines not held: process-wide hold budget ({} MiB) exhausted", HELD_BYTES_TOTAL >> 20);
        }
        return 0;
    }
    let epoch = state.auth.account_epoch(username);
    let mut h = held_logs().entry(username.to_string()).or_insert_with(|| HeldLogs { epoch, ..Default::default() });
    let mut stale_acks: Vec<(u64, u64)> = Vec::new();
    if h.epoch != epoch {
        // r5: left over from an earlier account of this name — drop it, never carry it over
        // (and let the daemon forget those lines: they are discarded on purpose).
        HELD_BYTES.fetch_sub(h.bytes, std::sync::atomic::Ordering::AcqRel);
        stale_acks.extend(h.lines.iter().flat_map(HeldLine::acks));
        h.lines.clear(); h.bytes = 0; h.dropped = 0; h.epoch = epoch;
    }
    h.lines.push_back(line);
    h.bytes += w;
    mark_held();
    while h.lines.len() > HELD_LINES_PER_USER || h.bytes > HELD_BYTES_PER_USER {
        let Some(old) = h.lines.pop_front() else { break };
        let ow = old.weight();
        h.bytes -= ow;
        HELD_BYTES.fetch_sub(ow, std::sync::atomic::Ordering::AcqRel);
        h.dropped += 1;
        // r7: dropped by the per-account bound — the daemon must not keep it parked (unless a
        // sibling record of the same IRC line is still held, see unshared_acks).
        stale_acks.extend(old.acks());
    }
    let stale_acks = unshared_acks(&h, stale_acks);
    drop(h);
    crate::ipc_client::release_held(&stale_acks);
    0
}

/// r7 (codex P2 irc.rs:673): one IRC line can be held as several records sharing its IPC
/// seq (a QUIT or NICK lands in every channel it concerns). Of the acks about to be released,
/// keep back those another record still held in `h` carries — the last sibling to be
/// written or discarded releases it.
fn unshared_acks(h: &HeldLogs, acks: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if acks.is_empty() || h.lines.is_empty() { return acks; }
    let still: HashSet<(u64, u64)> = h.lines.iter().flat_map(HeldLine::acks).collect();
    let mut acks = acks;
    acks.retain(|a| !still.contains(a));
    acks.sort_unstable();
    acks.dedup();
    acks
}

/// r6: one flush at a time per account. A line logged while a flush runs waits for it (the
/// unlocked path of log_line flushes first), so ids follow arrival order.
fn flush_lock(username: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static M: std::sync::OnceLock<dashmap::DashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>> = std::sync::OnceLock::new();
    M.get_or_init(dashmap::DashMap::new).entry(username.to_string()).or_default().clone()
}

/// Does `username` still own the network `conn_id`? The live owner map when it has an entry;
/// otherwise the saved network (r6, codex P2 irc.rs:533: an explicit Disconnect removes the
/// conn_owners entry and reconnect_for_user skips such a network, so "no live entry" is NOT
/// "not the account's network"). The account generation is checked by the caller.
async fn account_owns_network(state: &AppState, username: &str, conn_id: &str) -> bool {
    if let Some(o) = state.conn_owners.get(conn_id) { return o.as_str() == username; }
    let Some(id) = crate::auth::validate_uuid(conn_id) else { return false };
    let path = std::path::Path::new(&state.data_dir).join("networks").join(username).join(format!("{}.json", id));
    tokio::fs::metadata(&path).await.map(|m| m.is_file()).unwrap_or(false)
}

/// TEST HOOK (r6): `CRYPTIRC_TEST_SLOW_FLUSH_MS=<1..10000>` makes every held-line write in
/// flush_held_logs wait that long first, so a test can lock, clear or delete in the middle of
/// a flush. Unset (production) it does nothing; read once.
fn test_slow_flush() -> Option<std::time::Duration> {
    static D: std::sync::OnceLock<Option<std::time::Duration>> = std::sync::OnceLock::new();
    *D.get_or_init(|| std::env::var("CRYPTIRC_TEST_SLOW_FLUSH_MS").ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| (1..=10_000).contains(ms))
        .map(std::time::Duration::from_millis))
}

/// Put lines back at the FRONT of `username`'s held queue, in the given order (they are
/// older than anything queued meanwhile) — only while the account is still the generation
/// `epoch` they were held for (`current` = its generation now) and the queue is that
/// generation's. Otherwise they are dropped and their acknowledgements returned for release
/// (r6 security follow-up: never into a re-registered same-name account's queue).
fn requeue_front(username: &str, epoch: u64, current: u64, lines: Vec<HeldLine>) -> Vec<(u64, u64)> {
    if lines.is_empty() { return Vec::new(); }
    let mut h = held_logs().entry(username.to_string()).or_insert_with(|| HeldLogs { epoch: current, ..Default::default() });
    if current != epoch || h.epoch != epoch {
        let empty = h.lines.is_empty();
        drop(h);
        if empty { held_logs().remove_if(username, |_, h| h.lines.is_empty() && h.dropped == 0); }
        return lines.iter().flat_map(HeldLine::acks).collect();
    }
    for l in lines.into_iter().rev() {
        let w = l.weight();
        h.bytes += w;
        HELD_BYTES.fetch_add(w, std::sync::atomic::Ordering::AcqRel);
        h.lines.push_front(l);
    }
    Vec::new()
}

/// Write everything held for `username` (call with the vault unlocked). A line of a network
/// the account no longer owns (removed meanwhile, or the account was deleted and its name
/// taken again) is discarded, never written.
/// r6 (codex P1 irc.rs:537): lines are taken one at a time and only a written (or deliberately
/// discarded) line leaves the queue — if the vault is locked again meanwhile (another device),
/// the line being written and everything after it stay held for the next unlock (the user's
/// own lines have no daemon copy to fall back on), and their acknowledgements stay unsent.
pub(crate) async fn flush_held_logs(state: &AppState, username: &str) {
    flush_held_logs_for(state, username, None::<fn(&HeldLine) -> bool>).await;
}

/// IRC's replayed copy of a line still held (vault locked, or an earlier link): it takes the
/// daemon's new delivery in the held copy's own place in the queue; with the vault open, the
/// queue is written now, in order. Some(id): the line's log id (0: still held, or written by a
/// flush running meanwhile); None: nothing of it is held (codex-rx21).
async fn replay_in_place<F: Fn(&HeldLine) -> bool + Send + Sync>(state: &AppState, username: &str, same: F, ack: Option<(u64, u64)>) -> Option<u64> {
    {
        let mut h = held_logs().get_mut(username)?;
        if h.epoch != state.auth.account_epoch(username) { return None; }
        let l = h.lines.iter_mut().find(|l| same(l))?;
        l.ack = ack;
        l.extra = take_frag_acks();
        // (Under the queue's lock, as for any line it holds: see log_line_as.)
        if let Some((link, seq)) = ack { crate::ipc_client::announce_held(link, seq); }
    }
    if !state.crypto.is_unlocked(username).await { return Some(0); }
    Some(flush_held_logs_for(state, username, Some(same)).await.unwrap_or(0))
}

/// IRC's replayed copy of an encrypted reaction this web server keeps waiting (held while the
/// vault was locked): through the hold queue as a message's copy goes (replay_in_place), never
/// written twice. None: not a replay, or nothing of it is held.
pub(crate) async fn replay_held_hidden(state: &AppState, username: &str, conn_id: &str, wire: &str) -> Option<u64> {
    let ctx = ACK_CTX.try_with(|c| c.get()).ok().filter(|c| c.replay)?;
    let ack = (ctx.seq > 0).then_some((ctx.link, ctx.seq));
    let (c, w) = (conn_id.to_string(), wire.to_string());
    replay_in_place(state, username, move |l: &HeldLine| l.conn_id == c && l.text == w && crate::logs::is_hidden_kind(&l.kind), ack).await
}

/// flush_held_logs; `want`: the log id of the first line it matches that this flush writes.
async fn flush_held_logs_for<F: Fn(&HeldLine) -> bool + Send + Sync>(state: &AppState, username: &str, want: Option<F>) -> Option<u64> {
    let mut found = None;
    if !held_logs().contains_key(username) { return found; }
    let lock = flush_lock(username);
    let _flushing = lock.lock().await;
    let epoch = state.auth.account_epoch(username);
    // r5 (agy P1 main.rs:326): held for an earlier account of this name (deleted since), or
    // the account is being deleted: never written.
    let other_gen = held_logs().get(username).map_or(false, |h| h.epoch != epoch);
    if other_gen || state.auth.is_being_deleted(username) {
        let Some((_, held)) = held_logs().remove(username) else { return found };
        HELD_BYTES.fetch_sub(held.bytes, std::sync::atomic::Ordering::AcqRel);
        if !held.lines.is_empty() {
            info!("discarded {} line(s) held for an earlier account named {}", held.lines.len(), username);
        }
        let released: Vec<(u64, u64)> = held.lines.iter().flat_map(HeldLine::acks).collect();
        crate::ipc_client::release_held(&released);   // discarded on purpose
        return found;
    }
    if let Some(mut h) = held_logs().get_mut(username) {
        if h.dropped > 0 {
            warn!("{} line(s) received while {}'s vault was locked exceeded the hold bound and were not logged", h.dropped, username);
            h.dropped = 0;
        }
    }
    // r5: a line of an EARLIER IPC link waits for that link's settlement (the replay may bring
    // the daemon's copy back — writing ours now would duplicate it); see settle_stale_held.
    let cur = crate::ipc_client::current_link();
    let mut back: Vec<HeldLine> = Vec::new();
    let mut owns: HashMap<String, bool> = HashMap::new();
    let mut released: Vec<(u64, u64)> = Vec::new();
    let (mut n, mut written, mut relocked, mut aborted, mut write_failed) = (0usize, 0usize, false, false, false);
    loop {
        let line = {
            let Some(mut h) = held_logs().get_mut(username) else { break };
            let Some(l) = h.lines.pop_front() else { break };
            let w = l.weight();
            h.bytes -= w;
            HELD_BYTES.fetch_sub(w, std::sync::atomic::Ordering::AcqRel);
            l
        };
        if line.ack.map_or(false, |(link, _)| link != cur) { back.push(line); continue; }
        n += 1;
        let owned = match owns.get(&line.conn_id) {
            Some(o) => *o,
            None => {
                let o = account_owns_network(state, username, &line.conn_id).await;
                owns.insert(line.conn_id.clone(), o);
                o
            }
        };
        if !owned {
            released.extend(line.acks());   // deliberately not written
            continue;
        }
        if let Some(d) = test_slow_flush() { tokio::time::sleep(d).await; }
        // r6 security follow-up: the account may have been deleted (and its name taken again)
        // while this flush awaited — checked before EVERY write, never only at the start.
        if state.auth.account_epoch(username) != epoch || state.auth.is_being_deleted(username) {
            released.extend(line.acks());
            released.extend(back.drain(..).flat_map(|l| l.acks().collect::<Vec<_>>()));
            // r7 (agy P1 irc.rs:662): atomically, only the old generation's queue — never a
            // queue a re-registered same-name account has created meanwhile.
            if let Some((_, h)) = held_logs().remove_if(username, |_, h| h.epoch == epoch) {
                HELD_BYTES.fetch_sub(h.bytes, std::sync::atomic::Ordering::AcqRel);
                released.extend(h.lines.iter().flat_map(HeldLine::acks));
            }
            aborted = true;
            break;
        }
        let id = state.logger.append_irc_line(username, &line.conn_id, &line.target, line.ts, &line.from, &line.text, &line.kind,
            line.irc_recipient.as_deref(), line.irc_network.as_deref(), line.pm_prefix.as_deref()).await;
        if id > 0 {
            written += 1;
            if found.is_none() && want.as_ref().is_some_and(|w| w(&line)) { found = Some(id); }
            released.extend(line.acks());
        } else if !state.crypto.is_unlocked(username).await {
            back.push(line);
            relocked = true;
            break;
        } else if crate::logs::encode_path_component(&line.conn_id).is_err() || crate::logs::encode_path_component(&line.target).is_err() {
            // r6 (agy P2 irc.rs:537): a name the logger can never write — dropped on purpose,
            // and the daemon is told so it does not keep the line parked forever.
            warn!("a line held for {} can never be logged ({} / {}) — dropped", username, line.conn_id, line.target);
            released.extend(line.acks());
        } else if crate::logs::is_hidden_kind(&line.kind) && back.iter().any(|b| b.conn_id == line.conn_id
            && b.target.eq_ignore_ascii_case(&line.target) && !crate::logs::is_hidden_kind(&b.kind))
            && !hidden_dir_exists(state, &line.conn_id, &line.target).await {
            // A hidden row held behind its chat's first message, which waits for its link's
            // settlement (above): it waits with it, in order — never dropped for a chat that is
            // not written yet (codex-rx21).
            back.push(line);
        } else if crate::logs::is_hidden_kind(&line.kind) && (!hidden_dir_exists(state, &line.conn_id, &line.target).await
            || !state.logger.hidden_budget_ok(&line.conn_id, &line.target).await) {
            // A hidden row (encrypted reaction) is only kept beside its conversation's
            // messages, within its byte budget: that conversation was cleared while it was held,
            // or is at its budget — dropped (never held up, nor anything after it).
            released.extend(line.acks());
        } else if crate::logs::is_hidden_kind(&line.kind) {
            // A hidden row that could not be written now (its own file): it stays held for the next
            // flush, and the lines after it are written — ordinary messages never wait for an
            // encrypted reaction (rule 0).
            warn!("a reaction held for {} could not be written now ({} / {}) — kept for the next try", username, line.conn_id, line.target);
            back.push(line);
            write_failed = true;
        } else {
            // r6 (agy P2 irc.rs:537): a write error (disk full, I/O): the line stays held — in
            // order, its daemon copy still unacknowledged — and the next flush retries it.
            warn!("a line held for {} could not be written now ({} / {}) — kept for the next try", username, line.conn_id, line.target);
            back.push(line);
            write_failed = true;
            break;
        }
    }
    let current = if state.auth.is_being_deleted(username) { epoch.wrapping_add(1) } else { state.auth.account_epoch(username) };
    released.extend(requeue_front(username, epoch, current, back));
    // r7: a seq whose sibling record is still held is released by that sibling, later.
    let released = match held_logs().get(username) { Some(h) => unshared_acks(&h, released), None => released };
    held_logs().remove_if(username, |_, h| h.lines.is_empty() && h.dropped == 0);
    crate::ipc_client::release_held(&released);
    if n > 0 {
        info!("logged {} of {} line(s) held while {}'s vault was locked{}", written, n, username,
              if aborted { " — the account was deleted meanwhile; the rest is discarded" }
              else if relocked { " — locked again meanwhile; the rest stays held" }
              else if write_failed { " — a write failed; the rest stays held for the next try" } else { "" });
    }
    found
}

/// r5: after an Attach cycle (its replay is done): held lines of an earlier IPC link that the
/// replay did not re-point are no longer in the daemon (it restarted) — they become plain
/// held lines (no ack) and are written now if their owner's vault is unlocked.
pub(crate) async fn settle_stale_held(state: &AppState) {
    let cur = crate::ipc_client::current_link();
    let users: Vec<String> = held_logs().iter().map(|e| e.key().clone()).collect();
    for u in users {
        if let Some(mut h) = held_logs().get_mut(&u) {
            for l in h.lines.iter_mut() {
                if l.ack.map_or(false, |(link, _)| link != cur) { l.ack = None; }
                l.extra.retain(|(link, _)| *link == cur);
            }
        }
        if state.crypto.is_unlocked(&u).await { flush_held_logs(state, &u).await; }
    }
}

/// Forget held lines (Clear All Data / clear a target's history): `conn_id`/`target`
/// None = all.
/// r6 security follow-up: serialized with flush_held_logs (the same per-account lock) — a
/// flush in progress finishes first and nothing it holds in hand survives the discard; the
/// callers delete the log files AFTER this returns, so a clear always wins over a flush.
pub(crate) async fn discard_held_logs(username: &str, conn_id: Option<&str>, target: Option<&str>) {
    discard_held_where(username, conn_id, target, |_| true).await
}

/// Clear History of one of the two windows of the "status" log: the log cleared first, and the
/// held lines that window reads discarded only when that succeeded — both under the hold queue's
/// lock, so a flush (an unlock elsewhere) never writes them in between. A clear that fails (the
/// vault locked meanwhile) keeps them (codex-rx31).
pub(crate) async fn clear_status_with_held(state: &AppState, username: &str, conn_id: &str, view: crate::logs::StatusView)
                                           -> anyhow::Result<crate::logs::ClearHeld> {
    let lock = flush_lock(username);
    let _flushing = lock.lock().await;
    let cleared = state.logger.clear_status_view(username, conn_id, view).await?;
    discard_held_where_locked(username, Some(conn_id), Some("status"), |l| view.keeps_kind(&l.kind, &l.from));
    Ok(cleared)
}

async fn discard_held_where(username: &str, conn_id: Option<&str>, target: Option<&str>, only: impl Fn(&HeldLine) -> bool) {
    let lock = flush_lock(username);
    let _flushing = lock.lock().await;
    discard_held_where_locked(username, conn_id, target, only);
}

/// discard_held_where, under the hold queue's lock the caller holds.
fn discard_held_where_locked(username: &str, conn_id: Option<&str>, target: Option<&str>, only: impl Fn(&HeldLine) -> bool) {
    let mut released: Vec<(u64, u64)> = Vec::new();
    {
        let Some(mut h) = held_logs().get_mut(username) else { return };
        let before = h.bytes;
        h.lines.retain(|l| {
            let gone = conn_id.map_or(true, |c| c == l.conn_id) && target.map_or(true, |t| t.eq_ignore_ascii_case(&l.target)) && only(l);
            if gone { released.extend(l.acks()); }
            !gone
        });
        h.bytes = h.lines.iter().map(HeldLine::weight).sum();
        HELD_BYTES.fetch_sub(before - h.bytes, std::sync::atomic::Ordering::AcqRel);
        released = unshared_acks(&h, std::mem::take(&mut released));
    }
    // r5 (srv-a): an emptied entry goes too (account deletion discards everything).
    held_logs().remove_if(username, |_, h| h.lines.is_empty());
    // r5 (irc): discarded on purpose — the daemon must not replay them as backlog.
    crate::ipc_client::release_held(&released);
}

#[cfg(test)]
mod r5_held_tests {
    use super::*;
    /// r5 (agy P1 main.rs:326): discarding everything (account deletion) removes the entry and
    /// gives its bytes back to the process-wide budget.
    /// r7 (codex P2 irc.rs:673): records sharing one IRC line's seq (a QUIT in two channels)
    /// release it only when the last of them leaves the queue.
    #[test]
    fn a_shared_seq_is_released_by_its_last_record() {
        let mk = |t: &str, seq: u64| HeldLine { conn_id: "c".into(), target: t.into(), ts: 1, from: "f".into(), text: "quit".into(), kind: "quit".into(), irc_recipient: None, irc_network: None, pm_prefix: None, ack: Some((1, seq)), extra: vec![] };
        let h = HeldLogs { lines: vec![mk("#b", 7), mk("#c", 9)].into(), bytes: 0, dropped: 0, epoch: 1 };
        assert_eq!(unshared_acks(&h, vec![(1, 7), (1, 8)]), vec![(1, 8)], "7 still has a sibling held");
        let empty = HeldLogs::default();
        assert_eq!(unshared_acks(&empty, vec![(1, 7), (1, 7)]), vec![(1, 7), (1, 7)], "nothing held: unchanged");
        assert_eq!(unshared_acks(&h, vec![(1, 8), (1, 8)]), vec![(1, 8)], "deduplicated");
    }

    /// r6 security follow-up: lines a flush hands back go in front of their own generation's
    /// queue only — never into a re-registered same-name account's queue (acks are returned).
    #[test]
    fn requeue_never_crosses_an_account_generation() {
        let mk = |seq: u64| HeldLine { conn_id: "c".into(), target: "#t".into(), ts: seq as i64, from: "f".into(), text: format!("l{seq}"), kind: "privmsg".into(), irc_recipient: None, irc_network: None, pm_prefix: None, ack: Some((1, seq)), extra: vec![] };
        let fresh = || format!("rq-{}", uuid::Uuid::new_v4().simple());
        let u = fresh();
        let l3 = mk(3); let w = l3.weight();
        HELD_BYTES.fetch_add(w, std::sync::atomic::Ordering::AcqRel);
        held_logs().insert(u.clone(), HeldLogs { lines: vec![l3].into(), bytes: w, dropped: 0, epoch: 5 });
        assert!(requeue_front(&u, 5, 5, vec![mk(1), mk(2)]).is_empty());
        assert_eq!(held_logs().get(&u).map(|h| h.lines.iter().map(|l| l.ts).collect::<Vec<_>>()), Some(vec![1, 2, 3]), "back in front, in order");
        let u2 = fresh();
        held_logs().insert(u2.clone(), HeldLogs { epoch: 6, ..Default::default() });
        assert_eq!(requeue_front(&u2, 5, 6, vec![mk(7)]), vec![(1, 7)], "a newer account's queue takes nothing");
        assert!(held_logs().get(&u2).map_or(true, |h| h.lines.is_empty()));
        let u3 = fresh();
        assert_eq!(requeue_front(&u3, 5, 6, vec![mk(8)]), vec![(1, 8)], "the account changed: no queue is created");
        assert!(held_logs().get(&u3).is_none());
        let u4 = fresh();
        held_logs().insert(u4.clone(), HeldLogs { epoch: 5, ..Default::default() });
        assert_eq!(requeue_front(&u4, 5, 6, vec![mk(9)]), vec![(1, 9)], "the account was deleted meanwhile");
        discard_all_for_test(&[u, u2, u3, u4]);
    }

    fn discard_all_for_test(users: &[String]) {
        for u in users {
            if let Some((_, h)) = held_logs().remove(u) { HELD_BYTES.fetch_sub(h.bytes, std::sync::atomic::Ordering::AcqRel); }
        }
    }

    #[tokio::test]
    async fn discarding_everything_removes_the_entry() {
        let u = format!("heldtest-{}", uuid::Uuid::new_v4().simple());
        let line = HeldLine { conn_id: "c".into(), target: "#t".into(), ts: 1, from: "f".into(), text: "x".repeat(100), kind: "privmsg".into(), irc_recipient: None, irc_network: None, pm_prefix: None, ack: None, extra: vec![] };
        let w = line.weight();
        HELD_BYTES.fetch_add(w, std::sync::atomic::Ordering::AcqRel);
        held_logs().insert(u.clone(), HeldLogs { lines: vec![line].into(), bytes: w, dropped: 0, epoch: 7 });
        assert_eq!(held_logs().get(&u).map(|h| (h.lines.len(), h.bytes, h.epoch)), Some((1, w, 7)));
        discard_held_logs(&u, Some("other"), None).await;
        assert!(held_logs().get(&u).is_some(), "a partial discard keeps the rest");
        discard_held_logs(&u, None, None).await;
        assert!(held_logs().get(&u).is_none(), "entry removed");
    }
}

// ─── Outgoing chat lines: what is logged/echoed = what goes on the wire (r4 C1-9) ───────
// codex P1 main.rs:5882: the Send handler logged and echoed the WHOLE text, while irc-core
// cuts the message part of every line to 510 bytes and the IRC server relays at most 512
// bytes INCLUDING our `:nick!user@host` prefix — recipients got a prefix of what the
// sender's devices and history showed. fit_outgoing_line decides, before anything is
// sent, the exact lines that go out: a PRIVMSG/NOTICE text that would not reach the
// recipients whole is split into pieces that do (each piece is then logged and echoed as
// its own line), and a line that cannot be sent as written is refused with a reason.

/// IRCv3 message-tags: a client's tag data (without the leading `@` and the separating
/// space) is at most 4094 bytes; servers reject longer (ERR_INPUTTOOLONG).
pub(crate) const CLIENT_TAG_DATA_MAX: usize = 4094;
/// Bytes assumed for our own `user@host` while it is unknown (it is learned from our own
/// JOIN / CHGHOST): USERLEN 10 + `~`, `@`, HOSTLEN 63.
const UNKNOWN_USERHOST_LEN: usize = 75;
/// Slack for a host change the server announced only by numeric (a cloak via 396).
const RELAY_MARGIN: usize = 10;
/// A text is cut into at most this many lines. More would arrive as a burst that IRC
/// servers' flood protection answers with "Excess Flood" (irc-core does not pace);
/// longer text is refused (a paste is the tool for it).
pub(crate) const MAX_SPLIT_LINES: usize = 4;
/// Smallest piece budget ever used (a pathological nick/target length).
const MIN_PIECE_BUDGET: usize = 64;

/// What one outgoing raw line becomes on the wire: Ok(lines to send, in order — the input
/// itself when it fits) or Err(reason it is refused; nothing is sent). `nick` /
/// `self_userhost` = our identity on the connection (the relay prefix the server adds).
pub(crate) fn fit_outgoing_line(line: &str, nick: &str, self_userhost: &str) -> Result<Vec<String>, String> {
    let skip_sp = |s: &str| s.trim_start_matches(' ').len();
    // Byte offset of the message part (after an optional `@tags` section).
    let lead = line.len() - skip_sp(line);
    let mut msg_start = lead;
    if line[lead..].starts_with('@') {
        let tag_end = line[lead..].find(' ').map_or(line.len(), |i| lead + i);
        let data = tag_end - lead - 1;
        if data > CLIENT_TAG_DATA_MAX {
            return Err(format!("Message tags too long ({} bytes; IRC allows {}). Nothing was sent.", data, CLIENT_TAG_DATA_MAX));
        }
        msg_start = line.len() - skip_sp(&line[tag_end..]);
    }
    let msg = &line[msg_start..];
    let too_long = || -> Result<Vec<String>, String> {
        Err(format!("Line too long for IRC ({} bytes; at most {}). Nothing was sent.", msg.len(), cryptirc::irc_daemon::OUT_MSG_MAX))
    };
    // The verb and, for PRIVMSG/NOTICE, the target and a `:` text.
    let mut rest = msg;
    if rest.starts_with(':') { rest = &rest[rest.len() - skip_sp(rest.split_once(' ').map_or("", |(_, t)| t))..]; }
    let (verb, after_verb) = rest.split_once(' ').unwrap_or((rest, ""));
    let is_chat = verb.eq_ignore_ascii_case("PRIVMSG") || verb.eq_ignore_ascii_case("NOTICE");
    let after_verb = &after_verb[after_verb.len() - skip_sp(after_verb)..];
    let (target, after_target) = after_verb.split_once(' ').unwrap_or((after_verb, ""));
    let after_target_trim = &after_target[after_target.len() - skip_sp(after_target)..];
    let text = after_target_trim.strip_prefix(':');
    let max = cryptirc::irc_daemon::OUT_MSG_MAX;
    let (Some(text), true, false) = (text, is_chat, target.is_empty()) else {
        // Not a chat line with a `:` text: nothing to split. A chat line irc-core would cut
        // is refused (chat is logged and echoed); any other line goes out as before
        // (irc-core cuts it to the IRC limit; none of it is logged or echoed).
        return if is_chat && msg.len() > max { too_long() } else { Ok(vec![line.to_string()]) };
    };
    // Everything up to and including the `:` that starts the text, exactly as written.
    let head = &line[..line.len() - text.len()];
    let head_msg_len = head.len() - msg_start;
    // What each recipient receives: `:nick!user@host VERB target :text` ≤ 510 bytes.
    let uh = if self_userhost.is_empty() { UNKNOWN_USERHOST_LEN } else { self_userhost.len() + RELAY_MARGIN };
    let relay_over = 1 + nick.len() + 1 + uh + 1 + verb.len() + 1 + target.len() + 2;
    let room = max.saturating_sub(relay_over).min(max.saturating_sub(head_msg_len));
    // R4: an f1 message (a group of fragments, sized by the browser for this connection):
    // every fragment is its own line, and each must reach the recipients whole — else
    // nothing is sent (never a cut or a partial message).
    if crate::e2e_frag::is_frag_text(text) {
        let Some(lines) = crate::e2e_frag::group_lines(head, text) else {
            return Err("Encrypted message is malformed (an incomplete set of parts). Nothing was sent.".into());
        };
        if let Some(longest) = text.split(' ').map(str::len).max().filter(|&l| l > room) {
            return Err(format!("Encrypted message too long for this target (a part has {} bytes; at most {} fit once the server adds your nick and host). Nothing was sent.", longest, room));
        }
        return Ok(lines);
    }
    if room > 0 && text.len() <= room { return Ok(vec![line.to_string()]); }
    // r7 (codex P2 irc.rs:863): the recipients alone leave (almost) no room for the text. A
    // floor of MIN_PIECE_BUDGET here let a short text through that irc-core then cut off.
    if room < MIN_PIECE_BUDGET {
        return Err(format!("Too many recipients for one IRC line (they leave {} bytes for the text). Nothing was sent — send to fewer recipients at a time.", room));
    }
    let budget = room;
    // E2E ciphertext (sized by the browser) and CTCP other than ACTION are opaque: never cut.
    let opaque = text.starts_with("sd8~") || text.starts_with("[e2edm") || text.starts_with("[e2ex3dh]")
        || (text.starts_with('\u{1}') && !text.starts_with("\u{1}ACTION "));
    if opaque {
        // r8 (codex P2 irc.rs:935): it does not fit what the recipients receive (`room`
        // counts the server-added `:nick!user@host` prefix) — the server would cut it and the
        // ciphertext could not be decrypted, so it is refused, never sent whole-looking.
        return Err(format!("Encrypted message too long for this target ({} bytes; at most {} fit once the server adds your nick and host). Nothing was sent.", text.len(), room));
    }
    let (pre, body, suf) = match text.strip_prefix("\u{1}ACTION ") {
        Some(b) => match b.strip_suffix('\u{1}') { Some(b2) => ("\u{1}ACTION ", b2, "\u{1}"), None => ("\u{1}ACTION ", b, "") },
        None => ("", text, ""),
    };
    let piece_budget = budget.saturating_sub(pre.len() + suf.len()).max(MIN_PIECE_BUDGET / 2);
    let pieces = split_text_bytes(body, piece_budget);
    if pieces.len() > MAX_SPLIT_LINES {
        return Err(format!(
            "Message too long ({} bytes; at most about {} fit in {} IRC lines). Nothing was sent — use a paste for long text.",
            body.len(), piece_budget * MAX_SPLIT_LINES, MAX_SPLIT_LINES));
    }
    Ok(pieces.into_iter().map(|p| format!("{}{}{}{}", head, pre, p, suf)).collect())
}

/// Cut `text` into pieces of at most `max` bytes on char boundaries, at the last space
/// of a piece when that keeps more than 60% of it (the space is dropped there).
fn split_text_bytes(text: &str, max: usize) -> Vec<&str> {
    let max = max.max(4);
    let mut out = Vec::new();
    let mut rest = text;
    while rest.len() > max {
        let mut end = max;
        while !rest.is_char_boundary(end) { end -= 1; }
        match rest[..end].rfind(' ') {
            Some(sp) if sp * 10 > end * 6 => { out.push(&rest[..sp]); rest = &rest[sp + 1..]; }
            _ => { out.push(&rest[..end]); rest = &rest[end..]; }
        }
    }
    if !rest.is_empty() || out.is_empty() { out.push(rest); }
    out
}

/// r4 (codex P1 irc.rs:591 MED / P2 irc.rs:591 LOW): the channel conversation an incoming
/// PRIVMSG/NOTICE/TAGMSG addressed to `target` belongs to, or None for a private target.
/// A STATUSMSG target (`@#staff`, `+#staff`, …) is a message to that channel's members
/// holding the status, so it belongs to the channel (`true` in the result) — it used to be
/// filed as a private message from the sender: logged into the DM, notified as a DM, and
/// answerable by the private AI path. Order: a channel we track under exactly this name
/// (a channel whose name starts with a prefix-like character), then a STATUSMSG prefix,
/// then a plain channel name.
pub(crate) fn incoming_channel_target(c: &IrcConnection, target: &str) -> Option<(String, bool)> {
    if target.is_empty() { return None; }
    if c.channels.contains_key(&c.casemapping.fold(target)) { return Some((target.to_string(), false)); }
    if let Some((_, chan)) = statusmsg_target(target, c.statusmsg.as_deref()) {
        return Some((chan.to_string(), true));
    }
    target.starts_with(['#', '&', '+', '!']).then(|| (target.to_string(), false))
}

/// Remote avatars: drop announces of nicks this connection no longer sees (after a PART /
/// KICK — v1's rule: a nick outside the viewer's channels is not vouched for).
/// `left`: the nick that left (someone else), or None for our own PART / KICK.
async fn prune_remote_avatars(send: &impl Fn(ServerEvent), conn: &Arc<Mutex<IrcConnection>>, conn_id: &str, left: Option<&str>) {
    let gone = {
        let mut c = conn.lock().await;
        crate::avatar::remote::on_departure(&mut c, left)
    };
    if !gone.is_empty() {
        send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: gone });
    }
}

fn ctcp_request(text: &str) -> Option<String> {
    let body = text.strip_prefix('\x01')?;
    let body = body.strip_suffix('\x01').unwrap_or(body);
    let command = body.split(' ').next()?;
    if body.contains('\x01') || command.is_empty() || command.len() > 32
        || !command.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        || command.eq_ignore_ascii_case("ACTION")
    { return None; }
    Some(command.to_ascii_uppercase())
}

/// Route incoming NOTICEs to a channel, the server view, the recipient for an
/// outgoing NOTICE, or the sender. Ignore live echoes of our own NOTICEs.
pub(crate) fn notice_display_target(c: &IrcConnection, from: &str, target: &str, has_prefix: bool, replayed: bool, in_batch: bool) -> Option<String> {
    let user_nick = c.echo_nick(replayed);
    if c.echo_message_enabled && same_nick(from, &user_nick) && !in_batch { return None; }
    Some(if let Some((ch, _)) = incoming_channel_target(c, target) {
        ch
    } else if from == "*" || from.contains('.') || !has_prefix {
        "status".to_string()
    } else if same_nick(from, &user_nick) {
        target.to_string()
    } else {
        from.to_string()
    })
}

/// Forget our membership of a channel the server says we are not in (a refused rejoin,
/// or the daemon's snapshot), and tell the account's sessions so they stop showing it as
/// joined. `nick` = our nick, for the synthesized self-PART.
pub(crate) fn forget_channel_membership(state: &AppState, username: &str, conn_id: &str, c: &mut IrcConnection, key: &str, reason: &str) -> bool {
    let Some(ch) = c.channels.remove(key) else { return false };
    c.names_buf.remove(key);
    c.who_pending.remove(key);
    c.who_away.remove(key);
    state.send_to_user(username, ServerEvent::IrcPart {
        conn_id: conn_id.to_string(), nick: c.nick.clone(), channel: ch.name, reason: reason.to_string(),
        ts: chrono::Utc::now().timestamp(),
    });
    true
}

// ─── Per-line dispatch (web side of the daemon split) ────────────────────────


/// Connect-delay JOIN retries for one IRC session (see `schedule_join_delay_retry`).
#[derive(Debug, Default)]
pub(crate) struct JoinDelayRetry { pending: bool, rounds: u8 }

/// At most this many delayed rejoin rounds per IRC session, so a server that keeps
/// refusing can never make us loop.
const JOIN_DELAY_MAX_ROUNDS: u8 = 3;
/// Never wait longer than this for a server-stated delay (a bogus "9999 seconds").
const JOIN_DELAY_MAX_SECS: u64 = 120;
/// Bound on JOIN lines sent in one delayed round.
const JOIN_DELAY_MAX_CHANNELS: usize = 50;

/// The delay in a connect-delay refusal such as UnrealIRCd's
/// "You must be connected for at least 10 seconds before you can use this command".
pub(crate) fn join_connect_delay_secs(text: &str) -> Option<u64> {
    let lower = text.to_ascii_lowercase();
    let rest = &lower[lower.find("connected for at least ")? + "connected for at least ".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).take(6).collect();
    if digits.is_empty() || !rest[digits.len()..].trim_start().starts_with("second") { return None; }
    digits.parse::<u64>().ok().filter(|n| *n > 0).map(|n| n.min(JOIN_DELAY_MAX_SECS))
}

/// The JOIN lines for saved auto-join channels this session is not in yet, with their saved keys.
pub(crate) fn join_delay_lines(cfg: &NetworkConfig, joined: &HashSet<String>, cm: CaseMapping) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut entries: Vec<(String, Option<String>)> = Vec::new();
    for ch in &cfg.auto_join {
        let safe = strip_crlf(ch);
        if !safe.starts_with(['#', '&', '+', '!']) || safe.contains([' ', ',']) { continue; }
        let k = cm.fold(&safe);
        if joined.contains(&k) || !seen.insert(k) { continue; }
        let slot = existing_key_slot(&cfg.channel_keys, &safe, Some(cm));
        let key = cfg.channel_keys.get(&slot).map(|k| strip_crlf(k)).filter(|k| !k.is_empty() && !k.contains(' '));
        entries.push((safe, key));
        if entries.len() >= JOIN_DELAY_MAX_CHANNELS { break; }
    }
    // Same comma-batching as irc-core's own rejoin after 001 (no per-channel burst).
    cryptirc::irc_daemon::rejoin_join_lines(&entries)
}

/// One delayed rejoin per refusal burst: wait out the server's delay (+1 s), then JOIN the
/// saved auto-join channels (re-read from storage, so a channel parted meanwhile is skipped)
/// that this same IRC session still isn't in. A reconnect in between cancels it — irc-core
/// joins them itself at the next registration.
async fn schedule_join_delay_retry(state: &AppState, username: &str, conn_id: &str, conn: &Arc<Mutex<IrcConnection>>, secs: u64) {
    let generation = {
        let mut c = conn.lock().await;
        if c.join_delay.pending || c.join_delay.rounds >= JOIN_DELAY_MAX_ROUNDS { return; }
        c.join_delay.pending = true;
        c.join_delay.rounds += 1;
        c.resync_gen
    };
    let (state, username, conn_id, conn) = (state.clone(), username.to_string(), conn_id.to_string(), conn.clone());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(secs + 1)).await;
        let cfg = state.get_network_config(&conn_id, &username).await;
        let lines = {
            let mut c = conn.lock().await;
            // A reconnect in between reset join_delay for the new session: leave it alone.
            if c.resync_gen != generation { return; }
            c.join_delay.pending = false;
            let Some(cfg) = cfg else { return };
            if !c.registered || !c.connected { return; }
            let cm = c.casemapping;
            let joined: HashSet<String> = c.channels.keys().map(|k| cm.fold(k)).collect();
            join_delay_lines(&cfg, &joined, cm)
        };
        for line in lines {
            if conn.lock().await.send_raw(&line).await.is_err() { break; }
        }
    });
}

/// Process one inbound IRC line forwarded from the irc-core daemon
/// (`IpcMessage::RawLine`).
///
/// Mirrors the second half of the old `run_loop`'s per-line match, adapted so
/// it never re-sends anything the daemon already sends. The daemon
/// (`src/irc_daemon.rs`) owns the raw socket and fully handles dial/TLS,
/// registration (PASS/CAP LS/NICK/USER), CAP negotiation (CAP REQ), SASL
/// (AUTHENTICATE/CAP END), pre-registration nick-collision retry, the 001
/// welcome burst (OPER, NickServ IDENTIFY, perform_commands, auto-join), and
/// PING/PONG keepalive (fully consumed there — PING/PONG are never forwarded
/// here) — plus the CTCP VERSION auto-reply. Design principle ("act AND
/// forward", same as the daemon's file header): the daemon forwards nearly
/// every other inbound line to this side as `RawLine` so this (unmodified)
/// parsing logic can independently re-derive whatever state it needs
/// (message_tags, echo_message_enabled, SaslStatus events, the Connected
/// event, nick adoption) by re-parsing the same wire content a second time,
/// rather than the daemon inventing custom translations for every piece of
/// state. `dispatch_line` MAY still send things the daemon does not do:
/// specifically the self-join NAMES/WHO requests (JOIN arm).
/// `replayed`: true when `line` came from the daemon's Attach-time ring-buffer
/// replay rather than live off the socket. Almost every arm treats the two
/// identically (that's the whole point of re-parsing the same wire content),
/// but a couple of side effects are only correct once per real-world event —
/// see the 432/433/436 and JOIN arms — and must not re-fire just because a
/// reattach re-shows a line the web process already processed before it
/// restarted.
/// `backlog` / `recv_ts`: see IpcMessage::RawLine. A backlog line is replay the daemon
/// never handed to any web before (it arrived while no web was attached): it is NEW to
/// history, so it is logged (codex P2 irc.rs:359) and shown to browsers as new, while
/// replay-only side effects (bots, automode, AI capture, the 433 notice) still skip it.
/// `recv_ts` (> 0 only from a daemon that sends it) is when the daemon read the line.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_line(
    state: &AppState,
    username: &str,
    conn_id: &str,
    conn: &Arc<Mutex<IrcConnection>>,
    line: &str,
    replayed: bool,
    backlog: bool,
    recv_ts: i64,
) -> anyhow::Result<()> {
    // R4: what this line says about our own user@host and the server software; a WHO of
    // ourselves (asked here) is consumed.
    if r4_observe_line(conn, line, replayed).await { return Ok(()); }
    // R4-5: a nick change re-keys the messages being joined before the NICK is handled.
    frag_note_nick(conn, line).await;
    // R4: a fragment of a long encrypted message is held until its message is complete (or
    // its wait is over); the message then goes on as ONE line (see e2e_frag).
    let step = frag_intercept(conn, line, replayed, backlog, recv_ts).await;
    let result = match step {
        None => dispatch_line_inner(state, username, conn_id, conn, line, replayed, backlog, recv_ts).await,
        Some(step) => {
            arm_frag_sweeper(state, username, conn_id, conn).await;
            let mut result = Ok(());
            for g in step.ready {
                let r = dispatch_group(state, username, conn_id, conn, g).await;
                if result.is_ok() { result = r; }
            }
            result
        }
    };
    note_relay_userhost(state, username, conn_id, conn).await;
    result
}

tokio::task_local! {
    /// R4-10: the daemon lines of the fragments of the message being handed on (see
    /// dispatch_group). A log line held while the vault is locked takes them with it
    /// (HeldLine::extra), so irc-core keeps every fragment until that line is written.
    static FRAG_ACKS: std::cell::RefCell<Vec<(u64, u64)>>;
}

/// R4: hand on one joined (or timed-out) message as one line.
async fn dispatch_group(state: &AppState, username: &str, conn_id: &str, conn: &Arc<Mutex<IrcConnection>>,
                        mut g: crate::e2e_frag::Group) -> anyhow::Result<()> {
    // R4-5: our own message stays ours, whatever our nick is now.
    if g.own {
        let nick = conn.lock().await.nick.clone();
        if !same_nick(g.from_nick(), &nick) { g.set_from_nick(&nick); }
    }
    let line = g.line();
    let acks = std::mem::take(&mut g.acks);
    let (result, left) = FRAG_ACKS.scope(std::cell::RefCell::new(acks), async {
        let r = dispatch_line_inner(state, username, conn_id, conn, &line, !g.live, g.backlog, g.carrier.recv_ts).await;
        (r, FRAG_ACKS.with(|a| std::mem::take(&mut *a.borrow_mut())))
    }).await;
    // Handled (or written) now: irc-core may count those fragments delivered.
    crate::ipc_client::release_held(&left);
    result
}

/// R4-10: the fragment daemon lines of the message being handed on, for a log line that is
/// held (vault locked) instead of written.
fn take_frag_acks() -> Vec<(u64, u64)> {
    FRAG_ACKS.try_with(|a| std::mem::take(&mut *a.borrow_mut())).unwrap_or_default()
}

/// R4-5: `:old!u@h NICK new` — open messages from `old` (or private ones to it: our own nick)
/// keep collecting under `new`.
async fn frag_note_nick(conn: &Arc<Mutex<IrcConnection>>, line: &str) {
    if !line.contains(" NICK ") { return; }
    let p = parse_irc(line);
    if p.command != "NICK" { return; }
    let (Some(new), old) = (p.params.first(), nick_from_prefix(&p.prefix)) else { return };
    if old.is_empty() || old.contains('.') || new.is_empty() { return; }
    let mut c = conn.lock().await;
    let (o, n) = (c.casemapping.fold(&old), c.casemapping.fold(new));
    c.frag.assembler.rename(&o, &n, new);
}

/// R4: hold a PRIVMSG / NOTICE that carries one f1 fragment from a user.
async fn frag_intercept(conn: &Arc<Mutex<IrcConnection>>, line: &str, replayed: bool, backlog: bool, recv_ts: i64)
    -> Option<crate::e2e_frag::Step> {
    if !line.contains("~f1.") { return None; }
    let p = parse_irc(line);
    if !matches!(p.command.as_str(), "PRIVMSG" | "NOTICE") || p.params.len() != 2 { return None; }
    let (target, text) = (&p.params[0], &p.params[1]);
    let frag = crate::e2e_frag::parse_fragment(text)?;
    let from = nick_from_prefix(&p.prefix);
    if from == "*" || from.is_empty() || from.contains('.') || !line.ends_with(text.as_str()) { return None; }
    let ack = ACK_CTX.try_with(|c| c.get()).ok().filter(|c| c.seq > 0).map(|c| (c.link, c.seq));
    let mut c = conn.lock().await;
    let (sender, conversation) = (c.casemapping.fold(&from), c.casemapping.fold(target));
    let own = same_nick(&from, &c.nick);
    debug!("[{}] f1 part {}/{} received", c.conn_id, frag.index, frag.count);
    let arrival = crate::e2e_frag::Arrival { sender: &sender, conversation: &conversation, text, line, replayed, backlog, recv_ts, own, ack };
    let step = c.frag.assembler.add(&frag, arrival, Instant::now());
    // R4-10: only held here, not handled yet: irc-core keeps the line until its message is.
    if step.held { if let Some((link, seq)) = ack { crate::ipc_client::announce_held(link, seq); } }
    Some(step)
}

/// R4 / REVIEW-R4-B R4-3: one sweeper per connection hands on, as they are, the open messages
/// whose wait is over (the browser shows them as incomplete). It wakes at the earliest
/// deadline of any open message, so no message can be left without one.
async fn arm_frag_sweeper(state: &AppState, username: &str, conn_id: &str, conn: &Arc<Mutex<IrcConnection>>) {
    {
        let mut c = conn.lock().await;
        if c.frag.sweeper || c.frag.assembler.next_deadline().is_none() { return; }
        c.frag.sweeper = true;
    }
    let (state, username, conn_id, conn) = (state.clone(), username.to_owned(), conn_id.to_owned(), conn.clone());
    tokio::spawn(async move {
        loop {
            let wake = {
                let mut c = conn.lock().await;
                match c.frag.assembler.next_deadline() {
                    Some(at) => at,
                    None => { c.frag.sweeper = false; return; }
                }
            };
            tokio::time::sleep_until(tokio::time::Instant::from_std(wake)).await;
            let gone = conn.lock().await.frag.assembler.take_expired(Instant::now());
            for g in gone {
                if let Err(error) = dispatch_group(&state, &username, &conn_id, &conn, g).await {
                    warn!("[{}] incomplete encrypted message not handed on: {}", conn_id, error);
                }
            }
        }
    });
}

/// R4: learn the user@host IRC relays our lines with (for sizing encrypted lines) and the
/// server software (for pacing) from live lines. Returns true for a reply to our own
/// automatic WHO of ourselves, or to the VERSION asked after a web restart (consumed, not shown).
async fn r4_observe_line(conn: &Arc<Mutex<IrcConnection>>, line: &str, replayed: bool) -> bool {
    let p = parse_irc(line);
    let interesting = matches!(p.command.as_str(), "PRIVMSG" | "NOTICE" | "JOIN" | "NICK" | "CHGHOST" | "004" | "396" | "352" | "311" | "315" | "351" | "005");
    let mut c = conn.lock().await;
    // R4-7: the ISUPPORT lines that follow the reply to our VERSION end with the first other line.
    if c.frag.version_tail {
        if p.command == "005" && !replayed { return true; }
        c.frag.version_tail = false;
    }
    if !interesting { return false; }
    let param = |i: usize| p.params.get(i).map(String::as_str).unwrap_or("");
    // R4-7: the server software cannot change within an IRC session, so a REPLAYED 004 (a web
    // restart re-attaching to a running session) teaches the pacing profile too.
    if p.command == "004" && same_nick(param(0), &c.nick) && !param(2).is_empty() { c.e2e_bridge.pacer.learn(param(2)); }
    if replayed { return false; }
    let from = nick_from_prefix(&p.prefix);
    let ours = same_nick(&from, &c.nick);
    let prefix_uh = userhost_from_prefix(&p.prefix);
    match p.command.as_str() {
        // Our own line as the server relays it: an echo (echo-message), our JOIN, our NICK.
        "PRIVMSG" | "NOTICE" if ours && c.echo_message_enabled && !p.tags.contains_key("batch") && !prefix_uh.is_empty() =>
            c.learn_relay_userhost(&prefix_uh),
        "JOIN" | "NICK" if ours && !prefix_uh.is_empty() => c.learn_relay_userhost(&prefix_uh),
        "CHGHOST" if ours && !param(0).is_empty() && !param(1).is_empty() => {
            let uh = format!("{}@{}", param(0), param(1));
            c.learn_relay_userhost(&uh);
        }
        "004" if same_nick(param(0), &c.nick) => {
            // Not known yet (no channel joined, no echo-message): ask the server once.
            if c.frag.relay_userhost.is_empty() && !c.frag.asked_who && crate::e2e_bridge::valid_nick(&c.nick) {
                c.frag.asked_who = true;
                c.frag.who_self_pending = true;
                let who = format!("WHO {}\r\n", strip_crlf(&c.nick));
                let _ = c.send_raw(&who).await;
            }
        }
        // R4-7: the reply to the VERSION asked after a web restart (ipc_client): the server
        // software for pacing; it and the ISUPPORT lines right after it are not shown.
        "351" if same_nick(param(0), &c.nick) && c.frag.version_pending.is_some_and(|at| at.elapsed() < VERSION_REPLY_WAIT) => {
            c.frag.version_pending = None;
            c.frag.version_tail = true;
            if !param(1).is_empty() { c.e2e_bridge.pacer.learn(param(1)); }
            return true;
        }
        // RPL_HOSTHIDDEN: `<me> <host> :is now your displayed host` (some servers: user@host).
        "396" if same_nick(param(0), &c.nick) && !param(1).is_empty() => {
            let host = param(1);
            if host.contains('@') { c.learn_relay_userhost(host); }
            else {
                let user = [c.frag.relay_userhost.as_str(), c.self_userhost.as_str()].iter()
                    .find_map(|uh| uh.split_once('@').map(|(u, _)| u.to_string()));
                match user {
                    Some(user) => { let uh = format!("{user}@{host}"); c.learn_relay_userhost(&uh); }
                    None => c.frag.relay_userhost.clear(),
                }
            }
        }
        // WHO / WHOIS of ourselves: the host the server shows others.
        "352" if same_nick(param(5), &c.nick) && same_nick(param(0), &c.nick) => {
            let uh = format!("{}@{}", param(2), param(3));
            c.learn_relay_userhost(&uh);
            if c.frag.who_self_pending && !c.who_pending.contains(&c.casemapping.fold(param(1))) { return true; }
        }
        "311" if same_nick(param(1), &c.nick) && same_nick(param(0), &c.nick) => {
            let uh = format!("{}@{}", param(2), param(3));
            c.learn_relay_userhost(&uh);
        }
        "315" if c.frag.who_self_pending && same_nick(param(1), &c.nick) => {
            c.frag.who_self_pending = false;
            return true;
        }
        _ => {}
    }
    false
}

/// R4-7: how long the reply to the VERSION asked after a web restart is waited for.
const VERSION_REPLY_WAIT: Duration = Duration::from_secs(30);

/// R4-7: after a web restart re-attached to a running IRC session whose server software this
/// process has not seen (no 004 in the replay), ask for it (its reply is consumed), and assume
/// the IRC server may still hold lag from the previous process.
pub(crate) async fn relearn_after_attach(c: &mut IrcConnection) {
    if !(c.connected && c.registered) { return; }
    c.e2e_bridge.pacer.assume_busy(Instant::now());
    if c.e2e_bridge.pacer.known || c.frag.version_pending.is_some_and(|at| at.elapsed() < VERSION_REPLY_WAIT) { return; }
    c.frag.version_pending = Some(Instant::now());
    let _ = c.send_raw("VERSION\r\n").await;
}

/// R4: tell this account's browsers when the user@host our lines are relayed with changed.
pub(crate) async fn note_relay_userhost(state: &AppState, username: &str, conn_id: &str, conn: &Arc<Mutex<IrcConnection>>) {
    let len = {
        let mut c = conn.lock().await;
        let len = if c.connected && c.registered { c.frag.relay_userhost.len() } else { 0 };
        if c.frag.told == Some(len) { return; }
        c.frag.told = Some(len);
        len
    };
    state.send_to_user(username, ServerEvent::SelfUserhost { conn_id: conn_id.to_owned(), len });
}

// ── R4 / R4FX-S: the per-connection send lane and pacing ─────────────────────────────────

/// How often a waiting sender looks again (a lane ending, a shutdown).
pub(crate) const PACE_POLL: Duration = Duration::from_millis(250);
/// The longest a typed line waits for its turn: behind a full lane (LANE_MAX_LINES lines of
/// ~7 s each) at most, never past the lane.
const PACE_WAIT_MAX: Duration = Duration::from_secs(40 * 60);
/// A message put on the lane waits at most this long for the send handler to log it.
const LANE_READY_WAIT: Duration = Duration::from_secs(120);

impl IrcConnection {
    /// How long a line of `class` (see e2e_bridge's pacing notes) waits now. `Duration::MAX`:
    /// behind the lane (or, for an automatic line, behind a typed line): look again later.
    pub(crate) fn pace_wait_for(&self, class: crate::e2e_bridge::PaceClass, now: Instant, len: usize) -> Duration {
        use crate::e2e_bridge::PaceClass;
        let lane_busy = self.frag.lane.running || !self.frag.lane.queue.is_empty();
        match class {
            PaceClass::Lane => self.e2e_bridge.pacer.wait(now),
            PaceClass::User if lane_busy => Duration::MAX,
            PaceClass::User => self.e2e_bridge.pacer.wait_user(now, len),
            PaceClass::Bulk if lane_busy || self.frag.user_waiting.load(std::sync::atomic::Ordering::Acquire) > 0 => Duration::MAX,
            PaceClass::Bulk => self.e2e_bridge.pacer.wait_bulk(now),
        }
    }
}

/// A typed line's turn (see pace_wait): automatic lines wait while it is held.
pub(crate) struct UserTurn(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for UserTurn {
    fn drop(&mut self) { self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel); }
}

/// R4 / R4FX-S (REVIEW-R4-C M2, M3): wait until a typed line of `len` bytes may go to IRC:
/// after every long message queued before it (never past one: no cap that could break the
/// order), and while the IRC server's lag leaves room for it. Called from the connection's
/// own send task (main.rs, ConnSender), never from the WebSocket read loop. CTCP key answers
/// and bot replies wait for the returned turn (keep it until the line is handed over). None:
/// CryptIRC is shutting down and the line was not sent.
pub(crate) async fn pace_wait(state: &AppState, conn: &Arc<Mutex<IrcConnection>>, len: usize) -> Option<UserTurn> {
    use crate::e2e_bridge::PaceClass;
    let counter = conn.lock().await.frag.user_waiting.clone();
    counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let turn = UserTurn(counter);
    let _waiting = crate::outbox::Waiting::new(&state.outbox);
    let stop = Instant::now() + PACE_WAIT_MAX;
    loop {
        if state.outbox.aborted() { return None; }
        let wait = {
            let c = conn.lock().await;
            if !(c.connected && c.registered) { return Some(turn); }
            c.pace_wait_for(PaceClass::User, Instant::now(), len)
        };
        let now = Instant::now();
        if wait.is_zero() || now >= stop { return Some(turn); }
        tokio::time::sleep(wait.min(stop - now).min(PACE_POLL)).await;
    }
}

/// R4: after a typed line went out, tell the browsers when the next one may go (they hold
/// their send queue for this connection until then): only when it has to wait.
pub(crate) fn report_pace(state: &AppState, username: &str, conn_id: &str, c: &IrcConnection, len: usize) {
    if c.frag.lane.running { return; } // the lane reports itself
    let wait = c.e2e_bridge.pacer.wait_user(Instant::now(), len);
    if wait.is_zero() { return; }
    let eta_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
    state.send_to_user(username, ServerEvent::IrcSendLane { conn_id: conn_id.to_owned(), pending: 1, eta_ms });
}

/// R4: tell the browsers how much of the lane is left (ServerEvent::IrcSendLane); `pending: 0`
/// at its end (the R4FX-B contract: the server's send task orders and paces any later line).
fn lane_report(state: &AppState, username: &str, conn_id: &str, c: &IrcConnection) {
    let now = Instant::now();
    let pacer = &c.e2e_bridge.pacer;
    let (pending, eta) = match c.frag.lane.pending() {
        0 => (0, Duration::ZERO),
        n => (n, c.frag.lane.eta(pacer.lag(now), crate::e2e_bridge::PACE_BURST, crate::e2e_bridge::PACE_MIN_GAP)),
    };
    let eta_ms = u64::try_from(eta.as_millis()).unwrap_or(u64::MAX);
    state.send_to_user(username, ServerEvent::IrcSendLane { conn_id: conn_id.to_owned(), pending, eta_ms });
}

/// R4FX-S: the lane state for NetworkState (`send_lane`), None when nothing is waiting.
pub(crate) fn lane_state(c: &IrcConnection) -> Option<crate::SendLaneState> {
    let pending = c.frag.lane.pending();
    if pending == 0 { return None; }
    let eta = c.frag.lane.eta(c.e2e_bridge.pacer.lag(Instant::now()), crate::e2e_bridge::PACE_BURST, crate::e2e_bridge::PACE_MIN_GAP);
    Some(crate::SendLaneState { pending, eta_ms: u64::try_from(eta.as_millis()).unwrap_or(u64::MAX) })
}

/// R4: put a long message's lines (`lines`, all to `target`) on the connection's lane: sent at
/// once while the IRC server's flood allowance lasts, then paced (e2e_bridge::Pacer), in order
/// behind any earlier long message. `wire` is what the browser sent (the f1 group, or the plain
/// text). Err = the lane is full (REVIEW-R4-B R4-4): nothing is queued, the caller refuses the
/// send visibly. The lines go out only after `lane_ready` (the message is logged and echoed).
pub(crate) fn lane_send(c: &mut IrcConnection, target: &str, lines: &[String], wire: &str, kind: crate::e2e_frag::LaneKind,
                        client_id: Option<String>) -> Result<u64, String> {
    let epoch = c.registration_epoch;
    let profile = c.e2e_bridge.pacer.clone();
    c.frag.lane.push(lines, target, epoch, wire, kind, client_id, |len| profile.cost(len))
}

/// R4FX-S: the message `serial` put on the lane is on record (`msg_id`: its log id, 0 if the
/// log line is held while the vault is locked): it may go out now.
pub(crate) fn lane_ready(state: &AppState, username: &str, conn_id: &str, conn: &Arc<Mutex<IrcConnection>>,
                         c: &mut IrcConnection, serial: u64, msg_id: u64) {
    if let Some(m) = c.frag.lane.queue.iter_mut().find(|m| m.serial == serial) {
        m.ready = true;
        if msg_id > 0 { m.msg_ids.push(msg_id); }
    }
    lane_report(state, username, conn_id, c);
    if c.frag.lane.running { return; }
    c.frag.lane.running = true;
    let lanes = crate::outbox::LaneRunning::new(&state.outbox);
    let (state, username, conn_id, conn) = (state.clone(), username.to_owned(), conn_id.to_owned(), conn.clone());
    tokio::spawn(async move {
        let _lanes = lanes;
        lane_run(&state, &username, &conn_id, &conn).await;
    });
}

/// Why a message on the lane was not sent completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaneFailure { Dropped, LinkDown, NoLongerFits, Restart }

async fn lane_run(state: &AppState, username: &str, conn_id: &str, conn: &Arc<Mutex<IrcConnection>>) {
    use crate::e2e_frag::LaneKind;
    loop {
        let mut c = conn.lock().await;
        let live = c.connected && c.registered;
        let aborted = state.outbox.aborted();
        // Messages of an IRC session that ended (or all of them at a shutdown that could not
        // wait for them): reported as not sent, never dropped silently.
        while let Some(front) = c.frag.lane.queue.front() {
            let reason = if aborted { LaneFailure::Restart }
                else if !live || front.epoch != c.registration_epoch { LaneFailure::Dropped }
                else { break };
            let Some(m) = c.frag.lane.pop_msg() else { break };
            lane_fail(state, username, conn_id, &c, m, reason);
        }
        let Some(front) = c.frag.lane.queue.front_mut() else {
            c.frag.lane.running = false;
            lane_report(state, username, conn_id, &c);
            return;
        };
        if !front.ready {
            // The send handler is still logging it (or never finished: then it goes anyway).
            if front.queued.elapsed() < LANE_READY_WAIT { drop(c); tokio::time::sleep(Duration::from_millis(50)).await; continue; }
            front.ready = true;
        }
        let now = Instant::now();
        let wait = c.pace_wait_for(crate::e2e_bridge::PaceClass::Lane, now, 0);
        if !wait.is_zero() { drop(c); tokio::time::sleep(wait.min(PACE_POLL)).await; continue; }
        let Some(line) = c.frag.lane.queue.front().and_then(|m| m.lines.front().cloned()) else { continue };
        // REVIEW-R4-B R4-9: sized when queued; the nick or the host may have changed since.
        let uh = if c.frag.relay_userhost.is_empty() { c.self_userhost.clone() } else { c.frag.relay_userhost.clone() };
        if !relay_fits(&line, &c.nick, &uh) {
            if let Some(m) = c.frag.lane.pop_msg() { lane_fail(state, username, conn_id, &c, m, LaneFailure::NoLongerFits); }
            continue;
        }
        let cost = c.e2e_bridge.pacer.cost(line.len() + 2);
        if c.send_raw(&format!("{line}\r\n")).await.is_err() {
            // REVIEW-R4-B R4-1: the rest of this message never reaches IRC: say so.
            if let Some(m) = c.frag.lane.pop_msg() { lane_fail(state, username, conn_id, &c, m, LaneFailure::LinkDown); }
            continue;
        }
        c.e2e_bridge.pacer.mark_paced(now);
        let _ = c.frag.lane.pop_line(cost);
        let (target, encrypted, done) = match c.frag.lane.queue.front() {
            Some(m) => (m.target.clone(), m.kind == LaneKind::Encrypted, m.lines.is_empty()),
            None => continue,
        };
        // REVIEW-R4-B R4-8: a refusal (401 …) for this line is matched to the message.
        if encrypted { c.note_encrypted_send(&target); }
        if done { let _ = c.frag.lane.pop_msg(); }
        debug!("[{}] lane: sent a {}-byte line, {} left", conn_id, line.len(), c.frag.lane.pending());
        if !c.frag.lane.queue.is_empty() { lane_report(state, username, conn_id, &c); }
    }
}

/// REVIEW-R4-B R4-9: does `line` (`VERB target :text`) still reach the recipients whole, as
/// relayed with `nick` and `userhost` (the same arithmetic as fit_outgoing_line)?
pub(crate) fn relay_fits(line: &str, nick: &str, userhost: &str) -> bool {
    let out = crate::OutgoingLine::parse(line);
    let (Some(target), Some(text)) = (out.params.first(), out.params.get(1)) else { return true };
    let uh = if userhost.is_empty() { UNKNOWN_USERHOST_LEN } else { userhost.len() + RELAY_MARGIN };
    let relay = 1 + nick.len() + 1 + uh + 1 + out.verb.len() + 1 + target.len() + 2 + text.len();
    relay <= cryptirc::irc_daemon::OUT_MSG_MAX
}

/// REVIEW-R4-B R4-1 / R4FX-S: a message on the lane that will not be sent completely. Its
/// remaining lines are dropped (never a later part without the earlier ones), the browsers are
/// told (`send_failed`: the row shows "not sent" with Restore draft, by its log id or its wire),
/// and a record without any content is kept so a browser that connects later learns it too.
fn lane_fail(state: &AppState, username: &str, conn_id: &str, c: &IrcConnection, m: crate::e2e_frag::LaneMsg, reason: LaneFailure) {
    use crate::e2e_frag::LaneKind;
    let (sent, total) = (m.sent(), m.total);
    let what = match m.kind { LaneKind::Encrypted => "long encrypted message", LaneKind::Plain => "long message" };
    let effect = match (m.kind, sent) {
        (_, 0) => "None of it reached IRC.".to_string(),
        (LaneKind::Encrypted, _) => format!("{sent} of {total} parts went out, so it arrives incomplete and cannot be read."),
        (LaneKind::Plain, _) => format!("{sent} of {total} lines went out, so it arrives cut off."),
    };
    let cause = match reason {
        LaneFailure::Dropped => "the IRC connection dropped while it was being sent",
        LaneFailure::LinkDown => "CryptIRC could not hand the rest of it to IRC",
        LaneFailure::NoLongerFits => "your nick or host changed while it was being sent, and its remaining lines no longer fit an IRC line",
        LaneFailure::Restart => "CryptIRC restarted while it was being sent",
    };
    let text = format!("Your {what} to {} was not sent completely: {cause}. {effect} Send it again.", m.target);
    warn!("[{}] a {} on the lane was not sent completely ({:?}, {}/{} lines)", conn_id, what, reason, sent, total);
    let msg_id = m.msg_ids.first().copied().unwrap_or(0);
    let _ = c;
    crate::outbox::report_failed(state, username, crate::outbox::Failed {
        conn_id: conn_id.to_owned(), target: m.target.clone(), client_id: m.client_id, msg_id, sent, total,
        kind: match m.kind { LaneKind::Encrypted => "encrypted", LaneKind::Plain => "plain" }, reason: cause.to_string(),
        text, unsent_wire: Some(m.wire),
    });
}

async fn dispatch_line_inner(
    state: &AppState,
    username: &str,
    conn_id: &str,
    conn: &Arc<Mutex<IrcConnection>>,
    line: &str,
    replayed: bool,
    backlog: bool,
    recv_ts: i64,
) -> anyhow::Result<()> {
    let p = parse_irc(line);
    // The cryptirc-e2e module's "can't receive tags" answer: nothing this server sends asks
    // for one any more (round 2: key requests travel as CTCP). Not shown.
    if p.command == crate::e2e_bridge::NO_TAGS_NUMERIC && p.params.last().is_some_and(|s| s == "CRYPTIRC-NO-TAGS") {
        return Ok(());
    }
    // Correlate live nick failures with this connection's automatic attempt.
    // Only dedicated nick-change numerics can be correlated without a nick.
    if !replayed && matches!(p.command.as_str(), "432" | "433" | "435" | "436" | "437" | "438" | "447" | "484") {
        let nickless = p.command == "447" || (matches!(p.command.as_str(), "435" | "438") && p.params.len() <= 2);
        let mut c = conn.lock().await;
        let mapping = c.casemapping;
        if c.registered && c.keepnick_retry.matches_refusal(&p.params, mapping, nickless) {
            if p.command != "432" { return Ok(()); }
            // A permanent bad-nick refusal is surfaced once in the status tab.
            c.keepnick_retry.pause();
        }
    }
    // A JOIN refused only because this connection is too new (UnrealIRCd restrict-commands
    // connect-delay; TwistedNET uses 10 s for unknown IPs) is retried once the server's
    // stated delay has passed — otherwise the saved auto-join channels, which irc-core
    // sends right at registration, silently never join. The notice is still shown below.
    if !replayed && p.command == "421" && p.params.get(1).is_some_and(|v| v.eq_ignore_ascii_case("JOIN")) {
        if let Some(secs) = join_connect_delay_secs(p.params.last().map(String::as_str).unwrap_or("")) {
            schedule_join_delay_retry(state, username, conn_id, conn, secs).await;
        }
    }
    // Avatars: what this Attach replay says about the irc-core session (avatar::restorable).
    if replayed { crate::avatar::note_replayed_line(conn_id, backlog, recv_ts, &p.command, &p.params); }
    // The channel-name fold for this connection (adopting a CASEMAPPING announced now).
    // Only with a daemon that folds the same way (it sends recv_ts): an older irc_core
    // folds everything rfc1459 and sends SessionSync channel names in that fold, so on an
    // ascii server switching the web to ascii would turn such a stub (`#a{b}` for
    // `#a[b]`) into a separate phantom channel. With an old daemon nothing changes.
    let mut isupport_bouncer = false;
    let mut delivery_warning = None;
    let send_refusal = matches!(p.command.as_str(), "401" | "403" | "404" | "439" | "531");
    if send_refusal && (!replayed || backlog) && !p.prefix.as_deref().is_some_and(|src| src.contains('!')) {
        // Labeled, or inside the labeled-response batch of our reaction PRIVMSG (BUG5-A).
        let label = conn.lock().await.reaction_reply_label(&p.tags);
        if let Some(label) = label {
            if let Err(error) = crate::reactions::refuse_labeled(state, username, conn_id, &label).await {
                tracing::warn!(%error, "could not clear refused IRC reaction");
            }
        }
    }
    let promoted: Vec<String>;
    let cm = {
        let mut c = conn.lock().await;
        let server_source = p.prefix.as_deref().is_some_and(|prefix|
            !prefix.is_empty() && !prefix.contains(['!', '@']));
        let server_reply = !replayed && server_source;
        let batch_end = p.command == "BATCH" && p.params.first().is_some_and(|id| id.starts_with('-'));
        let signal_label = (server_source && (!replayed || batch_end || (backlog && p.command == "BATCH")))
            .then(|| c.signal_reply_label(&p)).flatten();
        let signal_refusal = matches!(p.command.as_str(), "477" | "486" | "716");
        // BUG5-B (P15): the target only accepts private messages from people they allowed
        // (caller ID, 716), from registered users (+R: 477 / 486), or refuses ours (531).
        let blocked_pm = crate::e2e_bridge::blocked_pm_reason(&p.command)
            .filter(|_| p.params.get(1).is_some_and(|nick| crate::e2e_bridge::valid_nick(nick)));
        if !replayed && (send_refusal || signal_refusal) {
            if p.command == "401" && !p.tags.contains_key("label") {
                crate::e2e_bridge::refuse_offline_lookup(state, username, &mut c, &p);
            }
            // Our key request to them was discarded too: say why at once (not "hasn't
            // delivered a key reply" after the timeout).
            // (That numeric answers the key request then, not one of the plain lines.)
            let lookup_refused = blocked_pm.is_some_and(|reason| crate::e2e_bridge::refuse_lookup(state, username, &mut c, &p, reason));
            if let Some(target) = p.params.get(1) {
                let delivery = signal_label.as_deref().filter(|_| p.params.first().is_some_and(|nick|
                    c.casemapping.fold(nick) == c.casemapping.fold(&c.nick)))
                    .and_then(|label| c.take_signal_delivery(label, target));
                let unlabelled = !p.tags.contains_key("label") && !p.tags.contains_key("batch");
                if server_reply && unlabelled { crate::reactions::refuse_echo(&mut c, target); }
                let to_us = p.params.first().is_some_and(|nick| c.casemapping.fold(nick) == c.casemapping.fold(&c.nick));
                // BUG5-B (P15): a plain line the server refused this way was never delivered
                // (Ergo drops a message to a +R user with only this numeric): its row is
                // marked not delivered, and the chat says why (once a minute).
                let plain_blocked = blocked_pm.is_some() && !lookup_refused && server_reply && unlabelled && to_us;
                let plain_offline = p.command == "401" && server_reply && unlabelled && to_us
                    && {
                        // (Every plain line sent to them in the window: one warning.)
                        let mut any = false;
                        while c.take_recent_plain(target).is_some() { any = true; }
                        any
                    };
                if delivery.is_some() || (server_reply && unlabelled && !lookup_refused && c.take_recent_encrypted_send(target)) {
                    // An unlabelled numeric identifies the target, not an individual row.
                    let blocked = blocked_pm.map(|_| blocked_pm_text(&p.command, target));
                    let reason = match p.command.as_str() {
                        "401" => "The recipient is not online or their nickname has changed.",
                        "403" => "IRC could not find this channel.",
                        "404" => "IRC does not allow you to send to this channel.",
                        "439" => "IRC is rate-limiting messages to this conversation.",
                        _ => blocked.as_deref().unwrap_or("IRC refused messages to this recipient."),
                    };
                    delivery_warning = Some(match delivery {
                        Some(item) => (item.target, format!("Encrypted message not sent. {reason}"), Some(item.wire)),
                        None => (target.clone(), format!("{reason} Delivery of your recent encrypted message is unconfirmed. Check before resending."), None),
                    });
                } else if let Some(text) = plain_blocked.then(|| c.take_recent_plain(target)).flatten() {
                    // (Its other lines: their rows are marked too, the chat line is said once.)
                    let line = if crate::e2e_bridge::note_refusal_shown(&mut c, target) {
                        format!("Message not delivered. {}", blocked_pm_text(&p.command, target))
                    } else { String::new() };
                    delivery_warning = Some((target.clone(), line, Some(text)));
                } else if plain_offline {
                    delivery_warning = Some((target.clone(), format!("{target} is offline or has changed nick."), None));
                }
            }
        }
        if p.command == "FAIL" && p.params.first().is_some_and(|verb| verb == "PRIVMSG") {
            if let Some(label) = &signal_label {
                if let Some(index) = c.signal_deliveries.iter().position(|item| &item.label == label) {
                    if let Some(item) = c.signal_deliveries.remove(index) {
                        delivery_warning = Some((item.target, "Encrypted message not sent. IRC refused this message.".into(), Some(item.wire)));
                    }
                }
            }
        }
        if p.command == "005" {
            if !replayed { c.keepnick_retry.learn_limit(&p.params); }
            if let Some(n) = CaseMapping::from_isupport(&p.params) {
                // (A replayed 005 is history — the network may have changed its rule since, and
                // the session's current rule came with its snapshot: never saved, codex-rx15.)
                if replayed { c.note_server_casemapping(n); } else { c.note_announced_casemapping(n); }
                if recv_ts > 0 { c.set_casemapping(n); }
            }
            if let Some(s) = statusmsg_from_isupport(&p.params) { c.statusmsg = Some(s); }
            c.chanmodes.learn(&p.params);
            isupport_bouncer = crate::avatar::note_isupport_line(&mut c, &p.params);
        }
        // Avatars: the user@host this line shows for a nick (see avatar::discover rule 5).
        crate::avatar::observe_line(&mut c, p.prefix.as_deref(), &p.command, &p.params);
        // Remote avatars: metadata values held until their nick's user@host was known.
        promoted = crate::avatar::remote::promote_held(&mut c);
        c.casemapping
    };
    if isupport_bouncer { state.avatars.mark_session_bouncer(conn_id); }
    // First time this web process (or any web, for backlog) handles this line: the only
    // case in which it is written to history.
    let first_seen = !replayed || backlog;
    // An old daemon (no recv_ts) can't say what was delivered: keep the old behaviour
    // for push (every line); a new one: only first-seen lines (a web restart used to
    // re-push every DM/mention still in the replay ring).
    let push_ok = first_seen || recv_ts == 0;
    // E2E (F10/F11): remember the ISUPPORT NETWORK= name so E2E nick→account lookups
    // can be scoped to "the same IRC network" even when users configured different
    // server hostnames. Observational only — the 005 line is still handled below.
    if p.command == "005" { crate::e2e::note_isupport(conn_id, &p.params); }
    // Feed WHOIS/WHO/NAMES/JOIN/LIST replies to the AI's result-capture when it's
    // armed (owner /aido agent loop). No-op on the hot path when nothing is armed,
    // and never on replayed history.
    if !replayed {
        crate::bots::ai_capture_feed(conn_id, &p.command, &p.params, line);
    }
    // Prefer IRCv3 server-time tag when available
    // ...else the daemon's receive time (replayed lines used to be stamped "now").
    // r7 (codex P2 irc.rs:1015): the tag is the server's word and its date picks the day file
    // (YYYY-MM-DD.log), so a hostile server could make one file per line. It is used only
    // within SERVER_TIME_MAX_PAST .. SERVER_TIME_MAX_FUTURE of the receive time (bouncer and
    // chathistory playback stays dated; a target gets at most ~8 day files a day); outside,
    // the receive time.
    let received = if recv_ts > 0 { recv_ts } else { chrono::Utc::now().timestamp() };
    let ts = p.tags.get("time")
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|dt| dt.timestamp())
        .filter(|t| (received - SERVER_TIME_MAX_PAST..=received + SERVER_TIME_MAX_FUTURE).contains(t))
        .unwrap_or(received);
    // Remote avatars: announces count only on a classified, non-bouncer connection and never
    // on playback (avatar::remote::announce_is_fresh); a restricted connection (behind a
    // bouncer, or not classified) learns no remote avatar at all and never answers CTCP AVATAR.
    let arrival = crate::avatar::remote::Arrival { replayed, restricted: crate::avatar::remote::restricted(&*conn.lock().await) };
    let announce_fresh = crate::avatar::remote::announce_is_fresh(&p.tags, received, arrival);
    // What browsers are told: backlog is news to them.
    let ui_replayed = replayed && !backlog;
    // A line of a history batch (chathistory / a bouncer's playback: any batch, the same rule as
    // for pushes, see LIVE_PUSH_MAX_AGE) or of the daemon's backlog is shown as usual but is not
    // news for a screen reader to read out (the browser's own flag; it changes nothing else).
    // Ambiguous catch-up stays quiet too: a server-time stamp present but unreadable or outside
    // the range believed above (ts fell back to the receive time). And a bouncer's playback it
    // marks itself (ZNC's "Buffer Playback..." … "Playback Complete." brackets) as well as the
    // bouncer's own lines (`***`, `*status`, …): known catch-up or bouncer talk, not new chat.
    // A direct connection's lines stay live.
    let stamp_unusable = p.tags.get("time").is_some_and(|t| chrono::DateTime::parse_from_rfc3339(t).ok()
        .map_or(true, |dt| !(received - SERVER_TIME_MAX_PAST..=received + SERVER_TIME_MAX_FUTURE).contains(&dt.timestamp())));
    let from_bouncer = bouncer_sender(&p);
    let in_playback = {
        let mut c = conn.lock().await;
        let mapping = c.casemapping;
        let playback = &mut c.bouncer_playback;
        if !playback.open.is_empty() && received.saturating_sub(playback.since) > PLAYBACK_MAX_SECS { playback.open.clear(); }
        if from_bouncer {
            let target = mapping.fold(p.params.first().map(String::as_str).unwrap_or_default());
            // ZNC words the two marks in its user's language; from its own sender they come
            // in pairs per conversation, so another wording opens the first time, closes the next.
            let znc_mark = p.prefix.as_deref() == Some("***!znc@znc.in");
            let open = match p.params.get(1).map(|t| t.trim()) {
                Some("Buffer Playback...") => Some(true),
                Some("Playback Complete.") => Some(false),
                _ if znc_mark => Some(!playback.open.contains(&target)),
                _ => None,
            };
            match open {
                Some(true) => { playback.open.insert(target); playback.since = received; }
                Some(false) => { playback.open.remove(&target); }
                None => {}
            }
        }
        // Only the conversation being played back (ZNC brackets each buffer separately): a live
        // line in another chat meanwhile is live.
        let here = mapping.fold(p.params.first().map(String::as_str).unwrap_or_default());
        playback.open.contains(&here)
    };
    let ui_history = p.tags.contains_key("batch") || backlog || received.saturating_sub(ts) > LIVE_ANNOUNCE_MAX_AGE
        || stamp_unusable || from_bouncer || in_playback;
    let send = |evt: ServerEvent| {
        // Stamp the dispatch-level replay flag onto every forwarded chat message
        // so the browser can deterministically silence notifications/unread for
        // ring-buffer history. Every construction site below passes a `false`
        // placeholder; this is the single source of truth. (Live lines →
        // replayed=false, ring-replay lines → replayed=true.)
        let evt = match evt {
            ServerEvent::IrcMessage { conn_id, from, target, text, ts, kind, msg_id, prefix, .. } =>
                ServerEvent::IrcMessage { conn_id, from, target, text, ts, kind, msg_id, prefix, replayed: ui_replayed, history: ui_history },
            other => other,
        };
        state.send_to_user(username, evt)
    };

    if !promoted.is_empty() { send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: promoted }); }
    if let Some((target, text, unsent_wire)) = delivery_warning {
        send(ServerEvent::IrcDeliveryWarning { conn_id: conn_id.to_string(), target, text, unsent_wire });
    }
    // Remote avatars: draft/metadata-2 lines about the `avatar` key (and our subscription)
    // are consumed here — learned, never shown.
    if matches!(p.command.as_str(), "760" | "761" | "766" | "770" | "771" | "772" | "774" | "METADATA" | "FAIL" | "WARN" | "NOTE") {
        let consumed = {
            let mut c = conn.lock().await;
            let own = c.echo_nick(replayed);
            crate::avatar::remote::metadata_line(&mut c, &state.avatar_remote, &p.command, &p.tags, &p.params, &own, received, arrival)
        };
        if let Some(changed) = consumed {
            if let Some(n) = changed { send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: vec![n] }); }
            return Ok(());
        }
    }

    match p.command.as_str() {

        // ── CAP / SASL ───────────────────────────────────────
        "CAP" => {
            let sub  = p.params.get(1).map(|s| s.as_str()).unwrap_or("");
            // CAP LS 302 may split across multiple lines — last param has caps
            // For multiline: params = [nick, "LS", "*", caps] (more coming) or [nick, "LS", caps] (final)
            let is_multiline = p.params.get(2).map(|s| s.as_str()) == Some("*");
            let caps = if is_multiline {
                p.params.get(3).cloned().unwrap_or_default()
            } else {
                p.params.last().cloned().unwrap_or_default()
            };
            let prior_reactions = {
                let mut c = conn.lock().await;
                let prior = crate::reactions::support(&c);
                if !replayed { crate::reactions::note_capabilities(&mut c, sub, &caps); }
                prior
            };
            match sub {
                // Avatars: classify this connection from what it negotiated (behind a bouncer /
                // CAP negotiation completed) — avatar::note_cap_line, discover rule 3.
                "LS" | "NEW" => {
                    let mut c = conn.lock().await;
                    crate::avatar::note_cap_line(&mut c, p.prefix.as_deref(), sub, is_multiline, &caps, replayed);
                    // A LIVE negotiation is recorded so a web-only restart keeps it
                    // (avatar::SessionRecord); replayed CAP lines can only add a bouncer mark.
                    if sub == "LS" && !is_multiline && !replayed {
                        let (host, port) = c.dial_endpoint.clone().unwrap_or_else(|| (c.cfg.server.clone(), c.cfg.port));
                        state.avatars.record_session(conn_id, &username, (&host, port), c.behind_bouncer, &state.conn_owners);
                    } else if c.behind_bouncer {
                        state.avatars.mark_session_bouncer(conn_id);
                    }
                    // Remote avatars: the server offers draft/metadata-2 (live lines only; not
                    // when the network config disables it). Requested once registered (001),
                    // or now for a CAP NEW after registration — never during irc-core's own
                    // CAP negotiation.
                    crate::avatar::remote::note_meta2_offer(&mut c, sub, &caps, replayed).await;
                }
                "ACK" => {
                    // L43: Set capability flags on ACK, not on REQ
                    // P2-IRC-4: exact token; `-echo-message` turns it off (a substring match
                    // used to turn it ON).
                    if let Some(on) = cryptirc::ircproto::cap_ack_effect(&caps, "echo-message") { conn.lock().await.echo_message_enabled = on; }
                    if caps.split_ascii_whitespace().any(|cap| cap == "message-tags") {
                        conn.lock().await.message_tags = true;
                    } else if !replayed && caps.split_ascii_whitespace().any(|cap| cap == "-message-tags") {
                        conn.lock().await.message_tags = false;
                    }
                    let meta_ack = { let mut c = conn.lock().await; crate::avatar::remote::note_meta2_cap(&mut c, sub, &caps, replayed) };
                    if meta_ack {
                        crate::avatar::remote::ensure_meta2_initialized(state, username, conn).await;
                    }
                }
                "NAK" => {
                    let sasl_configured = { let c = conn.lock().await; c.cfg.sasl_external || c.cfg.sasl_plain.is_some() };
                    if sasl_configured && caps.contains("sasl") {
                        send(ServerEvent::SaslStatus { conn_id: conn_id.to_string(), success: false, message: "SASL capability rejected".into() });
                    }
                }
                "DEL" => {
                    if caps.split_ascii_whitespace().any(|cap| cap == "echo-message") { conn.lock().await.echo_message_enabled = false; }
                    let mut c = conn.lock().await;
                    if !replayed && caps.split_ascii_whitespace().any(|cap| cap == "message-tags") {
                        c.message_tags = false;
                    }
                    crate::avatar::remote::note_meta2_cap(&mut c, sub, &caps, replayed);
                    if !replayed && crate::avatar::remote::cap_list_has(&caps, crate::avatar::remote::META_CAP) {
                        state.avatars.set_session_meta2(conn_id, false);
                    }
                }
                _ => {}
            }
            let enabled = crate::reactions::support(&*conn.lock().await);
            if !replayed && enabled != prior_reactions {
                send(ServerEvent::ReactionSupport { conn_id: conn_id.to_string(), enabled });
            }
        }

        // The server's SASL challenge (`AUTHENTICATE +`) is protocol, not text: it used to
        // show up as a bare "+" line in the status window.
        "AUTHENTICATE" => {}
        "900" => {
            let account = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::SaslStatus { conn_id: conn_id.to_string(), success: true, message: format!("Logged in as {}", account) });
        }
        "903" => {
            info!("[{}] SASL 903: authentication successful", conn_id);
            send(ServerEvent::SaslStatus { conn_id: conn_id.to_string(), success: true, message: "SASL authentication successful".into() });
        }
        "902" | "904" | "905" | "906" | "907" => {
            let reason = p.params.last().cloned().unwrap_or_else(|| "SASL failed".into());
            warn!("[{}] SASL {} FAILED: {}", conn_id, p.command, reason);
            send(ServerEvent::SaslStatus { conn_id: conn_id.to_string(), success: false, message: reason.clone() });
        }

        // ── Welcome ──────────────────────────────────────────
        // #29: SessionSync alone adopts nick/registered/connected and emits Connected.
        // The daemon emits it before 001, but coalescing can delay its delivery until
        // after live registration lines. Remember that boundary for epoch adoption
        // without racing the snapshot's connection-status transition.
        "001" => {
            // Remote avatars: ask for draft/metadata-2 now that registration is over.
            if !replayed {
                let mut c = conn.lock().await;
                c.note_live_registration();
                c.bouncer_playback = Default::default();   // (a new session: no playback open yet)
                // FB2-5-7: a bouncer plays back old lines now (key requests among them).
                crate::e2e_bridge::note_live_registration(&mut c, received);
                crate::avatar::remote::request_meta2(&mut c).await;
            }
        }

        // S4: bounded nick collision retry — ONLY while still registering (pre-001).
        // During registration we need *a* nick to finish connecting, so auto-append
        // "_N". But once registered, a manual /nick that collides must surface the
        // server's message (e.g. "Nickname is already in use") and keep the user's
        // current nick — NOT silently switch it.
        "432" | "433" | "436" => {
            // `!replayed` guard: on a reattach, SessionSync sets `registered=true`
            // BEFORE the ring buffer replays history, so a replayed 432/433/436
            // from the ORIGINAL registration burst (routine nick-collision retry,
            // long since resolved) would otherwise take this branch and show a
            // spurious "Nickname is already in use" error on every reattach even
            // though nothing is wrong. A live occurrence (real `/nick` collision
            // after registration) always has `replayed==false`, so it still shows.
            if !replayed && conn.lock().await.registered {
                // Show whatever the server said, in the status window (same as the
                // default numeric handler) instead of auto-changing the nick.
                let text = if p.params.len() > 1 {
                    p.params[1..].join(" ")
                } else if !p.params.is_empty() {
                    p.params.join(" ")
                } else {
                    p.command.clone()
                };
                if !text.is_empty() {
                    send(ServerEvent::IrcMessage { history: false, replayed: false,
                        conn_id: conn_id.to_string(),
                        from: nick_from_prefix(&p.prefix),
                        target: "status".to_string(),
                        text,
                        ts,
                        kind: MessageKind::Notice,
                        msg_id: 0,
                        prefix: None,
                    });
                }
            }
        }

        "PRIVMSG" => {
            let from   = nick_from_prefix(&p.prefix);
            let target = p.params.get(0).cloned().unwrap_or_default();
            let text   = p.params.get(1).cloned().unwrap_or_default();
            // CryptIRC's key exchange over CTCP (e2e_bridge): handled there, never shown,
            // logged or counted, and never answered with an "unknown CTCP" error.
            // FBL-5-7: only a well-formed key-exchange line between this user and one other
            // person. Anything else that merely starts with the CTCP name (text for a
            // channel, free text after the name) is handled like every other line below.
            if crate::e2e_bridge::is_ctcp_line(&text) && crate::e2e_bridge::swallows_ctcp(&*conn.lock().await, &from, &target, &text, false, replayed) {
                // FB2-5-7: the tag's age is judged there (an IRC server's clock may be off).
                let live = !replayed && !p.tags.contains_key("batch");
                crate::e2e_bridge::receive_ctcp(state, username, conn, &p, false, live, received - ts, received).await;
                return Ok(());
            }
            // On replay, the nick we had when the line arrived (IrcConnection::echo_nick).
            let (user_nick, label) = { let c = conn.lock().await; (c.echo_nick(replayed), c.cfg.label.clone()) };
            // Remote avatars: an announce tag from the line's sender (never a server source,
            // never ourselves) — avatar::remote::learn_from_prefix.
            if let Some(v) = p.tags.get(crate::avatar::remote::TAG_KEY).filter(|_| announce_fresh) {
                let learned = { let mut c = conn.lock().await; crate::avatar::remote::learn_from_prefix(&mut c, &state.avatar_remote, p.prefix.as_deref(), v, crate::avatar::remote::Source::Tag, &user_nick) };
                if let Some(n) = learned { send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: vec![n] }); }
            }
            // An older CryptIRC's readable fallback line ("* gh0st liked \"…\"") right behind its
            // tag reaction: CryptIRC shows that reaction itself (its TAGMSG), so the line is
            // neither shown nor logged here.
            if crate::reactions::is_fallback_text(&*conn.lock().await, &from, &p.tags, &text) { return Ok(()); }
            // An encrypted chat's reaction (`e2r1:` / `e2r1p:` wire): never a chat line, so it
            // is not shown, logged, counted or pushed; the browser opens it as a reaction chip.
            // Only in a chat this account encrypts that way: anywhere else it is an ordinary line.
            if let Some(wire) = crate::reactions::sealed_wire(&text) {
                // (`playback`: a bouncer's own playback this dispatch recognises — ZNC's brackets
                // for this chat, or the bouncer's own lines: catch-up, as for messages. Batches and
                // the IRC time — its one-hour cutoff — are read by the handler itself. Not the
                // minute that only quiets a message's announcement: a line that came live is
                // shown live, as a message is, also from a server whose clock is a little behind
                // (codex-rx24: a 0.5.49 browser's reaction, unnumbered, was dropped as history).)
                let playback = from_bouncer || in_playback;
                // (Its own IRC time as sent, also one more than a week old: how old it is, codex-rx26.)
                let stamped = p.tags.get("time").and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()).map(|d| d.timestamp());
                if let Some(event) = crate::reactions::receive_sealed_line(state, username, conn, &p, &from, wire, replayed, backlog, playback, recv_ts, ts, stamped).await {
                    if let Some(event) = event { send(event); }
                    return Ok(());
                }
            }
            // Someone we had marked as keeping encryption off sent an encrypted private
            // message: they accept encryption again, so ours resumes automatically.
            if !replayed && !p.tags.contains_key("batch") && (text.starts_with("[e2edm2]") || text.starts_with("[e2ex3dh]"))
                && same_nick(&target, &user_nick) && !same_nick(&from, &user_nick) && crate::e2e_bridge::valid_nick(&from) {
                crate::irc_peer_signal(state, username, conn_id, &from, false);
            }
            // echo-message: if server echoes our own PRIVMSG, skip it here —
            // the Send handler already broadcasts IrcEcho for multi-device sync.
            // Suppress regardless of prefix form: a real IRCd echoes the full
            // nick!user@host, but ZNC (and some bouncers) echo self-messages with
            // a bare `:nick` prefix. Gating on `prefix.contains('!')` let those
            // through and the user saw their own line twice. `from == user_nick`
            // (with the authoritative nick adopted from 001) is the real test.
            // Don't suppress echo for batch messages (chathistory/+H playback).
            let in_batch = p.tags.contains_key("batch");
            let echo_message_enabled = { conn.lock().await.echo_message_enabled };
            if echo_message_enabled && same_nick(&from, &user_nick) {
                let (delivery, signal_label) = if first_seen &&
                    (in_batch || p.tags.contains_key("label") || text.starts_with("[e2edm2]")) {
                    let mut c = conn.lock().await;
                    let label = c.signal_reply_label(&p);
                    let matching = c.signal_deliveries.iter().position(|item| match &label {
                        Some(label) => label == &item.label,
                        None => !in_batch && same_nick(&target, &item.target) && item.wire == text,
                    });
                    (matching.and_then(|index| c.signal_deliveries.remove(index)), label)
                } else { (None, None) };
                if let Some(item) = delivery.as_ref().filter(|item| !same_nick(&target, &item.target) || item.wire != text) {
                    send(ServerEvent::IrcDeliveryWarning {
                        conn_id: conn_id.to_owned(), target: item.target.clone(), unsent_wire: Some(item.wire.clone()),
                        text: "IRC changed this encrypted message before echoing it. The original message was not delivered intact.".into(),
                    });
                    return Ok(());
                }
                // A late IRC echo can still confirm delivery after the local timer
                // expires. The label also survives a web-process restart in the core ring.
                let tagged_signal_echo = text.starts_with("[e2edm2]") && crate::e2e_bridge::valid_nick(&target) &&
                    signal_label.as_deref().and_then(|label| label.strip_prefix("crs-"))
                        .is_some_and(crate::e2e_bridge::valid_id);
                if delivery.is_some() || tagged_signal_echo {
                    let destination = delivery.map_or_else(|| target.clone(), |item| item.target);
                    if replayed && state.logger.read_logs(username, conn_id, &destination, 32)
                        .await.is_ok_and(|lines| lines.iter().any(|line| line.kind == "privmsg" && line.text == text))
                    {
                        return Ok(());
                    }
                    let msg_id = log_own_line(state, username, conn_id, &destination, ts, &from, &text, "privmsg").await;
                    send(ServerEvent::IrcEcho { conn_id: conn_id.to_owned(), from, target: destination.clone(),
                        text, ts, kind: MessageKind::Privmsg, msg_id });
                    if let Some(reference) = p.tags.get("msgid") {
                        let mut c = conn.lock().await;
                        if crate::reactions::available(&c) {
                            crate::reactions::remember(&mut c, &destination, reference, true, None);
                            if let Some(event) = crate::reactions::anchor_event(conn_id, &destination, msg_id, reference) {
                                send(event);
                                crate::reactions::persist_anchor(state, username, conn_id, &destination, msg_id, reference, true);
                            }
                        }
                    }
                    return Ok(());
                }
            }
            // BUG5-A: the echo of our own reaction line inside its labeled-response batch
            // (Solanum) is our live echo, not a history batch.
            let own_reaction_reply = in_batch && same_nick(&from, &user_nick) &&
                conn.lock().await.reaction_reply_label(&p.tags).is_some();
            if echo_message_enabled && same_nick(&from, &user_nick) && (!in_batch || own_reaction_reply) {
                let restricted = incoming_channel_target(&*conn.lock().await, &target).is_some_and(|(_, restricted)| restricted);
                let action = text.strip_prefix("\x01ACTION ").and_then(|s| s.strip_suffix('\x01'));
                // Our own reaction line (from this web server or another client of ours):
                // a chip on every device, never a message.
                if let (false, Some(body)) = (restricted, action) {
                    if let Some(event) = crate::reactions::receive_line(state, username, conn, &p, &from, &target, body, true, ts, first_seen, recv_ts).await {
                        if let Some(event) = event { send(event); }
                        return Ok(());
                    }
                }
                let clean = action.unwrap_or(&text);
                let said = crate::reactions::Said { from: &from, text: clean, kind: if action.is_some() { "action" } else { "privmsg" }, ts, id: 0 };
                if let Some(reference) = p.tags.get("msgid") {
                    let mut c = conn.lock().await;
                    if !restricted {
                        if replayed {
                            if crate::reactions::anchorable_wire(clean) {
                                crate::reactions::remember(&mut c, &target, reference, crate::reactions::encrypted_wire(clean), Some(said));
                            }
                        } else {
                            if let Some(id) = crate::reactions::own_wire(&mut c, &target, clean, reference, said) {
                                if let Some(event) = crate::reactions::anchor_event(conn_id, &target, id, reference) {
                                    send(event);
                                    crate::reactions::persist_anchor(state, username, conn_id, &target, id, reference,
                                        crate::reactions::encrypted_wire(clean));
                                }
                            }
                        }
                    }
                } else if !restricted && crate::reactions::anchorable_wire(clean) && !crate::reactions::encrypted_wire(clean) {
                    // No msgid: browsers react to it by its text reference.
                    let mut c = conn.lock().await;
                    let kind = if action.is_some() { "action" } else { "privmsg" };
                    let reference = crate::reactions::text_reference(&c.casemapping.fold(&from), kind, clean);
                    crate::reactions::remember(&mut c, &target, &reference, false, Some(said));
                }
                return Ok(());
            }
            // Requests become private UI events. Replies still use the NOTICE path,
            // and the daemon continues to handle the VERSION reply.
            if let Some(command) = ctcp_request(&text) {
                let from_self = same_nick(&from, &user_nick);
                if !replayed && !in_batch && ts >= received - 60 && !from_self && from != "*" && !from.contains('.')
                    && state.auth.check_ws_kdf_rate_limit(username, &format!("ctcp_notice:{conn_id}")).is_ok() {
                    send(ServerEvent::CtcpRequest { conn_id: conn_id.to_string(), from: from.clone(), command, prefix: p.prefix.clone() });
                }
                if crate::avatar::remote::ctcp_avatar(&text).is_some() {
                    let direct = { let c = conn.lock().await; incoming_channel_target(&c, &target).is_none() };
                    if crate::avatar::remote::may_answer_ctcp(replayed, announce_fresh, direct, from_self, arrival.restricted) {
                        crate::avatar::remote::answer_ctcp(state, username, conn, conn_id, p.prefix.as_deref()).await;
                    }
                }
                return Ok(());
            }
            let (kind, clean) = if text.starts_with("\x01ACTION ") && text.ends_with('\x01') {
                (MessageKind::Action, text[8..text.len()-1].to_string())
            } else { (MessageKind::Privmsg, text) };
            // Route PMs to sender's nick, not our own nick; a channel (incl. a STATUSMSG
            // target such as `@#chan`, r4) to the channel.
            let chan_target = { let c = conn.lock().await; incoming_channel_target(&c, &target) };
            let is_statusmsg = chan_target.as_ref().map_or(false, |(_, st)| *st);
            let pm_prefix = p.prefix.as_deref().filter(|prefix| chan_target.is_none() && prefix.contains('!')
                && same_nick(&target, &user_nick) && !same_nick(&from, &user_nick));
            // DS-5-2: our own private message replayed by a bouncer (a playback batch, or a
            // self-message without echo-message) belongs to the conversation with its
            // recipient, as our own NOTICEs already do — not to one named after us. Our own
            // Signal ciphertext cannot be opened by us (the sending device keeps the text),
            // so it is not shown or logged as if someone had sent it to us.
            let own_pm = chan_target.is_none() && same_nick(&from, &user_nick) && !same_nick(&target, &user_nick);
            if own_pm && (clean.starts_with("[e2edm") || clean.starts_with("[e2ex3dh]")) {
                return Ok(());
            }
            let display_target = chan_target.map_or_else(|| if own_pm { target.clone() } else { from.clone() }, |(ch, _)| ch);
            // A reaction line ("* bob hearted alice's \"pizza\"") about a message here: a chip,
            // not a message (no unread, highlight, push or bot). One that matches no message
            // stays an ordinary /me.
            if matches!(kind, MessageKind::Action) && !is_statusmsg && !from.contains('.') && from != "*" && !from.is_empty() {
                let own = same_nick(&from, &user_nick);
                if let Some(event) = crate::reactions::receive_line(state, username, conn, &p, &from, &display_target, &clean, own, ts, first_seen, recv_ts).await {
                    if let Some(event) = event { send(event); }
                    return Ok(());
                }
            }
            // I1: never re-append replayed ring history to the on-disk log — it already
            // exists, and re-appending mints a fresh msg_id per unlocked re-Attach →
            // duplicate chat on the next page load + unbounded log growth. On replay,
            // msg_id 0 (the frontend routes replayed events through its silent/dedup path).
            let kind_name = kind_str(&kind);
            let msg_id = if first_seen { log_line_as(state, username, conn_id, &display_target, ts, &from, &clean, kind_name, false, Some(&target), pm_prefix).await } else { 0 };
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: from.clone(), target: display_target.clone(), text: clean.clone(), ts, kind, msg_id, prefix: p.prefix.clone() });
            if (first_seen || replayed) && !in_batch && !is_statusmsg && !from.contains('.') && from != "*" && crate::reactions::anchorable_wire(&clean) {
                let mut c = conn.lock().await;
                let said = crate::reactions::Said { from: &from, text: &clean, kind: kind_name, ts, id: msg_id };
                if let Some(reference) = p.tags.get("msgid") {
                    crate::reactions::remember(&mut c, &display_target, reference, crate::reactions::encrypted_wire(&clean), Some(said));
                    if let Some(event) = crate::reactions::anchor_event(conn_id, &display_target, msg_id, reference) {
                        send(event);
                        crate::reactions::persist_anchor(state, username, conn_id, &display_target, msg_id, reference,
                            crate::reactions::encrypted_wire(&clean));
                    }
                } else if !crate::reactions::encrypted_wire(&clean) {
                    // No msgid: browsers react to it by its text reference.
                    let reference = crate::reactions::text_reference(&c.casemapping.fold(&from), kind_name, &clean);
                    crate::reactions::remember(&mut c, &display_target, &reference, false, Some(said));
                }
            }
            // Push notification for DMs and mentions — only if no active (non-idle) sessions
            // Fires when: no WS connected at all, OR all connected sessions are idle (20m timeout)
            // R3-S: every line from someone else is noted first, in arrival order and whether
            // or not it may push (PM Protection counts the lines the browser shows; a split
            // encrypted message pushes once).
            if !same_nick(&from, &user_nick) {
                let away = state.user_events.get(username).map_or(true, |tx| tx.receiver_count() == 0) || state.user_is_idle(username);
                // Pushed as the app alerts (app.js): not a history batch, not a bouncer's own
                // playback or its own lines; a channel line at most LIVE_ANNOUNCE_MAX_AGE old (the
                // app takes older channel lines for playback), a private one LIVE_PUSH_MAX_AGE.
                let age = chrono::Utc::now().timestamp().saturating_sub(ts);
                let channel = display_target.starts_with(['#', '&', '+', '!']);
                // (A channel line with a server-time stamp that can't be read or believed is
                // catch-up for the app too.)
                // (A channel line the IRC process buffered while the web server was away is shown
                // to browsers as catch-up too.)
                let live_for_push = !in_batch && !in_playback && !from_bouncer && !(channel && (stamp_unusable || backlog))
                    && age <= if channel { LIVE_ANNOUNCE_MAX_AGE } else { LIVE_PUSH_MAX_AGE };
                // Full nick!user@host so host-based /ignore masks also gate push.
                let chat = crate::notifications::IncomingChat {
                    username, user_nick: &user_nick, conn_id, net_label: &label, conversation: &display_target,
                    from: &from, prefix: p.prefix.as_deref(), text: &clean, ts, notice: false, push_ok: push_ok && live_for_push, away, msg_id,
                };
                if let Some(push) = state.notifier.incoming(chat) {
                    // #11: the push decision and fan-out run DETACHED so they can never block
                    // the IRC read loop (which must keep answering PINGs). R4FX-S: in the
                    // account's push queue, in arrival order (see PendingPush).
                    push.submit();
                }
                // "Private messages off": the sender gets one short automatic reply, also with no
                // browser open (detached; the settings are read from the account's preferences).
                // Only a live line addressed to our own nick (not a channel, not playback).
                if !replayed && first_seen && !in_batch && !is_statusmsg && same_nick(&target, &user_nick)
                    && !display_target.starts_with(['#','&','+','!']) {
                    crate::bots::send_pm_off_reply(state, username, conn_id, conn, &from, p.prefix.as_deref(), &user_nick);
                }
            }
            // Server-side bot triggers (!w, !ud, …). Only for LIVE channel messages
            // from someone else — never on history replay, never our own lines
            // (those are echo-skipped above anyway). maybe_trigger is a cheap
            // in-memory check; it spawns its own task for any actual fetch/reply.
            // r4: never for a STATUSMSG line (`@#chan`): a channel bot would answer the
            // whole channel (disclosing a message meant for its operators), and it is not
            // a private message either, so the private AI path must not answer it.
            if !replayed && !same_nick(&from, &user_nick) && !is_statusmsg {
                let full_mask = format!("{}!{}", from, userhost_from_prefix(&p.prefix));
                // Audit B5: the owner's /ignore list applies to the bots too (cached; only
                // looked up while this account's bots are on).
                let ignored = crate::bots::sender_ignored(state, username, &from, &full_mask).await;
                if display_target.starts_with(['#','&','+','!']) {
                    crate::bots::maybe_trigger(state, username, conn_id, conn, &display_target, &from, &full_mask, &clean, ignored);
                } else {
                    // A private message TO us — let the AI bot answer in PM if enabled.
                    crate::bots::maybe_ai_pm(state, username, conn_id, conn, &from, &full_mask, &clean, ignored);
                }
            }
        }
        "NOTICE" => {
            let from   = nick_from_prefix(&p.prefix);
            let target = p.params.get(0).cloned().unwrap_or_default();
            let text   = p.params.get(1).cloned().unwrap_or_default();
            // Never log the NOTICE text: private notices, services replies (some echo a
            // freshly set password) and CTCP replies would land in plaintext in the
            // journal of an app sold on encrypted logs. Metadata only, at debug.
            debug!("[{}] NOTICE: from={} target={} ({} chars)", conn_id, from, target, text.chars().count());
            let in_batch = p.tags.contains_key("batch");
            // Answers in CryptIRC's key exchange over CTCP (and "unknown CTCP" replies to it).
            // (FBL-5-7: see PRIVMSG.)
            if crate::e2e_bridge::is_ctcp_line(&text) && crate::e2e_bridge::swallows_ctcp(&*conn.lock().await, &from, &target, &text, true, replayed) {
                let live = !replayed && !in_batch;
                crate::e2e_bridge::receive_ctcp(state, username, conn, &p, true, live, received - ts, received).await;
                return Ok(());
            }
            // Remote avatars: a CTCP AVATAR answer counts only from the nick we just asked
            // (live); an announce tag counts like on PRIVMSG. CTCP AVATAR lines are never shown.
            let own = { conn.lock().await.echo_nick(replayed) };
            // The other person's CryptIRC says they keep encryption off (the fixed "plain"
            // notice): send to them normally from now on. Handled, not shown.
            if !in_batch && same_nick(&target, &own) && !same_nick(&from, &own) && crate::e2e_bridge::valid_nick(&from)
                && crate::e2e_bridge::encryption_help_notice("plain", &from).is_some_and(|fixed| fixed == text) {
                if !replayed { crate::irc_peer_signal(state, username, conn_id, &from, true); }
                return Ok(());
            }
            if text == crate::e2e_bridge::SIGNAL_SUGGESTION && !replayed && !in_batch && ts >= received - 60
                && p.prefix.as_deref().is_some_and(|prefix| prefix.contains('@'))
                && crate::e2e_bridge::signal_suggestion(&mut *conn.lock().await, &from, &target)
                && state.user_tx(username).send(ServerEvent::E2ESignalSuggestion {
                    conn_id: conn_id.to_string(), nick: from.clone(), prefix: p.prefix.clone(), sent: false,
                }).is_ok()
            {
                return Ok(());
            }
            let ctcp = crate::avatar::remote::ctcp_avatar(&text).map(str::to_string);
            // A negative CTCP answer (ERRMSG, …) also voids our query to that nick.
            if ctcp.is_none() && text.starts_with('\u{1}') { state.avatar_remote.forget_query(conn_id, &from); }
            let tagged = p.tags.get(crate::avatar::remote::TAG_KEY).filter(|_| announce_fresh).cloned();
            if ctcp.is_some() || tagged.is_some() {
                let mut learned = None;
                {
                    let mut c = conn.lock().await;
                    if let Some(args) = &ctcp {
                        // Any answer voids our query (once); it counts only on a live, fresh,
                        // non-playback line from the user we asked (same user@host), within
                        // 20 s — and never on a restricted connection (announce_fresh).
                        let asked = state.avatar_remote.take_ctcp_answer(conn_id, &from);
                        if let Some(asked) = asked {
                            let ok = !replayed && !in_batch && announce_fresh && !same_nick(&from, &own)
                                && crate::avatar::remote::answer_matches(asked.as_deref(), &userhost_from_prefix(&p.prefix));
                            if let (true, Some(url)) = (ok, crate::avatar::remote::reply_url(args)) {
                                learned = crate::avatar::remote::learn_from_prefix(&mut c, &state.avatar_remote, p.prefix.as_deref(), url, crate::avatar::remote::Source::Ctcp, &own);
                            }
                        }
                    }
                    if let Some(v) = &tagged {
                        learned = learned.or(crate::avatar::remote::learn_from_prefix(&mut c, &state.avatar_remote, p.prefix.as_deref(), v, crate::avatar::remote::Source::Tag, &own));
                    }
                }
                if let Some(n) = learned { send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: vec![n] }); }
                if ctcp.is_some() { return Ok(()); }
            }
            let routed = { let c = conn.lock().await; notice_display_target(&c, &from, &target, p.prefix.is_some(), replayed, in_batch) };
            let Some(display_target) = routed else { return Ok(()) };   // our own echo
            // R3-S: app.js counts a private NOTICE for PM Protection like a private message
            // (services excepted); the push engine must count it too, or the next PRIVMSG from
            // the same stranger, which the browser drops, would still push.
            if !same_nick(&from, &own) {
                let chat = crate::notifications::IncomingChat {
                    username, user_nick: &own, conn_id, net_label: "", conversation: &display_target, from: &from,
                    prefix: p.prefix.as_deref(), text: &text, ts, notice: true, push_ok: false, away: false, msg_id: 0,
                };
                let _ = state.notifier.incoming(chat);
            }
            let msg_id = if first_seen { log_line_as(state, username, conn_id, &display_target, ts, &from, &text, "notice", false, Some(&target), None).await } else { 0 };
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from, target: display_target, text, ts, kind: MessageKind::Notice, msg_id, prefix: None });
        }

        "JOIN" => {
            let nick    = nick_from_prefix(&p.prefix);
            let channel = p.params.get(0).cloned().unwrap_or_default();
            // IRCv3 extended-join: JOIN #channel account :realname
            let account  = p.params.get(1).cloned().unwrap_or_default();
            let realname = p.params.get(2).cloned().unwrap_or_default();
            // Also check account-tag
            let account = if account.is_empty() || account == "*" {
                p.tags.get("account").cloned().unwrap_or_default()
            } else if account == "*" { String::new() } else { account };
            // #43: a malicious server can forge unlimited `:<ournick> JOIN #chanN`
            // lines. Each forged self-JOIN would otherwise grow c.channels without
            // bound, emit an outbound NAMES (request amplification), and create a
            // per-channel log dir on disk. Track whether we accepted this channel so
            // we can skip the NAMES + log bookkeeping when over the cap.
            // `accepted` = this JOIN should be persisted/echoed;
            // `is_self_join` = it was our own JOIN and we should issue NAMES;
            // `is_self` = it's our nick regardless of already-tracked status
            // (used below to suppress a REPLAYED duplicate of our own join log/
            // event — see the `replayed` check after this block).
            // Self = the nick we had when the line arrived (replay: the replay-only view, like
            // the echo checks; live: the real nick — 069f376's moving `nick` on both).
            let is_self = { let c = conn.lock().await; same_nick(&nick, &c.echo_nick(replayed)) };
            let (accepted, is_self_join) = {
                let mut c = conn.lock().await;
                let chan_key = cm.fold(&channel); // #92
                if same_nick(&nick, &c.nick) {
                    // #30: learn our own user@host from a self-JOIN so a later forged
                    // `:<ournick> NICK <x>` whose prefix does not match us cannot rewrite c.nick.
                    // Live lines only (see IrcConnection::adopt_self_nick).
                    c.adopt_self_join_userhost(&nick, &userhost_from_prefix(&p.prefix), replayed);
                }
                if replayed {
                    let uh = userhost_from_prefix(&p.prefix);
                    c.replay_follow_userhost(&nick, &uh, &uh, false);
                }
                if is_self {
                    if c.channels.contains_key(&chan_key) {
                        // #43: a server can repeat ":<ournick> JOIN #chan" to force
                        // unbounded outbound NAMES/WHO. Only issue NAMES/WHO when the
                        // channel is newly inserted; a re-JOIN of an already-tracked
                        // channel is still echoed/logged but skips the amplification.
                        (true, false)
                    } else if c.channels.len() < MAX_CHANNELS_PER_CONN {
                        // F5: seed the in-memory key from the connect-time config so a
                        // later -k on a favorites-keyed channel still persists its
                        // removal (the +k/324/-k dedup compares against ch.key).
                        // Fold-tolerant (keys are stored under to_lowercase, chan_key is
                        // the irc_lower fold — a `#Key[X]` missed its key).
                        // (An "enc:" blob = still encrypted: the cfg was cached while the
                        // vault was locked — not a usable key, so not a dedup seed either.)
                        let seed_key = seed_channel_key(&c.cfg.channel_keys, &channel, c.server_casemapping);
                        // Seed the member list with OURSELVES rather than leaving it empty.
                        // We are provably a member (this is our own JOIN echo), and an empty
                        // `names` is what ipc_client's resync test reads as "this channel needs
                        // rebuilding" — so any SessionSync landing in the window between this
                        // JOIN and its 366 (the daemon emits one on every JOIN/PART/NICK and on
                        // every 30s heartbeat PONG) fired a whole NAMES/WHO/MODE/TOPIC burst for
                        // a channel we were already resyncing, and the bare MODE in that burst
                        // is what produced the duplicate RPL_CREATIONTIME lines. The 366 below
                        // replaces this list wholesale, so it costs nothing but the race.
                        c.channels.insert(chan_key.clone(), ChannelState { name: channel.clone(), topic: String::new(), names: vec![nick.clone()], key: seed_key });
                        (true, true)
                    } else {
                        warn!("[{}] Ignoring self-JOIN {} — channel cap ({}) reached", conn_id, channel, MAX_CHANNELS_PER_CONN);
                        (false, false)
                    }
                } else {
                    // r5 (codex P2 irc.rs:865 HIGH): someone else's JOIN counts only for a
                    // channel we track. One for any other channel — which a real server never
                    // sends us — used to be logged (a new log target each) and broadcast.
                    let total = members_total(&c.channels);
                    match c.channels.get_mut(&chan_key) {
                        Some(ch) => {
                            if ch.names.len() < NAMES_BUF_MAX_PER_CHAN && nick.len() <= NAMES_ENTRY_MAX_BYTES
                                && total < MEMBERS_MAX_TOTAL { ch.names.push(nick.clone()); }
                            (true, false)
                        }
                        None => (false, false),
                    }
                }
            };
            // Only issue the outbound NAMES amplification for an accepted self-JOIN.
            if is_self_join {
                // strip_crlf: `channel` is a server-supplied JOIN param; an interior
                // \r would otherwise be reflected into the outbound NAMES/WHO (CRLF
                // injection). The reader splits on \n, so a bare \r survives parsing.
                let _ = conn.lock().await.send_raw(&format!("NAMES {}\r\n", strip_crlf(&channel))).await;
                // Seed the nick panel's away state immediately (don't wait for the
                // periodic WHO_INTERVAL tick). Marked pending so the reply is consumed
                // silently rather than dumped to the status buffer.
                // Cap who_pending independently of the c.channels 256-cap: a self-PART
                // removes the channel from c.channels (freeing the #43 slot) but NOT from
                // who_pending, and the removing 315 reply is server-controlled. Without
                // this guard a malicious peer's JOIN/PART churn (never sending 315) grows
                // who_pending without bound → heap exhaustion. Mirrors the who_away guard.
                let chan_key = cm.fold(&channel);
                {
                    let mut c = conn.lock().await;
                    if c.who_pending.len() < NAMES_BUF_MAX_CHANNELS || c.who_pending.contains(&chan_key) {
                        c.who_pending.insert(chan_key);
                    }
                }
                let _ = conn.lock().await.send_raw(&format!("WHO {}\r\n", strip_crlf(&channel))).await;
            }
            // Reattach replays SessionSync (which stubs in every channel the
            // daemon says we're currently in) BEFORE the ring buffer replays
            // history — so a replayed copy of our OWN original self-JOIN for a
            // channel we're still in ALWAYS lands here as "already tracked"
            // (is_self_join==false), even though it was already logged once
            // when it first happened live. Suppress just that specific
            // replay-of-our-own-join duplicate; a genuinely LIVE repeated
            // self-JOIN (the #43 abuse case above) still logs normally since
            // `replayed` is false for it, and another user's join replayed
            // after an outage still logs (that's its first-ever processing,
            // not a duplicate — this web process was down when it happened).
            let suppress_replay_dup = replayed && !backlog && is_self && !is_self_join;
            // Persist for log replay (Lounge-style condense after refresh) —
            // skipped for channels rejected by the cap to bound disk/inode growth.
            // A new daemon (recv_ts > 0) says which replayed lines are new to history
            // (backlog); with an old one keep logging other users' replayed JOINs as before.
            if accepted && !suppress_replay_dup && (first_seen || recv_ts == 0) {
                let mut join_text = format!("→ {} joined", nick);
                if !account.is_empty() && account != "*" { join_text.push_str(&format!(" ({})", account)); }
                if !realname.is_empty()                  { join_text.push_str(&format!(" — {}", realname)); }
                let _ = log_line(state, &username, &conn_id, &channel, ts, &nick, &join_text, "join").await;
            }
            // Enforcement: auto-op / auto-voice a matching joiner. Live joins only
            // (not replay), never ourselves. Fires-and-forgets a MODE + audit entry.
            if accepted && !replayed && !is_self {
                let mask = format!("{}!{}", nick, userhost_from_prefix(&p.prefix));
                crate::bots::maybe_automode(state, username, conn_id, conn, &channel, &nick, &mask);
                // IP/host logging, seen-tracking, pending-tell delivery on join.
                crate::bots::maybe_join_bots(state, username, conn_id, conn, &channel, &nick, &mask);
                // Remote avatars: a bounded, delayed, invisible welcome to the joiner.
                crate::avatar::remote::on_other_join(state, username, conn, conn_id, &channel, &nick).await;
            }
            // Remote avatars: our own live JOIN announces us to the channel (invisibly).
            if accepted && !replayed && is_self {
                crate::avatar::remote::on_self_join(state, username, conn, conn_id, &channel).await;
            }
            // #43: don't surface a JOIN for a channel we refused to track
            // (a cap-rejected forged self-JOIN) — keep client and server state in sync.
            if accepted && !suppress_replay_dup {
                send(ServerEvent::IrcJoinEx {
                    conn_id: conn_id.to_string(), nick, channel,
                    account, realname, ts,
                });
            }
        }
        "PART" => {
            let nick    = nick_from_prefix(&p.prefix);
            let channel = p.params.get(0).cloned().unwrap_or_default();
            let reason  = p.params.get(1).cloned().unwrap_or_default();
            // r5 (codex P2 irc.rs:865): only for a channel we track (an untracked one is
            // neither logged — a new log target each — nor shown; our own PART is still shown).
            let (tracked, is_self) = { let mut c = conn.lock().await; let k = cm.fold(&channel); if same_nick(&nick, &c.echo_nick(replayed)) { (c.channels.remove(&k).is_some(), true) } else if let Some(ch) = c.channels.get_mut(&k) { ch.names.retain(|n| !same_nick(strip_pfx(n), &nick)); (true, false) } else { (false, false) } };
            prune_remote_avatars(&send, conn, conn_id, (!is_self).then_some(nick.as_str())).await;
            if is_self && !replayed { state.avatar_remote.forget_target(conn_id, &channel); }
            if !is_self && !replayed { state.avatar_remote.forget_welcome(conn_id, &nick); }
            if !is_self { state.avatar_remote.forget_query(conn_id, &nick); }
            crate::bots::member_changed(conn_id, cm, Some(&channel), &nick);   // r9: queued auto op/voice
            let part_text = if reason.is_empty() { format!("← {} left", nick) } else { format!("← {} left ({})", nick, reason) };
            if first_seen && tracked { let _ = log_line(state, &username, &conn_id, &channel, ts, &nick, &part_text, "part").await; }
            if tracked || is_self { send(ServerEvent::IrcPart { conn_id: conn_id.to_string(), nick, channel, reason, ts }); }
        }
        "QUIT" => {
            let nick   = nick_from_prefix(&p.prefix);
            let reason = p.params.get(0).cloned().unwrap_or_default();
            let affected: Vec<String> = {
                let mut c = conn.lock().await;
                // IRC nicks are case-insensitive — match members case-insensitively so a
                // QUIT is logged to the shared channel(s), not misfiled to the status buffer.
                let chans: Vec<String> = c.channels.iter().filter(|(_, ch)| ch.names.iter().any(|n| strip_pfx(n).eq_ignore_ascii_case(&nick))).map(|(_, ch)| ch.name.clone()).collect();
                for ch in c.channels.values_mut() { ch.names.retain(|n| !strip_pfx(n).eq_ignore_ascii_case(&nick)); }
                // Remote avatars: whatever this nick announced is gone with it (and it may be
                // welcomed again when it comes back).
                if c.avx.forget(&nick) { send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: vec![nick.clone()] }); }
                if !replayed { state.avatar_remote.forget_welcome(conn_id, &nick); }
                state.avatar_remote.forget_query(conn_id, &nick);
                chans
            };
            crate::bots::member_changed(conn_id, cm, None, &nick);   // r9: queued auto op/voice
            let quit_text = if reason.is_empty() { format!("⊗ {} quit", nick) } else { format!("⊗ {} quit ({})", nick, reason) };
            if affected.is_empty() {
                if first_seen { let _ = log_line(state, &username, &conn_id, "status", ts, &nick, &quit_text, "quit").await; }
            } else {
                for ch in &affected {
                    if first_seen { let _ = log_line(state, &username, &conn_id, ch, ts, &nick, &quit_text, "quit").await; }
                }
            }
            send(ServerEvent::IrcQuit { conn_id: conn_id.to_string(), nick, reason, ts });
        }
        "NICK" => {
            let old = nick_from_prefix(&p.prefix);
            let new = p.params.get(0).cloned().unwrap_or_default();
            crate::bots::member_changed(conn_id, cm, None, &old); crate::bots::member_changed(conn_id, cm, None, &new);   // r9: no grant follows or lands on a nick
            // #30: source user@host, used to verify a self-NICK really identifies us.
            let src_userhost = userhost_from_prefix(&p.prefix);
            let ours;
            let affected: Vec<String> = {
                let mut c = conn.lock().await;
                let chans: Vec<String> = c.channels.iter().filter(|(_, ch)| ch.names.iter().any(|n| strip_pfx(n).eq_ignore_ascii_case(&old))).map(|(_, ch)| ch.name.clone()).collect();
                // #30: only adopt a self-NICK into our authoritative nick when the
                // source identifies us — it is the server's bare `:ournick` form, or it carries the ident of the user@host we recorded
                // (from self-JOIN/CHGHOST). Before we have learned our own user@host
                // (pre-JOIN) fall back to the legacy accept so a genuine early self-NICK
                // still lands. This blocks a forged `:<ournick> NICK <x>` carrying another
                // user's prefix from corrupting self-echo suppression and the nick-retry
                // base. The host is not compared (same rule as irc-core): a vhost/cloak can
                // change it without a CHGHOST, and since a snapshot no longer pre-applies
                // the nick (agy P2 #30 bypass), rejecting our own NICK would desync us.
                // Live lines only: a replayed NICK never rewrites our identity
                // (IrcConnection::adopt_self_nick).
                ours = !replayed && c.adopt_self_nick(&old, &new, &src_userhost, replayed);
                if replayed { c.replay_follow_nick(&old, &new, &src_userhost); }
                // Remote avatars: the old nick's announce goes (a metadata value follows the
                // user); after our own nick change other servers forget ours — announce anew.
                if c.avx.renamed(&old, &new) { send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: vec![old.clone(), new.clone()] }); }
                state.avatar_remote.forget_query(conn_id, &old);
                state.avatar_remote.forget_query(conn_id, &new);
                if ours { state.avatar_remote.forget_conn(conn_id); }
                // An implausibly long new nick (NAMES_ENTRY_MAX_BYTES) is dropped from the
                // member lists rather than stored — renames can't inflate them either.
                let new_ok = new.len() <= NAMES_ENTRY_MAX_BYTES;
                for ch in c.channels.values_mut() {
                    if !new_ok {
                        ch.names.retain(|n| !strip_pfx(n).eq_ignore_ascii_case(&old));
                        continue;
                    }
                    for n in ch.names.iter_mut() {
                        if strip_pfx(n).eq_ignore_ascii_case(&old) {
                            let pfx: String = n.chars().take_while(|c| "@+~&%".contains(*c)).collect();
                            *n = format!("{}{}", pfx, new);
                        }
                    }
                }
                chans
            };
            // FBL-7-1: the nick links that keep a renamed contact's chat encrypted live only
            // in the browser. Senders that cannot encrypt (terminal client, MCP, bots) are
            // kept from a protected contact's new nick by the server's own view of the
            // rename (e2e_guard.rs). Someone else's nick, seen for the first time.
            if !ours && first_seen {
                match state.e2e_store.note_nick_follow(username, conn_id, &old, &new, ts.max(0) as u64).await {
                    // FBL-7-4: a perform command irc-core holds may write to the new nick.
                    Ok(true) => { tokio::spawn(crate::plain_guard::guard_grew(state.clone(), username.to_string())); }
                    Ok(false) => {}
                    Err(error) => tracing::debug!("[E2E] nick change not noted for the send guard: {error}"),
                }
            }
            let nick_text = format!("• {} is now known as {}", old, new);
            if affected.is_empty() {
                if first_seen { let _ = log_line(state, &username, &conn_id, "status", ts, &new, &nick_text, "nick").await; }
            } else {
                for ch in &affected {
                    if first_seen { let _ = log_line(state, &username, &conn_id, ch, ts, &new, &nick_text, "nick").await; }
                }
            }
            // FBL-9-8: our own nick changed: marks other accounts learned about the nick's
            // previous holder no longer apply (see forget_plain_marks_on_holder).
            if ours { crate::forget_plain_marks_on_holder(state, username, &new); }
            send(ServerEvent::IrcNick { conn_id: conn_id.to_string(), old, new, ts, userhost: src_userhost });
            if ours { crate::avatar::remote::reannounce(state, username, conn, conn_id).await; }
        }
        "CHGHOST" => {
            let nick = nick_from_prefix(&p.prefix);
            let new_host = p.params.get(1).cloned().unwrap_or_else(|| p.params.get(0).cloned().unwrap_or_default());
            let src_userhost = userhost_from_prefix(&p.prefix);
            let mut c = conn.lock().await;
            // #30: keep our recorded identity current across host cloaks so a later
            // genuine self-NICK (which carries the NEW user@host) still matches. agy P2:
            // guarded like NICK — only a CHGHOST whose source is us as we know us (or
            // before our user@host is known) may rewrite it; a forged `:<ournick> CHGHOST`
            // could otherwise re-arm the NICK guard with an attacker-chosen user@host.
            let nu = p.params.first().map(String::as_str).unwrap_or_default();
            let nh = p.params.get(1).map(String::as_str).unwrap_or_default();
            let own_host_changed = c.adopt_self_chghost(&nick, &src_userhost, nu, nh, replayed);
            if replayed && !nu.is_empty() && !nh.is_empty() {
                c.replay_follow_userhost(&nick, &src_userhost, &format!("{}@{}", nu, nh), true);
            }
            // Drop the previous remote binding and refresh local lookups for
            // nicks this connection can currently see.
            let forgot_remote = c.avx.forget(&nick);
            let live_change = !replayed && !arrival.restricted && !src_userhost.is_empty()
                && !nu.is_empty() && !nh.is_empty() && src_userhost != format!("{}@{}", nu, nh)
                && crate::avatar::remote::sees(&c, &nick);
            if forgot_remote || (state.avatars.enabled() && live_change) {
                send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: vec![nick.clone()] });
            }
            if !replayed && same_nick(&nick, &c.nick) {
                let refresh = own_host_changed && !arrival.restricted
                    && state.avatars.meta(username).is_some_and(|meta| meta.visible)
                    && c.connected && c.registered && c.synced_link == crate::ipc_client::attached_link();
                let identity = refresh.then(|| (crate::avatar::conn_host(&c), c.self_userhost.clone()));
                state.avatar_remote.forget_conn(conn_id);
                drop(c);
                if let Some((host, userhost)) = identity {
                    crate::avatar::hint_local_host_change(state, conn_id, &host, &nick, &userhost).await;
                }
                crate::avatar::remote::reannounce(state, username, conn, conn_id).await;
                return Ok(());   // our own host change is never shown (see below)
            }
            // Our own host change (our nick) is never announced: services re-apply a vhost on
            // every (re)connect, so it was shown again in every channel each time. Someone
            // else's is, unless the host did not actually change.
            if same_nick(&nick, &c.nick) || !chghost_host_changed(&src_userhost, &new_host) {
                return Ok(());
            }
            let chans: Vec<String> = c.channels.iter()
                .filter(|(_, ch)| ch.names.iter().any(|n| same_nick(strip_pfx(n), &nick)))
                .map(|(_, ch)| ch.name.clone())
                .collect();
            drop(c);
            for ch in &chans {
                send(ServerEvent::IrcMessage { history: false, replayed: false,
                    conn_id: conn_id.to_string(), from: "*".into(), target: ch.clone(),
                    text: format!("*** {} has changed hostname to {}", nick, new_host),
                    ts, kind: MessageKind::Notice, msg_id: 0,
                    prefix: None,
                });
            }
            if chans.is_empty() {
                send(ServerEvent::IrcMessage { history: false, replayed: false,
                    conn_id: conn_id.to_string(), from: "*".into(), target: "status".into(),
                    text: format!("*** {} has changed hostname to {}", nick, new_host),
                    ts, kind: MessageKind::Notice, msg_id: 0,
                    prefix: None,
                });
            }
        }
        // ── IRCv3: away-notify ───────────────────────────
        "AWAY" => {
            let nick = nick_from_prefix(&p.prefix);
            let message = p.params.get(0).cloned().unwrap_or_default();
            let is_away = !message.is_empty();
            let (kind_str, log_text) = if is_away {
                ("away", format!("{} is away: {}", nick, message))
            } else {
                ("back", format!("{} is back", nick))
            };
            if first_seen { let _ = log_line(state, &username, &conn_id, "status", ts, &nick, &log_text, kind_str).await; }
            send(ServerEvent::IrcAway {
                conn_id: conn_id.to_string(), nick: nick.clone(),
                away: is_away, message: message.clone(), ts,
            });
        }
        // ── IRCv3: account-notify ────────────────────────
        "ACCOUNT" => {
            let nick = nick_from_prefix(&p.prefix);
            let account = p.params.get(0).cloned().unwrap_or_default();
            let logged_in = account != "*";
            send(ServerEvent::IrcAccount {
                conn_id: conn_id.to_string(), nick: nick.clone(),
                account: if logged_in { account.clone() } else { String::new() }, ts,
            });
        }
        // ── IRCv3: invite-notify ─────────────────────────
        "INVITE" => {
            let from = nick_from_prefix(&p.prefix);
            let target_nick = p.params.get(0).cloned().unwrap_or_default();
            let channel = p.params.get(1).cloned().unwrap_or_default();
            send(ServerEvent::IrcInvite {
                conn_id: conn_id.to_string(), from: from.clone(),
                target: target_nick.clone(), channel: channel.clone(), ts,
            });
        }
        // ── IRCv3: setname ───────────────────────────────
        "SETNAME" => {
            let nick = nick_from_prefix(&p.prefix);
            let realname = p.params.get(0).cloned().unwrap_or_default();
            send(ServerEvent::IrcSetname {
                conn_id: conn_id.to_string(), nick: nick.clone(),
                realname: realname.clone(), ts,
            });
        }
        // ── IRCv3: TAGMSG (typing indicators, reactions) ─
        "TAGMSG" => {
            let from = nick_from_prefix(&p.prefix);
            let target = p.params.get(0).cloned().unwrap_or_default();
            if let Some(event) = crate::reactions::receive(state, username, conn, &p, &from, replayed, backlog, recv_ts).await {
                send(event);
            }
            // Remote avatars: an invisible announce (a join announce to a channel, or a
            // welcome to us) — learned like the tag on PRIVMSG.
            if let Some(v) = p.tags.get(crate::avatar::remote::TAG_KEY).filter(|_| announce_fresh) {
                let (learned, to_channel) = {
                    let mut c = conn.lock().await;
                    let own = c.echo_nick(replayed);
                    let to_channel = incoming_channel_target(&c, &target).is_some();
                    (crate::avatar::remote::learn_from_prefix(&mut c, &state.avatar_remote, p.prefix.as_deref(), v, crate::avatar::remote::Source::Tag, &own), to_channel)
                };
                tracing::debug!("avatars: TAGMSG announce from {} on {} (to channel: {}, new: {})", from, conn_id, to_channel, learned.is_some());
                if let Some(n) = learned {
                    send(ServerEvent::AvatarHint { conn_id: conn_id.to_string(), nicks: vec![n.clone()] });
                    // A peer's new channel announce: it may not know us — answer privately.
                    if to_channel && !replayed { crate::avatar::remote::on_peer_announce(state, username, conn, conn_id, &n).await; }
                }
            }
            // Check for typing indicator (+typing or +draft/typing tag)
            if let Some(typing_state) = p.tags.get("+typing").or_else(|| p.tags.get("+draft/typing")) {
                let (our_nick, chan_target) = { let c = conn.lock().await; (c.echo_nick(replayed), incoming_channel_target(&c, &target)) };
                if !same_nick(&from, &our_nick) {
                    let display_target = chan_target.map_or_else(|| from.clone(), |(ch, _)| ch);
                    send(ServerEvent::IrcTyping {
                        conn_id: conn_id.to_string(), nick: from,
                        target: display_target,
                        state: typing_state.clone(), // "active", "paused", or "done"
                    });
                }
            }
        }
        // ── IRCv3: BATCH ─────────────────────────────────
        "BATCH" => {
            // +ref opens a batch, -ref closes it
            // For now, just log — individual messages within batches
            // are handled normally via their own handlers
            let ref_tag = p.params.get(0).cloned().unwrap_or_default();
            let batch_type = p.params.get(1).cloned().unwrap_or_default();
            // Remote avatars: which open batches are metadata ones (avatar::remote::metadata_line).
            {
                let mut c = conn.lock().await;
                if let Some(r) = ref_tag.strip_prefix('+') { c.avx.batch_open(r, &batch_type, p.tags.get("batch").map(String::as_str)); }
                else if let Some(r) = ref_tag.strip_prefix('-') { c.avx.batch_close(r); }
            }
            if ref_tag.starts_with('+') {
                info!("[{}] BATCH opened: {} type={}", conn_id, ref_tag, batch_type);
            } else {
                info!("[{}] BATCH closed: {}", conn_id, ref_tag);
            }
        }
        // ── IRCv3: standard-replies (FAIL/WARN/NOTE) ─────
        "FAIL" | "WARN" | "NOTE" => {
            let command = p.params.get(0).cloned().unwrap_or_default();
            let code = p.params.get(1).cloned().unwrap_or_default();
            let context = p.params.get(2).cloned().unwrap_or_default();
            let description = p.params.last().cloned().unwrap_or_default();
            let level = p.command.as_str();
            let msg = format!("[{}] {} {} — {}: {}", level, command, code, context, description);
            send(ServerEvent::IrcMessage { history: false, replayed: false,
                conn_id: conn_id.to_string(), from: "*".into(),
                target: "status".into(), text: msg, ts,
                kind: MessageKind::Notice, msg_id: 0,
                prefix: None,
            });
        }
        // ── IRCv3: Monitor numerics ──────────────────────
        // 730 RPL_MONONLINE, 731 RPL_MONOFFLINE
        "730" => {
            let nicks_str = p.params.last().cloned().unwrap_or_default();
            for entry in nicks_str.split(',') {
                let nick = entry.split('!').next().unwrap_or(entry).trim().to_string();
                if !nick.is_empty() {
                    send(ServerEvent::IrcMonitorOnline {
                        conn_id: conn_id.to_string(), nick, ts,
                    });
                }
            }
        }
        "731" => {
            let nicks_str = p.params.last().cloned().unwrap_or_default();
            for entry in nicks_str.split(',') {
                let nick = entry.trim().to_string();
                if !nick.is_empty() {
                    send(ServerEvent::IrcMonitorOffline {
                        conn_id: conn_id.to_string(), nick, ts,
                    });
                }
            }
        }
        // 732 RPL_MONLIST, 733 RPL_ENDOFMONLIST — just pass through
        "732" | "733" => {
            let text = params_from(&p.params, 1); // #19: guard against <1 param
            send(ServerEvent::IrcMessage { history: false, replayed: false,
                conn_id: conn_id.to_string(), from: "*".into(),
                target: "status".into(), text, ts,
                kind: MessageKind::Notice, msg_id: 0,
                prefix: None,
            });
        }
        // 734 ERR_MONLISTFULL
        "734" => {
            let text = p.params.last().cloned().unwrap_or("Monitor list full".into());
            send(ServerEvent::IrcMessage { history: false, replayed: false,
                conn_id: conn_id.to_string(), from: "*".into(),
                target: "status".into(), text, ts,
                kind: MessageKind::Notice, msg_id: 0,
                prefix: None,
            });
        }

        "KICK" => {
            let by      = nick_from_prefix(&p.prefix);
            let channel = p.params.get(0).cloned().unwrap_or_default();
            let kicked  = p.params.get(1).cloned().unwrap_or_default();
            let reason  = p.params.get(2).cloned().unwrap_or_default();
            // r5 (codex P2 irc.rs:865): only for a channel we track (see PART).
            let (tracked, is_self) = { let mut c = conn.lock().await; let k = cm.fold(&channel); if same_nick(&kicked, &c.echo_nick(replayed)) { (c.channels.remove(&k).is_some(), true) } else if let Some(ch) = c.channels.get_mut(&k) { ch.names.retain(|n| !same_nick(strip_pfx(n), &kicked)); (true, false) } else { (false, false) } };
            prune_remote_avatars(&send, conn, conn_id, (!is_self).then_some(kicked.as_str())).await;
            if is_self && !replayed { state.avatar_remote.forget_target(conn_id, &channel); }
            if !is_self && !replayed { state.avatar_remote.forget_welcome(conn_id, &kicked); }
            if !is_self { state.avatar_remote.forget_query(conn_id, &kicked); }
            crate::bots::member_changed(conn_id, cm, Some(&channel), &kicked);   // r9: queued auto op/voice
            let kick_text = if reason.is_empty() { format!("✗ {} kicked by {}", kicked, by) } else { format!("✗ {} kicked by {} ({})", kicked, by, reason) };
            if first_seen && tracked { let _ = log_line(state, &username, &conn_id, &channel, ts, &kicked, &kick_text, "kick").await; }
            if tracked || is_self { send(ServerEvent::IrcKick { conn_id: conn_id.to_string(), channel, kicked, by, reason, ts }); }
        }
        "TOPIC" => {
            let set_by  = nick_from_prefix(&p.prefix);
            let channel = p.params.get(0).cloned().unwrap_or_default();
            let topic   = p.params.get(1).cloned().unwrap_or_default();
            // #28: only surface a topic for a channel we actually track. A malicious
            // server can forge TOPIC for unlimited untracked channels to grow client
            // state unbounded, bypassing the #43 256-channel JOIN cap.
            let tracked = { let mut c = conn.lock().await; if let Some(ch) = c.channels.get_mut(&cm.fold(&channel)) { ch.topic = topic.clone(); true } else { false } };
            if tracked {
                send(ServerEvent::IrcTopic { conn_id: conn_id.to_string(), channel, topic, set_by, ts });
            }
        }
        "332" => {
            let channel = p.params.get(1).cloned().unwrap_or_default();
            let topic   = p.params.get(2).cloned().unwrap_or_default();
            // #28: gate forged 332 for untracked channels (see TOPIC arm).
            let tracked = { let mut c = conn.lock().await; if let Some(ch) = c.channels.get_mut(&cm.fold(&channel)) { ch.topic = topic.clone(); true } else { false } };
            if tracked {
                send(ServerEvent::IrcTopic { conn_id: conn_id.to_string(), channel, topic, set_by: String::new(), ts });
            }
        }

        // S3: bounded names accumulation
        "353" => {
            let channel = p.params.get(2).cloned().unwrap_or_default();
            let mut c = conn.lock().await;
            let chan_key = cm.fold(&channel);
            // codex P2 irc.rs:824: only buffer NAMES for a channel we track. The 366 arm
            // already discards the buffer of an untracked channel (#28), so buffering it
            // was pure memory for a forged/unsolicited 353 stream that never sends 366.
            let tracked = c.channels.contains_key(&chan_key);
            let buffered: usize = c.names_buf.values().map(|v| v.len()).sum();
            if tracked && (c.names_buf.len() < NAMES_BUF_MAX_CHANNELS || c.names_buf.contains_key(&chan_key)) {
                let mut room = NAMES_BUF_MAX_TOTAL.saturating_sub(buffered);
                // userhost-in-names: strip !user@host from entries like @nick!user@host —
                // P2-IRC-7: after the status symbols (the server's PREFIX ones too), so
                // InspIRCd's `!` (ojoin) no longer turns an entry into an empty member.
                let symbols = c.chanmodes.prefix_symbols().map(str::to_string);
                let names: Vec<String> = p.params.get(3).cloned().unwrap_or_default()
                    .split_whitespace()
                    .filter_map(|s| cryptirc::ircproto::names_entry(s, symbols.as_deref()))
                    .filter(|n| n.len() <= NAMES_ENTRY_MAX_BYTES)
                    .collect();
                // Key the buffer by the case-folded channel name. IRC channels are
                // case-insensitive, and a server can echo a DIFFERENT case in the 353
                // (canonical, e.g. #Channel) than in the terminating 366 (whatever case
                // the NAMES query used, e.g. #channel from a case-folded resync request).
                // Keying by raw case meant the 366 remove missed the buffered names and
                // clobbered the real member list to empty — see the matching 366 arm.
                let entry = c.names_buf.entry(chan_key).or_default();
                for n in names {
                    if room == 0 { break; }
                    if entry.len() < NAMES_BUF_MAX_PER_CHAN { entry.push(n); room -= 1; }
                }
            }
        }
        "366" => {
            let channel = p.params.get(1).cloned().unwrap_or_default();
            // Case-folded lookup so a 366 whose channel case differs from the 353's
            // (see the 353 arm) still finds the buffered names.
            let names   = { conn.lock().await.names_buf.remove(&cm.fold(&channel)).unwrap_or_default() };
            // An EMPTY NAMES reply for a channel we're in is spurious — you're always a
            // member of your own channels, so a real reply has >=1 entry. An empty 366
            // comes from a duplicate/overlapping NAMES request whose buffer was already
            // flushed (or an odd server). Never let it clobber the populated member list
            // (web-side ch.names OR the client, via an emitted empty IrcNames). Skip it.
            if !names.is_empty() {
                // #28: gate forged 366 for untracked channels (see TOPIC arm).
                // Also adopt the server's spelling of the name. A channel we learned from
                // a SessionSync placeholder (web restart / re-Attach) carries the daemon's
                // case-FOLDED name, because that set is keyed by irc_lower — and `ch.name`
                // is what the QUIT arm and the 315 away snapshot use as the display/log
                // target, so a mixed-case channel's quits were being logged to a second,
                // all-lowercase buffer of their own.
                // This lookup is already case-insensitive, so the only thing that can
                // change here is the case, and the server's is the canonical one.
                let tracked = {
                    let mut c = conn.lock().await;
                    let key = cm.fold(&channel);
                    // Bounded across channels too (MEMBERS_MAX_TOTAL), not just per channel.
                    let others = members_total(&c.channels)
                        - c.channels.get(&key).map_or(0, |ch| ch.names.len());
                    if let Some(ch) = c.channels.get_mut(&key) {
                        let mut names = names.clone();
                        names.truncate(MEMBERS_MAX_TOTAL.saturating_sub(others));
                        ch.names = names;
                        // r8 (codex P2 irc.rs:413): only a case-FOLDED placeholder name adopts
                        // the server's spelling — once. ch.name is the log directory of a chosen
                        // channel (existing_log_target), so a hostile server alternating 353/366
                        // case variants must not keep changing it (one directory each).
                        if ch.name != channel && ch.name == cm.fold(&ch.name) { ch.name = channel.clone(); }
                        true
                    } else { false }
                };
                if tracked {
                    send(ServerEvent::IrcNames { conn_id: conn_id.to_string(), channel, names });
                }
            }
        }
        "MODE" => {
            let setter = nick_from_prefix(&p.prefix);
            let target = p.params.get(0).cloned().unwrap_or_default();
            let modes  = params_from(&p.params, 1); // #19: guard against parameterless MODE
            // Capture a +k/-k channel-key change so the auto-rejoin store stays
            // current. Outer Some = a k mode was seen; inner Some(key) = +k <key>,
            // inner None = -k. Persisted AFTER the conn lock is dropped (below).
            let mut k_change: Option<Option<String>> = None;
            // r5 (codex P2 irc.rs:865): a channel MODE only for a channel we track — one for
            // any other channel (never sent by a real server) is neither logged (a new log
            // target each) nor shown.
            if target.starts_with(['#','&','+','!']) && !conn.lock().await.channels.contains_key(&cm.fold(&target)) {
                return Ok(());
            }
            // Update nick prefixes in server-side names list so reconnecting
            // clients get accurate op/voice/etc. status from the State event.
            if target.starts_with(['#','&','+','!']) {
                let mode_map: &[(char,char)] = &[('o','@'),('v','+'),('h','%'),('a','&'),('q','~')];
                let parts: Vec<&str> = modes.split_whitespace().collect();
                let mode_str = parts.first().copied().unwrap_or("");
                let mut arg_idx = 1usize;
                let mut adding = true;
                let mut c = conn.lock().await;
                let chm = c.chanmodes.clone();
                if let Some(ch) = c.channels.get_mut(&cm.fold(&target)) {
                    for mc in mode_str.chars() {
                        if mc == '+' { adding = true; continue; }
                        if mc == '-' { adding = false; continue; }
                        // r8 (codex P1 irc.rs:1845): a letter is a prefix (status) mode only if the
                        // server's PREFIX says so — `a` in CHANMODES group D takes no nick.
                        if let Some(&(_, pfx)) = mode_map.iter().find(|(m,_)| *m == mc).filter(|_| chm.is_prefix_mode(mc)) {
                            if let Some(&t_nick) = parts.get(arg_idx) {
                                arg_idx += 1;
                                if let Some(entry) = ch.names.iter_mut().find(|n| strip_pfx(n).eq_ignore_ascii_case(t_nick)) {
                                    let old_pfx: String = entry.chars().take_while(|c| "~&@%+".contains(*c)).collect();
                                    let bare = strip_pfx(entry).to_string();
                                    if adding {
                                        if !old_pfx.contains(pfx) {
                                            let all_pfx: String = old_pfx.chars().chain(std::iter::once(pfx)).collect();
                                            let mut new_pfx = String::new();
                                            for ch_c in "~&@%+".chars() {
                                                if all_pfx.contains(ch_c) { new_pfx.push(ch_c); }
                                            }
                                            *entry = format!("{}{}", new_pfx, bare);
                                        }
                                    } else {
                                        let new_pfx: String = old_pfx.chars().filter(|c| *c != pfx).collect();
                                        *entry = format!("{}{}", new_pfx, bare);
                                    }
                                }
                            }
                        } else if mc == 'k' {
                            // Type-B mode: always carries a param (+k <key>, -k [*]).
                            // Capture it for the auto-rejoin store, but only when the
                            // key actually changed vs. our in-memory copy (F5) so a
                            // stream of identical MODE echoes can't force a per-line
                            // get/save on disk. ch.key mirrors the persisted value.
                            if adding {
                                if let Some(&kp) = parts.get(arg_idx) {
                                    if !kp.is_empty() && kp != "*" && ch.key.as_deref() != Some(kp) {
                                        ch.key = Some(kp.to_string());
                                        k_change = Some(Some(kp.to_string()));
                                    }
                                }
                            } else if ch.key.is_some() {
                                ch.key = None;
                                k_change = Some(None); // -k removes the saved key
                            }
                            // r8 (agy P1 irc.rs:1883): `-k` takes a parameter only when the
                            // server lists k in a group that has one when unset (B, the default).
                            if chm.takes_param('k', adding) != Some(false) { arg_idx += 1; }
                        } else {
                            // r7 (codex P2 ircproto.rs:490): the server's CHANMODES decide which
                            // letters carry a parameter; at an unknown one, stop — every
                            // parameter after it might be its own (a wrong key or a wrong nick
                            // would follow).
                            match chm.takes_param(mc, adding) {
                                Some(true) => arg_idx += 1,
                                Some(false) => {}
                                None => break,
                            }
                        }
                    }
                }
                drop(c);
            }
            // Persist a captured +k/-k change to the network config so a fresh
            // connect() after a full server restart re-enters this keyed channel,
            // even though its key was set/changed AFTER we joined. (do_connect only
            // borrows cfg, so we can't update the in-task snapshot — disk is the
            // source of truth the next connect() reads.)
            if let Some(kc) = k_change {
                let scm = conn.lock().await.server_casemapping;
                persist_channel_key(&state, &username, &conn_id, &target, kc.as_deref(), scm).await;
            }
            // Route non-channel modes (user modes) to status window
            let display_target = if target.starts_with(['#','&','+','!']) {
                target.clone()
            } else {
                "status".to_string()
            };
            let display = if setter.is_empty() || setter.contains('.') {
                modes.clone()
            } else {
                format!("{}|{}", setter, modes)
            };
            // Persist for log replay; text matches what the frontend renders.
            let log_text = if !setter.is_empty() && !setter.contains('.') {
                format!("{} sets mode {}", setter, modes)
            } else {
                format!("MODE {}", modes)
            };
            let log_from: String = if setter.is_empty() || setter.contains('.') { "*".into() } else { setter.clone() };
            if first_seen { let _ = log_line(state, &username, &conn_id, &display_target, ts, &log_from, &log_text, "mode").await; }
            send(ServerEvent::IrcMode { conn_id: conn_id.to_string(), target: display_target, modes: display, ts });
        }
        // 311-318 = WHOIS replies — route to nick's query buffer
        "311" => { // RPL_WHOISUSER: nick user host * :realname
            let nick = p.params.get(1).cloned().unwrap_or_default();
            // Avatars: the viewer's server just showed this nick (a live reply, not ring
            // replay), so avatar discovery may answer for it for a while.
            if !replayed { conn.lock().await.whois_seen.note(&nick); }
            let user = p.params.get(2).cloned().unwrap_or_default();
            let host = p.params.get(3).cloned().unwrap_or_default();
            let real = p.params.get(5).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: format!("{}!{}@{} ({})", p.params.get(1).cloned().unwrap_or_default(), user, host, real), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "312" => { // RPL_WHOISSERVER
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let text = params_from(&p.params, 2); // #19: guard against <2 params
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: format!("Server: {}", text), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "313" => { // RPL_WHOISOPERATOR
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let text = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text, ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "317" => { // RPL_WHOISIDLE
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let idle: u64 = p.params.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
            let signon: i64 = p.params.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            let idle_str = if idle >= 3600 { format!("{}h {}m {}s", idle/3600, (idle%3600)/60, idle%60) } else if idle >= 60 { format!("{}m {}s", idle/60, idle%60) } else { format!("{}s", idle) };
            let signon_str = chrono::DateTime::from_timestamp(signon, 0).map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string()).unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: format!("Idle: {} | Signon: {}", idle_str, signon_str), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "318" => { // RPL_ENDOFWHOIS
            let nick = p.params.get(1).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: "End of WHOIS".into(), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "319" => { // RPL_WHOISCHANNELS
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let chans = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: format!("Channels: {}", chans), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "330" => { // RPL_WHOISACCOUNT (logged in as)
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let account = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: format!("Logged in as: {}", account), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "338" => { // RPL_WHOISACTUALLY (actual host/IP)
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let text = params_from(&p.params, 2); // #19: guard against <2 params
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: format!("Actually: {}", text), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "671" => { // RPL_WHOISSECURE
            let nick = p.params.get(1).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: "Using secure connection (TLS)".into(), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        // Additional WHOIS numerics — route to nick's query buffer
        "301" => { // RPL_AWAY
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let msg = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: format!("Away: {}", msg), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "307" => { // RPL_WHOISREGNICK
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let text = p.params.get(2).cloned().unwrap_or("is a registered nick".into());
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text, ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "378" => { // RPL_WHOISHOST (connecting from)
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let text = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text, ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "379" => { // RPL_WHOISMODES
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let text = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text, ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "320" => { // RPL_WHOISSPECIAL (identified, bot, etc)
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let text = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text, ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "275" | "276" => { // RPL_WHOISCERTFP — TLS certificate fingerprint
            let nick = p.params.get(1).cloned().unwrap_or_default();
            let text = p.params.get(2).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "*".into(), target: nick, text: format!("Certificate: {}", text), ts, kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        // 367 = RPL_BANLIST — one entry in the ban list
        // 367 = RPL_BANLIST, 348 = RPL_EXCEPTLIST, 346 = RPL_INVITELIST (invex).
        // All three are single list entries; `list` tags which list.
        "367" | "348" | "346" => {
            let channel = p.params.get(1).cloned().unwrap_or_default();
            let mask    = p.params.get(2).cloned().unwrap_or_default();
            let set_by  = p.params.get(3).cloned().unwrap_or_default();
            let list = match p.command.as_str() { "348" => "e", "346" => "I", _ => "b" }.to_string();
            send(ServerEvent::IrcBanEntry {
                conn_id: conn_id.to_string(), channel, mask, set_by, ts, list,
            });
        }
        // 368 = end ban list, 349 = end exempt list, 347 = end invex list
        "368" | "349" | "347" => {
            let channel = p.params.get(1).cloned().unwrap_or_default();
            let list = match p.command.as_str() { "349" => "e", "347" => "I", _ => "b" }.to_string();
            send(ServerEvent::IrcBanEnd { conn_id: conn_id.to_string(), channel, list });
        }
        "321" if !ui_replayed => { conn.lock().await.note_list_reply(); }
        // 322 = RPL_LIST — channel list entry
        "322" if !ui_replayed => {
            let channel = p.params.get(1).cloned().unwrap_or_default();
            if channel.is_empty() { return Ok(()); }
            let users: u32 = p.params.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
            let topic = p.params.get(3).cloned().unwrap_or_default();
            let mut connection = conn.lock().await;
            let list = connection.note_list_reply();
            if let Some(request_id) = &list.request_id {
                list.total += 1;
                list.entries.push(ChannelListEntry { channel, users, topic });
                if list.entries.len() == LIST_BATCH_ROWS {
                    send(ServerEvent::IrcListBatch { conn_id: conn_id.to_string(), request_id: request_id.clone(),
                        entries: std::mem::take(&mut list.entries) });
                }
            } else {
                send(ServerEvent::IrcListEntry { conn_id: conn_id.to_string(), channel, users, topic });
            }
        }
        // 323 = RPL_LISTEND
        "323" if !ui_replayed => {
            let list = conn.lock().await.list_request.take();
            let (request_id, total, message) = match list {
                Some(ChannelListRequest { request_id: Some(request_id), entries, total, incomplete, .. }) => {
                    if !entries.is_empty() {
                        send(ServerEvent::IrcListBatch { conn_id: conn_id.to_string(), request_id: request_id.clone(), entries });
                    }
                    (Some(request_id), Some(total), incomplete.map(str::to_owned))
                }
                _ => (None, None, None),
            };
            send(ServerEvent::IrcListEnd { conn_id: conn_id.to_string(), request_id, total, message });
        }
        "416" if !ui_replayed && p.params.get(1).is_some_and(|verb| verb.eq_ignore_ascii_case("LIST")) => {
            if let Some(list) = conn.lock().await.list_request.as_mut() {
                list.incomplete = Some("The IRC server stopped the channel list early. Try a narrower /list pattern.");
            }
            send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "server".into(),
                target: "status".into(), text: p.params.last().cloned().unwrap_or_default(), ts,
                kind: MessageKind::Notice, msg_id: 0, prefix: None });
        }
        "263" | "421" if !ui_replayed && p.params.get(1).is_some_and(|verb| verb.eq_ignore_ascii_case("LIST")) => {
            if let Some(request_id) = conn.lock().await.list_request.take().and_then(|list| list.request_id) {
                send(ServerEvent::IrcListError { conn_id: conn_id.to_string(), request_id,
                    message: "The IRC server did not accept the channel list request.".into() });
            } else {
                send(ServerEvent::IrcMessage { history: false, replayed: false, conn_id: conn_id.to_string(), from: "server".into(),
                    target: "status".into(), text: p.params.last().cloned().unwrap_or_default(), ts,
                    kind: MessageKind::Notice, msg_id: 0, prefix: None });
            }
        }
        "321" | "322" | "323" => {}
        // 364 = RPL_LINKS
        "364" => {
            let server = p.params.get(1).cloned().unwrap_or_default();
            let hub = p.params.get(2).cloned().unwrap_or_default();
            let info = p.params.get(3).cloned().unwrap_or_default();
            send(ServerEvent::IrcMessage { history: false, replayed: false,
                conn_id: conn_id.to_string(), from: "links".into(),
                target: "status".into(),
                text: format!("\x02{}\x02 → {} ({})", server, hub, info),
                ts, kind: MessageKind::Notice, msg_id: 0,
                prefix: None,
            });
        }
        // 365 = RPL_ENDOFLINKS
        "365" => {
            send(ServerEvent::IrcMessage { history: false, replayed: false,
                conn_id: conn_id.to_string(), from: "links".into(),
                target: "status".into(),
                text: "End of /LINKS".into(),
                ts, kind: MessageKind::Notice, msg_id: 0,
                prefix: None,
            });
        }
        // 324 RPL_CHANNELMODEIS — route to channel, not status
        "324" => {
            let chan = p.params.get(1).cloned().unwrap_or_default();
            let modes = params_from(&p.params, 2); // #19: guard against <2 params
            // Learn this channel's key (when it's keyed and the server reveals it
            // to us) so auto-rejoin can re-enter even if we didn't /join with the
            // key — e.g. joined an already-keyed channel from favorites/the list.
            // ADD-only: a masked '*' / absent key means "not told", NOT keyless, so
            // we never remove here (that would clobber a key we legitimately hold).
            if chan.starts_with(['#','&','+','!']) {
                let chm = conn.lock().await.chanmodes.clone();
                if let Some(key) = channel_key_from_modes(&modes, &chm) {
                    // F5: only persist for a channel we're actually tracking (gate
                    // like TOPIC/332/366) and only when the key changed in memory —
                    // this short-circuits BEFORE the expensive get/save so a server
                    // streaming distinct/repeated 324s can't force unbounded growth
                    // or O(n) disk I/O on the read loop's critical path.
                    let (need_persist, scm) = {
                        let mut c = conn.lock().await;
                        let scm = c.server_casemapping;
                        match c.channels.get_mut(&cm.fold(&chan)) {
                            Some(ch) if ch.key.as_deref() != Some(key.as_str()) => {
                                ch.key = Some(key.clone());
                                (true, scm)
                            }
                            _ => (false, scm),
                        }
                    };
                    if need_persist {
                        persist_channel_key(&state, &username, &conn_id, &chan, Some(key.as_str()), scm).await;
                    }
                }
            }
            // Structured event so the Channel Modes GUI can parse current
            // modes; the frontend also shows a sysMsg for manual /mode users.
            send(ServerEvent::IrcChannelModes {
                conn_id: conn_id.to_string(), channel: chan, modes,
            });
        }
        // 329 RPL_CREATIONTIME — structured, not a notice.
        // This used to be an ordinary Notice, which meant it was neither condensed
        // (`notice` is not a _STATUS_KINDS kind) nor de-duplicated (`msg_id: 0` skips the
        // id-dedup, and the content-dedup is status-kinds-only) — so every bare `MODE
        // #chan` WE send on the user's behalf (reattach resync burst, Channel Modes
        // dialog refresh) stacked another permanent "Channel created" line in the
        // channel. Its 324 twin was invisible the whole time because `mode` IS a status
        // kind. Handing the client a typed event lets it apply the same policy to both
        // halves of the reply. Formatting moved to the client so it can render in the
        // user's own timestamp preference instead of a hardcoded UTC string.
        "329" => {
            let chan = p.params.get(1).cloned().unwrap_or_default();
            let created = p.params.get(2).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            if chan.starts_with(['#','&','+','!']) {
                send(ServerEvent::IrcChannelCreated {
                    conn_id: conn_id.to_string(), channel: chan, created,
                });
            } else {
                // A 329 whose param isn't a channel is malformed/forged. Keep the old
                // behaviour of surfacing it in status rather than swallowing it silently
                // — but only when there is actually something to show.
                let text = params_from(&p.params, 1);
                if !text.is_empty() {
                    send(ServerEvent::IrcMessage { history: false, replayed: false,
                        conn_id: conn_id.to_string(), from: "*".into(),
                        target: "status".into(), text, ts,
                        kind: MessageKind::Notice, msg_id: 0, prefix: None,
                    });
                }
            }
        }
        // 403 ERR_NOSUCHCHANNEL — route to channel if it looks like one
        "403" => {
            let chan = p.params.get(1).cloned().unwrap_or_default();
            let reason = p.params.get(2).cloned().unwrap_or("No such channel".into());
            let display_target = if chan.starts_with(['#','&','+','!']) { chan } else { "status".to_string() };
            send(ServerEvent::IrcMessage { history: false, replayed: false,
                conn_id: conn_id.to_string(), from: "*".into(),
                target: display_target, text: reason, ts,
                kind: MessageKind::Notice, msg_id: 0, prefix: None,
            });
        }
        // ── WHO away-state polling (no away-notify on ratbox) ─────
        "352" => { // RPL_WHOREPLY: <me> <chan> <user> <host> <server> <nick> <H|G..> :<hops> <real>
            let channel  = p.params.get(1).cloned().unwrap_or_default();
            let who_nick = p.params.get(5).cloned().unwrap_or_default();
            let status   = p.params.get(6).cloned().unwrap_or_default();
            // Case-fold the server-echoed channel for all internal lookups
            // (who_away keying + the who_pending auto/manual discrimination).
            let chan_key = cm.fold(&channel);
            // 'G' = gone/away, 'H' = here. Accumulate away nicks for the snapshot;
            // here-nicks are implied by absence (the frontend has the member list).
            let is_pending = {
                let mut c = conn.lock().await;
                // Same byte/aggregate bounds as the NAMES buffers (a server that never
                // sends 315 can't pin unbounded memory here either).
                let away_total: usize = c.who_away.values().map(|v| v.len()).sum();
                if status.starts_with('G') && !who_nick.is_empty()
                    && who_nick.len() <= NAMES_ENTRY_MAX_BYTES && away_total < NAMES_BUF_MAX_TOTAL
                    && (c.who_away.len() < NAMES_BUF_MAX_CHANNELS || c.who_away.contains_key(&chan_key)) {
                    let v = c.who_away.entry(chan_key.clone()).or_default();
                    if v.len() < NAMES_BUF_MAX_PER_CHAN { v.push(who_nick); }
                }
                c.who_pending.contains(&chan_key)
            };
            // A user-typed /who isn't in who_pending — keep forwarding its raw
            // reply to status so manual WHO still works as before.
            if !is_pending {
                let text = if p.params.len() > 1 { p.params[1..].join(" ") } else { String::new() };
                if !text.is_empty() {
                    let msg_id = if first_seen { log_line(state, username, conn_id, "status", ts, "*", &text, "notice").await } else { 0 };
                    send(ServerEvent::IrcMessage { history: false, replayed: false,
                        conn_id: conn_id.to_string(), from: "*".into(),
                        target: "status".into(), text, ts,
                        kind: MessageKind::Notice, msg_id, prefix: None,
                    });
                }
            }
        }
        "315" => { // RPL_ENDOFWHO: <me> <chan/mask> :End of /WHO list.
            let channel  = p.params.get(1).cloned().unwrap_or_default();
            let chan_key = cm.fold(&channel);
            let was_auto = { conn.lock().await.who_pending.remove(&chan_key) };
            // Emit a snapshot only for real channels (skip `WHO nick`-style masks).
            if channel.starts_with(['#','&','+','!']) {
                let away_nicks = { conn.lock().await.who_away.remove(&chan_key).unwrap_or_default() };
                // Resolve back to the canonical channel name we actually track
                // (the JOIN-echo case) so the frontend — which keys its channel
                // buffers by that exact string — can apply the snapshot. The
                // server/ZNC may have echoed this 315 in a different case;
                // emitting it verbatim would silently miss the away graying.
                let display_chan = {
                    let c = conn.lock().await;
                    // #92: channels is keyed by irc_lower; return the stored display name.
                    c.channels.get(&chan_key).map(|ch| ch.name.clone()).unwrap_or(channel)
                };
                send(ServerEvent::IrcAwaySnapshot {
                    conn_id: conn_id.to_string(), channel: display_chan, away_nicks,
                });
            } else {
                conn.lock().await.who_away.remove(&chan_key);
            }
            // Preserve the status line for a user-initiated /who.
            if !was_auto {
                let text = if p.params.len() > 1 { p.params[1..].join(" ") } else { String::new() };
                if !text.is_empty() {
                    let msg_id = if first_seen { log_line(state, username, conn_id, "status", ts, "*", &text, "notice").await } else { 0 };
                    send(ServerEvent::IrcMessage { history: false, replayed: false,
                        conn_id: conn_id.to_string(), from: "*".into(),
                        target: "status".into(), text, ts,
                        kind: MessageKind::Notice, msg_id, prefix: None,
                    });
                }
            }
        }
        // codex P2 ipc_client.rs:302: a JOIN the server REFUSED (full / invite-only /
        // banned / bad key) for a channel we still track — typically the daemon's rejoin
        // after a reconnect — means we are not in it any more. Drop it (and tell the
        // sessions) instead of showing it joined, with stale members, forever. The line is
        // still shown in status below. Not for already-handled ring replay (an old refusal
        // followed by a later successful join).
        // r4 V3I-N5 (w3-irc LOW): more "you did not get in" replies than 471/473/474/475 —
        // 477 (registered nick needed), 470 (forwarded elsewhere), 405 (too many channels),
        // 480/489 (TLS only), 520 (opers only), 437 (channel temporarily unavailable).
        // (403 keeps its own arm above: it answers PART/MODE/TOPIC/… as well.)
        "471" | "473" | "474" | "475" | "405" | "437" | "470" | "477" | "480" | "489" | "520" => {
            let chan = p.params.get(1).cloned().unwrap_or_default();
            if first_seen && chan.starts_with(['#','&','+','!']) {
                let mut c = conn.lock().await;
                let key = cm.fold(&chan);
                // 471/473/474/475 only ever answer a JOIN. The others also answer other
                // commands on some ircds (477 a message to a +M/+R channel on InspIRCd or a
                // MODE on a modeless one, 480 a KNOCK on Unreal, 489 ircu's "voice needed",
                // 437 a nick), so they count only for a channel that the daemon's latest
                // snapshot does not list as joined — never for one we are really in.
                let join_only = matches!(p.command.as_str(), "471" | "473" | "474" | "475");
                let daemon_has = c.daemon_channels.iter().any(|n| cm.fold(n) == key);
                let reason = match (p.command.as_str(), p.params.get(2)) {
                    ("470", Some(to)) if to.starts_with(['#','&','+','!']) => format!("Not joined (the server forwarded it to {})", to),
                    _ => "Cannot rejoin (refused by the server)".to_string(),
                };
                if (join_only || !daemon_has) && forget_channel_membership(state, username, conn_id, &mut c, &key, &reason) {
                    info!("[{}] rejoin of a tracked channel refused ({}) — no longer joined", conn_id, p.command);
                }
            }
            let text = params_from(&p.params, 1);
            if !text.is_empty() {
                let msg_id = if first_seen { log_line(state, username, conn_id, "status", ts, "*", &text, "notice").await } else { 0 };
                send(ServerEvent::IrcMessage { history: false, replayed: false,
                    conn_id: conn_id.to_string(), from: "*".to_string(), target: "status".to_string(),
                    text, ts, kind: MessageKind::Notice, msg_id, prefix: None,
                });
            }
        }
        // BUG5-B (P15): caller ID (+g) in words. 717 answers our message to someone in +g
        // (after 716); 718 tells us someone tried to message us while we are in +g.
        "717" | "718" if p.params.get(1).is_some_and(|nick| crate::e2e_bridge::valid_nick(nick)) => {
            let nick = &p.params[1];
            let text = if p.command == "717" {
                format!("IRC told {nick} that you tried to send them a private message (they only accept messages from people they have allowed, user mode +g).")
            } else {
                let host = p.params.get(2).filter(|h| h.contains('@') && p.params.len() > 3).map(|h| format!(" ({h})")).unwrap_or_default();
                format!("{nick}{host} tried to send you a private message, but you only accept messages from people you have allowed (user mode +g); \
                    the IRC network discarded it. To allow {nick}: /quote ACCEPT {nick}")
            };
            let msg_id = if first_seen { log_line(state, username, conn_id, "status", ts, "*", &text, "notice").await } else { 0 };
            send(ServerEvent::IrcMessage { history: false, replayed: false,
                conn_id: conn_id.to_string(), from: "*".to_string(), target: "status".to_string(),
                text, ts, kind: MessageKind::Notice, msg_id, prefix: None,
            });
        }
        // Forward unhandled numerics (whois, lusers, motd, etc.) as status messages
        cmd if cmd.chars().all(|c| c.is_ascii_digit()) => {
            let text = if p.params.len() > 1 {
                p.params[1..].join(" ")
            } else {
                p.params.join(" ")
            };
            if !text.is_empty() {
                let msg_id = if first_seen { log_line(state, username, conn_id, "status", ts, "*", &text, "notice").await } else { 0 };
                send(ServerEvent::IrcMessage { history: false, replayed: false,
                    conn_id: conn_id.to_string(),
                    from: "*".to_string(),
                    target: "status".to_string(),
                    text,
                    ts,
                    kind: MessageKind::Notice,
                    msg_id,
                    prefix: None,
                });
            }
        }
        // Forward any other unhandled commands to status
        _ => {
            let text = if p.params.len() > 1 {
                p.params[1..].join(" ")
            } else if !p.params.is_empty() {
                p.params.join(" ")
            } else {
                p.command.clone()
            };
            if !text.is_empty() {
                send(ServerEvent::IrcMessage { history: false, replayed: false,
                    conn_id: conn_id.to_string(),
                    from: nick_from_prefix(&p.prefix),
                    target: "status".to_string(),
                    text,
                    ts,
                    kind: MessageKind::Notice,
                    msg_id: 0,
                    prefix: None,
                });
            }
        }
    }
    Ok(())
}

// ─── IRC line parser ──────────────────────────────────────────────────────────
// (parse_irc/IrcLine/unescape_tag_value/nick_from_prefix/userhost_from_prefix/
//  strip_pfx now live in cryptirc::ircproto — imported at the top of this file)

/// agy P2 irc.rs:445: IRC nicks are case-insensitive, so every "is this us / this
/// member" test compares case-insensitively (a server, bouncer or op can spell our nick
/// in another case than the 001 one: KICK by a typed `ghost`, `/nick GHOST`, a ZNC echo).
/// ASCII folding only: it never equates two nicks that are distinct under ANY server
/// casemapping (ascii, rfc1459, strict-rfc1459), unlike an rfc1459 fold on an ascii
/// server (`a[b` vs `a{b`), which could suppress another user's line as our echo.
pub(crate) fn same_nick(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn kind_str(k: &MessageKind) -> &'static str {
    match k { MessageKind::Privmsg => "privmsg", MessageKind::Notice => "notice", MessageKind::Action => "action" }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// codex P2 irc.rs:206 / w-srv #14: which saved key is "this channel" follows the
    /// server's CASEMAPPING; unknown = exact spelling only.
    #[test]
    fn key_slot_follows_server_casemapping() {
        let mut keys = HashMap::new();
        keys.insert("#x[y]".to_string(), "k1".to_string());
        // ascii (ergo, UnrealIRCd 6, InspIRCd 4): #x{y} is another channel — a new slot.
        assert_eq!(existing_key_slot(&keys, "#x{y}", Some(CaseMapping::Ascii)), "#x{y}");
        assert_eq!(existing_key_slot(&keys, "#X[Y]", Some(CaseMapping::Ascii)), "#x[y]");
        // rfc1459: the same channel, so the stored slot is reused.
        assert_eq!(existing_key_slot(&keys, "#X{Y}", Some(CaseMapping::Rfc1459)), "#x[y]");
        assert_eq!(existing_key_slot(&keys, "#X{Y}", Some(CaseMapping::StrictRfc1459)), "#x[y]");
        // unknown: exact (to_lowercase) only.
        assert_eq!(existing_key_slot(&keys, "#x{y}", None), "#x{y}");
        assert_eq!(existing_key_slot(&keys, "#X[Y]", None), "#x[y]");
        // strict-rfc1459 does not fold ~/^.
        let mut t = HashMap::new();
        t.insert("#a~".to_string(), "k".to_string());
        assert_eq!(existing_key_slot(&t, "#a^", Some(CaseMapping::StrictRfc1459)), "#a^");
        assert_eq!(existing_key_slot(&t, "#a^", Some(CaseMapping::Rfc1459)), "#a~");
    }

    /// codex P2 ipc_client.rs:857 / agy P2: a real key that merely starts with "enc:" is
    /// a key; only a genuine vault blob (still encrypted) is not.
    #[test]
    fn join_seed_uses_the_validated_blob_check() {
        let mut keys = HashMap::new();
        keys.insert("#a".to_string(), "enc:hunter2".to_string());
        keys.insert("#b".to_string(), format!("enc:{}", "QUFB".repeat(12))); // 36 decoded bytes
        keys.insert("#x[y]".to_string(), "k1".to_string());
        assert_eq!(seed_channel_key(&keys, "#A", None).as_deref(), Some("enc:hunter2"));
        assert_eq!(seed_channel_key(&keys, "#b", None), None);
        assert_eq!(seed_channel_key(&keys, "#x{y}", Some(CaseMapping::Ascii)), None);
        assert_eq!(seed_channel_key(&keys, "#x{y}", Some(CaseMapping::Rfc1459)).as_deref(), Some("k1"));
    }

    /// r5 (codex P2 irc.rs:865 + security hook): NEW targets are budgeted per connection and
    /// day, DM partners and channel names separately; a target already counted stays allowed;
    /// the first refusal is reported once.
    #[test]
    fn new_log_targets_are_budgeted_separately_per_connection() {
        let cid = "r5-cap-test-conn";
        for i in 0..NEW_DM_TARGETS_PER_CONN_DAY { assert_eq!(new_target_budget(cid, &format!("nick{i}")), Ok(())); }
        assert_eq!(new_target_budget(cid, "nick0"), Ok(()), "already counted today");
        assert_eq!(new_target_budget(cid, "NICK0"), Err(true), "a case variant is another directory → another slot; first refusal: notice");
        assert_eq!(new_target_budget(cid, "flood1"), Err(false), "notice only once");
        assert_eq!(new_target_budget(cid, "#somechan"), Ok(()), "channel names have their own budget");
        assert_eq!(new_target_budget("r5-cap-test-other", "flood1"), Ok(()), "per connection");
    }

    /// P2-FILE-LG1: the user's own lines to new targets have their own, generous budget per
    /// connection and day (they were never budgeted); a target already counted by either
    /// budget costs nothing; the first refusal is reported once.
    #[test]
    fn own_lines_to_new_targets_have_their_own_budget() {
        assert!(NEW_OWN_TARGETS_PER_CONN_DAY >= 4 * NEW_DM_TARGETS_PER_CONN_DAY, "generous: no normal use comes near it");
        let cid = "p2-own-cap-test-conn";
        assert_eq!(new_target_budget(cid, "incoming"), Ok(()));
        for i in 0..NEW_OWN_TARGETS_PER_CONN_DAY { assert_eq!(new_own_target_budget(cid, &format!("n{i}")), Ok(())); }
        assert_eq!(new_own_target_budget(cid, "n0"), Ok(()), "already counted today");
        assert_eq!(new_own_target_budget(cid, "incoming"), Ok(()), "counted by the other budget");
        assert_eq!(new_own_target_budget(cid, "flood1"), Err(true), "first refusal: notice");
        assert_eq!(new_own_target_budget(cid, "flood2"), Err(false), "notice only once");
        assert_eq!(new_target_budget(cid, "other-incoming"), Ok(()), "the incoming budgets are separate");
        assert_eq!(new_own_target_budget("p2-own-cap-test-other", "flood1"), Ok(()), "per connection");
        // log_line_as routes own lines through that budget (it used to skip routing for them).
        let src = include_str!("irc.rs");
        let body = &src[src.find(concat!("async fn log_line", "_as(")).unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains(concat!("route_own_log_target", "(state, username, conn_id, target, text)")));
    }

    /// UnrealIRCd announces our own nick change as `:old NICK :new` (no user@host). After
    /// our user@host is known, that genuine change must still be adopted (it was refused
    /// since v0.5.8), while a full prefix from another ident stays refused.
    #[test]
    fn bare_self_nick_from_the_server_is_adopted() {
        let mut c = IrcConnection::for_test("c", "me", "irc.example.org", 6697);
        c.self_userhost = "~me@Twisted-5CD9BEAE".into();
        assert!(c.adopt_self_nick("me", "me2", "", false), "server's bare self-NICK");
        assert_eq!(c.nick, "me2");
        assert_eq!(c.self_userhost, "~me@Twisted-5CD9BEAE", "a bare source never clears our user@host");
        assert!(!c.adopt_self_nick("me2", "evil", "x@elsewhere", false), "another ident's prefix");
        assert!(!c.adopt_self_nick("me2", "evil", "", true), "replayed lines never rewrite our identity");
        assert!(!c.adopt_self_nick("other", "evil", "", false), "not our nick");
        assert!(c.adopt_self_nick("me2", "me3", "~me@cloak.example", false), "same ident, new host");
        assert_eq!(c.nick, "me3");
    }

    #[test]
    fn join_connect_delay_refusal_is_parsed() {
        assert_eq!(join_connect_delay_secs("You must be connected for at least 10 seconds before you can use this command"), Some(10));
        assert_eq!(join_connect_delay_secs("you must be CONNECTED for at least 1 second"), Some(1));
        assert_eq!(join_connect_delay_secs("You must be connected for at least 99999 seconds"), Some(JOIN_DELAY_MAX_SECS));
        for text in ["Unknown command", "You must be connected for at least seconds", "connected for at least 0 seconds",
                     "connected for at least 10 minutes", "connected for at least 1234567 seconds", ""] {
            assert_eq!(join_connect_delay_secs(text), None, "{text}");
        }
    }

    #[test]
    fn join_delay_lines_cover_unjoined_saved_channels_with_keys() {
        let mut cfg = IrcConnection::for_test("c", "me", "irc.example.org", 6697).cfg;
        cfg.auto_join = vec!["#Already".into(), "#keyed".into(), "#open".into(), "#OPEN".into(), "nochan".into(),
                             "#bad chan".into(), "#x\r\nQUIT".into()];
        cfg.channel_keys.insert("#keyed".into(), "s3cret".into());
        let cm = CaseMapping::default();
        let joined: HashSet<String> = [cm.fold("#already")].into_iter().collect();
        let lines = join_delay_lines(&cfg, &joined, cm);
        assert!(lines.contains(&"JOIN #keyed s3cret\r\n".to_string()), "{lines:?}");
        assert!(lines.contains(&"JOIN #open,#xQUIT\r\n".to_string()), "comma-batched, CR/LF stripped: {lines:?}");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|l| l.matches("\r\n").count() == 1 && l.ends_with("\r\n")), "{lines:?}");
        cfg.auto_join = (0..200).map(|i| format!("#c{i}")).collect();
        let many = join_delay_lines(&cfg, &HashSet::new(), cm);
        let chans: usize = many.iter().map(|l| l.trim_end().trim_start_matches("JOIN ").split(',').count()).sum();
        assert_eq!(chans, JOIN_DELAY_MAX_CHANNELS);
        assert!(many.len() < JOIN_DELAY_MAX_CHANNELS && many.iter().all(|l| l.len() <= 512), "batched, not one line per channel");
    }

    /// r6 (codex P2 irc.rs:366): only a channel the user chose is exempt from the log-target
    /// budget — one this web sent a JOIN for (any spelling, list form, tags) or on the saved
    /// auto-join list; a server-forced self-JOIN is not.
    #[test]
    fn user_joins_come_from_outgoing_joins_and_auto_join() {
        let mut c = test_conn();
        c.cfg.auto_join = vec!["#Saved".into()];
        c.note_user_join("JOIN #Mine,#two k1\r\n");
        c.note_user_join("@label=x JOIN :#tagged");
        c.note_user_join("PRIVMSG #notajoin :JOIN #x");
        c.note_user_join("PART #mine");
        assert!(c.user_chose_channel("#mine") && c.user_chose_channel("#TWO") && c.user_chose_channel("#tagged"));
        assert!(c.user_chose_channel("#saved"), "the saved auto-join list counts");
        assert!(!c.user_chose_channel("#notajoin") && !c.user_chose_channel("#x") && !c.user_chose_channel("#forced"));
        for k in 0..(USER_JOINS_MAX + 10) { c.note_user_join(&format!("JOIN #b{k}")); }
        assert!(c.user_joins.len() <= USER_JOINS_MAX, "bounded");
    }

    /// CHGHOST from someone else: announced only when the host really changed. (Our own —
    /// the line's nick is our current nick — is never announced; see the CHGHOST arm.)
    #[test]
    fn chghost_unchanged_host_is_not_announced() {
        assert!(chghost_host_changed("u@cloak.example", "vhost.example"));
        assert!(!chghost_host_changed("u@vhost.example", "vhost.example"), "identical host");
        assert!(!chghost_host_changed("u@VHost.Example", "vhost.example"), "case-insensitive");
        assert!(chghost_host_changed("", "vhost.example"), "unknown source host: shown as before");
    }

    /// While no web was attached we went Alice → Away, someone took Alice and spoke, then we
    /// took Alice back. The snapshot says we are Alice; on replay the other person's line is
    /// kept (as at 069f376), and the real identity never moves (codex final check).
    #[test]
    fn replay_view_tells_our_echoes_from_an_earlier_holder_of_our_nick() {
        let mut c = test_conn();
        c.nick = "Alice".into();
        c.self_userhost = "me@my.host".into();
        c.replay_view = Some((c.nick.clone(), c.self_userhost.clone()));
        c.replay_follow_nick("Alice", "Away", "me@my.host");
        assert!(!same_nick("Alice", &c.echo_nick(true)), "the other Alice's line is not our echo");
        c.replay_follow_nick("Bob", "Alice", "other@host");   // someone else taking Alice
        assert_eq!(c.echo_nick(true), "Away");
        c.replay_follow_nick("Away", "Alice", "me@my.host");
        assert!(same_nick("Alice", &c.echo_nick(true)), "our lines after we took Alice back are");
        assert_eq!((c.nick.as_str(), c.self_userhost.as_str()), ("Alice", "me@my.host"), "real identity untouched");
        assert_eq!(c.echo_nick(false), "Alice", "live lines use the real nick");
        c.replay_view = None;
        assert_eq!(c.echo_nick(true), "Alice", "no replay view outside an Attach replay");
    }

    /// Our vhost changed (reapplied on connect); a replayed echo of our own X3DH header from
    /// before it carries the OLD host — still our echo (codex final check).
    #[test]
    fn a_replayed_own_echo_from_before_a_host_change_is_still_suppressed() {
        let mut c = test_conn();
        c.nick = "Alice".into();
        c.self_userhost = "me@new.vhost".into();
        c.replay_view = Some((c.nick.clone(), c.self_userhost.clone()));
        // ":Alice!me@old.host PRIVMSG Bob :+E2E-HDR…" — echo-message suppression is by nick.
        assert!(same_nick("Alice", &c.echo_nick(true)));
        // A replayed CHGHOST to the new host and a replayed self-JOIN keep the view consistent.
        c.replay_follow_userhost("Alice", "me@old.host", "me@new.vhost", true);
        c.replay_follow_userhost("Alice", "me@new.vhost", "me@new.vhost", false);
        assert_eq!(c.replay_view.as_ref().map(|v| v.1.as_str()), Some("me@new.vhost"));
        c.replay_follow_userhost("Alice", "evil@x", "evil@x", true);
        assert_eq!(c.replay_view.as_ref().map(|v| v.1.as_str()), Some("me@new.vhost"), "a CHGHOST from another ident is ignored");
    }

    /// Replayed NOTICEs decide "ours" by the replay view, exactly like PRIVMSG (codex narrow
    /// check: NOTICE read the real nick — while we were Away, another Alice's channel notice
    /// was dropped as our echo and our own Away notices were routed as foreign).
    #[test]
    fn replayed_notices_use_the_replay_view_like_privmsg() {
        let mut c = test_conn();
        c.nick = "Alice".into();
        c.self_userhost = "me@my.host".into();
        c.echo_message_enabled = true;
        c.replay_view = Some((c.nick.clone(), c.self_userhost.clone()));
        let route = |c: &IrcConnection, from: &str, target: &str, replayed: bool| notice_display_target(c, from, target, true, replayed, false);
        // Ring: we go Alice → Away; another Alice speaks; we take Alice back.
        c.replay_follow_nick("Alice", "Away", "me@my.host");
        assert_eq!(route(&c, "Alice", "#chan", true).as_deref(), Some("#chan"), "the other Alice's channel notice is kept");
        assert_eq!(route(&c, "Alice", "Away", true).as_deref(), Some("Alice"), "her private notice goes to her window");
        assert_eq!(route(&c, "Away", "#chan", true), None, "our own notice as Away is our echo");
        c.echo_message_enabled = false;
        assert_eq!(route(&c, "Away", "Bob", true).as_deref(), Some("Bob"), "without echo-message, our own notice goes to its recipient");
        c.echo_message_enabled = true;
        c.replay_follow_nick("Away", "Alice", "me@my.host");
        assert_eq!(route(&c, "Alice", "#chan", true), None, "after we took Alice back, Alice's notices are ours");
        // Live lines are unchanged: the real nick decides.
        c.replay_follow_nick("Alice", "Away", "me@my.host");
        assert_eq!(route(&c, "Alice", "#chan", false), None, "live: Alice is us");
        assert_eq!(route(&c, "Away", "Alice", false).as_deref(), Some("Away"), "live: Away is someone else");
        // Batch (playback) notices and server notices are unaffected.
        assert_eq!(notice_display_target(&c, "Away", "#chan", true, true, true).as_deref(), Some("#chan"), "a batch notice is never an echo");
        assert_eq!(notice_display_target(&c, "irc.example.net", "Alice", true, true, false).as_deref(), Some("status"));
        assert_eq!(notice_display_target(&c, "Bob", "Alice", false, true, false).as_deref(), Some("status"), "no prefix → status");
        c.replay_view = None;
        assert_eq!(route(&c, "Alice", "#chan", true), None, "no replay view outside an Attach replay: the real nick");
    }

    fn test_conn() -> IrcConnection {
        IrcConnection {
            conn_id: "c0".into(), nick: "me".into(), connected: true, lag_ms: None,
            channels: HashMap::new(), ipc_out: Arc::new(Mutex::new(None)), message_tags: false, e2e_bridge: Default::default(), reactions: Default::default(), recent_encrypted_targets: Default::default(), recent_plain_targets: Default::default(), signal_deliveries: Default::default(), signal_reply_batches: Default::default(), signal_expiry_running: false, keepnick_retry: Default::default(), frag: Default::default(),
            self_userhost: String::new(), registered: true, list_request: None, echo_message_enabled: false,
            names_buf: HashMap::new(), who_pending: HashSet::new(), who_away: HashMap::new(),
            resync_busy: false, resync_gen: 0, resync_recent: HashMap::new(),
            casemapping: CaseMapping::default(), server_casemapping: None, dial_endpoint: None,
            statusmsg: None, daemon_channels: Vec::new(), user_joins: HashSet::new(), join_delay: Default::default(), chanmodes: ChanModes::default(),
            whois_seen: Default::default(), seen_userhosts: Default::default(), synced_link: 0, cap_ls_done: false, behind_bouncer: false, daemon_registration: false, registration_epoch: 0, live_registration_link: None, bouncer_playback: Default::default(), replay_view: None, avx: Default::default(), cfg: NetworkConfig::default(),
        }
    }

    #[test]
    fn delivery_warnings_are_scoped_to_recent_encrypted_targets_on_one_connection() {
        let mut conn = test_conn();
        let mut other = test_conn();
        conn.note_encrypted_send("MiXeD");
        assert!(!other.take_recent_encrypted_send("mixed"));
        assert!(!conn.take_recent_encrypted_send("elsewhere"));
        assert!(conn.take_recent_encrypted_send("mixed"));
        assert!(!conn.take_recent_encrypted_send("mixed"));
        conn.recent_encrypted_targets.push_back(("expired".into(), Instant::now() - Duration::from_secs(31)));
        assert!(!conn.take_recent_encrypted_send("expired"));
        conn.note_encrypted_send("reset");
        conn.reset_irc_session();
        assert!(!conn.take_recent_encrypted_send("reset"));
    }

    #[tokio::test]
    async fn channel_lists_serialize_on_the_irc_connection() {
        let mut conn = test_conn();
        let (tx, mut rx) = mpsc::unbounded_channel();
        *conn.ipc_out.lock().await = Some(tx);
        conn.send_list("LIST #one\r\n", Some("first".into())).await.unwrap();
        assert!(conn.send_list("LIST #two\r\n", Some("second".into())).await.is_err());
        assert!(conn.send_raw("@label=other list #two\r\n").await.is_err());
        assert_eq!(conn.list_request.as_ref().unwrap().request_id.as_deref(), Some("first"));
        assert!(matches!(rx.try_recv(), Ok(IpcMessage::RawSend { line, .. }) if line == "LIST #one\r\n"));
        assert!(rx.try_recv().is_err());
        conn.list_request.as_mut().unwrap().last_activity -= LIST_REQUEST_IDLE;
        conn.send_raw("list\r\n").await.unwrap();
        assert!(conn.list_request.as_ref().unwrap().request_id.is_none());
        assert!(conn.list_request.as_ref().unwrap().incomplete.is_some());
        conn.reset_irc_session();
        assert!(conn.list_request.is_none());
    }

    /// r4 (codex P1 irc.rs:591 / P2 irc.rs:591): a STATUSMSG line (`@#staff`) belongs to
    /// the channel, not to a private conversation with its sender.
    #[test]
    fn statusmsg_lines_belong_to_the_channel() {
        let mut c = test_conn();
        assert_eq!(incoming_channel_target(&c, "@#staff"), Some(("#staff".to_string(), true)));
        assert_eq!(incoming_channel_target(&c, "%#staff"), Some(("#staff".to_string(), true)));
        assert_eq!(incoming_channel_target(&c, "+#staff"), Some(("#staff".to_string(), true)));
        assert_eq!(incoming_channel_target(&c, "#staff"), Some(("#staff".to_string(), false)));
        assert_eq!(incoming_channel_target(&c, "&local"), Some(("&local".to_string(), false)));
        assert_eq!(incoming_channel_target(&c, "me"), None);
        assert_eq!(incoming_channel_target(&c, "alice"), None);
        assert_eq!(incoming_channel_target(&c, ""), None);
        // Announced STATUSMSG=@+: '%' is no status prefix there (and `%#x` is no channel).
        c.statusmsg = Some("@+".into());
        assert_eq!(incoming_channel_target(&c, "%#staff"), None);
        assert_eq!(incoming_channel_target(&c, "@+#staff"), Some(("#staff".to_string(), true)));
        // A tracked channel whose own name starts with a prefix-like character stays itself.
        c.channels.insert(c.casemapping.fold("+#odd"), ChannelState { name: "+#odd".into(), topic: String::new(), names: vec![], key: None });
        assert_eq!(incoming_channel_target(&c, "+#odd"), Some(("+#odd".to_string(), false)));
    }

    /// r4 C1-9 (codex P1 main.rs:5882): every line that goes out reaches the recipients
    /// whole (so logging/echoing it is the truth), or the line is refused.
    /// r8 (codex P2 irc.rs:935): opaque ciphertext that the relayed line could not carry whole
    /// (the server adds `:nick!user@host`) is refused, not sent to be cut.
    #[test]
    fn oversized_opaque_text_is_refused() {
        let nick = "n".repeat(30);
        let uh = format!("u@{}", "h".repeat(88));
        let chan = format!("#{}", "c".repeat(199));
        let line = format!("PRIVMSG {} :sd8~{}", chan, "A".repeat(180));
        assert!(line.len() <= cryptirc::irc_daemon::OUT_MSG_MAX, "the command alone fits");
        let e = fit_outgoing_line(&line, &nick, &uh).unwrap_err();
        assert!(e.starts_with("Encrypted message too long"), "{e}");
        // Short enough for the relayed line: sent as is.
        let ok = format!("PRIVMSG #c :sd8~{}", "A".repeat(180));
        assert_eq!(fit_outgoing_line(&ok, &nick, &uh).unwrap(), vec![ok.clone()]);
    }

    /// r7 (codex P2 irc.rs:863): a recipient list that leaves no room for the text is refused,
    /// never sent for irc-core to cut the text off.
    #[test]
    fn too_many_recipients_for_one_line_is_refused() {
        let nicks: Vec<String> = (0..20).map(|i| format!("{:027}", i)).collect();
        let line = format!("PRIVMSG {} :hello", nicks.join(","));
        let e = fit_outgoing_line(&line, "me", "u@h").unwrap_err();
        assert!(e.starts_with("Too many recipients"), "{e}");
        let few = format!("PRIVMSG {} :hello", nicks[..3].join(","));
        assert_eq!(fit_outgoing_line(&few, "me", "u@h").unwrap(), vec![few.clone()]);
        // A long text to a few recipients is still split, as before.
        let long = format!("PRIVMSG {} :{}", nicks[..3].join(","), "word ".repeat(150));
        assert!(fit_outgoing_line(&long, "me", "u@h").unwrap().len() > 1);
    }

    #[test]
    fn outgoing_lines_fit_the_wire_or_are_refused() {
        let relay = |nick: &str, uh: &str, l: &str| {
            let msg = if l.starts_with('@') { l.split_once(' ').unwrap().1 } else { l };
            format!(":{}!{} {}", nick, uh, msg).len()
        };
        // Short lines are untouched.
        assert_eq!(fit_outgoing_line("PRIVMSG #c :hi", "me", "u@h").unwrap(), vec!["PRIVMSG #c :hi"]);
        assert_eq!(fit_outgoing_line("JOIN #a,#b ka,kb", "me", "").unwrap(), vec!["JOIN #a,#b ka,kb"]);
        // 599 bytes of words: split at spaces; every piece relays whole; nothing is lost.
        let words = (0..120).map(|i| format!("w{:03}", i)).collect::<Vec<_>>().join(" ");
        let out = fit_outgoing_line(&format!("PRIVMSG #chan :{}", words), "nick", "user@host.example").unwrap();
        assert!(out.len() >= 2 && out.len() <= MAX_SPLIT_LINES, "{} lines", out.len());
        for l in &out {
            assert!(l.starts_with("PRIVMSG #chan :"));
            assert!(relay("nick", "user@host.example", l) <= 510, "{}", l.len());
        }
        let joined: Vec<&str> = out.iter().map(|l| &l["PRIVMSG #chan :".len()..]).collect();
        assert_eq!(joined.join(" "), words);
        // Multibyte text: never cut inside a character; unknown user@host = worst case.
        let accents = "é".repeat(400);
        let out = fit_outgoing_line(&format!("NOTICE bob :{}", accents), "n", "").unwrap();
        assert!(out.len() >= 2);
        for l in &out { assert!(relay("n", &"x".repeat(75), l) <= 510); }
        assert_eq!(out.iter().map(|l| &l["NOTICE bob :".len()..]).collect::<String>(), accents);
        // ACTION keeps its CTCP wrapper on every piece; tags ride on every piece.
        for l in fit_outgoing_line(&format!("PRIVMSG #c :\u{1}ACTION {}\u{1}", words), "n", "u@h").unwrap() {
            assert!(l.starts_with("PRIVMSG #c :\u{1}ACTION ") && l.ends_with('\u{1}'), "{:?}", l);
        }
        for l in fit_outgoing_line(&format!("@+draft/reply=abc PRIVMSG #c :{}", words), "n", "u@h").unwrap() {
            assert!(l.starts_with("@+draft/reply=abc PRIVMSG #c :"));
        }
        // Tag data over the IRCv3 client limit: refused (the server would reject it).
        assert!(fit_outgoing_line(&format!("@+x={} TAGMSG #c", "a".repeat(4100)), "n", "").is_err());
        assert!(fit_outgoing_line(&format!("@+x={} TAGMSG #c", "a".repeat(4000)), "n", "").is_ok());
        // More than MAX_SPLIT_LINES pieces: refused, nothing sent.
        assert!(fit_outgoing_line(&format!("PRIVMSG #c :{}", "x ".repeat(2000)), "n", "u@h").is_err());
        // E2E ciphertext / CTCP are never cut: sent as-is when the RELAYED line keeps them
        // whole (r8: the server-added `:nick!user@host` counts — 75 bytes assumed while our
        // user@host is unknown), refused otherwise.
        let e2e = format!("PRIVMSG #c :sd8~{}", "A".repeat(410));
        assert_eq!(fit_outgoing_line(&e2e, "n", "").unwrap(), vec![e2e.clone()]);
        assert!(fit_outgoing_line(&format!("PRIVMSG #c :sd8~{}", "A".repeat(420)), "n", "").is_err());
        assert!(fit_outgoing_line(&format!("PRIVMSG #c :sd8~{}", "A".repeat(600)), "n", "").is_err());
        assert!(fit_outgoing_line(&format!("PRIVMSG bob :\u{1}PING {}\u{1}", "1".repeat(600)), "n", "").is_err());
        // A chat line without a `:` text is not split, but refused if irc-core would cut it.
        assert_eq!(fit_outgoing_line("PRIVMSG #c hello", "n", "").unwrap(), vec!["PRIVMSG #c hello"]);
        assert!(fit_outgoing_line(&format!("PRIVMSG #c {}", "h".repeat(600)), "n", "").is_err());
        // Other long lines go out as before (irc-core cuts them; nothing of them is logged).
        let topic = format!("TOPIC #c :{}", "t".repeat(600));
        assert_eq!(fit_outgoing_line(&topic, "n", "").unwrap(), vec![topic.clone()]);
    }

    async fn ds52_state(dir: &str) -> crate::AppState {
        use std::sync::Arc;
        let base = "http://127.0.0.1:1".to_string();
        let crypto = Arc::new(crate::crypto::CryptoManager::new(dir).unwrap());
        let certs = Arc::new(crate::certs::CertStore::new(dir, crypto.clone()));
        let logger = Arc::new(crate::logs::EncryptedLogger::new(dir, crypto.clone()));
        let auth = Arc::new(crate::auth::AuthManager::new(dir).unwrap());
        let vapid = crate::notifications::load_or_generate_vapid(dir).unwrap();
        let notifier = Arc::new(crate::notifications::NotificationManager::new(dir, vapid));
        let e2e_store = Arc::new(crate::e2e::E2EStore::new(dir));
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let user_events: crate::UserEventMap = Arc::new(dashmap::DashMap::new());
        crate::AppState {
            connections: Arc::new(dashmap::DashMap::new()),
            conn_owners: Arc::new(dashmap::DashMap::new()),
            bots: Arc::new(dashmap::DashMap::new()),
            disconnect_requests: Arc::new(dashmap::DashSet::new()),
            pending_dials: Arc::new(dashmap::DashSet::new()),
            connect_tasks: Arc::new(dashmap::DashMap::new()),
            ipc_out: Arc::new(tokio::sync::Mutex::new(None)),
            crypto, certs, logger, auth, notifier, e2e_store,
            paste_store: Arc::new(crate::paste::PasteStore::new(dir)),
            preview_service: Arc::new(crate::preview::PreviewService::new(dir, sem.clone())),
            link_preview_cache: Arc::new(Default::default()),
            user_events: user_events.clone(),
            active_sessions: Arc::new(dashmap::DashMap::new()),
            passkeys: Arc::new(crate::passkeys::Service::new(&base)),
            upload_dir: format!("{}/uploads", dir), base_url: base.clone(), from_email: "x@y".into(),
            data_dir: dir.to_string(),
            registration_open: Arc::new(tokio::sync::RwLock::new(false)),
            registration_code: Arc::new(tokio::sync::RwLock::new(String::new())),
            max_upload_mb: Arc::new(tokio::sync::RwLock::new(1)),
            email_required: Arc::new(tokio::sync::RwLock::new(false)),
            captcha_enabled: Arc::new(tokio::sync::RwLock::new(true)),
            lastfm_enabled: Arc::new(tokio::sync::RwLock::new(false)),
            lastfm_api_key: Arc::new(tokio::sync::RwLock::new(String::new())),
            captchas: Arc::new(dashmap::DashMap::new()),
            admin_settings_lock: Arc::new(tokio::sync::Mutex::new(())),
            guest: Arc::new(crate::guest::Service::from_env(false, false, None, &base)),
            base_path: "/".into(),
            static_index: Arc::new(String::new()), static_manifest: Arc::new(String::new()),
            static_sw: Arc::new(String::new()), static_app_js: Arc::new(String::new()),
            preview_sem: sem.clone(),
            preview_rate: Arc::new(dashmap::DashMap::new()),
            gif_provider: Arc::new(tokio::sync::RwLock::new("giphy".into())),
            gif_mode: Arc::new(tokio::sync::RwLock::new("user".into())),
            giphy_server_key: Arc::new(tokio::sync::RwLock::new(String::new())),
            tenor_server_key: Arc::new(tokio::sync::RwLock::new(String::new())),
            gif_rate: Arc::new(dashmap::DashMap::new()),
            gif_client: reqwest::Client::new(),
            news_cache: Arc::new(tokio::sync::Mutex::new(None)),
            avatars: Arc::new(crate::avatar::AvatarStore::load(dir, false).await),
            avatar_remote: Arc::new(crate::avatar::remote::RemoteAvatars::new(dir, sem, user_events, &base)),
            outbox: Default::default(),
        }
    }

    fn ds52_events(rx: &mut tokio::sync::broadcast::Receiver<crate::ServerEvent>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                crate::ServerEvent::IrcMessage { from, target, text, msg_id, .. } =>
                    out.push(format!("IrcMessage from={from} target={target} msg_id={msg_id} text={text}")),
                crate::ServerEvent::IrcEcho { from, target, text, msg_id, .. } =>
                    out.push(format!("IrcEcho from={from} target={target} msg_id={msg_id} text={text}")),
                // R4: learning our own user@host from a live echo is not a chat event.
                crate::ServerEvent::SelfUserhost { .. } => {}
                _ => out.push("other-event".into()),
            }
        }
        out
    }

    /// DS-5-2: a bouncer's playback of our own private message lands in the conversation
    /// with its recipient (as our own NOTICE already did), not in one named after us; our
    /// own Signal ciphertext from playback is neither shown nor logged; other people's
    /// playback is unchanged.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn playback_of_own_private_message_goes_to_its_recipient() {
        let tmp = std::env::temp_dir().join(format!("cryptirc-ds52-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dir = tmp.to_str().unwrap().to_string();
        let state = ds52_state(&dir).await;
        let user = "alice";
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        let mut c = test_conn();
        c.conn_id = conn_id.into();
        c.nick = "me".into();
        c.echo_message_enabled = true;
        let conn = Arc::new(Mutex::new(c));
        state.connections.insert(conn_id.into(), conn.clone());
        state.conn_owners.insert(conn_id.into(), user.into());
        let mut rx = state.user_subscribe(user);
        let now = chrono::Utc::now();
        let t = (now - chrono::Duration::minutes(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let recv = now.timestamp();
        let line = |l: String| l;

        dispatch_line(&state, user, conn_id, &conn, &line(format!("@batch=pb1;time={t} :me!u@h PRIVMSG bob :hi bob from my phone")), false, false, recv).await.unwrap();
        let own = ds52_events(&mut rx);
        dispatch_line(&state, user, conn_id, &conn, &line(format!("@batch=pb1;time={t} :me!u@h PRIVMSG bob :[e2edm2]QUJDREVGR0g=")), false, false, recv).await.unwrap();
        let own_signal = ds52_events(&mut rx);
        dispatch_line(&state, user, conn_id, &conn, &line(format!("@batch=pb1;time={t} :bob!u@h PRIVMSG me :hi me")), false, false, recv).await.unwrap();
        let theirs = ds52_events(&mut rx);
        dispatch_line(&state, user, conn_id, &conn, &line(format!("@time={t} :me!u@h PRIVMSG bob :live echo")), false, false, recv).await.unwrap();
        let live_echo = ds52_events(&mut rx);

        assert!(own.iter().any(|e| e.contains("from=me target=bob") && e.contains("hi bob from my phone")), "{own:?}");
        assert!(own_signal.is_empty(), "our own Signal ciphertext is not shown: {own_signal:?}");
        assert!(theirs.iter().any(|e| e.contains("from=bob target=bob")), "{theirs:?}");
        assert!(live_echo.is_empty(), "a live echo is still handled by the echo path: {live_echo:?}");
        let me_log = state.logger.read_logs(user, conn_id, "me", 50).await.unwrap_or_default();
        let bob_log = state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap_or_default();
        assert!(me_log.is_empty(), "nothing is filed under our own nick: {:?}", me_log.iter().map(|l| &l.text).collect::<Vec<_>>());
        assert!(bob_log.iter().any(|l| l.text == "hi bob from my phone" && l.from == "me"));
        assert!(bob_log.iter().any(|l| l.text == "hi me" && l.from == "bob"));
        assert!(!bob_log.iter().any(|l| l.text.starts_with("[e2edm")));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ── BUG5-B: blocked private messages (P15) and known requesters (P16) ──

    fn bug5b_events(rx: &mut tokio::sync::broadcast::Receiver<crate::ServerEvent>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                crate::ServerEvent::E2EBundleMissing { req, reason, .. } => out.push(format!("missing {req} {reason}")),
                crate::ServerEvent::IrcDeliveryWarning { target, text, unsent_wire, .. } =>
                    out.push(format!("warning {target} [{}] {text}", unsent_wire.unwrap_or_default())),
                _ => {}
            }
        }
        out
    }

    /// P15: the numeric with which the server discards a private message to someone who
    /// blocks it (caller ID +g 716, registered-only +R 477/486, 531) ends our key request to
    /// them at once, with that reason (no 30 s "hasn't delivered a key reply"); a plain line it
    /// discarded is reported not delivered (its row is marked), the chat told once.
    #[tokio::test]
    async fn bug5b_blocked_private_messages_end_key_requests_and_mark_plain_lines() {
        let tmp = std::env::temp_dir().join(format!("cryptirc-bug5b-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let state = ds52_state(tmp.to_str().unwrap()).await;
        let user = "bug5b";
        let conn_id = "c-bug5b";
        let (tx, _ipc) = tokio::sync::mpsc::unbounded_channel();
        let mut c = test_conn();
        c.conn_id = conn_id.into();
        c.ipc_out = Arc::new(Mutex::new(Some(tx)));
        let conn = Arc::new(Mutex::new(c));
        state.connections.insert(conn_id.into(), conn.clone());
        state.conn_owners.insert(conn_id.into(), user.into());
        let mut rx = state.user_subscribe(user);
        let now = chrono::Utc::now().timestamp();
        for (i, (nick, line, reason)) in [
            ("gbob", ":ratbox2.efnet.test 716 me gbob :is in +g mode (server-side ignore.)", "peer-callerid"),
            ("rbob", ":ergo.test 477 me rbob :You must be registered to send a direct message to this user", "peer-regonly"),
            ("sbob", ":solanum2.libera.test 486 me sbob :You must log into your NickServ account to message this user", "peer-regonly"),
        ].into_iter().enumerate() {
            let id = format!("{:032x}", i + 1);
            assert_eq!(crate::e2e_bridge::request(&state, user, conn.clone(), nick, &id, true).await, Ok(true));
            let _ = bug5b_events(&mut rx);
            dispatch_line(&state, user, conn_id, &conn, line, false, false, now).await.unwrap();
            let got = bug5b_events(&mut rx);
            assert!(got.contains(&format!("missing {id} {reason}")), "{nick}: {got:?}");
        }
        // A plain line sent before the key request was delivered: the numeric that answers the
        // request does not mark it.
        conn.lock().await.note_plain_send("tbob", "delivered before");
        assert_eq!(crate::e2e_bridge::request(&state, user, conn.clone(), "tbob", &format!("{:032x}", 9), true).await, Ok(true));
        let _ = bug5b_events(&mut rx);
        dispatch_line(&state, user, conn_id, &conn, ":ergo.test 477 me tbob :You must be registered", false, false, now).await.unwrap();
        let got = bug5b_events(&mut rx);
        assert!(got.iter().all(|e| !e.starts_with("warning")) && got.iter().any(|e| e.ends_with("peer-regonly")), "{got:?}");
        // A user's numeric for a channel (InspIRCd 477 for a +M channel) is not about a person.
        let _ = bug5b_events(&mut rx);
        dispatch_line(&state, user, conn_id, &conn, ":irc.test 477 me #chan :You need a registered nick", false, false, now).await.unwrap();
        assert!(bug5b_events(&mut rx).iter().all(|e| !e.starts_with("missing")));
        // Two plain lines to a +R user, both discarded: both rows marked, one chat line.
        conn.lock().await.note_plain_send("rbob", "plain line one");
        conn.lock().await.note_plain_send("rbob", "\x01ACTION waves\x01");
        dispatch_line(&state, user, conn_id, &conn, ":ergo.test 477 me rbob :You must be registered", false, false, now).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":ergo.test 477 me rbob :You must be registered", false, false, now).await.unwrap();
        let got = bug5b_events(&mut rx);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].starts_with("warning rbob [\x01ACTION waves\x01] Message not delivered. rbob only accepts private messages from users logged in to a registered nick (user mode +R)"), "{got:?}");
        assert_eq!(got[1], "warning rbob [plain line one] ", "the second line only marks its row");
        // Caller ID: the same, and 717 / 718 in words.
        conn.lock().await.note_plain_send("gbob", "hello");
        dispatch_line(&state, user, conn_id, &conn, ":ratbox2.efnet.test 716 me gbob :is in +g mode (server-side ignore.)", false, false, now).await.unwrap();
        let got = bug5b_events(&mut rx);
        assert!(got.iter().any(|e| e.starts_with("warning gbob [hello] Message not delivered. gbob only accepts private messages from people they have allowed (caller ID, user mode +g)")), "{got:?}");
        // Replayed history changes nothing.
        conn.lock().await.note_plain_send("gbob", "again");
        dispatch_line(&state, user, conn_id, &conn, ":ratbox2.efnet.test 716 me gbob :is in +g mode", true, false, now).await.unwrap();
        assert!(bug5b_events(&mut rx).is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 0.5.49 (owner's decision): with PM protection on, a CTCP key request from someone it
    /// treats as a stranger gets no answer at all (no keys, no status, no prompt); allow-listed
    /// people, people the user wrote to and people the user asked for keys are answered as
    /// before, and so is everyone with protection off. The request is never counted as the
    /// stranger's first private message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pm_protection_leaves_strangers_key_requests_unanswered() {
        let tmp = std::env::temp_dir().join(format!("cryptirc-pmkey-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let state = ds52_state(tmp.to_str().unwrap()).await;
        let user = "pmkey";
        let conn_id = "c-pmkey";
        let (tx, mut ipc) = tokio::sync::mpsc::unbounded_channel();
        let mut c = test_conn();
        c.conn_id = conn_id.into();
        c.ipc_out = Arc::new(Mutex::new(Some(tx)));
        c.e2e_bridge.pacer.learn("ergo-v2.14.0");
        let conn = Arc::new(Mutex::new(c));
        state.connections.insert(conn_id.into(), conn.clone());
        state.conn_owners.insert(conn_id.into(), user.into());
        let mut rx = state.user_subscribe(user);
        let mut n = 0u32;
        // A key request from `nick`; returns the lines sent to them within `wait`.
        let mut ask = |nick: &'static str| {
            n += 1;
            let line = format!(":{nick}!u@{nick}.example PRIVMSG me :\x01CRYPTIRC 1 Q {:032x} PQ\x01", n);
            (nick, line)
        };
        async fn answers(state: &crate::AppState, user: &str, conn: &Arc<Mutex<IrcConnection>>, ipc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>,
                         (nick, line): (&str, String), wait: u64) -> Vec<String> {
            dispatch_line(state, user, "c-pmkey", conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
            let mut got = Vec::new();
            let until = std::time::Instant::now() + std::time::Duration::from_millis(wait);
            while std::time::Instant::now() < until {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                while let Ok(m) = ipc.try_recv() { if let cryptirc::ipc::IpcMessage::RawSend { line, .. } = m { got.push(line.trim_end().to_string()); } }
                if !got.is_empty() { break; }
            }
            got.into_iter().filter(|l| l.starts_with(&format!("NOTICE {nick} "))).collect()
        }
        // Protection on (in the synced preferences; push is off): a stranger gets nothing at all.
        let path = crate::user_secret_path(&state, user, crate::UserSecretSlot::Preferences).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, r#"{"pmBlock":true,"pmDeliverFirst":true,"pmAllow":["Friend"]}"#).unwrap();
        while rx.try_recv().is_ok() {}
        assert!(answers(&state, user, &conn, &mut ipc, ask("stranger2"), 2500).await.is_empty(), "no keys, no status");
        while let Ok(ev) = rx.try_recv() {
            assert!(!serde_json::to_string(&ev).unwrap().contains("stranger2"), "no prompt, nothing about it: {ev:?}");
        }
        assert!(!crate::e2e_bridge::observed_encrypting(&*conn.lock().await, "stranger2"), "not noted as a CryptIRC user either");
        // Deliver-first: the request was not the stranger's first private message, so their first
        // real one is still let through (and pushed).
        let prefs = crate::notifications::pm_prefs_from_synced(&serde_json::from_str(r#"{"pmBlock":true}"#).unwrap());
        assert!(crate::notifications::pm_protect_stranger(&prefs, conn_id, "stranger2"));
        assert!(!crate::notifications::private_line_noted_for_test(user, conn_id, "stranger2"), "their first message still counts as the first");
        // Allow-listed: answered.
        assert_eq!(answers(&state, user, &conn, &mut ipc, ask("friend"), 6000).await.len(), 1);
        // Someone the user wrote to: answered.
        crate::irc::log_own_line(&state, user, conn_id, "pal", chrono::Utc::now().timestamp(), "me", "hi pal", "privmsg").await;
        assert_eq!(answers(&state, user, &conn, &mut ipc, ask("pal"), 6000).await.len(), 1);
        // An automatic notice (PM protection's "messages turned off" reply) is not talking to them.
        crate::irc::log_own_line(&state, user, conn_id, "noticed", chrono::Utc::now().timestamp(), "me", "turned off", "notice").await;
        assert!(answers(&state, user, &conn, &mut ipc, ask("noticed"), 2500).await.is_empty());
        // Someone the user asked for keys (/encrypt on): their CryptIRC's request is answered.
        assert_eq!(crate::e2e_bridge::request(&state, user, conn.clone(), "target3", &format!("{:032x}", 999), true).await, Ok(true));
        while ipc.try_recv().is_ok() {}
        assert_eq!(answers(&state, user, &conn, &mut ipc, ask("target3"), 6000).await.len(), 1);
        // While the preferences can't be read (vault locked), what they last showed counts …
        std::fs::write(&path, "not json").unwrap();
        assert!(answers(&state, user, &conn, &mut ipc, ask("stranger5"), 2500).await.is_empty());
        assert_eq!(answers(&state, user, &conn, &mut ipc, ask("friend"), 6000).await.len(), 1, "their allow list too");
        // … and after a restart, which networks protection is on for (kept on disk, no nicks).
        let guard = std::fs::read_to_string(tmp.join("notif_prefs").join("pmkey.pmguard.json")).unwrap();
        assert!(guard.contains("\"enabled\": true") && !guard.to_lowercase().contains("friend"), "{guard}");
        let vapid = crate::notifications::load_or_generate_vapid(tmp.to_str().unwrap()).unwrap();
        let restarted = crate::notifications::NotificationManager::new(tmp.to_str().unwrap(), vapid);
        let after = restarted.synced_pm_fallback(user).await.unwrap();
        assert!(crate::notifications::pm_protect_stranger(&after, conn_id, "friend"));
        // Protection off: a stranger is answered as before (this account keeps encryption off:
        // "setup"); the refused requests used none of the budgets (a new conversation with a
        // stranger only every 30 s).
        std::fs::write(&path, r#"{"pmBlock":false,"pmAllow":["Friend"]}"#).unwrap();
        let got = answers(&state, user, &conn, &mut ipc, ask("stranger1"), 6000).await;
        assert!(got.len() == 1 && got[0].contains(" S ") && got[0].ends_with("setup\x01"), "{got:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// P16: a key request from someone this account has a saved Signal session with, or has on
    /// PM protection's allow list, or allowed with caller-ID ACCEPT, is a known contact's: after
    /// /encrypt off and on again within five minutes they are not answered "busy".
    #[tokio::test]
    async fn bug5b_saved_sessions_allow_lists_and_accept_make_a_requester_known() {
        let tmp = std::env::temp_dir().join(format!("cryptirc-bug5b-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let state = ds52_state(tmp.to_str().unwrap()).await;
        let user = "bug5b-known";
        assert!(!crate::e2e_bridge::requester_is_contact(&state, user, "c-k", "Alice").await);
        state.e2e_store.store_session(user, "@c-k:alice", "sealed-session").await.unwrap();
        assert!(crate::e2e_bridge::requester_is_contact(&state, user, "c-k", "Alice").await, "a saved session");
        assert!(!crate::e2e_bridge::requester_is_contact(&state, user, "c-other", "alice").await, "only on that network");
        assert!(!crate::e2e_bridge::requester_is_contact(&state, user, "c-k", "carol").await);
        let allow = crate::notifications::NotifPrefsPatch {
            pm_protect: Some(crate::notifications::PmProtect { enabled: true, cooldown_hours: 24, deliver_first: true, allow: vec!["Carol".into()], off: false }), ..Default::default() };
        state.notifier.update_prefs(user, allow, || true).await.unwrap();
        assert!(crate::e2e_bridge::requester_is_contact(&state, user, "c-k", "carol").await, "PM protection's allow list (push copy)");
        // The synced preferences (push off): the global list, or a network's own list when it overrides.
        let user2 = "bug5b-prefs";
        let path = crate::user_secret_path(&state, user2, crate::UserSecretSlot::Preferences).with_extension("json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, r#"{"pmAllow":["Frank"],"pmNet":{"c-own":{"override":true,"allowList":["gina"]}}}"#).unwrap();
        assert!(crate::e2e_bridge::requester_is_contact(&state, user2, "c-k", "frank").await);
        assert!(!crate::e2e_bridge::requester_is_contact(&state, user2, "c-k", "gina").await);
        assert!(crate::e2e_bridge::requester_is_contact(&state, user2, "c-own", "gina").await);
        assert!(!crate::e2e_bridge::requester_is_contact(&state, user2, "c-own", "frank").await, "the network's own list overrides");
        let mut c = test_conn();
        crate::e2e_bridge::note_accept_command(&mut c, "Dave,erin");
        assert!(crate::e2e_bridge::accepted_for_test(&c, "dave") && crate::e2e_bridge::accepted_for_test(&c, "erin"));
        crate::e2e_bridge::note_accept_command(&mut c, "-dave");
        assert!(!crate::e2e_bridge::accepted_for_test(&c, "dave") && crate::e2e_bridge::accepted_for_test(&c, "erin"));
        // decide() counts all of them as known.
        let src = include_str!("e2e_bridge.rs");
        assert!(src.contains("let contact = explicit || has_saved_session(state, username, &own_conn, from).await || pm_allow_listed_any(&pm, &own_conn, from);"));
        assert!(src.contains("let mut known = contact || c.e2e_bridge.known_contact(&folded) || c.e2e_bridge.accepted.contains(&folded);"));
        let main = include_str!("main.rs");
        assert!(main.contains("e2e_bridge::note_accept_command(&mut c, &out.params[0]);"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ── R3-S: push notifications (one per message; PM Protection agrees with the browser) ──

    /// A connection of `user` (nick `me`) with push on (captured, not sent) and `prefs` applied.
    async fn r3s_setup(user: &str, prefs: crate::notifications::NotifPrefsPatch)
        -> (crate::AppState, Arc<Mutex<IrcConnection>>, std::path::PathBuf)
    {
        let tmp = std::env::temp_dir().join(format!("cryptirc-r3s-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let state = ds52_state(tmp.to_str().unwrap()).await;
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        state.notifier.capture_pushes();
        state.notifier.update_prefs(user, prefs, || true).await.unwrap();
        let conn = r3s_conn(&state, user, "c-r3s-1");
        (state, conn, tmp)
    }
    fn r3s_conn(state: &crate::AppState, user: &str, conn_id: &str) -> Arc<Mutex<IrcConnection>> {
        let mut c = test_conn();
        c.conn_id = conn_id.into();
        c.nick = "me".into();
        let conn = Arc::new(Mutex::new(c));
        state.connections.insert(conn_id.into(), conn.clone());
        state.conn_owners.insert(conn_id.into(), user.into());
        conn
    }
    fn r3s_on() -> crate::notifications::NotifPrefsPatch {
        crate::notifications::NotifPrefsPatch { enabled: Some(true), trigger: Some("mentions_and_dms".into()), ..Default::default() }
    }
    fn r3s_protect(cooldown_hours: u32) -> crate::notifications::NotifPrefsPatch {
        crate::notifications::NotifPrefsPatch {
            pm_protect: Some(crate::notifications::PmProtect { enabled: true, cooldown_hours, deliver_first: true, allow: vec![], off: false }),
            ..r3s_on()
        }
    }
    /// Feed IRC lines as the daemon delivers them live.
    async fn r3s_feed(state: &crate::AppState, user: &str, conn: &Arc<Mutex<IrcConnection>>, lines: &[String]) {
        let conn_id = conn.lock().await.conn_id.clone();
        for l in lines {
            dispatch_line(state, user, &conn_id, conn, l, false, false, chrono::Utc::now().timestamp()).await.unwrap();
        }
    }
    /// The pushes decided so far ("<title> | <body>"), once the push queues decided everything
    /// submitted (R4FX-S, REVIEW-R4-B T-1: no fixed sleep).
    async fn r3s_pushes(state: &crate::AppState) -> Vec<String> {
        state.notifier.settled().await;
        state.notifier.captured_pushes().iter()
            .map(|p| format!("{} | {}", p["title"].as_str().unwrap_or(""), p["body"].as_str().unwrap_or(""))).collect()
    }
    /// The user is at the keyboard (a connected, non-idle session) or away.
    fn r3s_active(state: &crate::AppState, user: &str, active: bool) {
        state.active_sessions.entry(user.to_string()).or_insert_with(|| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
            .store(usize::from(active), std::sync::atomic::Ordering::Release);
    }
    fn r3s_b64(b: &[u8]) -> String { use base64::Engine; base64::engine::general_purpose::STANDARD.encode(b) }
    /// A Signal message line; `s` = the v3 piece descriptor of one piece of a split message.
    fn r3s_signal(n: u64, s: Option<(&str, u64, u64)>) -> String {
        let mut env = serde_json::json!({ "h": { "d": "B".repeat(44), "p": 0, "n": n }, "c": r3s_b64(&[n as u8; 60]) });
        if let Some((id, i, count)) = s { env["s"] = serde_json::json!([id, i, count]); }
        format!("[e2edm2]{}", r3s_b64(env.to_string().as_bytes()))
    }
    /// A shared-key line; `s` as above (v3), else a v2 line.
    fn r3s_psk(t: u64, s: Option<(&str, u64, u64)>) -> String {
        let mut env = serde_json::json!({ "v": 2, "t": t, "n": r3s_b64(&[7u8; 12]), "c": r3s_b64(&[t as u8; 48]) });
        if let Some((id, i, count)) = s { env["v"] = 3.into(); env["s"] = serde_json::json!([id, i, count]); }
        format!("sd8~{}", r3s_b64(env.to_string().as_bytes()))
    }

    /// R3-S #1: a long encrypted message travels as several lines (v3 pieces, after the X3DH
    /// setup of a first message). It used to push once per line ("I got a lot of notifications
    /// and then one message"); now once per message. The same for a shared-key channel.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3s_a_split_encrypted_message_pushes_once() {
        let user = "r3s-pieces";
        let (state, conn, tmp) = r3s_setup(user, crate::notifications::NotifPrefsPatch { trigger: Some("all_messages".into()), ..r3s_on() }).await;
        for w in [r3s_signal(1, Some(("AAAAAAAAAAAA", 0, 3))), r3s_psk(1_700_000_000, Some(("AAAAAAAAAAAA", 1, 3)))] {
            assert!(crate::e2e_wire_structure_ok(&w), "test wire must pass the server's own check: {w}");
        }
        let mut lines: Vec<String> = (1..=3).map(|i| format!(":bob!u@h PRIVMSG me :[e2ex3dh]~abcd~{i}~3~{}", "QUJD".repeat(20))).collect();
        lines.extend((0..4).map(|i| format!(":bob!u@h PRIVMSG me :{}", r3s_signal(i, Some(("Zm9vYmFyYmF6", i, 4))))));
        r3s_feed(&state, user, &conn, &lines).await;
        assert_eq!(r3s_pushes(&state).await, vec!["CryptIRC — DM from bob | <bob> 🔒 Encrypted message"]);

        // A shared-key channel: three pieces of one message from carol.
        {
            let mut c = conn.lock().await;
            c.channels.insert("#sec".into(), ChannelState { name: "#sec".into(), topic: String::new(), names: vec!["me".into(), "carol".into()], key: None });
        }
        let lines: Vec<String> = (0..3).map(|i| format!(":carol!u@h PRIVMSG #sec :{}", r3s_psk(1_700_000_000 + i, Some(("cXV1eHF1dXhx", i, 3))))).collect();
        r3s_feed(&state, user, &conn, &lines).await;
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.len(), 2, "{pushes:?}");
        assert!(pushes[1].ends_with("<carol> 🔒 Encrypted message"), "{pushes:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Highlight words push like mentions ("Mentions only"), matched as the app matches them
    /// (any case, anywhere, IRC formatting ignored), never inside an encrypted line's wire
    /// text, and not while the vault is locked: the words are dropped then until an unlock
    /// reads them again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn highlight_words_push_like_mentions_while_the_vault_is_open() {
        let user = "hl-words";
        let (state, conn, tmp) = r3s_setup(user, crate::notifications::NotifPrefsPatch { trigger: Some("mentions_only".into()), ..r3s_on() }).await;
        {
            let mut c = conn.lock().await;
            for ch in ["#dev", "#sec"] {
                c.channels.insert(ch.into(), ChannelState { name: ch.into(), topic: String::new(), names: vec!["me".into(), "alice".into()], key: None });
            }
        }
        let mut fields = serde_json::Map::new();
        fields.insert("highlightWords".into(), serde_json::json!(["Deploy", "  ", "sd8", "deploy"]));
        state.notifier.note_highlight_words(user, state.notifier.highlight_session(user), &fields);
        r3s_feed(&state, user, &conn, &[
            ":alice!u@h PRIVMSG #dev :the \x02DEP\x02\x0304,01LOY\x03 is done".to_string(),
            ":bob!u@h PRIVMSG #dev :nothing to see".to_string(),
            format!(":carol!u@h PRIVMSG #sec :{}", r3s_psk(1_700_000_000, None)),
        ]).await;
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.len(), 1, "{pushes:?}");
        assert!(pushes[0].contains("<alice>") && pushes[0].contains("is done"), "{pushes:?}");

        // Locked: no highlight push, and the words are gone until the next unlock reads them.
        crate::notifications::test_vault_locked(user, true);
        r3s_feed(&state, user, &conn, &[":dave!u@h PRIVMSG #dev :deploy again".to_string()]).await;
        state.notifier.settled().await;   // decided while locked
        crate::notifications::test_vault_locked(user, false);
        r3s_feed(&state, user, &conn, &[":erin!u@h PRIVMSG #dev :deploy once more".to_string()]).await;
        assert_eq!(r3s_pushes(&state).await.len(), 1);
        state.notifier.note_highlight_words(user, state.notifier.highlight_session(user), &fields);
        r3s_feed(&state, user, &conn, &[":frank!u@h PRIVMSG #dev :deploy at last".to_string()]).await;
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.len(), 2, "{pushes:?}");
        assert!(pushes[1].contains("<frank>"), "{pushes:?}");
        // A plain line that merely starts with "[e2e" matches, as it does in the app.
        r3s_feed(&state, user, &conn, &[":jill!u@h PRIVMSG #dev :[e2e] deploy tonight".to_string(),
            ":kate!u@h PRIVMSG #dev :[e2edm-notes] deploy too".to_string()]).await;
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.len(), 4, "{pushes:?}");
        assert!(pushes[2].contains("<jill>") && pushes[3].contains("<kate>"), "{pushes:?}");
        // Plain lines, not called encrypted (an ambiguous start shows no text).
        assert!(!pushes[2].contains("Encrypted message") && pushes[2].contains("New message"), "{pushes:?}");
        // A readable line in a chat this account encrypts: no highlight push.
        crate::notifications::test_encrypted_chat(user, "#sec");
        r3s_feed(&state, user, &conn, &[":ivan!u@h PRIVMSG #sec :plain deploy in an encrypted channel".to_string()]).await;
        assert_eq!(r3s_pushes(&state).await.len(), 4);
        // No words: nothing but real mentions.
        state.notifier.note_highlight_words(user, state.notifier.highlight_session(user), &serde_json::Map::new());
        r3s_feed(&state, user, &conn, &[":gina!u@h PRIVMSG #dev :deploy?".to_string(), ":hank!u@h PRIVMSG #dev :me: hi".to_string()]).await;
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.len(), 5, "{pushes:?}");
        assert!(pushes[4].contains("<hank>"), "{pushes:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Highlight words are taken only from preferences read while the vault is unlocked: an old
    /// unencrypted preferences file read while it is locked gives none; the same read after
    /// the unlock does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn highlight_words_never_come_from_a_read_while_locked() {
        let tmp = std::env::temp_dir().join(format!("cryptirc-hl-locked-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let state = ds52_state(tmp.to_str().unwrap()).await;
        let user = "hl-locked";
        let legacy = crate::user_secret_path(&state, user, crate::UserSecretSlot::Preferences).with_extension("json");
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, r#"{"highlightWords":["deploy"]}"#).unwrap();
        let _ = crate::e2e_bridge::pm_copies(&state, user).await;
        assert!(!state.notifier.holds_highlight_words(user), "read while locked: not kept");
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        let _ = crate::e2e_bridge::pm_copies(&state, user).await;
        assert!(state.notifier.holds_highlight_words(user), "read while unlocked: kept");
        state.crypto.lock(user).await;
        state.notifier.forget_highlight_words(user);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// An old unencrypted preferences file moves into the vault at an unlock: the clear file is
    /// gone, the settings read the same from the vault, and nothing in clear is left to read
    /// while the vault is locked again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn old_clear_preferences_move_into_the_vault_at_unlock() {
        let tmp = std::env::temp_dir().join(format!("cryptirc-prefs-mig-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let state = ds52_state(tmp.to_str().unwrap()).await;
        let user = "prefs-mig";
        let legacy = crate::user_secret_path(&state, user, crate::UserSecretSlot::Preferences).with_extension("json");
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, r#"{"highlightWords":["deploy"],"pmBlock":true}"#).unwrap();
        crate::migrate_legacy_preferences(&state, user).await;
        assert!(legacy.exists(), "locked: nothing moves");
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        crate::migrate_legacy_preferences(&state, user).await;
        assert!(!legacy.exists(), "the clear file is gone");
        let fields = crate::preferences::load(&state, user).await.unwrap();
        assert_eq!(fields.get("highlightWords"), Some(&serde_json::json!(["deploy"])));
        assert_eq!(fields.get("pmBlock"), Some(&serde_json::json!(true)));
        state.crypto.lock(user).await;
        assert!(crate::preferences::load(&state, user).await.is_err(), "locked: nothing readable");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Pushed as the app alerts: a channel mention older than a minute (the app takes it for
    /// playback) or inside a bouncer's own playback brackets pushes nothing; a private message
    /// a minute and a half old (an app in the background) still does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn playback_and_old_channel_lines_never_push() {
        let user = "push-playback";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        {
            let mut c = conn.lock().await;
            c.channels.insert("#dev".into(), ChannelState { name: "#dev".into(), topic: String::new(), names: vec!["me".into(), "alice".into()], key: None });
            c.channels.insert("#other".into(), ChannelState { name: "#other".into(), topic: String::new(), names: vec!["me".into(), "erin".into()], key: None });
        }
        let at = |secs_ago: i64| (chrono::Utc::now() - chrono::Duration::seconds(secs_ago)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        r3s_feed(&state, user, &conn, &[
            format!("@time={} :alice!u@h PRIVMSG #dev :me: an old mention", at(90)),
            ":***!znc@znc.in PRIVMSG #dev :Buffer Playback...".to_string(),
            ":bob!u@h PRIVMSG #dev :me: replayed by the bouncer".to_string(),
            ":erin!u@h PRIVMSG #other :me: live in another channel meanwhile".to_string(),
            ":***!znc@znc.in PRIVMSG #dev :Playback Complete.".to_string(),
            "@time=not-a-time :frank!u@h PRIVMSG #dev :me: an unreadable stamp".to_string(),
            format!("@time={} :carol!u@h PRIVMSG me :a private message from a while ago", at(90)),
            ":dave!u@h PRIVMSG #dev :me: a live mention".to_string(),
        ]).await;
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.len(), 3, "{pushes:?}");
        assert!(pushes[0].contains("<erin>") && pushes[1].contains("<carol>") && pushes[2].contains("<dave>"), "{pushes:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R3-S #1: older (v2) pieces and several short encrypted messages carry no piece marker
    /// the server can see: a burst from one sender in one conversation pushes once. So do the
    /// lines of one long ordinary message that a client split (at most 4, ~0.5 s apart).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3s_a_burst_from_one_sender_pushes_once() {
        let user = "r3s-burst";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let lines: Vec<String> = (1..=3).map(|i| format!(":bob!u@h PRIVMSG me :{}", r3s_signal(i, None))).collect();
        r3s_feed(&state, user, &conn, &lines).await;
        assert_eq!(r3s_pushes(&state).await, vec!["CryptIRC — DM from bob | <bob> 🔒 Encrypted message"]);
        // Another sender is not held back by bob's burst.
        r3s_feed(&state, user, &conn, &[format!(":dave!u@h PRIVMSG me :{}", r3s_signal(9, None))]).await;
        assert_eq!(r3s_pushes(&state).await.len(), 2);
        // Plain text split into 4 lines by the sender's client: one push, with the first line.
        let lines: Vec<String> = (1..=4).map(|i| format!(":erin!u@h PRIVMSG me :part {i} of a long message")).collect();
        r3s_feed(&state, user, &conn, &lines).await;
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.len(), 3, "{pushes:?}");
        assert_eq!(pushes[2], "CryptIRC — DM from erin | <erin> part 1 of a long message");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A browser on an older CryptIRC saves Appearance without the switches it does not know
    /// (read-out, emoji button, sound and pop-up switches): the stored values are kept, in the
    /// file and in what every session is sent; a save that has them still changes them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn appearance_save_keeps_switches_an_older_browser_does_not_know() {
        let user = "a11y-appear";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, _socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        let file = std::path::PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(user)).join("appearance.json");
        let stored = || serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let sent = |rx: &mut tokio::sync::broadcast::Receiver<crate::ServerEvent>| {
            let mut last = None;
            while let Ok(event) = rx.try_recv() {
                if let crate::ServerEvent::Appearance { settings } = event { last = Some(serde_json::from_str::<serde_json::Value>(&settings).unwrap()); }
            }
            last.expect("the save is sent to the account's sessions")
        };
        // An up-to-date browser turns read-out, the emoji button and the PM sound off.
        let current = serde_json::json!({"theme":"arctic","chatSize":13,"srAnnounce":false,"barEmojiD":false,"barEmojiM":false,
            "soundPM":false,"soundMention":true,"desktopNotif":false,"notifSound":"chime","notifSoundUrl":""});
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: current.to_string(), req: None }, user, &state, &tx, crate::CommandSource::Mcp).await;
        assert_eq!(stored()["srAnnounce"], false);
        let _ = sent(&mut rx);
        // A tab still on the older version changes the font size: its save has none of them.
        let older = serde_json::json!({"theme":"arctic","chatSize":15});
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: older.to_string(), req: None }, user, &state, &tx, crate::CommandSource::Mcp).await;
        for (saved, what) in [(stored(), "stored"), (sent(&mut rx), "sent")] {
            assert_eq!(saved["chatSize"], 15, "{what}: the change itself is saved");
            for key in ["srAnnounce", "barEmojiD", "barEmojiM", "soundPM", "desktopNotif"] {
                assert_eq!(saved[key], false, "{what}: {key} stays as it was");
            }
            assert_eq!(saved["soundMention"], true);
            assert_eq!(saved["notifSound"], "chime");
        }
        // A save that carries the switch changes it.
        let on = serde_json::json!({"theme":"arctic","chatSize":15,"srAnnounce":true});
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: on.to_string(), req: None }, user, &state, &tx, crate::CommandSource::Mcp).await;
        assert_eq!(stored()["srAnnounce"], true);
        assert_eq!(stored()["soundPM"], false, "the others are still kept");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The switches (read-out, sounds, pop-ups, the emoji button) have room of their own: with the
    /// rest of the appearance settings nearly at its 4 KB, turning read-out off is still stored and
    /// sent out; the rest over 4 KB is still refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn appearance_switches_fit_however_full_the_rest_is() {
        let user = "a11y-appear-full";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        let file = std::path::PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(user)).join("appearance.json");
        let mut rest = serde_json::json!({"theme":"arctic","bgUrl":""});
        let pad = 4090 - serde_json::to_string(&rest).unwrap().len();
        rest["bgUrl"] = serde_json::Value::String(format!("https://e.example/{}", "a".repeat(pad - 18)));
        assert!(serde_json::to_string(&rest).unwrap().len() <= 4096);
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: rest.to_string(), req: Some(1) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut off = rest.clone();
        off["srAnnounce"] = serde_json::Value::Bool(false);
        off["_ks"] = serde_json::json!({"srAnnounce": 1_900_000_000_000u64});
        assert!(off.to_string().len() > 4096, "the whole is over 4 KB");
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: off.to_string(), req: Some(2) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let stored: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(stored["srAnnounce"], false, "the switch is stored");
        let mut sent = false;
        while let Ok(event) = rx.try_recv() { if let crate::ServerEvent::Appearance { settings } = event { if settings.contains("\"srAnnounce\":false") { sent = true; } } }
        assert!(sent, "and sent out to the sessions");
        let mut refused = Vec::new();
        while let Ok(event) = socket.try_recv() { let j = serde_json::to_string(&event).unwrap(); if j.contains("save_refused") { refused.push(j); } }
        assert!(refused.is_empty(), "{refused:?}");
        // The rest itself over 4 KB is still refused.
        let mut big = rest.clone();
        big["bgUrl"] = serde_json::Value::String(format!("https://e.example/{}", "a".repeat(4200)));
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: big.to_string(), req: Some(3) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut refused = false;
        while let Ok(event) = socket.try_recv() { if serde_json::to_string(&event).unwrap().contains("\"req\":3") { refused = true; } }
        assert!(refused, "the rest over 4 KB is refused");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The custom sound link counts with the other settings (4 KB), not in the switches' own room:
    /// with a long link stored, turning read-out off still fits; a link that makes the other
    /// settings go over 4 KB is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn appearance_sound_link_counts_with_the_other_settings() {
        let user = "a11y-appear-link";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(16);
        let file = std::path::PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(user)).join("appearance.json");
        let stored = || serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let switches = serde_json::json!({"srAnnounce":true,"barEmojiD":true,"barEmojiM":false,"soundPM":true,"soundMention":true,"desktopNotif":true,"notifSound":"custom",
            "_ks":{"srAnnounce":1_700_000_000_000u64,"barEmojiD":1_700_000_000_000u64,"barEmojiM":1_700_000_000_000u64,"soundPM":1_700_000_000_000u64,"soundMention":1_700_000_000_000u64,"desktopNotif":1_700_000_000_000u64,"notifSound":1_700_000_000_000u64,"notifSoundUrl":1_700_000_000_000u64}});
        let mut base = switches.clone();
        base["theme"] = serde_json::json!("arctic");
        base["notifSoundUrl"] = serde_json::json!(format!("https://sounds.example/{}.mp3", "a".repeat(3900)));
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: base.to_string(), req: Some(1) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        assert!(stored()["notifSoundUrl"].as_str().is_some_and(|l| l.len() > 3900), "the long link is stored");
        let mut off = base.clone();
        off["srAnnounce"] = serde_json::json!(false);
        off["_ks"]["srAnnounce"] = serde_json::json!(1_900_000_000_000u64);
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: off.to_string(), req: Some(2) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        assert_eq!(stored()["srAnnounce"], false, "read-out off fits beside the long link");
        while socket.try_recv().is_ok() {}
        let mut long = off.clone();
        long["notifSoundUrl"] = serde_json::json!(format!("https://sounds.example/{}.mp3", "b".repeat(4300)));
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: long.to_string(), req: Some(3) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut refused = false;
        while let Ok(event) = socket.try_recv() { if serde_json::to_string(&event).unwrap().contains("\"req\":3") { refused = true; } }
        assert!(refused && stored()["notifSoundUrl"].as_str().is_some_and(|l| l.contains("aaaa")), "a link over the other settings' 4 KB is refused");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Two devices save Appearance at once: one stores a long sound link, the other (not having
    /// seen it) a large background and read-out off. Each fits alone; merged, the other settings
    /// would go over 4 KB. The switch part of the second save is still stored (read-out off reaches
    /// every device); only its other settings are refused, and the browser is told so. The sound
    /// choice goes only with its link (never "Custom" without it).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn appearance_switches_are_stored_when_the_merge_is_too_large() {
        let user = "a11y-appear-race";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(32);
        let mut rx = state.user_subscribe(user);
        let file = std::path::PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(user)).join("appearance.json");
        let stored = || serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let link = format!("https://sounds.example/{}.mp3", "a".repeat(2500));
        // Device one: a long custom sound link (newer).
        let one = serde_json::json!({"theme":"arctic","srAnnounce":true,"notifSound":"custom","notifSoundUrl":link,
            "_ks":{"srAnnounce":1000,"notifSound":5000,"notifSoundUrl":5000}});
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: one.to_string(), req: Some(1) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        assert_eq!(stored()["notifSoundUrl"], serde_json::json!(link));
        while rx.try_recv().is_ok() {}
        while socket.try_recv().is_ok() {}
        // Device two: a large background and read-out off, its sound choice older.
        let two = serde_json::json!({"theme":"arctic","bgUrl":format!("https://bg.example/{}.png","b".repeat(2500)),"srAnnounce":false,"notifSound":"lounge","notifSoundUrl":"",
            "_ks":{"srAnnounce":9000,"notifSound":2000,"notifSoundUrl":2000}});
        assert!(serde_json::to_string(&two).unwrap().len() < 4096, "fits alone");
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: two.to_string(), req: Some(2) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let after = stored();
        assert_eq!(after["srAnnounce"], false, "read-out off is stored");
        assert_eq!(after["notifSoundUrl"], serde_json::json!(link), "the newer link stays");
        assert_eq!(after["notifSound"], "custom", "with its sound choice");
        assert!(after.get("bgUrl").is_none(), "the other settings over 4 KB are not stored");
        let mut sent = false;
        while let Ok(event) = rx.try_recv() { if let crate::ServerEvent::Appearance { settings } = event { if settings.contains("\"srAnnounce\":false") { sent = true; } } }
        assert!(sent, "read-out off is sent out to the account's sessions");
        let mut told = None;
        while let Ok(event) = socket.try_recv() { let j = serde_json::to_string(&event).unwrap(); if j.contains("save_refused") && j.contains("\"req\":2") { told = Some(j); } }
        assert!(told.is_some_and(|j| j.contains("partly saved")), "the browser is told the other settings were not saved");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// An appearance save the server cannot store is not sent out as if it were (another browser
    /// would take read-out "off" as synced while a fresh one later loads the old "on"): the asking
    /// socket is told, numbered with its request id; nothing goes to the account's sessions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn appearance_save_that_cannot_be_stored_is_not_sent_out() {
        let user = "a11y-appear-fail";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        // The place the copy is stored in cannot be written (a folder of that name is in the way).
        let file = std::path::PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(user)).join("appearance.json");
        std::fs::create_dir_all(&file).unwrap();
        let off = serde_json::json!({"theme":"arctic","srAnnounce":false});
        crate::handle_command(crate::ClientMessage::SaveAppearance { settings: off.to_string(), req: Some(21) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut others = Vec::new();
        while let Ok(event) = rx.try_recv() { others.push(serde_json::to_string(&event).unwrap()); }
        assert!(others.iter().all(|e| !e.contains("\"type\":\"appearance\"")), "sent out as saved: {others:?}");
        let mut mine = Vec::new();
        while let Ok(event) = socket.try_recv() { mine.push(serde_json::to_string(&event).unwrap()); }
        assert!(mine.iter().any(|e| e.contains("\"type\":\"error\"") && e.contains("Appearance not saved")), "{mine:?}");
        assert!(mine.iter().any(|e| e.contains("\"type\":\"save_refused\"") && e.contains("\"what\":\"appearance\"") && e.contains("\"req\":21")), "{mine:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Each switch has its own change stamp (`_ks`): a save that changes something else from a
    /// browser that has not seen the newest change of a switch (the font, from a computer, after
    /// a phone turned read-out off) keeps the switch and its stamp; a newer change of it wins; a
    /// save without stamps (an older browser) keeps them too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn appearance_save_keeps_newer_switch_changes_by_their_stamps() {
        let user = "a11y-appear-ks";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, _socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        let file = std::path::PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(user)).join("appearance.json");
        let stored = || serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let save = |v: serde_json::Value| crate::handle_command(crate::ClientMessage::SaveAppearance { settings: v.to_string(), req: None }, user, &state, &tx, crate::CommandSource::Mcp);
        let last_sent = |rx: &mut tokio::sync::broadcast::Receiver<crate::ServerEvent>| {
            let mut last = None;
            while let Ok(event) = rx.try_recv() {
                if let crate::ServerEvent::Appearance { settings } = event { last = Some(serde_json::from_str::<serde_json::Value>(&settings).unwrap()); }
            }
            last.expect("the save is sent to the account's sessions")
        };
        save(serde_json::json!({"chatSize":13,"srAnnounce":true,"soundPM":true,"_ts":100,"_ks":{"srAnnounce":100,"soundPM":100}})).await;
        // The phone turns read-out off (its stamp 200).
        save(serde_json::json!({"chatSize":13,"srAnnounce":false,"soundPM":true,"_ts":100,"_ks":{"srAnnounce":200,"soundPM":100}})).await;
        let _ = last_sent(&mut rx);
        // The computer, not having seen it, changes the font with read-out still on (stamp 100).
        save(serde_json::json!({"chatSize":16,"srAnnounce":true,"soundPM":false,"_ts":300,"_ks":{"srAnnounce":100,"soundPM":300}})).await;
        for (saved, what) in [(stored(), "stored"), (last_sent(&mut rx), "sent")] {
            assert_eq!(saved["chatSize"], 16, "{what}: the font change is saved");
            assert_eq!(saved["srAnnounce"], false, "{what}: the newer read-out choice stays");
            assert_eq!(saved["_ks"]["srAnnounce"], 200, "{what}: with its stamp");
            assert_eq!(saved["soundPM"], false, "{what}: a newer change of another switch is saved");
            assert_eq!(saved["_ks"]["soundPM"], 300);
        }
        // A newer change of the switch itself wins.
        save(serde_json::json!({"chatSize":16,"srAnnounce":true,"soundPM":false,"_ts":300,"_ks":{"srAnnounce":400,"soundPM":300}})).await;
        assert_eq!(stored()["srAnnounce"], true);
        // A save without stamps (an older browser) changes the font but not stamped switches.
        save(serde_json::json!({"chatSize":18,"srAnnounce":false,"soundPM":true})).await;
        let saved = stored();
        assert_eq!(saved["chatSize"], 18);
        assert_eq!((saved["srAnnounce"].clone(), saved["soundPM"].clone()), (serde_json::json!(true), serde_json::json!(false)), "stamped switches are kept");
        assert_eq!(saved["_ks"]["srAnnounce"], 400, "the stamps are kept");
        assert_eq!(saved["_ks"]["soundPM"], 300);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// An AI key save is confirmed by its own request id, to the socket that asked only: every
    /// session gets the list of services with a key; that socket also gets it numbered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ai_key_save_is_confirmed_by_its_own_request_id() {
        let user = "a11y-aikey";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        crate::handle_command(crate::ClientMessage::SaveAiKey { provider: "deepseek".into(), key: "sk-test-key".into(), req: Some(5) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut plain = None;
        while let Ok(event) = rx.try_recv() {
            if let crate::ServerEvent::AiKeysSet { req, providers } = &event { plain = Some((*req, providers.clone())); }
        }
        let (req, providers) = plain.expect("every session gets the list");
        assert_eq!(req, None, "only the asking socket gets the id");
        assert!(providers.iter().any(|p| p == "deepseek"), "{providers:?}");
        let mut mine = None;
        while let Ok(event) = socket.try_recv() {
            if let crate::ServerEvent::AiKeysSet { req, .. } = &event { mine = Some((*req, serde_json::to_string(&event).unwrap())); }
        }
        let (req, json) = mine.expect("the asking socket gets its confirmation");
        assert_eq!(req, Some(5));
        assert!(json.contains("\"req\":5"), "{json}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A refused Bots or AI-key save is told to the socket that asked only (numbered with its
    /// request id), never to the account's other sessions: a tab with a save of its own waiting
    /// would take another device's refusal for its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refused_saves_go_to_the_asking_socket_only() {
        let user = "a11y-refused";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        crate::handle_command(crate::ClientMessage::SaveBotConfig { config: "not a config".into(), req: Some(11) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        crate::handle_command(crate::ClientMessage::SaveAiKey { provider: "deepseek".into(), key: "k".repeat(40000), req: Some(12) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut others = Vec::new();
        while let Ok(event) = rx.try_recv() { others.push(serde_json::to_string(&event).unwrap()); }
        assert!(others.iter().all(|e| !e.contains("Bot config") && !e.contains("AI key")), "another session was told: {others:?}");
        let mut mine = Vec::new();
        while let Ok(event) = socket.try_recv() { mine.push(serde_json::to_string(&event).unwrap()); }
        assert!(mine.iter().any(|e| e.contains("\"type\":\"error\"") && e.contains("Bot config rejected")), "{mine:?}");
        assert!(mine.iter().any(|e| e.contains("\"type\":\"save_refused\"") && e.contains("\"what\":\"bot_config\"") && e.contains("\"req\":11")), "{mine:?}");
        assert!(mine.iter().any(|e| e.contains("\"type\":\"save_refused\"") && e.contains("\"what\":\"ai_key\"") && e.contains("\"req\":12") && e.contains("too long")), "{mine:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Loading Appearance for an account with none saved gets an explicit answer (an empty copy):
    /// a fresh browser waits for the saved read-out switch, or this answer, before it reads any
    /// message out (the switch defaults to on).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn appearance_load_with_nothing_saved_says_so() {
        let user = "a11y-noappear";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        crate::handle_command(crate::ClientMessage::LoadAppearance {}, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut got = Vec::new();
        while let Ok(event) = socket.try_recv() { got.push(serde_json::to_string(&event).unwrap()); }
        while let Ok(event) = rx.try_recv() { got.push(serde_json::to_string(&event).unwrap()); }
        assert!(got.iter().any(|e| e == "{\"type\":\"appearance\",\"settings\":\"\"}"), "no answer: {got:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A bot-config save is confirmed by its own request id: the copy the server sends back after
    /// the save carries it, a copy sent for a load does not (so a browser never takes a load reply,
    /// or another save, for the confirmation of its own).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bot_config_save_is_confirmed_by_its_own_request_id() {
        let user = "a11y-botsave";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        crate::handle_command(crate::ClientMessage::SaveBotConfig { config: "{}".into(), req: Some(9) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        // Every session (another tab too) gets the plain copy, without the id.
        let mut plain = None;
        while let Ok(event) = rx.try_recv() {
            if let crate::ServerEvent::BotConfig { req, .. } = &event { plain = Some((*req, serde_json::to_string(&event).unwrap())); }
        }
        let (req, json) = plain.expect("the saved copy is sent out");
        assert_eq!(req, None, "only the asking socket gets the id");
        assert!(!json.contains("\"req\""), "{json}");
        // The asking socket also gets it numbered: its confirmation.
        let mut mine = None;
        while let Ok(event) = socket.try_recv() {
            if let crate::ServerEvent::BotConfig { req, .. } = &event { mine = Some((*req, serde_json::to_string(&event).unwrap())); }
        }
        let (req, json) = mine.expect("the asking socket gets its confirmation");
        assert_eq!(req, Some(9));
        assert!(json.contains("\"req\":9"), "{json}");
        // Each copy carries the config's generation; a later save's copies carry a higher one.
        let rev_of = |json: &str| serde_json::from_str::<serde_json::Value>(json).unwrap()["rev"].as_u64();
        let first = rev_of(&json).expect("the copy carries its generation");
        crate::handle_command(crate::ClientMessage::SaveBotConfig { config: "{}".into(), req: Some(10) }, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut second = None;
        while let Ok(event) = socket.try_recv() {
            if let crate::ServerEvent::BotConfig { .. } = &event { second = rev_of(&serde_json::to_string(&event).unwrap()); }
        }
        assert!(second.expect("a second confirmation") > first, "a later save's copy has a higher generation");
        while rx.try_recv().is_ok() {}
        crate::handle_command(crate::ClientMessage::LoadBotConfig {}, user, &state, &tx, crate::CommandSource::Mcp).await;
        let mut loaded = None;
        while let Ok(event) = rx.try_recv() {
            if let crate::ServerEvent::BotConfig { req, .. } = &event { loaded = Some((*req, serde_json::to_string(&event).unwrap())); }
        }
        let (req, json) = loaded.expect("a load answers with the copy");
        assert_eq!(req, None);
        assert!(!json.contains("\"req\""), "{json}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Appearance saves of one account take turns (read, merge, write, send out): a save waits
    /// while another holds the lock, so it never writes a copy read before the other was stored.
    /// The switches are never dropped to make a save fit: they have room of their own; a save
    /// whose other settings are over 4 KB is refused as a whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn appearance_saves_take_turns_and_never_drop_switches_to_fit() {
        let user = "a11y-appear-lock";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let (tx, mut socket) = tokio::sync::mpsc::channel(16);
        let mut rx = state.user_subscribe(user);
        let file = std::path::PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(user)).join("appearance.json");
        let stored = || serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&file).unwrap()).unwrap();
        let save = |v: serde_json::Value| crate::handle_command(crate::ClientMessage::SaveAppearance { settings: v.to_string(), req: None }, user, &state, &tx, crate::CommandSource::Mcp);
        save(serde_json::json!({"chatSize":13,"srAnnounce":false,"_ks":{"srAnnounce":200}})).await;
        // A font save from a browser that has not seen the read-out change waits for the lock.
        let lock = crate::appearance_lock(user);
        let guard = lock.lock().await;
        let font = save(serde_json::json!({"chatSize":16,"srAnnounce":true,"_ks":{"srAnnounce":100}}));
        tokio::pin!(font);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(250), &mut font).await.is_err(), "the save waits while another holds the lock");
        assert_eq!(stored()["chatSize"], 13, "nothing written meanwhile");
        drop(guard);
        font.await;
        assert_eq!((stored()["chatSize"].clone(), stored()["srAnnounce"].clone()), (serde_json::json!(16), serde_json::json!(false)));
        while rx.try_recv().is_ok() {}
        while socket.try_recv().is_ok() {}
        // Saves at the same moment: read-out stays off whatever order they finish in.
        for i in 0..8 {
            let off = save(serde_json::json!({"chatSize":16,"srAnnounce":false,"_ks":{"srAnnounce":300 + i * 10}}));
            let other = save(serde_json::json!({"chatSize":17 + i,"srAnnounce":true,"_ks":{"srAnnounce":100}}));
            tokio::join!(off, other);
            assert_eq!(stored()["srAnnounce"], false, "round {i}");
        }
        while rx.try_recv().is_ok() {}
        // Near the limit: an older browser's save (no switches) with the rest near 4 KB is stored,
        // and the switches kept from before stay (they have room of their own: never dropped).
        let pad = "x".repeat(4096 - 40);
        save(serde_json::json!({"chatSize":30,"pad":pad})).await;
        assert_eq!((stored()["chatSize"].clone(), stored()["srAnnounce"].clone()), (serde_json::json!(30), serde_json::json!(false)));
        while rx.try_recv().is_ok() {}
        while socket.try_recv().is_ok() {}
        // The rest itself over 4 KB: refused as a whole.
        let before = stored();
        save(serde_json::json!({"chatSize":31,"pad":"x".repeat(4200)})).await;
        assert_eq!(stored(), before, "refused: the stored copy (read-out off) is unchanged");
        let mut told = None;
        while let Ok(event) = socket.try_recv() { if let crate::ServerEvent::Error { message } = event { told = Some(message); } }
        assert!(told.is_some_and(|m| m.starts_with("Appearance not saved")), "the browser is told");
        assert!(!std::iter::from_fn(|| rx.try_recv().ok()).any(|e| matches!(e, crate::ServerEvent::Appearance { .. })), "nothing sent out");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A line of a history batch (chathistory / a bouncer's playback), of the daemon's backlog,
    /// or whose server time is over a minute before it arrived reaches the browser marked
    /// `history` (a screen reader never reads it out as new); a live line is not marked and its
    /// JSON carries no `history` key (unchanged on the wire).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn history_batch_and_backlog_lines_are_marked_for_the_browser() {
        let user = "a11y-history";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut rx = state.user_subscribe(user);
        r3s_feed(&state, user, &conn, &[
            ":irc.test BATCH +hist chathistory #chan".into(),
            "@batch=hist;msgid=h1 :bob!u@h PRIVMSG #chan :an old line".into(),
            ":irc.test BATCH -hist".into(),
            ":bob!u@h PRIVMSG #chan :a live line".into(),
            format!("@time={} :bob!u@h PRIVMSG #chan :an untagged late line",
                (chrono::Utc::now() - chrono::Duration::seconds(300)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            format!("@time={} :bob!u@h PRIVMSG #chan :a line a moment old",
                (chrono::Utc::now() - chrono::Duration::seconds(10)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        ]).await;
        let conn_id = conn.lock().await.conn_id.clone();
        // The daemon's backlog after a web restart (replayed, but news to the browser).
        dispatch_line(&state, user, &conn_id, &conn, ":bob!u@h PRIVMSG #chan :a backlog line", true, true,
            chrono::Utc::now().timestamp()).await.unwrap();
        // A stamp outside the range believed (it falls back to the receive time) is ambiguous.
        r3s_feed(&state, user, &conn, &[
            "@time=2001-01-01T00:00:00.000Z :bob!u@h PRIVMSG #chan :a line with an unusable stamp".into(),
        ]).await;
        // Right after a live registration the lines are live, on a direct connection and through
        // a bouncer alike: only playback the bouncer marks is catch-up.
        { let mut c = conn.lock().await; c.cap_ls_done = true; c.behind_bouncer = false; }
        r3s_feed(&state, user, &conn, &[
            ":irc.test 001 me :Welcome".into(),
            ":bob!u@h PRIVMSG #chan :right after connecting directly".into(),
        ]).await;
        { let mut c = conn.lock().await; c.behind_bouncer = true; }
        r3s_feed(&state, user, &conn, &[
            ":irc.test 001 me :Welcome".into(),
            ":bob!u@h PRIVMSG #chan :right after attaching to a bouncer".into(),
            // ZNC's own brackets round a conversation's buffer (no batch, no stamps).
            ":***!znc@znc.in PRIVMSG #chan :Buffer Playback...".into(),
            ":bob!u@h PRIVMSG #chan :played back between the marks".into(),
            ":***!znc@znc.in PRIVMSG #chan :Playback Complete.".into(),
            ":bob!u@h PRIVMSG #chan :new after the playback".into(),
            ":*status!znc@znc.in PRIVMSG me :You are currently disconnected from IRC.".into(),
            ":***!znc@znc.in PRIVMSG bob :Buffer Playback...".into(),
        ]).await;
        // A bracket never closed counts for a limited time only.
        { let mut c = conn.lock().await; c.bouncer_playback.since -= PLAYBACK_MAX_SECS + 1; }
        r3s_feed(&state, user, &conn, &[":bob!u@h PRIVMSG #chan :long after an unclosed mark".into()]).await;
        // ZNC set to another language words the marks differently.
        { let mut c = conn.lock().await; c.bouncer_playback = Default::default(); }
        r3s_feed(&state, user, &conn, &[
            ":***!znc@znc.in PRIVMSG #chan :Pufferwiedergabe...".into(),
            ":bob!u@h PRIVMSG #chan :played back, marked in another language".into(),
            ":***!znc@znc.in PRIVMSG #chan :Wiedergabe beendet.".into(),
            ":bob!u@h PRIVMSG #chan :new after the other-language marks".into(),
        ]).await;
        let mut seen = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let crate::ServerEvent::IrcMessage { ref text, history, replayed, .. } = event {
                seen.push((text.clone(), history, replayed, serde_json::to_string(&event).unwrap()));
            }
        }
        let find = |t: &str| seen.iter().find(|(x, ..)| x == t).cloned().unwrap_or_else(|| panic!("no event for {t}: {seen:?}"));
        let (_, history, replayed, json) = find("an old line");
        assert!(history && !replayed, "a history batch line is shown as usual but marked: {json}");
        assert!(json.contains("\"history\":true"));
        let (_, history, _, json) = find("a backlog line");
        assert!(history, "a backlog line is marked too: {json}");
        assert!(find("a line with an unusable stamp").1, "an unusable stamp counts as catch-up");
        assert!(!find("right after connecting directly").1, "a direct connection's lines after 001 are live");
        assert!(!find("right after attaching to a bouncer").1, "a bouncer's new lines are live too");
        assert!(find("Buffer Playback...").1 && find("Playback Complete.").1, "the bouncer's marks are not news");
        assert!(find("played back between the marks").1, "playback the bouncer marks is history");
        assert!(!find("new after the playback").1, "after the marks, lines are live again");
        assert!(find("You are currently disconnected from IRC.").1, "the bouncer's own modules are not news");
        assert!(!find("long after an unclosed mark").1, "an unclosed mark does not silence the chat for good");
        assert!(find("played back, marked in another language").1, "ZNC's marks in another language bracket playback too");
        assert!(!find("new after the other-language marks").1, "…and close it");
        let (_, history, _, json) = find("an untagged late line");
        assert!(history, "a line from five minutes before it arrived is marked: {json}");
        let (_, history, _, json) = find("a line a moment old");
        assert!(!history, "a line seconds old is live: {json}");
        let (_, history, replayed, json) = find("a live line");
        assert!(!history && !replayed);
        assert!(!json.contains("history"), "live traffic is unchanged on the wire: {json}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// BUG5-A (matrix P11 on Solanum): Solanum answers a labeled PRIVMSG to a person with its
    /// echo inside a `labeled-response` batch, even when the echo is the only reply. Our own
    /// reaction line arriving that way is our live echo (it confirms the click: a receipt for
    /// every device), not a bouncer's or chathistory's playback. A history batch still is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bug5a_own_reaction_echo_in_its_labeled_response_batch_is_confirmed() {
        use sha2::{Digest, Sha256};
        let user = "bug5a-label";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        state.auth.register(user, "", "TestOnly-Password-91!", None, false).await.unwrap();
        let reference = "AbCdEf0123456789";
        {
            let mut c = conn.lock().await;
            c.echo_message_enabled = true;
            c.reactions.labeled_response = true;
            crate::reactions::remember(&mut c, "bob", reference, false,
                Some(crate::reactions::Said { from: "bob", text: "pizza tonight?", kind: "privmsg", ts: chrono::Utc::now().timestamp() - 5, id: 3 }));
        }
        let mut rx = state.user_subscribe(user);
        let pending = std::path::PathBuf::from(&state.data_dir).join("users").join(crate::safe_username(user)).join("reaction-pending.json");
        // What reactions::send records for a click it hands to IRC with that label.
        let outstanding = |request: &str, wire: &str, label: &str| {
            let digest = format!("{:x}", Sha256::new().chain_update(b"bob").chain_update([0]).chain_update(wire.as_bytes()).finalize());
            serde_json::json!([{ "conn_id": "c-r3s-1", "request_id": request, "sent_at": chrono::Utc::now().timestamp_millis(),
                "digest": digest, "label": label }])
        };
        let receipt_of = |rx: &mut tokio::sync::broadcast::Receiver<crate::ServerEvent>| {
            let mut found = None;
            while let Ok(event) = rx.try_recv() {
                if let crate::ServerEvent::IrcReaction { own: true, receipt, .. } = event { found = Some(receipt.is_some()); }
            }
            found
        };
        let body = "hearted bob's \"pizza tonight?\"";
        let wire = format!("\x01ACTION {body}\x01");
        let label = format!("cr-{}", "a1".repeat(16));
        let request = uuid::Uuid::new_v4().to_string();
        std::fs::create_dir_all(pending.parent().unwrap()).unwrap();
        std::fs::write(&pending, outstanding(&request, &wire, &label).to_string()).unwrap();
        r3s_feed(&state, user, &conn, &[
            format!("@label={label} :solanum1.test BATCH +XTw labeled-response"),
            format!("@batch=XTw;msgid=m1 :me!u@h PRIVMSG bob :{wire}"),
            ":solanum1.test BATCH -XTw".into(),
        ]).await;
        assert_eq!(receipt_of(&mut rx), Some(true), "the echo in our labeled batch is a chip with its confirmation");
        assert!(!pending.exists() || !std::fs::read_to_string(&pending).unwrap().contains(&request), "the click is settled");
        let receipts = std::fs::read_to_string(pending.with_file_name("reaction-receipts.json")).unwrap_or_default();
        assert!(receipts.contains(&request), "the confirmation is stored for the account's other devices");
        // The same line in a history batch (chathistory / a bouncer's playback) confirms nothing.
        let take_back = "took back ❤️ from bob's \"pizza tonight?\"";
        let wire2 = format!("\x01ACTION {take_back}\x01");
        let request2 = uuid::Uuid::new_v4().to_string();
        std::fs::write(&pending, outstanding(&request2, &wire2, &label).to_string()).unwrap();
        r3s_feed(&state, user, &conn, &[
            ":solanum1.test BATCH +hist chathistory bob".into(),
            format!("@batch=hist;msgid=m2 :me!u@h PRIVMSG bob :{wire2}"),
            ":solanum1.test BATCH -hist".into(),
        ]).await;
        assert_eq!(receipt_of(&mut rx), Some(false), "a history batch is never a confirmation");
        assert!(std::fs::read_to_string(&pending).unwrap().contains(&request2));
        // Someone else's label batch (not a reaction label) is not ours either.
        let mut c = conn.lock().await;
        let mut tags = std::collections::HashMap::new();
        tags.insert("batch".to_string(), "other".to_string());
        c.signal_reply_batches.insert("other".into(), "unrelated".into());
        assert_eq!(c.reaction_reply_label(&tags), None);
        drop(c);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R3-S #1: a sealed reaction (`e2r1:` / `e2r1p:`) is never pushed — also where the server
    /// does not recognise the chat as encrypted and shows the line as text (it used to push the
    /// raw wire as the notification text). X3DH setup alone is not a message either.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3s_sealed_reactions_and_setup_never_push() {
        let user = "r3s-sealed";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let signal = format!("e2r1:{}.0.1.{}", "A".repeat(87), "B".repeat(40));
        let psk = format!("e2r1p:{}.{}.1700000000.0", "A".repeat(16), "B".repeat(40));
        assert!(crate::reactions::sealed_wire(&signal).is_some() && crate::reactions::sealed_wire(&psk).is_some());
        r3s_feed(&state, user, &conn, &[
            format!(":bob!u@h PRIVMSG me :{signal}"),
            format!(":carol!u@h PRIVMSG me :{psk}"),
            ":dave!u@h PRIVMSG me :[e2ex3dh]eyJzZW5kZXJfaWsiOiJBIiwiZXBoZW1lcmFsX3B1YiI6IkIifQ==".to_string(),
        ]).await;
        assert_eq!(r3s_pushes(&state).await, Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R3-S #2: PM Protection (deliver first, then drop for the cooldown) is decided per
    /// browser for every private line it shows. The server noted a stranger's "first" DM only
    /// when it was about to push it, so a DM the browser had already delivered while the user
    /// was at the keyboard (or during Do Not Disturb) left the window open and the stranger's
    /// next DM — which the browser drops — was pushed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3s_pm_protection_counts_dms_delivered_while_active_or_quiet() {
        let user = "r3s-pm-active";
        let (state, conn, tmp) = r3s_setup(user, r3s_protect(24)).await;
        let _rx = state.user_subscribe(user);
        // At the keyboard: the browser delivers bob's first DM (no push: the user is here).
        r3s_active(&state, user, true);
        r3s_feed(&state, user, &conn, &[":bob!u@h PRIVMSG me :hi, got a minute?".into()]).await;
        // Away: the browser drops bob's next DMs (plain and encrypted) — no push either.
        r3s_active(&state, user, false);
        r3s_feed(&state, user, &conn, &[":bob!u@h PRIVMSG me :hello??".into(), format!(":bob!u@h PRIVMSG me :{}", r3s_signal(3, None))]).await;
        assert_eq!(r3s_pushes(&state).await, Vec::<String>::new(), "a DM the browser drops was pushed");
        // A new stranger while away: the first DM is delivered and pushed, the next is not.
        r3s_feed(&state, user, &conn, &[":carol!u@h PRIVMSG me :first".into()]).await;
        tokio::time::sleep(Duration::from_secs(6)).await;   // past the burst window
        r3s_feed(&state, user, &conn, &[":carol!u@h PRIVMSG me :second".into()]).await;
        assert_eq!(r3s_pushes(&state).await, vec!["CryptIRC — DM from carol | <carol> first"]);

        // Do Not Disturb: dave's first DM is delivered (and not pushed); after DND, dave's next
        // DM is dropped by the browser and must not push.
        state.notifier.update_prefs(user, crate::notifications::NotifPrefsPatch { dnd: Some(true), ..Default::default() }, || true).await.unwrap();
        r3s_feed(&state, user, &conn, &[":dave!u@h PRIVMSG me :during quiet hours".into()]).await;
        // R4FX-S: decided (under DND) before the prefs change again — it raced a detached task.
        state.notifier.settled().await;
        state.notifier.update_prefs(user, crate::notifications::NotifPrefsPatch { dnd: Some(false), ..Default::default() }, || true).await.unwrap();
        r3s_feed(&state, user, &conn, &[":dave!u@h PRIVMSG me :after quiet hours".into()]).await;
        assert_eq!(r3s_pushes(&state).await.len(), 1, "a DM dropped after Do Not Disturb was pushed");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R3-S #2: app.js counts a private NOTICE for PM Protection like a DM (services and
    /// `*status` excepted). The server did not, so a stranger who first sent a NOTICE got the
    /// following PRIVMSG pushed although the browser drops it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3s_pm_protection_counts_private_notices() {
        let user = "r3s-pm-notice";
        let (state, conn, tmp) = r3s_setup(user, r3s_protect(24)).await;
        r3s_feed(&state, user, &conn, &[
            ":bob!u@h NOTICE me :psst".into(),
            ":bob!u@h PRIVMSG me :now a real message".into(),
            ":NickServ!s@services. NOTICE me :This nickname is registered.".into(),
            ":NickServ!s@services. PRIVMSG me :You have 1 new memo.".into(),
        ]).await;
        assert_eq!(r3s_pushes(&state).await, vec!["CryptIRC — DM from NickServ | <NickServ> You have 1 new memo."]);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R3-S #2 (verified, unchanged): PM Protection is per nick and per network on both sides —
    /// a blocked sender who comes back as `bob_1` gets a new first message (the browser
    /// delivers it), the same nick on another network too; the allow list changed by another
    /// device (its push-settings PUT) applies to the next DM.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r3s_pm_protection_nick_change_networks_and_allow_list() {
        let user = "r3s-pm-nick";
        let (state, conn, tmp) = r3s_setup(user, r3s_protect(24)).await;
        let conn2 = r3s_conn(&state, user, "c-r3s-2");
        r3s_feed(&state, user, &conn, &[":bob!u@h PRIVMSG me :one".into()]).await;
        tokio::time::sleep(Duration::from_secs(6)).await;
        r3s_feed(&state, user, &conn, &[":bob!u@h PRIVMSG me :two (dropped)".into(), ":bob!u@h NICK bob_1".into()]).await;
        r3s_feed(&state, user, &conn, &[":bob_1!u@h PRIVMSG me :three, new nick".into()]).await;
        r3s_feed(&state, user, &conn2, &[":bob!u@h PRIVMSG me :other network".into()]).await;
        tokio::time::sleep(Duration::from_secs(6)).await;
        r3s_feed(&state, user, &conn, &[":bob_1!u@h PRIVMSG me :four (dropped)".into()]).await;
        assert_eq!(r3s_pushes(&state).await, vec!["CryptIRC — DM from bob | <bob> one", "CryptIRC — DM from bob_1 | <bob_1> three, new nick",
                                                   "CryptIRC — DM from bob | <bob> other network"]);
        // Another device allows bob_1: pushed. It removes bob_1 again: bob_1 wrote within the
        // cooldown, so the browser drops the next one — no push.
        let allow = |list: Vec<String>| crate::notifications::NotifPrefsPatch {
            pm_protect: Some(crate::notifications::PmProtect { enabled: true, cooldown_hours: 24, deliver_first: true, allow: list, off: false }), ..Default::default() };
        state.notifier.update_prefs(user, allow(vec!["BOB_1".into()]), || true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
        r3s_feed(&state, user, &conn, &[":bob_1!u@h PRIVMSG me :five (allowed)".into()]).await;
        // REVIEW-R4-B T-1b: the push decision for "five" is made (from the prefs that allow
        // bob_1) before the prefs change again — it used to race a detached task.
        state.notifier.settled().await;
        state.notifier.update_prefs(user, allow(vec![]), || true).await.unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
        r3s_feed(&state, user, &conn, &[":bob_1!u@h PRIVMSG me :six (dropped)".into()]).await;
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.len(), 4, "{pushes:?}");
        assert_eq!(pushes[3], "CryptIRC — DM from bob_1 | <bob_1> five (allowed)");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn r2b_events(rx: &mut tokio::sync::broadcast::Receiver<crate::ServerEvent>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                crate::ServerEvent::IrcMessage { from, target, text, .. } => out.push(format!("message {from} {target} {text}")),
                crate::ServerEvent::SealedReaction { from, target, .. } => out.push(format!("sealed {from} {target}")),
                crate::ServerEvent::IrcReaction { from, target, emoji, remove, .. } => out.push(format!("reaction {from} {target} {emoji} {remove}")),
                _ => {}
            }
        }
        out
    }

    /// R2-B L3: an `e2r1:` / `e2r1p:` line is hidden as a sealed reaction only in a chat this
    /// account encrypts that way; in an unencrypted chat it is an ordinary, logged message.
    /// R2-B L4: a bouncer's or chathistory's playback of reaction lines is hidden but neither
    /// logged nor recorded again, so a reaction taken back stays taken back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sealed_lines_hide_only_in_encrypted_chats_and_reaction_playback_is_not_recorded_again() {
        let tmp = std::env::temp_dir().join(format!("cryptirc-r2b-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dir = tmp.to_str().unwrap().to_string();
        let state = ds52_state(&dir).await;
        let user = "alice";
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        let mut c = test_conn();
        c.conn_id = conn_id.into();
        c.nick = "me".into();
        let conn = Arc::new(Mutex::new(c));
        state.connections.insert(conn_id.into(), conn.clone());
        state.conn_owners.insert(conn_id.into(), user.into());
        let mut rx = state.user_subscribe(user);
        let now = chrono::Utc::now();
        let at = |minutes: i64| (now - chrono::Duration::minutes(minutes)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let recv = now.timestamp();
        let feed = |line: String| { let (state, conn) = (&state, &conn); async move {
            dispatch_line(state, user, conn_id, conn, &line, false, false, recv).await.unwrap();
        } };

        // L3. The JSON form and the compact form, from someone in an unencrypted channel.
        let json = format!("e2r1p:{}", { use base64::Engine; base64::engine::general_purpose::STANDARD.encode(br#"{"v":2,"n":"AAAA","c":"BBBB","t":1}"#) });
        let compact = format!("e2r1p:{}.{}.1700000000.0", "A".repeat(16), "B".repeat(40));
        let signal = format!("e2r1:{}.0.1.{}", "A".repeat(87), "B".repeat(40));
        for wire in [&json, &compact] {
            feed(format!(":mallory!u@h PRIVMSG #plain :{wire}")).await;
            assert_eq!(r2b_events(&mut rx), vec![format!("message mallory #plain {wire}")], "shown as an ordinary line");
        }
        feed(format!(":mallory!u@h PRIVMSG me :{signal}")).await;
        assert_eq!(r2b_events(&mut rx), vec![format!("message mallory mallory {signal}")], "no Signal chat with mallory");
        let plain_log = state.logger.read_logs(user, conn_id, "#plain", 50).await.unwrap();
        assert!(plain_log.iter().any(|l| l.text == compact) && plain_log.iter().any(|l| l.text == json), "and logged");
        // In a shared-key channel of this account: a sealed reaction, never a message.
        state.e2e_store.store_channel_key(user, "#secret", "e2e3.channel").await.unwrap();
        feed(format!(":bob!u@h PRIVMSG #secret :{compact}")).await;
        assert_eq!(r2b_events(&mut rx), vec!["sealed bob #secret".to_string()]);
        assert!(state.logger.read_logs(user, conn_id, "#secret", 50).await.unwrap_or_default().is_empty());

        // L4. bob's message, carol hearts it and takes it back, live.
        let (t0, t1, t2) = (at(30), at(29), at(28));
        feed(format!("@msgid=m1;time={t0} :bob!u@h PRIVMSG #plain :pizza tonight?")).await;
        let add = |extra: &str, t: &str| format!("@{extra}time={t} :carol!u@h PRIVMSG #plain :\x01ACTION hearted bob's \"pizza tonight?\"\x01");
        let back = |extra: &str, t: &str| format!("@{extra}time={t} :carol!u@h PRIVMSG #plain :\x01ACTION took back ❤ from bob's \"pizza tonight?\"\x01");
        feed(add("", &t1)).await;
        feed(back("", &t2)).await;
        let recorded = || async { state.logger.recorded_reaction_ops(user, conn_id, "#plain").await };
        for _ in 0..100 { if recorded().await.len() >= 2 { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        let events = r2b_events(&mut rx);
        assert_eq!(&events[1..], ["reaction carol #plain ❤️ false", "reaction carol #plain ❤️ true"], "{events:?}");
        // The bouncer plays the conversation back: twice the add, once the take-back.
        feed(format!("@batch=pb;msgid=m1;time={t0} :bob!u@h PRIVMSG #plain :pizza tonight?")).await;
        feed(add("batch=pb;", &t1)).await;
        feed(back("batch=pb;", &t2)).await;
        feed(add("batch=pb2;", &t1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let events = r2b_events(&mut rx);
        assert!(!events.iter().any(|e| e.starts_with("reaction") || e.contains("hearted") || e.contains("took back")), "{events:?}");
        let ops = recorded().await;
        assert_eq!(ops.len(), 2, "recorded once each: {ops:?}");
        let now_ops = state.logger.reaction_ops(user, conn_id, "#plain").await;
        assert_eq!(now_ops.len(), 1);
        assert!(now_ops[0].remove && now_ops[0].emoji == "❤️", "still taken back: {now_ops:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }
    // ── Encrypted reactions made while every browser was away ─────────────────────────────

    async fn rx_state(user: &str) -> (crate::AppState, Arc<Mutex<IrcConnection>>, std::path::PathBuf) {
        let tmp = std::env::temp_dir().join(format!("cryptirc-rxaway-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let state = ds52_state(tmp.to_str().unwrap()).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        let mut c = test_conn();
        c.conn_id = conn_id.into();
        c.nick = "me".into();
        let conn = Arc::new(Mutex::new(c));
        state.connections.insert(conn_id.into(), conn.clone());
        state.conn_owners.insert(conn_id.into(), user.into());
        // A Signal chat with bob and a shared-key channel.
        state.e2e_store.store_session(user, &format!("@{conn_id}:bob"), "sealed-session").await.unwrap();
        state.e2e_store.store_channel_key(user, "#secret", "e2e3.channel").await.unwrap();
        (state, conn, tmp)
    }
    fn rx_sealed(events: &mut tokio::sync::broadcast::Receiver<crate::ServerEvent>) -> Vec<(String, u64, i64)> {
        let mut out = Vec::new();
        while let Ok(ev) = events.try_recv() {
            match ev {
                crate::ServerEvent::SealedReaction { target, msg_id, ts, own: false, .. } => out.push((target, msg_id, ts)),
                crate::ServerEvent::IrcMessage { text, .. } => out.push((format!("message {text}"), 0, 0)),
                _ => {}
            }
        }
        out
    }

    /// An encrypted reaction someone makes is kept as a hidden row of its conversation, in
    /// arrival order with the messages around it (one id sequence), and handed to the open
    /// browsers with its log id and time. Never a message: history, catch-up and search do not
    /// read it. A replayed copy is not kept again; one the core hands over after a web restart
    /// (backlog) is kept once. While the vault is locked it is held and written in order with
    /// the messages held with it. Without a logged conversation nothing is kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sealed_reactions_are_hidden_rows_of_their_conversation_in_arrival_order() {
        let user = "rx-away-rows";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let mut rx = state.user_subscribe(user);
        let recv = chrono::Utc::now().timestamp();
        let feed = |line: String, replayed: bool, backlog: bool| { let (state, conn) = (&state, &conn); async move {
            dispatch_line(state, user, conn_id, conn, &line, replayed, backlog, recv).await.unwrap();
        } };
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        let psk = format!("e2r1p:{}.{}.1700000000.0", "C".repeat(16), "D".repeat(40));
        // No conversation with bob logged yet: shown live, not kept.
        feed(format!(":bob!u@h PRIVMSG me :{}", signal(0)), false, false).await;
        assert_eq!(rx_sealed(&mut rx), vec![("bob".to_string(), 0, recv)]);
        feed(":bob!u@h PRIVMSG me :[e2edm2]QUJDREVGR0g=".into(), false, false).await;
        feed(format!(":bob!u@h PRIVMSG me :{}", signal(1)), false, false).await;
        feed(":bob!u@h PRIVMSG me :[e2edm2]SUpLTE1OT1A=".into(), false, false).await;
        let events = rx_sealed(&mut rx);
        assert_eq!(events.len(), 3, "{events:?}");
        let reaction = events[1].1;
        assert!(reaction > 0 && events[1].0 == "bob");
        let history = state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap();
        assert_eq!(history.len(), 2, "only the messages are history");
        assert!(history[0].id < reaction && reaction < history[1].id, "in arrival order: {history:?} {reaction}");
        assert!(state.logger.search_logs(user, conn_id, "bob", "e2r1", 50).await.unwrap().is_empty());
        let rows = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap();
        assert_eq!(rows.iter().map(|r| (r.id, r.from.as_str(), r.text.as_str(), r.kind.as_str())).collect::<Vec<_>>(),
                   vec![(reaction, "bob", signal(1).as_str(), crate::logs::SEALED_REACTION_KIND)]);
        // A replayed copy (already handled) is not kept again; the core's backlog after a web
        // restart is new to this web server: kept once.
        feed(format!(":bob!u@h PRIVMSG me :{}", signal(1)), true, false).await;
        feed(format!(":bob!u@h PRIVMSG me :{}", signal(2)), true, true).await;
        assert_eq!(state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap().len(), 2);
        // Our own (IRC's echo, made on one of our browsers): nothing of it is kept in the
        // conversation (what it says reaches the account's browsers through the account's
        // reaction record); its request is confirmed as before.
        let _ = rx_sealed(&mut rx);
        let request = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b";
        state.auth.register(user, "", "TestOnly-Password-91!", None, false).await.unwrap();
        crate::reactions::expect_echo_for_test(&state, user, conn_id, "bob", &signal(8), request, recv * 1000).await;
        let before = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap().len();
        feed(format!(":me!u@h PRIVMSG bob :{}", signal(8)), false, false).await;
        let (mut own_row, mut receipt) = (u64::MAX, None);
        while let Ok(ev) = rx.try_recv() {
            if let crate::ServerEvent::SealedReaction { own: true, msg_id, receipt: r, .. } = ev { own_row = msg_id; receipt = r; }
        }
        assert_eq!(own_row, 0, "no row for our own");
        assert!(receipt.is_some(), "confirmed");
        assert_eq!(state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap().len(), before);
        assert!(state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap().iter().all(|l| !crate::logs::is_hidden_kind(&l.kind)));
        // The same ciphertext sent again (a server or bouncer repeating it): not kept twice,
        // and handed on with the row it was first kept as (a browser knows it then).
        feed(format!(":bob!u@h PRIVMSG me :{}", signal(1)), false, false).await;
        assert_eq!(rx_sealed(&mut rx), vec![("bob".to_string(), reaction, recv)]);
        assert_eq!(state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap().len(), 2);
        // In a shared-key channel too.
        feed(":carol!u@h PRIVMSG #secret :sd8~xyz".into(), false, false).await;
        feed(format!(":carol!u@h PRIVMSG #secret :{psk}"), false, false).await;
        let rows = state.logger.hidden_rows(user, conn_id, "#secret", 0, None, None).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].from.as_str(), rows[0].text.as_str()), ("carol", psk.as_str()));
        // Vault locked: held, then written at the unlock in arrival order with the messages.
        let _ = rx_sealed(&mut rx);
        state.crypto.lock(user).await;
        feed(":bob!u@h PRIVMSG me :[e2edm2]UVJTVFVWV1g=".into(), false, false).await;
        feed(format!(":bob!u@h PRIVMSG me :{}", signal(3)), false, false).await;
        feed(":bob!u@h PRIVMSG me :[e2edm2]WVphYmNkZWY=".into(), false, false).await;
        let held = rx_sealed(&mut rx);
        assert_eq!(held[1].1, 0, "held: no log id yet");
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        flush_held_logs(&state, user).await;
        let lines = state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap();
        let rows = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap();
        let late = rows.iter().find(|r| r.text == signal(3)).expect("written at the unlock").id;
        let q = lines.iter().find(|l| l.text == "[e2edm2]UVJTVFVWV1g=").unwrap().id;
        let y = lines.iter().find(|l| l.text == "[e2edm2]WVphYmNkZWY=").unwrap().id;
        assert!(q < late && late < y, "{q} < {late} < {y}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx3: the account's record of a chat's encrypted reactions (an E2E key record named
    /// `__rx_…`) is replaced only while it is still the revision the browser read; a write that
    /// lost the race gets the current one back (to merge with and send again); the account's
    /// open browsers are told of every change.
    #[tokio::test]
    async fn the_accounts_reaction_record_is_replaced_by_compare_and_swap() {
        use sha2::{Digest, Sha256};
        let user = "rx-record";
        let (state, _conn, tmp) = rx_state(user).await;
        let sha = |t: &str| format!("{:x}", Sha256::digest(t.as_bytes()));
        let store = &state.e2e_store;
        let name = "__rx_0123456789abcdef0123456789abcdef";
        let permit = || async {
            for version in [3, 2, 1] { if let Some(p) = store.write_permit(user, version).await { return Some(p); } }
            None
        };
        assert_eq!(store.store_session_cas(user, name, "e2e3.first", "", 0, permit().await.expect("permit")).await.unwrap(), None);
        // A second browser that read nothing yet (or an older revision): refused, given the current.
        assert_eq!(store.store_session_cas(user, name, "e2e3.other", "", 0, permit().await.unwrap()).await.unwrap(), Some(("e2e3.first".to_string(), 0)));
        assert_eq!(store.store_session_cas(user, name, "e2e3.second", &sha("e2e3.first"), 0, permit().await.unwrap()).await.unwrap(), None);
        assert_eq!(store.load_session(user, name).await.as_deref(), Some("e2e3.second"));
        // codex-rx4 #9: the server finds a chat's record by its name (the browser computes the
        // same, static/reactions.js sealedRecordName; scripts/test-e2e-rx-away.mjs checks this
        // vector) and removes it with the chat's history, or all of them with all data.
        let alice = crate::e2e::E2EStore::reaction_record_name("0f7e3c1a-1111-4222-8333-944455556666", "alice");
        assert_eq!(alice, "__rx_3c5978bbfc53e05919ffdd1f0ec5d6bd");
        let perm = permit().await.unwrap();
        store.store_session_cas(user, &alice, "e2e3.a", "", 0, perm).await.unwrap();
        let other = crate::e2e::E2EStore::reaction_record_name("0f7e3c1a-1111-4222-8333-944455556666", "carol");
        let perm = permit().await.unwrap();
        store.store_session_cas(user, &other, "e2e3.c", "", 0, perm).await.unwrap();
        store.clear_reaction_records(user, Some(&[alice.clone()]), 40).await.unwrap();
        assert_eq!(store.load_session(user, &alice).await, None);
        assert_eq!(store.load_session(user, &other).await.as_deref(), Some("e2e3.c"));
        // codex-rx5 F: what a browser kept from before the clear cannot come back — neither a
        // first write in flight (create, no mark) nor a write built on the removed revision;
        // the clear mark (40) is told with the refusal. One based on it is taken.
        assert_eq!(store.reaction_clear(user, &alice).await.unwrap(), 40);
        assert_eq!(store.reaction_clear(user, &other).await.unwrap(), 0);
        let perm = permit().await.unwrap();
        assert_eq!(store.store_session_cas(user, &alice, "e2e3.stale", "", 0, perm).await.unwrap(), Some((String::new(), 40)));
        let perm = permit().await.unwrap();
        assert_eq!(store.store_session_cas(user, &alice, "e2e3.stale", &sha("e2e3.a"), 0, perm).await.unwrap(), Some((String::new(), 40)));
        assert_eq!(store.load_session(user, &alice).await, None);
        let perm = permit().await.unwrap();
        assert_eq!(store.store_session_cas(user, &alice, "e2e3.new", "", 40, perm).await.unwrap(), None);
        // Clear All Data: every record goes, and every chat's mark is raised.
        store.clear_reaction_records(user, None, 90).await.unwrap();
        assert_eq!(store.load_session(user, &other).await, None);
        assert_eq!(store.load_session(user, &alice).await, None);
        assert_eq!(store.load_session(user, name).await, None);
        assert_eq!(store.reaction_clear(user, &other).await.unwrap(), 90);
        let perm = permit().await.unwrap();
        assert_eq!(store.store_session_cas(user, &other, "e2e3.stale", "", 0, perm).await.unwrap(), Some((String::new(), 90)));
        // (A read gives the record and its mark together.)
        assert_eq!(store.load_reaction_record(user, &other).await.unwrap(), (String::new(), 90));
        // codex-rx12: a clear-marks file that cannot be understood is an error, never "no
        // clear": no record write is taken then, and no read hands out a record.
        let marks = tmp.join("e2e").join(user).join("rx_clears.json");
        std::fs::write(&marks, b"{not json").unwrap();
        assert!(store.load_reaction_record(user, &other).await.is_err());
        let perm = permit().await.unwrap();
        assert!(store.store_session_cas(user, &other, "e2e3.stale", "", 0, perm).await.is_err());
        std::fs::remove_file(&marks).unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx8 / codex-rx21: an older history page with more hidden rows among its messages
    /// than one answer carries (a stretch of reactions) still carries its messages — every one,
    /// as without reactions — with the rows nearest its newer end; no continuation is needed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_older_page_past_a_stretch_of_reactions_carries_its_messages() {
        let user = "rx-older-cursor";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        for i in 0..300u32 {
            dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{}", signal(i)), false, false, recv).await.unwrap();
        }
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]bGFzdA==", false, false, recv).await.unwrap();
        let messages = state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap();
        assert_eq!(messages.len(), 2);
        let ask = |cmd: crate::ClientMessage| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            let mut out = Vec::new();
            while let Ok(ev) = own.try_recv() { out.push(ev); }
            out
        } };
        let page = |events: Vec<crate::ServerEvent>| events.into_iter().find_map(|e| match e {
            crate::ServerEvent::LogLines { lines, older, .. } => Some((lines, older)),
            _ => None,
        }).expect("an answer");
        // The page before the newest message: its message, and the reactions nearest the cursor.
        let (lines, older) = page(ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(10),
            before: Some(recv), before_id: Some(messages[1].id), status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }).await);
        assert!(older.is_none());
        assert_eq!(lines.iter().filter(|l| !crate::logs::is_hidden_kind(&l.kind)).map(|l| l.id).collect::<Vec<_>>(), vec![messages[0].id]);
        let rows: Vec<u64> = lines.iter().filter(|l| crate::logs::is_hidden_kind(&l.kind)).map(|l| l.id).collect();
        assert_eq!(rows.len(), 256);
        assert!(rows.iter().all(|&id| id > messages[0].id + 300 - 256), "the rows nearest the cursor");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx9: a browser whose messages are ahead of its position in the reactions (it got
    /// newer messages live) gets the rows behind, with where they start (`hidden_after`), and
    /// the catch-up goes on while either stream makes progress.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_catch_up_with_rows_behind_the_messages_says_where_they_start_and_goes_on() {
        let user = "rx-split";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        for i in 0..300u32 {
            dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{}", signal(i)), false, false, recv).await.unwrap();
        }
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]bGFzdA==", false, false, recv).await.unwrap();
        let messages = state.logger.read_logs(user, conn_id, "bob", 10).await.unwrap();
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        // The browser has both messages; its reaction position is the first message.
        crate::handle_command(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "bob".into(), after_id: messages[1].id, status_view: None,
            reactions_after: None, sealed: true, hidden_after: Some(messages[0].id), req: None }, user, &state, &tx, crate::CommandSource::WebSocket {
            outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let mut answer = None;
        while let Ok(ev) = own.try_recv() {
            if let crate::ServerEvent::SyncLines { lines, covered, more, after, hidden_after, .. } = ev { answer = Some((lines, covered, more, after, hidden_after)); }
        }
        let (lines, covered, more, after, hidden_after) = answer.expect("answered");
        assert_eq!((after, hidden_after), (Some(messages[1].id), Some(messages[0].id)));
        assert_eq!(lines.len(), 256, "a page of the rows behind");
        assert!(lines.iter().all(|l| crate::logs::is_hidden_kind(&l.kind)));
        assert!(covered.unwrap() < messages[1].id && more, "and more: the rest of the rows comes next");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx9 / codex-rx21: reactions stamped (IRC time) before the messages they come after
    /// never make an older page skip a message: it carries them all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_older_page_never_skips_a_message_for_a_rows_irc_time() {
        let user = "rx-older-id";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let stamp = chrono::DateTime::from_timestamp(recv - 3 * 86_400, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        for i in 0..300u32 {
            dispatch_line(&state, user, conn_id, &conn, &format!("@time={stamp} :bob!u@h PRIVMSG me :{}", signal(i)), false, false, recv).await.unwrap();
        }
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]bGFzdA==", false, false, recv).await.unwrap();
        let messages = state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap();
        let ask = |cmd: crate::ClientMessage| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            let mut out = None;
            while let Ok(ev) = own.try_recv() { if let crate::ServerEvent::LogLines { lines, older, .. } = ev { out = Some((lines, older)); } }
            out.expect("an answer")
        } };
        let (lines, older) = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(10),
            before: Some(recv), before_id: Some(messages[1].id), status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }).await;
        assert!(older.is_none());
        assert!(lines.iter().any(|l| l.id == messages[0].id), "the first message is in the page");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx12: the earlier reactions of a first visit stay with its newest page when the
    /// page's newer part goes on in a continuation; Clear History with a case rule never
    /// announced (an ASCII network offline since the restart) clears only the record named
    /// without punctuation folding, never another chat's; a terminal client's "status" answer
    /// goes to it alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn first_visit_continuations_unknown_case_rules_and_terminal_status_answers() {
        let user = "rx-twelfth";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{}", signal(9999)), false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]c2Vjb25k", false, false, recv).await.unwrap();
        for i in 0..300u32 { dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{}", signal(i)), false, false, recv).await.unwrap(); }
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]dGhpcmQ=", false, false, recv).await.unwrap();
        let early = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap()[0].id;
        let ask = |cmd: crate::ClientMessage, browser: bool| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser }).await;
            std::iter::from_fn(|| own.try_recv().ok()).collect::<Vec<_>>()
        } };
        let page = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(2), before: None,
            before_id: None, status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }, true).await;
        let (lines, more) = page.into_iter().find_map(|e| match e { crate::ServerEvent::LogLines { lines, more, .. } => Some((lines, more)), _ => None }).unwrap();
        assert!(more, "the newer part goes on");
        // (A Signal reaction from before the page's first message: with the older page that holds
        // its messages, codex-rx36.)
        assert!(lines.iter().all(|l| l.id != early), "the earlier Signal reaction comes with the older page");
        // An unknown case rule (a network this server never heard announce one): clearing `#a[b]`
        // names only its own record, never `#a{b}`'s.
        let unknown = "77777777-2222-3333-4444-555555555555";
        let names = crate::cleared_record_names(&state, unknown, "#a[b]").await;
        assert_eq!(names, vec![crate::e2e::E2EStore::reaction_record_name(unknown, "#a[b]")]);
        assert!(!names.contains(&crate::e2e::E2EStore::reaction_record_name(unknown, "#a{b}")), "another chat's record is not touched");
        // A terminal client's "status" answer: to it alone.
        let mut broadcast = state.user_subscribe(user);
        let own = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "status".into(), limit: Some(50), before: None,
            before_id: None, status_view: None, sealed: false, hidden_after: None, req: None, search_cursor: None }, false).await;
        assert!(own.iter().any(|e| matches!(e, crate::ServerEvent::LogLines { .. })));
        assert!(!std::iter::from_fn(|| broadcast.try_recv().ok()).any(|e| matches!(e, crate::ServerEvent::LogLines { .. })), "not to the account's pages");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx13: on a network whose case rule is ASCII (`#a[b]` and `#a{b}` are two channels)
    /// and that is offline, a chat with no history of its own never opens, or clears, another's;
    /// with no rule known, only its own name is read; under an announced RFC1459 rule (where
    /// they are one chat), the spelling it is logged with.
    #[tokio::test]
    async fn a_guessed_case_rule_never_reads_or_clears_another_chats_history() {
        let user = "rx-guessed-rule";
        let (state, _conn, tmp) = rx_state(user).await;
        let ascii = "88888888-2222-3333-4444-555555555555";
        let unknown = "66666666-2222-3333-4444-555555555555";
        let rfc = "55555555-2222-3333-4444-555555555555";
        known_casemappings().insert(ascii.into(), CaseMapping::Ascii);
        known_casemappings().insert(rfc.into(), CaseMapping::Rfc1459);
        for net in [ascii, unknown, rfc] {
            state.logger.append(user, net, "#a{b}", chrono::Utc::now().timestamp(), "peggy", "only said in #a{b}", "privmsg").await;
        }
        for net in [ascii, unknown] {
            assert_eq!(crate::history_spelling(&state, net, "#a[b]").await, "#a[b]", "never another chat's history");
        }
        assert_eq!(crate::history_spelling(&state, rfc, "#a[b]").await, "#a{b}", "one chat under RFC1459");
        // Clear History of `#a[b]`, as the handler clears it: `#a{b}` keeps its messages.
        for net in [ascii, unknown] {
            let names = crate::history_spellings(&state, net, "#a[b]").await;
            assert_eq!(names, vec!["#a[b]".to_string()]);
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            drop(state.logger.clear_conversation(user, net, &names, crate::irc::known_casemapping(net)).await.unwrap());
            assert_eq!(state.logger.read_logs(user, net, "#a{b}", 10).await.unwrap().len(), 1, "another chat's history stays");
        }
        // Under RFC1459 every spelling the chat is logged under is cleared with it.
        state.logger.append(user, rfc, "#A[B]", chrono::Utc::now().timestamp(), "peggy", "said as #A[B]", "privmsg").await;
        let mut names = crate::history_spellings(&state, rfc, "#a[b]").await;
        names.sort();
        assert_eq!(names, vec!["#A[B]".to_string(), "#a[b]".to_string(), "#a{b}".to_string()]);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx14: the core's backlog (lines it received while this web server was away) replayed
    /// while the IRC connection is down: an encrypted reaction in it is kept with its
    /// conversation like the messages around it, not skipped because the network is offline now.
    #[tokio::test]
    async fn a_backlog_reaction_is_kept_while_the_network_is_offline() {
        let user = "rx-backlog-offline";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        { let mut c = conn.lock().await; c.connected = false; c.registered = false; }
        let wire = format!("e2r1:{}.0.7.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]c2Vjb25k", true, true, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{wire}"), true, true, recv).await.unwrap();
        let rows = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap();
        assert_eq!(rows.len(), 1, "the reaction is kept");
        assert_eq!(rows[0].text, wire);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Accepted limit (owner decision after codex-rx20, as in production): someone sets up a Signal
    /// chat and reacts before any browser of the account has opened it (no session stored yet):
    /// the reaction is an ordinary — unreadable — line of that chat, as in 0.5.49.
    #[tokio::test]
    async fn a_reaction_in_a_new_signal_chat_is_an_ordinary_line_as_in_production() {
        let user = "rx-new-signal";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":dave!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        let mut events = state.user_subscribe(user);
        let wire = format!("e2r1:{}.0.3.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, &format!(":dave!u@h PRIVMSG me :{wire}"), false, false, recv).await.unwrap();
        let seen: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        assert!(seen.iter().any(|e| matches!(e, crate::ServerEvent::IrcMessage { text, .. } if text == &wire)), "an ordinary line");
        assert!(state.logger.hidden_rows(user, conn_id, "dave", 0, None, None).await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx21: a busy older page — more reactions than one answer carries — still serves every
    /// one of its messages: paging back as the browser does ("Load older" by time and id), every
    /// message is reached, also one logged before a later-logged message with an older time.
    #[tokio::test]
    async fn every_message_is_reached_through_load_older_past_a_busy_stretch() {
        let user = "rx-busy-older";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        let mut all = Vec::new();
        for i in 0..5 {
            let text = format!("sd8~early {i}");
            dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{text}"), false, false, recv - 100).await.unwrap();
            all.push(text);
        }
        for i in 0..300u32 {
            let wire = format!("e2r1p:{:0>16}.{}.{}.0", i, "C".repeat(40), recv - 100);
            dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{wire}"), false, false, recv - 100).await.unwrap();
        }
        // Logged after them, with an older time (a playback's own time).
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~logged late, older time", false, false, recv - 150).await.unwrap();
        all.push("sd8~logged late, older time".into());
        for i in 0..3 {
            let text = format!("sd8~live {i}");
            dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{text}"), false, false, recv).await.unwrap();
            all.push(text);
        }
        let mut seen: Vec<crate::LogLine> = Vec::new();
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        for page in 0..10 {
            // The browser's cursor: its oldest line's time, and the lowest id it shows of that second.
            let oldest = seen.iter().map(|l| l.ts).min();
            let before_id = oldest.and_then(|ts| seen.iter().filter(|l| l.ts == ts && l.id > 0).map(|l| l.id).min());
            crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "carol".into(), limit: Some(if page == 0 { 3 } else { 6 }),
                before: oldest, before_id, status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }, user, &state, &tx,
                crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            let lines = std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
                crate::ServerEvent::LogLines { lines, .. } => Some(lines), _ => None }).unwrap();
            let messages: Vec<_> = lines.into_iter().filter(|l| !crate::logs::is_hidden_kind(&l.kind)).collect();
            if messages.is_empty() { break; }
            seen.extend(messages);
        }
        let missing: Vec<_> = all.iter().filter(|t| !seen.iter().any(|l| &l.text == *t)).collect();
        assert!(missing.is_empty(), "never reached: {missing:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx21: a reaction held (vault locked) behind its chat's first message, and IRC's replay
    /// of that message after a reconnect, once the vault is open: the message takes its own place
    /// in the queue, and the reaction is written after it — never ahead of it and dropped.
    #[tokio::test]
    async fn a_held_reaction_is_written_after_the_replayed_first_message_of_its_chat() {
        for early_link in [false, true] {
            let user = if early_link { "rx-held-replay-b" } else { "rx-held-replay-a" };
            let (state, conn, tmp) = rx_state(user).await;
            let conn_id = "11111111-2222-3333-4444-555555555555";
            state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
            let recv = chrono::Utc::now().timestamp();
            let first = ":carol!u@h PRIVMSG me :sd8~the first message";
            let wire = format!("e2r1p:{}.{}.{}.0", "F".repeat(16), "C".repeat(40), recv);
            state.crypto.lock(user).await;
            // (b: the message came on an earlier IPC link, the reaction on the current one.)
            let ctx = AckCtx { link: 9, seq: 1, replay: false };
            if early_link {
                ACK_CTX.scope(std::cell::Cell::new(ctx), async { dispatch_line(&state, user, conn_id, &conn, first, false, false, recv).await.unwrap(); }).await;
            } else {
                dispatch_line(&state, user, conn_id, &conn, first, false, false, recv).await.unwrap();
            }
            dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{wire}"), false, false, recv).await.unwrap();
            assert_eq!(held_logs().get(user).map(|h| h.lines.len()), Some(2), "both held");
            state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
            if early_link {
                // The unlock's flush: the message waits for its link's settlement — the reaction with it.
                flush_held_logs(&state, user).await;
                assert!(held_logs().get(user).is_some_and(|h| h.lines.iter().any(|l| l.text == wire)), "kept, not dropped");
            }
            let replay = AckCtx { link: 0, seq: 0, replay: true };
            ACK_CTX.scope(std::cell::Cell::new(replay), async { dispatch_line(&state, user, conn_id, &conn, first, true, true, recv).await.unwrap(); }).await;
            let lines = state.logger.read_logs(user, conn_id, "carol", 50).await.unwrap();
            let rows = state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap();
            assert_eq!(lines.iter().filter(|l| l.text == "sd8~the first message").count(), 1, "the message once");
            assert_eq!(rows.len(), 1, "the reaction written");
            assert!(rows[0].id > lines.iter().find(|l| l.text == "sd8~the first message").unwrap().id, "after its message");
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    /// codex-rx31: Clear History of the private chat with the user named "status" that fails (the
    /// vault locks on another device during it) keeps the lines still waiting to be saved; one that
    /// succeeds discards them.
    #[tokio::test]
    async fn a_failed_status_clear_keeps_the_held_lines() {
        let user = "rx-status-clear-held";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let now = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":status!u@h PRIVMSG me :saved", false, false, now).await.unwrap();
        state.crypto.lock(user).await;
        dispatch_line(&state, user, conn_id, &conn, ":status!u@h PRIVMSG me :held while locked", false, false, now).await.unwrap();
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        let held = || held_logs().get(user).is_some_and(|h| h.lines.iter().any(|l| l.text == "held while locked"));
        assert!(held());
        // The clear waits for the conversation's writer (held here); the vault locks meanwhile.
        let writer = state.logger.hold_writer_for_tests(user, conn_id, "status").await;
        let (cleared, _) = tokio::join!(clear_status_with_held(&state, user, conn_id, crate::logs::StatusView::Query), async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            state.crypto.lock(user).await;
            drop(writer);
        });
        assert!(cleared.is_err(), "the clear fails");
        assert!(held(), "and keeps the lines waiting to be saved");
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        assert!(clear_status_with_held(&state, user, conn_id, crate::logs::StatusView::Query).await.is_ok());
        assert!(!held(), "a clear that succeeds discards them");
        discard_held_logs(user, None, None).await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx28: ONE TABLE of every sign that a sealed reaction is not a fresh live line. Live
    /// (every page gets it, an older 0.5.49 one too) only when it certainly is one; history (only
    /// pages that catch reactions up from history) on any other sign.
    #[tokio::test]
    async fn every_playback_sign_makes_a_reaction_history() {
        let user = "rx-playback-table";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let now = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~first", false, false, now).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG #secret :sd8~in the channel", false, false, now).await.unwrap();
        let stamp = |t: i64| format!("@time={} ", chrono::DateTime::from_timestamp(t, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        let wire = |n: usize| format!("e2r1p:{:0>16}.{}.{}.0", n, "C".repeat(40), now);
        let mut n = 0usize;
        let mut events = state.user_subscribe(user);
        let mut row = |prefix: String, target: &str, replayed: bool, backlog: bool| { n += 1; (format!("{prefix}:carol!u@h PRIVMSG {target} :{}", wire(n)), replayed, backlog, n) };
        let mut table: Vec<(&str, (String, bool, bool, usize), bool)> = vec![
            ("live, no IRC time", row(String::new(), "me", false, false), false),
            ("live, IRC time two minutes behind", row(stamp(now - 120), "me", false, false), false),
            ("live, IRC time two minutes ahead", row(stamp(now + 120), "me", false, false), false),
            ("IRC time two hours old", row(stamp(now - 7200), "me", false, false), true),
            ("IRC time nine days old", row(stamp(now - 9 * 86_400), "me", false, false), true),
            ("IRC time unreadable", row("@time=yesterday ".into(), "me", false, false), true),
            ("IRC time ten minutes ahead", row(stamp(now + 600), "me", false, false), true),
            ("in an IRC batch", row("@batch=pb1 ".into(), "me", false, false), true),
            ("the IRC process's backlog", row(String::new(), "me", true, true), true),
        ];
        for (label, (line, replayed, backlog, _), _) in table.iter() {
            let _ = label;
            dispatch_line(&state, user, conn_id, &conn, line, *replayed, *backlog, now).await.unwrap();
        }
        // A bouncer's own playback of a channel (ZNC's brackets).
        dispatch_line(&state, user, conn_id, &conn, ":***!znc@znc.in PRIVMSG #secret :Buffer Playback...", false, false, now).await.unwrap();
        let bounced = row(String::new(), "#secret", false, false);
        dispatch_line(&state, user, conn_id, &conn, &bounced.0, false, false, now).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":***!znc@znc.in PRIVMSG #secret :Playback Complete.", false, false, now).await.unwrap();
        table.push(("a bouncer's own playback", bounced, true));
        // The same reaction again (a bouncer repeating it with a recent time), here and after a restart.
        let again = (format!("{}:carol!u@h PRIVMSG me :{}", stamp(now - 30), wire(1)), false, false, 1);
        dispatch_line(&state, user, conn_id, &conn, &again.0, false, false, now).await.unwrap();
        table.push(("the same reaction again", again.clone(), true));
        crate::reactions::forget_sealed_for_tests(user, conn_id, "carol", &wire(1));
        dispatch_line(&state, user, conn_id, &conn, &again.0, false, false, now).await.unwrap();
        table.push(("the same reaction again after a restart", again, true));
        // Addressed to a nick of ours that is not ours now.
        conn.lock().await.nick = "renamed".into();
        let earlier = row(stamp(now - 300), "me", false, false);
        dispatch_line(&state, user, conn_id, &conn, &earlier.0, false, false, now).await.unwrap();
        table.push(("addressed to an earlier nick", earlier, true));
        conn.lock().await.nick = "me".into();
        let seen: Vec<bool> = std::iter::from_fn(|| events.try_recv().ok()).filter_map(|e| match e {
            crate::ServerEvent::SealedReaction { history, .. } => Some(history), _ => None }).collect();
        // Not known whether it was kept before (after a restart, with the vault locked): history
        // that could not be kept now — never handed on (final review); it comes with history.
        crate::reactions::forget_sealed_for_tests(user, conn_id, "carol", "");
        state.crypto.lock(user).await;
        let locked = row(String::new(), "me", false, false);
        dispatch_line(&state, user, conn_id, &conn, &locked.0, false, false, now).await.unwrap();
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        assert!(!std::iter::from_fn(|| events.try_recv().ok()).any(|e| matches!(e, crate::ServerEvent::SealedReaction { .. })), "not handed on");
        let want: Vec<(&str, bool)> = table.iter().map(|(label, _, history)| (*label, *history)).collect();
        let got: Vec<(&str, bool)> = table.iter().zip(seen.iter().chain(std::iter::repeat(&false))).map(|((label, _, _), h)| (*label, *h)).collect();
        assert_eq!(seen.len(), table.len(), "one event each: {seen:?}");
        assert_eq!(got, want);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx27: a replayed reaction addressed to a nick of ours that is not ours now (found by its
    /// IRC time alone) is history: only a page that catches reactions up from history gets it.
    #[tokio::test]
    async fn a_replayed_reaction_to_an_earlier_nick_is_history() {
        let user = "rx-earlier-nick-history";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~first", false, false, recv).await.unwrap();
        conn.lock().await.nick = "renamed".into();
        let mut events = state.user_subscribe(user);
        let stamp = (chrono::Utc::now() - chrono::Duration::minutes(5)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let wire = format!("e2r1p:{}.{}.{}.0", "E".repeat(16), "C".repeat(40), recv);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={stamp} :carol!u@h PRIVMSG me :{wire}"), false, false, recv).await.unwrap();
        let seen: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).filter_map(|e| match e {
            crate::ServerEvent::SealedReaction { history, .. } => Some(history), _ => None }).collect();
        assert_eq!(seen, vec![true]);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx26: a browser's catch-up names its request; the answer names it back (only the answer
    /// to the browser's current catch-up moves where its messages are caught up to).
    #[tokio::test]
    async fn a_catch_up_answer_names_its_request() {
        let user = "rx-sync-req";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :hello", false, false, chrono::Utc::now().timestamp()).await.unwrap();
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "carol".into(), after_id: 0, status_view: None,
            reactions_after: None, sealed: true, hidden_after: None, req: Some("rxc7".into()) }, user, &state, &tx,
            crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let req = std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e { crate::ServerEvent::SyncLines { req, .. } => Some(req), _ => None });
        assert_eq!(req, Some(Some("rxc7".to_string())));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx26: a reaction whose only sign of being a playback is its IRC time is history also
    /// when that time is more than a week old (the time it is kept with is then its receipt), and
    /// also when the IRC process gave no receipt time (its arrival here counts).
    #[tokio::test]
    async fn a_reaction_older_than_a_week_by_its_irc_time_is_history() {
        let user = "rx-week-old";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let now = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~first", false, false, now).await.unwrap();
        let stamp = |t: i64| chrono::DateTime::from_timestamp(t, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut events = state.user_subscribe(user);
        let old = format!("e2r1p:{}.{}.{}.0", "W".repeat(16), "C".repeat(40), now);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={} :carol!u@h PRIVMSG me :{old}", stamp(now - 9 * 86_400)), false, false, now).await.unwrap();
        let hour = format!("e2r1p:{}.{}.{}.0", "H".repeat(16), "C".repeat(40), now);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={} :carol!u@h PRIVMSG me :{hour}", stamp(now - 2 * 3600)), false, false, 0).await.unwrap();
        let seen: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).filter_map(|e| match e {
            crate::ServerEvent::SealedReaction { history, .. } => Some(history), _ => None }).collect();
        assert_eq!(seen, vec![true, true], "nine days old; two hours old with no receipt time from the IRC process");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx24: a reaction that comes live is live, also when the IRC server's clock is a
    /// minute or two behind (only an IRC history marker or the one-hour cutoff makes it history);
    /// one from a server whose clock is ahead is kept and shown with its receipt time, never one
    /// in the future.
    #[tokio::test]
    async fn a_live_reactions_time_follows_its_receipt_not_the_irc_clock() {
        let user = "rx-clock-skew";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~first", false, false, recv - 300).await.unwrap();
        let stamp = |t: i64| chrono::DateTime::from_timestamp(t, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut events = state.user_subscribe(user);
        let behind = format!("e2r1p:{}.{}.{}.0", "B".repeat(16), "C".repeat(40), recv);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={} :carol!u@h PRIVMSG me :{behind}", stamp(recv - 90)), false, false, recv).await.unwrap();
        let ahead = format!("e2r1p:{}.{}.{}.0", "A".repeat(16), "C".repeat(40), recv);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={} :carol!u@h PRIVMSG me :{ahead}", stamp(recv + 120)), false, false, recv).await.unwrap();
        let seen: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).filter_map(|e| match e {
            crate::ServerEvent::SealedReaction { history, ts, .. } => Some((history, ts)), _ => None }).collect();
        assert_eq!(seen.len(), 2);
        assert!(!seen[0].0, "a minute and a half behind, live: not history");
        assert!(!seen[1].0 && seen[1].1 <= recv, "ahead: shown with its receipt time");
        let rows = state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap();
        assert!(rows.iter().all(|r| r.ts <= recv), "kept with no time after its receipt: {:?}", rows.iter().map(|r| r.ts - recv).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx23: a browser that loads a chat (newest page, or a catch-up) while another
    /// browser's unlock has not written the lines held while locked yet gets them: they are
    /// written before its range is chosen.
    #[tokio::test]
    async fn a_page_or_catch_up_after_unlock_has_the_lines_held_while_locked() {
        let user = "rx-unlock-page";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :before the lock", false, false, recv - 10).await.unwrap();
        let before = state.logger.read_logs(user, conn_id, "carol", 10).await.unwrap()[0].id;
        state.crypto.lock(user).await;
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :while locked", false, false, recv).await.unwrap();
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        let ask = |cmd: crate::ClientMessage| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
                crate::ServerEvent::LogLines { lines, .. } | crate::ServerEvent::SyncLines { lines, .. } => Some(lines), _ => None }).unwrap()
        } };
        let sync = ask(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "carol".into(), after_id: before, status_view: None,
            reactions_after: None, sealed: true, hidden_after: None, req: None }).await;
        assert!(sync.iter().any(|l| l.text == "while locked"), "the catch-up has it");
        state.crypto.lock(user).await;
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :locked again", false, false, recv + 1).await.unwrap();
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        let page = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "carol".into(), limit: Some(50), before: None,
            before_id: None, status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }).await;
        assert!(page.iter().any(|l| l.text == "locked again"), "the newest page has it");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx22: a reaction to a chat's first message that comes while a flush is writing that
    /// message (out of the queue, not yet on disk) waits for the flush and is kept with it.
    #[tokio::test]
    async fn a_reaction_during_the_flush_of_its_chats_first_message_is_kept() {
        let user = "rx-flush-window";
        let (state, _conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let ts = chrono::Utc::now().timestamp();
        let wire = format!("e2r1p:{}.{}.{}.0", "W".repeat(16), "C".repeat(40), ts);
        let lock = flush_lock(user);
        let flushing = lock.lock().await;
        let (kept, _) = tokio::join!(
            log_hidden_line(&state, user, conn_id, "carol", ts, "carol", &wire, crate::logs::SEALED_REACTION_KIND, Some("me")),
            async {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                // The flush writes the chat's first message, then ends.
                assert!(state.logger.append_irc_line(user, conn_id, "carol", ts, "carol", "sd8~first", "privmsg", Some("me"), None, None).await > 0);
                drop(flushing);
            });
        assert!(kept.is_some_and(|id| id > 0), "kept: {kept:?}");
        assert_eq!(state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx21: IRC's replay of a reaction still held takes its held copy's place (the new
    /// delivery's acknowledgement), as a message's copy does, and is never written twice.
    #[tokio::test]
    async fn a_replayed_held_reaction_takes_its_place_once() {
        let user = "rx-held-replay-c";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        let first = ":carol!u@h PRIVMSG me :sd8~opening line";
        let wire = format!("e2r1p:{}.{}.{}.0", "R".repeat(16), "C".repeat(40), recv);
        let reaction = format!(":carol!u@h PRIVMSG me :{wire}");
        state.crypto.lock(user).await;
        dispatch_line(&state, user, conn_id, &conn, first, false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &reaction, false, false, recv).await.unwrap();
        // A reconnect while still locked: the replay of both.
        let replay = AckCtx { link: 0, seq: 5, replay: true };
        ACK_CTX.scope(std::cell::Cell::new(replay), async {
            dispatch_line(&state, user, conn_id, &conn, first, true, true, recv).await.unwrap();
            dispatch_line(&state, user, conn_id, &conn, &reaction, true, true, recv).await.unwrap();
        }).await;
        let acks: Vec<_> = held_logs().get(user).map(|h| h.lines.iter().map(|l| (l.text.clone(), l.ack)).collect()).unwrap_or_default();
        assert_eq!(acks.len(), 2, "nothing added");
        assert_eq!(acks[1], (wire.clone(), Some((0, 5))), "the reaction's held copy took the replay's delivery");
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        for _ in 0..3 { flush_held_logs(&state, user).await; if !held_logs().contains_key(user) { break; } }
        // Its replay again once written: not written twice.
        let again = AckCtx { link: 0, seq: 0, replay: true };
        ACK_CTX.scope(std::cell::Cell::new(again), async { dispatch_line(&state, user, conn_id, &conn, &reaction, true, true, recv).await.unwrap(); }).await;
        assert_eq!(state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Accepted limit (owner decision after codex-rx20): after a restart (this server's copy of what
    /// it handled is gone), an IRC replay — a bouncer's playback, or the IRC process's backlog when
    /// it reconnects — can bring back a shared-key reaction Clear History removed.
    #[tokio::test]
    async fn a_replayed_reaction_from_before_a_clear_can_come_back() {
        let user = "rx-playback-clear";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~after the clear", false, false, recv).await.unwrap();
        let names = crate::cleared_record_names(&state, conn_id, "carol").await;
        state.e2e_store.clear_reaction_records(user, Some(&names), 1).await.unwrap();
        let at = (chrono::Utc::now() - chrono::Duration::seconds(600)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let old = format!("e2r1p:{}.{}.{}.0", "O".repeat(16), "C".repeat(40), recv - 600);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={at} :carol!u@h PRIVMSG me :{old}"), false, false, recv).await.unwrap();
        assert_eq!(state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap().len(), 1, "kept again");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rxfinal2 — DIFFERENTIAL PROPERTY (server). Every history answer a browser gets carries
    /// exactly the messages production 7b60c0f's handler sent for the same request (its reader's
    /// lines — newest page, older page by time and id, catch-up after an id — in the same order),
    /// and they are the same whether encrypted reactions are kept among them or not. Random logs
    /// (a bouncer's playback logged late with its old IRC time, reactions interleaved or none) and
    /// random requests, sealed or not, from any reaction position: 3000+ requests in all, each
    /// asked of a chat with reactions and of its twin without.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn differential_every_answer_carries_exactly_productions_messages() {
        let user = "rx-differential";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = move |n: u64| { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed % n.max(1) };
        let now = chrono::Utc::now().timestamp();
        let stamp = |t: i64| format!("@time={} ", chrono::DateTime::from_timestamp(t, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        let (mut asked, mut hidden_seen) = (0usize, 0usize);
        for log in 0..120u64 {
            // Twin chats: `p` with encrypted reactions among its messages, `q` the same messages alone.
            let (p, q) = (format!("p{log}"), format!("q{log}"));
            for nick in [&p, &q] { state.e2e_store.store_session(user, &format!("@{conn_id}:{nick}"), "sealed-session").await.unwrap(); }
            let count = 3 + rnd(22);
            let (mut p_ids, mut q_ids, mut stamps) = (Vec::new(), Vec::new(), Vec::new());
            for i in 0..count {
                // (Its IRC time: in order, or a bouncer's playback logged now with an old time.)
                let ts = if rnd(6) == 0 { now - 3600 - rnd(3000) as i64 } else { now - 600 + i as i64 };
                let text = format!("[e2edm2]bDtsb2c{log}x{i}");
                for (nick, ids) in [(&p, &mut p_ids), (&q, &mut q_ids)] {
                    dispatch_line(&state, user, conn_id, &conn, &format!("{}:{nick}!u@h PRIVMSG me :{text}", stamp(ts)), false, false, now).await.unwrap();
                    ids.push(state.logger.read_logs_view(user, conn_id, nick, 500, None).await.unwrap().iter().map(|l| l.id).max().unwrap_or(0));
                }
                stamps.push(ts);
                if rnd(3) == 0 {
                    dispatch_line(&state, user, conn_id, &conn, &format!(":{p}!u@h PRIVMSG me :e2r1:{}.0.{i}.{}", "A".repeat(87), "B".repeat(40)), false, false, now).await.unwrap();
                }
            }
            for _ in 0..26 {
                let k = rnd(count) as usize;
                let lim = 1 + rnd(30) as usize;
                let sealed = rnd(4) != 0;
                let hidden_after = if rnd(2) == 0 { Some(p_ids[rnd(count) as usize]) } else { None };
                let kind = rnd(3);
                let mut texts: Vec<Vec<(i64, String)>> = Vec::new();
                for (nick, ids) in [(&p, &p_ids), (&q, &q_ids)] {
                    let (cmd, expected) = match kind {
                        0 => (crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: nick.clone(), limit: Some(lim), before: None, before_id: None,
                                status_view: None, sealed, hidden_after, req: Some("d1".into()), search_cursor: None },
                              state.logger.read_logs_view(user, conn_id, nick, lim, None).await.unwrap()),
                        1 => (crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: nick.clone(), limit: Some(lim), before: Some(stamps[k]), before_id: Some(ids[k]),
                                status_view: None, sealed, hidden_after: None, req: Some("d2".into()), search_cursor: None },
                              state.logger.read_logs_before_view(user, conn_id, nick, stamps[k], Some(ids[k]), lim, None).await.unwrap()),
                        _ => (crate::ClientMessage::Sync { conn_id: conn_id.into(), target: nick.clone(), after_id: ids[k], status_view: None, reactions_after: None,
                                sealed, hidden_after, req: Some("d3".into()) },
                              state.logger.read_logs_since_view(user, conn_id, nick, ids[k], None).await.unwrap()),
                    };
                    let (tx, mut own) = tokio::sync::mpsc::channel(256);
                    let mut all = state.user_subscribe(user);
                    let mut basis = crate::preferences::SocketBasis::default();
                    crate::handle_command(cmd, user, &state, &tx, crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true,
                        preferences_basis: &mut basis, browser: true }).await;
                    let mut got = None;
                    // (To the asking socket, or — a catch-up not asked with reactions, as in 0.5.49 — to all of them.)
                    while let Some(ev) = own.try_recv().ok().or_else(|| all.try_recv().ok()) {
                        match ev {
                            crate::ServerEvent::LogLines { lines, interrupted, .. } | crate::ServerEvent::SyncLines { lines, interrupted, .. } => {
                                assert!(!interrupted);
                                got = Some(lines);
                            }
                            _ => {}
                        }
                    }
                    let got = got.expect("answered");
                    hidden_seen += got.iter().filter(|l| crate::logs::is_hidden_kind(&l.kind)).count();
                    let messages: Vec<(u64, i64, String)> = got.into_iter().filter(|l| !crate::logs::is_hidden_kind(&l.kind)).map(|l| (l.id, l.ts, l.text)).collect();
                    let production: Vec<(u64, i64, String)> = expected.into_iter().map(|l| (l.id, l.ts, l.text)).collect();
                    // (The browser takes an answer's lines in log order, whatever order they come in.)
                    let mut by_id = messages.clone(); by_id.sort();
                    let mut want = production.clone(); want.sort();
                    assert_eq!(by_id, want, "log {log}, request {kind} at {k} (limit {lim}, sealed {sealed}) of {nick}: exactly production's messages");
                    texts.push(production.into_iter().map(|(_, ts, text)| (ts, text)).collect());
                    asked += 1;
                }
                assert_eq!(texts[0], texts[1], "log {log}, request {kind} at {k}: the same messages with reactions kept among them or not");
            }
        }
        assert!(asked >= 3000 && hidden_seen > 0, "{asked} requests, {hidden_seen} reactions served");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rxfinal2 s MED 1 / rule 0: an encrypted reaction held while the vault was locked whose
    /// own file cannot be written never holds the chat's messages back — those held after it are
    /// written by the same flush, and a new message is written at once; the reaction stays held for
    /// the next try.
    #[tokio::test]
    async fn a_reaction_that_cannot_be_written_never_holds_messages_back() {
        let user = "rx-held-reaction-fails";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        // The chat's reaction file for today cannot be written (a directory stands in its place).
        let day = std::fs::read_dir(tmp.join("logs")).unwrap().flatten()
            .flat_map(|c| std::fs::read_dir(c.path()).into_iter().flatten().flatten())
            .flat_map(|t| std::fs::read_dir(t.path()).into_iter().flatten().flatten())
            .map(|f| f.path()).find(|p| p.extension().is_some_and(|x| x == "log")).expect("its day file");
        std::fs::create_dir_all(day.with_extension("rx")).unwrap();
        // While the vault is locked: a reaction, then a message.
        state.crypto.lock(user).await;
        dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :e2r1:{}.0.1.{}", "A".repeat(87), "B".repeat(40)), false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]YWZ0ZXI=", false, false, recv).await.unwrap();
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        flush_held_logs(&state, user).await;
        let texts = |lines: Vec<crate::LogLine>| lines.into_iter().map(|l| l.text).collect::<Vec<_>>();
        let history = texts(state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap());
        assert_eq!(history, vec!["[e2edm2]Zmlyc3Q=", "[e2edm2]YWZ0ZXI="], "the message held after it is written");
        // A new message is written at once, never held behind the reaction.
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]bmV3", false, false, recv).await.unwrap();
        let history = texts(state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap());
        assert_eq!(history.last().map(String::as_str), Some("[e2edm2]bmV3"), "{history:?}");
        assert!(held_logs().get(user).is_some_and(|h| h.lines.iter().all(|l| crate::logs::is_hidden_kind(&l.kind)) && !h.lines.is_empty()),
            "the reaction stays held for the next try");
        held_logs().remove(user);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rxfinal2 s MED 2 / rule 0: Clear History reports what 0.5.49 reported — the chat's
    /// history is cleared — also when its encrypted reactions' record could not be cleared beside
    /// it (best effort).
    #[tokio::test]
    async fn clear_history_reports_the_cleared_history_when_only_the_reaction_record_fails() {
        let user = "rx-clear-best-effort";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        std::fs::create_dir_all(tmp.join("networks").join(user)).unwrap();
        std::fs::write(tmp.join("networks").join(user).join(format!("{conn_id}.json")), "{}").unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        // The account's reaction clear marks cannot be read: the record's clear fails.
        std::fs::create_dir_all(tmp.join("e2e").join(user)).unwrap();
        std::fs::write(tmp.join("e2e").join(user).join("rx_clears.json"), "not json").unwrap();
        let mut events = state.user_subscribe(user);
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::ClearTargetLogs { conn_id: conn_id.into(), target: "bob".into() }, user, &state, &tx,
            crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let mut cleared = false;
        let mut errors = Vec::new();
        while let Ok(ev) = events.try_recv() {
            match ev {
                crate::ServerEvent::TargetCleared { target, .. } if target == "bob" => cleared = true,
                crate::ServerEvent::Error { message } => errors.push(message),
                _ => {}
            }
        }
        while let Ok(ev) = own.try_recv() { if let crate::ServerEvent::Error { message } = ev { errors.push(message); } }
        assert!(errors.is_empty(), "no failure reported: {errors:?}");
        assert!(cleared, "the browsers are told it is cleared");
        assert!(state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap().is_empty(), "its history is gone");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx33 / rule 0 (codex-rxfinal2): a history request read while the vault was locked — by
    /// another device, also one unlocked again before the read finished — sends its messages as
    /// that read gave them (as 0.5.49 did), none of its encrypted reactions, covers nothing of them,
    /// and says so (`interrupted`).
    #[tokio::test]
    async fn a_history_read_across_a_lock_sends_its_messages_and_no_reactions() {
        let user = "rx-lock-window";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~one", false, false, recv - 2).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~two", false, false, recv - 1).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :e2r1p:{}.{}.{}.0", "A".repeat(16), "B".repeat(40), recv), false, false, recv).await.unwrap();
        let asks = [
            crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "carol".into(), after_id: 0, status_view: None, reactions_after: None,
                sealed: true, hidden_after: None, req: Some("rxq1".into()) },
            crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "carol".into(), limit: Some(200), before: None,
                before_id: None, status_view: None, sealed: true, hidden_after: None, req: Some("h1".into()), search_cursor: None },
        ];
        let answer = |own: &mut tokio::sync::mpsc::Receiver<crate::ServerEvent>| std::iter::from_fn(|| own.try_recv().ok())
            .find(|e| matches!(e, crate::ServerEvent::SyncLines { .. } | crate::ServerEvent::LogLines { .. })).map(|e| serde_json::to_value(&e).unwrap()).unwrap();
        for (i, ask) in asks.into_iter().enumerate() {
            for unlock_again in [true, false] {
                if !state.crypto.is_unlocked(user).await { state.crypto.unlock(user, "correct horse battery staple").await.unwrap(); }
                let (tx, mut own) = tokio::sync::mpsc::channel(64);
                let mut basis = crate::preferences::SocketBasis::default();
                // (The read waits for a read slot, all held here; the vault locks meanwhile.)
                let slots = state.logger.hold_read_slots_for_tests(user).await;
                let ask = match &ask {
                    crate::ClientMessage::Sync { .. } => crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "carol".into(), after_id: 0, status_view: None,
                        reactions_after: None, sealed: true, hidden_after: None, req: Some("rxq1".into()) },
                    _ => crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "carol".into(), limit: Some(200), before: None,
                        before_id: None, status_view: None, sealed: true, hidden_after: None, req: Some("h1".into()), search_cursor: None },
                };
                tokio::join!(crate::handle_command(ask, user, &state, &tx,
                    crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }), async {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    state.crypto.lock(user).await;
                    if unlock_again { state.crypto.unlock(user, "correct horse battery staple").await.unwrap(); }
                    drop(slots);
                });
                let a = answer(&mut own);
                assert_eq!(a["interrupted"], serde_json::Value::Bool(true), "request {i} (unlocked again: {unlock_again}) says so: {a}");
                // (Its messages as the read gave them: both when the vault was open again for it,
                // none while it stayed locked — what 0.5.49 sent; never a reaction.)
                let lines = a["lines"].as_array().cloned().unwrap_or_default();
                assert!(lines.iter().all(|l| !crate::logs::is_hidden_kind(l["kind"].as_str().unwrap_or(""))), "no reaction: {a}");
                assert_eq!(lines.len(), if unlock_again { 2 } else { 0 }, "its messages as read: {a}");
                assert!(a.get("covered").is_none_or(|c| c.is_null()), "nor covers anything");
            }
        }
        // Without a lock: the whole answer, as always.
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "carol".into(), after_id: 0, status_view: None,
            reactions_after: None, sealed: true, hidden_after: None, req: Some("rxq2".into()) }, user, &state, &tx,
            crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let a = answer(&mut own);
        assert!(a.get("interrupted").is_none_or(|v| v == false));
        assert_eq!(a["lines"].as_array().map(|l| l.iter().filter(|l| crate::logs::is_hidden_kind(l["kind"].as_str().unwrap_or(""))).count()), Some(1), "with its reaction: {a}");
        assert_eq!(a["lines"].as_array().map(|l| l.len()), Some(3));
        // (With the server's time: the browser ages the reaction rows it keeps by it, codex-rx39.)
        assert!((a["server_now"].as_i64().unwrap_or(0) - chrono::Utc::now().timestamp()).abs() <= 5, "{a}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx33: an older page carries the reactions among the messages it returns, by their log
    /// ids — also among a bouncer's late lines, which sort before the browser's oldest shown line
    /// by time but were logged after it.
    #[tokio::test]
    async fn an_older_page_carries_the_reactions_among_late_lines() {
        let user = "rx-older-late";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~first", false, false, recv - 300).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~shown", false, false, recv - 10).await.unwrap();
        // A bouncer's late lines: older by their IRC time, logged after.
        let at = |secs: i64| (chrono::Utc::now() - chrono::Duration::seconds(secs)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={} :carol!u@h PRIVMSG me :sd8~late one", at(90)), false, false, recv).await.unwrap();
        let wire = format!("e2r1p:{}.{}.{}.0", "L".repeat(16), "C".repeat(40), recv - 85);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={} :carol!u@h PRIVMSG me :{wire}", at(85)), false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={} :carol!u@h PRIVMSG me :sd8~late two", at(80)), false, false, recv).await.unwrap();
        assert_eq!(state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap().len(), 1, "kept");
        let shown = state.logger.read_logs(user, conn_id, "carol", 50).await.unwrap().into_iter().find(|l| l.text == "sd8~shown").unwrap();
        // The page before the browser's oldest shown line.
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "carol".into(), limit: Some(50), before: Some(shown.ts),
            before_id: Some(shown.id), status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }, user, &state, &tx,
            crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let lines = std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
            crate::ServerEvent::LogLines { lines, .. } => Some(lines), _ => None }).unwrap();
        for text in ["sd8~first", "sd8~late one", "sd8~late two"] { assert!(lines.iter().any(|l| l.text == text), "{text} in the page"); }
        assert!(lines.iter().any(|l| l.kind == crate::logs::SEALED_REACTION_KIND && l.text == wire), "the reaction among them too");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx34: what a history request takes for cut off — a lock at any moment after it began,
    /// also when it began while the vault was locked (another device unlocked it, then locked it
    /// again); one that began and ended while it was locked is not (it read nothing, as always).
    #[tokio::test]
    async fn a_request_window_sees_every_lock_after_it_began() {
        let user = "rx-window";
        let (state, _conn, tmp) = rx_state(user).await;
        let pass = "correct horse battery staple";
        // Begun unlocked: a lock, also one unlocked again, cuts it off.
        let w = crate::ReadWindow::start(&state, user).await;
        assert!(!w.cut_off(&state, user).await);
        state.crypto.lock(user).await;
        assert!(w.cut_off(&state, user).await);
        state.crypto.unlock(user, pass).await.unwrap();
        assert!(w.cut_off(&state, user).await, "unlocked again: still cut off");
        // Begun locked: as before while nothing changes; unlocked, then locked again: cut off.
        state.crypto.lock(user).await;
        let w = crate::ReadWindow::start(&state, user).await;
        assert!(!w.cut_off(&state, user).await, "begun and still locked: read nothing, as always");
        state.crypto.unlock(user, pass).await.unwrap();
        assert!(!w.cut_off(&state, user).await, "unlocked meanwhile: what it read after is whole");
        state.crypto.lock(user).await;
        assert!(w.cut_off(&state, user).await, "locked again while it was read");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Final review's rule: a catch-up and a newest page carry exactly the messages they carried
    /// before reactions were kept — never deferred, split or reordered because of them; reactions
    /// use the room left (here more of them than a page holds: the rest come later, `more`).
    #[tokio::test]
    async fn reactions_never_defer_the_messages_of_a_catch_up_or_a_newest_page() {
        let user = "rx-rule-messages";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        for i in 0..300u32 {
            dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{}", signal(i)), false, false, recv).await.unwrap();
        }
        for i in 0..3u32 { dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :[e2edm2]bGF0ZXI{i}="), false, false, recv).await.unwrap(); }
        let messages = state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap();
        assert_eq!(messages.len(), 4);
        let ask = |cmd: crate::ClientMessage| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
                crate::ServerEvent::LogLines { lines, covered, more, .. } | crate::ServerEvent::SyncLines { lines, covered, more, .. } => Some((lines, covered, more)),
                _ => None }).unwrap()
        } };
        for (what, cmd) in [
            ("a catch-up", crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "bob".into(), after_id: 0, status_view: None,
                reactions_after: None, sealed: true, hidden_after: None, req: None }),
            ("the newest page", crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(200), before: None,
                before_id: None, status_view: None, sealed: true, hidden_after: Some(0), req: None, search_cursor: None }),
        ] {
            let (lines, covered, more) = ask(cmd).await;
            let ids: Vec<u64> = lines.iter().filter(|l| !crate::logs::is_hidden_kind(&l.kind)).map(|l| l.id).collect();
            assert_eq!(ids, messages.iter().map(|m| m.id).collect::<Vec<_>>(), "{what}: every message, as before");
            let rows = lines.iter().filter(|l| crate::logs::is_hidden_kind(&l.kind)).count();
            assert!(rows > 0 && rows < 300 && more, "{what}: the reactions that fit, and more to come ({rows})");
            assert!(covered.is_some_and(|c| c < messages[1].id), "{what}: its reactions cover only as far as they go");
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Final review (MEDIUM): a catch-up whose reactions cannot be placed (no committed end: the
    /// message counter is missing after a restore) still carries its messages, as before.
    #[tokio::test]
    async fn a_catch_up_without_a_committed_end_still_carries_its_messages() {
        let user = "rx-rule-noseq";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]c2Vjb25k", false, false, recv).await.unwrap();
        drop(state);
        // A restart with the counter gone.
        for e in std::fs::read_dir(tmp.join("logs")).unwrap().flatten() {
            if e.file_name().to_string_lossy().starts_with(".seq_") { std::fs::remove_file(e.path()).unwrap(); }
        }
        let state = ds52_state(tmp.to_str().unwrap()).await;
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        state.connections.insert(conn_id.into(), conn.clone());
        state.conn_owners.insert(conn_id.into(), user.into());
        state.e2e_store.store_session(user, &format!("@{conn_id}:bob"), "sealed-session").await.unwrap();
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "bob".into(), after_id: 0, status_view: None,
            reactions_after: None, sealed: true, hidden_after: None, req: None }, user, &state, &tx, crate::CommandSource::WebSocket {
            outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let (lines, covered) = std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
            crate::ServerEvent::SyncLines { lines, covered, .. } => Some((lines, covered)), _ => None }).unwrap();
        assert_eq!(lines.len(), 2, "its messages");
        assert_eq!(covered, None, "covering nothing");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx40: a reaction is kept with the time it was received here, never the IRC time: an IRC
    /// server whose clock is slow does not make one just received look too old to a browser judging
    /// its age (in a chat not explicitly encrypted). Live or playback still goes by its IRC time.
    #[tokio::test]
    async fn a_kept_reaction_has_its_receipt_time_not_a_slow_irc_clock() {
        let user = "rx-receipt-time";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let wire = format!("e2r1:{}.0.4.{}", "A".repeat(87), "B".repeat(40));
        // The IRC server's clock is thirty minutes slow.
        let at = (chrono::Utc::now() - chrono::Duration::minutes(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        let mut events = state.user_subscribe(user);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={at} :bob!u@h PRIVMSG me :{wire}"), false, false, recv).await.unwrap();
        let rows = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap();
        assert_eq!(rows.iter().map(|r| r.ts).collect::<Vec<_>>(), vec![recv], "kept with its receipt time");
        let live = std::iter::from_fn(|| events.try_recv().ok()).find_map(|e| match e {
            crate::ServerEvent::SealedReaction { ts, history, .. } => Some((ts, history)), _ => None });
        assert_eq!(live, Some((recv, false)), "handed on with it, and live by its IRC time (within the hour)");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx36: the newest page carries no Signal reaction from before its first message (the
    /// older messages around it are not in the page: it comes with the older page that holds
    /// them); a shared-key one, which keeps no order, comes.
    #[tokio::test]
    async fn the_newest_page_carries_no_signal_reaction_from_before_its_first_message() {
        let user = "rx-newest-early";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        let signal = format!("e2r1:{}.0.7.{}", "A".repeat(87), "B".repeat(40));
        let psk = format!("e2r1p:{}.{}.{}.0", "E".repeat(16), "C".repeat(40), recv);
        for (chat, first, wire, later) in [("bob", "[e2edm2]Zmlyc3Q=", &signal, "[e2edm2]bGF0ZXI"), ("carol", "sd8~first", &psk, "sd8~later")] {
            dispatch_line(&state, user, conn_id, &conn, &format!(":{chat}!u@h PRIVMSG me :{first}"), false, false, recv).await.unwrap();
            dispatch_line(&state, user, conn_id, &conn, &format!(":{chat}!u@h PRIVMSG me :{wire}"), false, false, recv).await.unwrap();
            for i in 0..3u32 { dispatch_line(&state, user, conn_id, &conn, &format!(":{chat}!u@h PRIVMSG me :{later}{i}="), false, false, recv).await.unwrap(); }
        }
        for (chat, wire, carried) in [("bob", &signal, false), ("carol", &psk, true)] {
            for hidden_after in [None, Some(0)] {
                let (tx, mut own) = tokio::sync::mpsc::channel(64);
                let mut basis = crate::preferences::SocketBasis::default();
                crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: chat.into(), limit: Some(2), before: None,
                    before_id: None, status_view: None, sealed: true, hidden_after, req: None, search_cursor: None }, user, &state, &tx,
                    crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
                let lines = std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
                    crate::ServerEvent::LogLines { lines, .. } => Some(lines), _ => None }).unwrap();
                assert_eq!(lines.iter().any(|l| l.kind == crate::logs::SEALED_REACTION_KIND && &l.text == wire), carried,
                    "{chat} ({hidden_after:?}): the reaction before the page's first message comes: {carried}");
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx35: the newest page holds the newest messages by IRC time; one logged among them but
    /// older by its IRC time (a bouncer's playback) is left out — so what the page covers, and the
    /// reactions it carries, stop before it (by log id): no reaction logged after it opens ahead of
    /// it. The rest comes with the continuation (`more`).
    #[tokio::test]
    async fn the_newest_page_stops_before_a_message_it_left_out() {
        let user = "rx-newest-gap";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~one", false, false, recv - 30).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~two", false, false, recv - 20).await.unwrap();
        // A bouncer's playback of an older message, logged now; then a reaction, then a new message.
        let at = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={at} :carol!u@h PRIVMSG me :sd8~played back"), false, false, recv).await.unwrap();
        let wire = format!("e2r1p:{}.{}.{}.0", "G".repeat(16), "C".repeat(40), recv);
        dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{wire}"), false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~three", false, false, recv - 10).await.unwrap();
        let all = state.logger.read_logs(user, conn_id, "carol", 50).await.unwrap();
        let played = all.iter().find(|l| l.text == "sd8~played back").unwrap().id;
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "carol".into(), limit: Some(3), before: None,
            before_id: None, status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }, user, &state, &tx,
            crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let (lines, covered, more) = std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
            crate::ServerEvent::LogLines { lines, covered, more, .. } => Some((lines, covered, more)), _ => None }).unwrap();
        assert!(lines.iter().all(|l| l.text != "sd8~played back"), "the page left it out (by IRC time)");
        // (The final review's rule: the page's messages are all sent, as before; its reactions
        // stop before the message it left out, and the rest — reactions only — come later.)
        let texts: Vec<&str> = lines.iter().filter(|l| !crate::logs::is_hidden_kind(&l.kind)).map(|l| l.text.as_str()).collect();
        assert_eq!(texts, vec!["sd8~one", "sd8~two", "sd8~three"], "every message of the page, as before");
        assert_eq!(covered, Some(played - 1), "its reactions cover up to the message it left out");
        assert!(more, "the rest comes later");
        assert!(lines.iter().all(|l| l.kind != crate::logs::SEALED_REACTION_KIND), "no reaction past it");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx34: an older page's reactions between its own messages come first: rows after its
    /// last message (before the browser's oldest shown line) never crowd them out of the answer.
    #[tokio::test]
    async fn an_older_page_keeps_the_reactions_between_its_messages_first() {
        let user = "rx-older-between";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        let psk = |tag: &str, i: u32| format!("e2r1p:{tag}{:0>15}.{}.{}.0", i, "C".repeat(40), recv);
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~one", false, false, recv - 100).await.unwrap();
        let between = psk("B", 0);
        dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{between}"), false, false, recv - 90).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~two", false, false, recv - 80).await.unwrap();
        for i in 0..300u32 {
            dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{}", psk("A", i)), false, false, recv - 70).await.unwrap();
        }
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~shown", false, false, recv).await.unwrap();
        let shown = state.logger.read_logs(user, conn_id, "carol", 50).await.unwrap().into_iter().find(|l| l.text == "sd8~shown").unwrap();
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "carol".into(), limit: Some(50), before: Some(shown.ts),
            before_id: Some(shown.id), status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }, user, &state, &tx,
            crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let lines = std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
            crate::ServerEvent::LogLines { lines, .. } => Some(lines), _ => None }).unwrap();
        assert!(lines.iter().any(|l| l.text == "sd8~one") && lines.iter().any(|l| l.text == "sd8~two"));
        assert!(lines.iter().any(|l| l.kind == crate::logs::SEALED_REACTION_KIND && l.text == between), "the reaction between its messages");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Accepted limit (codex-rx34): the "status" log is read as in 0.5.49 — the network console's
    /// history is the whole log (the browser shows the private chat's lines in its window, and
    /// our own lines to the nick "status" in the console while that chat is not open there), and
    /// the private chat with the user named "status" has no reaction catch-up: its encrypted
    /// reactions come live only, never kept as rows, and its history carries no rows or position.
    #[tokio::test]
    async fn the_status_log_reads_as_in_production() {
        let user = "rx-status-prod";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:status"), "e2e3.channel").await.unwrap();
        let t = chrono::Utc::now().timestamp();
        assert!(state.logger.append(user, conn_id, "status", t - 5, "*", "a server line", "notice").await > 0);
        assert!(state.logger.append(user, conn_id, "status", t - 4, "me", "hello status", "privmsg").await > 0);
        dispatch_line(&state, user, conn_id, &conn, ":status!u@h PRIVMSG me :hi there", false, false, t - 3).await.unwrap();
        // Their encrypted reaction: live, kept nowhere.
        let wire = format!("e2r1p:{}.{}.{}.0", "S".repeat(16), "C".repeat(40), t);
        dispatch_line(&state, user, conn_id, &conn, &format!(":status!u@h PRIVMSG me :{wire}"), false, false, t).await.unwrap();
        assert!(state.logger.hidden_rows(user, conn_id, "status", 0, None, Some(crate::logs::StatusView::Query)).await.unwrap().is_empty(), "no row kept");
        let ask = |cmd: crate::ClientMessage| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
                crate::ServerEvent::LogLines { lines, covered, .. } | crate::ServerEvent::SyncLines { lines, covered, .. } => Some((lines, covered)), _ => None }).unwrap()
        } };
        for view in [None, Some("query")] {
            let page = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "status".into(), limit: Some(200), before: None,
                before_id: None, status_view: view.map(Into::into), sealed: true, hidden_after: None, req: None, search_cursor: None }).await;
            let sync = ask(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "status".into(), after_id: 0, status_view: view.map(Into::into),
                reactions_after: None, sealed: true, hidden_after: None, req: None }).await;
            for (lines, covered) in [page, sync] {
                let texts: Vec<String> = lines.iter().map(|l| l.text.clone()).collect();
                assert!(texts.contains(&"hello status".to_string()) && texts.contains(&"hi there".to_string()), "{view:?}: {texts:?}");
                assert_eq!(texts.contains(&"a server line".to_string()), view.is_none(), "{view:?}: the console's answer is the whole log");
                assert!(covered.is_none() && lines.iter().all(|l| !crate::logs::is_hidden_kind(&l.kind)), "no rows, no position");
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Accepted limit (owner decision after codex-rx20, as in production): a page asked by time
    /// alone (a jump from search or a notice) carries its messages only — every one of them, the one
    /// asked for too; reactions no device opened yet show once that part of the chat is scrolled
    /// through (pages asked by a message id carry them).
    #[tokio::test]
    async fn a_jump_by_time_carries_its_messages_only() {
        let user = "rx-jump-busy";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~older", false, false, recv - 10).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~the one asked for", false, false, recv).await.unwrap();
        for i in 0..300u32 {
            let wire = format!("e2r1p:{:0>16}.{}.{}.0", i, "C".repeat(40), recv);
            dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{wire}"), false, false, recv).await.unwrap();
        }
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~the next second", false, false, recv + 1).await.unwrap();
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "carol".into(), limit: Some(300), before: Some(recv + 1),
            before_id: None, status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }, user, &state, &tx,
            crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let (lines, older) = std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
            crate::ServerEvent::LogLines { lines, older, .. } => Some((lines, older)), _ => None }).unwrap();
        assert!(lines.iter().any(|l| l.text == "sd8~the one asked for") && lines.iter().any(|l| l.text == "sd8~older"), "every message, the one asked for too");
        assert!(lines.iter().all(|l| l.kind != crate::logs::SEALED_REACTION_KIND), "no reaction rows");
        assert!(older.is_none());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx17: a bouncer's playback of a private shared-key reaction addressed to the nick we
    /// had then (ours changed since) is kept in its sender's chat with that nick, never shown as a
    /// chat line.
    #[tokio::test]
    async fn a_played_back_reaction_to_our_earlier_nick_is_kept_with_that_nick() {
        let user = "rx-playback-nick";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~first", false, false, recv).await.unwrap();
        conn.lock().await.nick = "renamed".into();
        let mut events = state.user_subscribe(user);
        let stamp = (chrono::Utc::now() - chrono::Duration::minutes(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let wire = format!("e2r1p:{}.{}.{}.0", "P".repeat(16), "C".repeat(40), recv - 1800);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={stamp} :carol!u@h PRIVMSG me :{wire}"), false, false, recv).await.unwrap();
        let seen: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
        assert!(!seen.iter().any(|e| matches!(e, crate::ServerEvent::IrcMessage { text, .. } if text == &wire)), "never a chat line");
        let carol = state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap();
        assert_eq!(carol.iter().map(|r| (r.text.as_str(), r.irc_recipient.as_deref())).collect::<Vec<_>>(), vec![(wire.as_str(), Some("me"))]);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx15: a replayed 005 is history (the network may have changed its rule since): only
    /// the session's own, current announcement is saved as the network's rule.
    #[tokio::test]
    async fn a_replayed_case_announcement_is_never_saved() {
        let user = "rx-replayed-005";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        conn.lock().await.note_announced_casemapping(CaseMapping::Ascii);
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":irc.example.net 005 me CASEMAPPING=rfc1459 :are supported by this server", true, false, recv).await.unwrap();
        assert_eq!(known_casemapping(conn_id), Some(CaseMapping::Ascii), "a replayed announcement is not saved");
        dispatch_line(&state, user, conn_id, &conn, ":irc.example.net 005 me CASEMAPPING=rfc1459 :are supported by this server", false, false, recv).await.unwrap();
        assert_eq!(known_casemapping(conn_id), Some(CaseMapping::Rfc1459), "a live one is");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx15: a reaction in the core's backlog addressed to the nick we had when it came (it
    /// changed while this web server was away) is kept in its sender's chat, as messages are; a
    /// shared-key one keeps the nick it was addressed to (it is opened with that nick).
    #[tokio::test]
    async fn a_backlog_reaction_to_our_earlier_nick_is_kept_with_that_nick() {
        let user = "rx-old-nick";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_channel_key(user, &format!("@{conn_id}:carol"), "e2e3.channel").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :sd8~first", false, false, recv).await.unwrap();
        // Our nick is "renamed" now; the backlog's lines were addressed to "me".
        conn.lock().await.nick = "renamed".into();
        let signal = format!("e2r1:{}.0.7.{}", "A".repeat(87), "B".repeat(40));
        let shared = format!("e2r1p:{}.{}.{}.0", "N".repeat(16), "C".repeat(40), recv);
        dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{signal}"), true, true, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{shared}"), true, true, recv).await.unwrap();
        let bob = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap();
        assert_eq!(bob.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(), vec![signal.as_str()], "kept in bob's chat");
        let carol = state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap();
        assert_eq!(carol.len(), 1, "kept in carol's chat");
        assert_eq!(carol[0].irc_recipient.as_deref(), Some("me"), "with the nick it was addressed to");
        // codex-rx16: the event the browsers get says so too (it can come before the history).
        let mut events = state.user_subscribe(user);
        let again = format!("e2r1p:{}.{}.{}.0", "M".repeat(16), "C".repeat(40), recv);
        dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :{again}"), true, true, recv).await.unwrap();
        let told = std::iter::from_fn(|| events.try_recv().ok()).find_map(|e| match e {
            crate::ServerEvent::SealedReaction { irc_recipient, .. } => Some(irc_recipient), _ => None });
        assert_eq!(told, Some(Some("me".to_string())));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx13: a history answer goes to the asking socket only — an inbox preview too
    /// (another browser's preview, broadcast, took a page's own pending answer) — with the
    /// request's own id.
    #[tokio::test]
    async fn a_history_answer_goes_to_its_asker_with_its_request_id() {
        let user = "rx-preview-asker";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :hello there", false, false, chrono::Utc::now().timestamp()).await.unwrap();
        let mut broadcast = state.user_subscribe(user);
        let ask = |req: &str| { let (state, req) = (&state, req.to_string()); async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(1), before: None,
                before_id: None, status_view: None, sealed: false, hidden_after: None, req: Some(req), search_cursor: None }, user, state, &tx,
                crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            std::iter::from_fn(|| own.try_recv().ok()).find_map(|e| match e {
                crate::ServerEvent::LogLines { req, lines, .. } => Some((req, lines.len())), _ => None })
        } };
        assert_eq!(ask("p17").await, Some((Some("p17".to_string()), 1)), "to the asker, with its id");
        assert!(!std::iter::from_fn(|| broadcast.try_recv().ok()).any(|e| matches!(e, crate::ServerEvent::LogLines { .. })),
            "never to the account's other pages");
        assert_eq!(ask("not an id!").await, Some((None, 1)), "(only a short token is echoed)");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn structured_search_replies_only_to_its_socket_and_checks_every_owner() {
        let user = "search-owner";
        let (state, _, tmp) = rx_state(user).await;
        let own_id = "11111111-2222-3333-4444-555555555555";
        let foreign = "ffffffff-2222-3333-4444-555555555555";
        state.conn_owners.insert(foreign.into(), "another-account".into());
        let now = chrono::Utc::now().timestamp();
        state.logger.append(user, own_id, "#own", now, "bob", "needle own", "privmsg").await;
        // Deliberately give this record the asking user's disk key. Ownership must
        // reject the network before the log contents or decryption could matter.
        state.logger.append(user, foreign, "#own", now, "bob", "needle foreign", "privmsg").await;
        let mut broadcast = state.user_subscribe(user);
        let ask = |frame: serde_json::Value| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(16);
            let cmd = serde_json::from_value(frame).unwrap();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, browser: true,
                preferences_basis: &mut crate::preferences::SocketBasis::default(),
            }).await;
            serde_json::to_value(own.try_recv().unwrap()).unwrap()
        } };
        let target = serde_json::json!({"conn_id":own_id,"target":"#own"});
        let other = serde_json::json!({"conn_id":foreign.to_uppercase(),"target":"#own"});
        let frame = |targets| serde_json::json!({"type":"search_history","req":"s-test","targets":targets,
            "filter":{"text":["needle"]}});
        let good = ask(frame(vec![target.clone()])).await;
        assert_eq!(good["req"], "s-test");
        assert_eq!(good["hits"][0]["line"]["text"], "needle own");
        assert!(good.get("search_epoch").is_none());
        let refused = ask(frame(vec![target, other])).await;
        assert_eq!(refused["hits"], serde_json::json!([]));
        assert_eq!(refused["error"], "not a chat of this account");
        let private = ask(serde_json::json!({"type":"get_logs","req":"sb-private","conn_id":own_id,
            "target":"#own","search_cursor":[],"limit":1})).await;
        assert_eq!(private["type"], "log_lines");
        assert_eq!(private["lines"][0]["text"], "needle own");
        assert!(private.get("search_next").is_some());
        assert!(private.get("covered").is_none());
        assert!(broadcast.try_recv().is_err());
        let _ = std::fs::remove_dir_all(tmp);
    }

    /// codex-rx12: a network's case rule, once announced, is kept across restarts.
    #[test]
    fn a_networks_case_rule_is_kept_across_restarts() {
        let dir = std::env::temp_dir().join(format!("cryptirc-cm-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("known-casemappings.json"), br#"{"99999999-2222-3333-4444-555555555555":"ascii"}"#).unwrap();
        load_known_casemappings(dir.to_str().unwrap());
        assert_eq!(known_casemapping("99999999-2222-3333-4444-555555555555"), Some(CaseMapping::Ascii));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx11/13: one naming rule for a chat's reaction record on both sides — the network's
    /// own case rule (ASCII letters, and RFC1459's punctuation where the rule pairs it), as the
    /// browsers fold (static/reactions.js sealedRecordFold); scripts/test-e2e-rx-away.mjs checks
    /// the same vectors. On an ASCII network `#a[b]` and `#a{b}` are two chats with two records,
    /// and so are `#Ä` and `#ä`.
    #[test]
    fn a_reaction_record_is_named_alike_by_server_and_browser() {
        use cryptirc::ircproto::CaseMapping;
        let conn = "0f7e3c1a-1111-4222-8333-944455556666";
        let name = |m: CaseMapping, chat: &str| crate::e2e::E2EStore::reaction_record_name(conn, &crate::e2e::record_fold(m, chat));
        assert_eq!(crate::e2e::record_fold(CaseMapping::Rfc1459, "#CAFÉ[X]~"), "#cafÉ{x}^");
        assert_eq!(crate::e2e::record_fold(CaseMapping::StrictRfc1459, "#CAFÉ[X]~"), "#cafÉ{x}~");
        assert_eq!(crate::e2e::record_fold(CaseMapping::Ascii, "ΣΊΣΥΦΟΣ"), "ΣΊΣΥΦΟΣ");
        assert_ne!(name(CaseMapping::Ascii, "#Ä"), name(CaseMapping::Ascii, "#ä"));
        assert_eq!(name(CaseMapping::Ascii, "#AB"), name(CaseMapping::Ascii, "#ab"));
        assert_eq!(name(CaseMapping::Rfc1459, "#CAFÉ"), "__rx_9d5185b484ae97f774133a6cf679aa4e");
        assert_eq!(name(CaseMapping::Ascii, "#A[B]"), "__rx_6c0c8777ae15a985d338f8afc8ccb81d");
        assert_eq!(name(CaseMapping::Rfc1459, "#A[B]"), "__rx_140053a926b8d15d38139a045c07e83e");
        assert_ne!(name(CaseMapping::Ascii, "#a[b]"), name(CaseMapping::Ascii, "#a{b}"));
    }

    /// codex-rx11: a first visit (no saved position) gets the newest page of rows before the
    /// page's first line with it; a catch-up past the read budget brings its stretch's rows
    /// first; a CryptIRC page's "status" request without a view is the console's only.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn first_visits_backlogs_and_the_console_keep_reactions_in_order() {
        let user = "rx-first-visit";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{}", signal(0)), false, false, recv).await.unwrap();
        for i in 0..5u32 { dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :[e2edm2]bGF0ZXI{i}="), false, false, recv).await.unwrap(); }
        let hidden = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap();
        let ask = |cmd: crate::ClientMessage| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            std::iter::from_fn(|| own.try_recv().ok()).collect::<Vec<_>>()
        } };
        let page = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(3), before: None,
            before_id: None, status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }).await;
        let (lines, from) = page.into_iter().find_map(|e| match e { crate::ServerEvent::LogLines { lines, hidden_after, .. } => Some((lines, hidden_after)), _ => None }).unwrap();
        assert!(lines.iter().all(|l| l.id != hidden[0].id), "an earlier Signal reaction comes with the older page (codex-rx36)");
        assert_eq!(from, Some(0));
        // The console: a page's request without a view gets the whole "status" log, as in 0.5.49
        // (the browser puts the private chat's lines in its window; codex-rx34).
        dispatch_line(&state, user, conn_id, &conn, ":irc.example.net NOTICE me :Welcome", false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":status!u@h PRIVMSG me :a private line", false, false, recv).await.unwrap();
        let answer = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "status".into(), limit: Some(50), before: None,
            before_id: None, status_view: None, sealed: false, hidden_after: None, req: None, search_cursor: None }).await;
        let (lines, view) = answer.into_iter().find_map(|e| match e { crate::ServerEvent::LogLines { lines, view, .. } => Some((lines, view)), _ => None }).unwrap();
        assert_eq!(view.as_deref(), Some("server"));
        assert!(lines.iter().any(|l| l.text == "a private line") && lines.iter().any(|l| l.text == "Welcome"), "the whole log");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx10: a newest page asked for with this browser's saved position brings the
    /// reactions since then that lie before its first line (when they fit), says where they
    /// start, and still covers up to its end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_newest_page_brings_the_reactions_since_the_saved_position() {
        let user = "rx-reopen";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{}", signal(0)), false, false, recv).await.unwrap();
        for i in 0..5u32 { dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :[e2edm2]bGF0ZXI{i}="), false, false, recv).await.unwrap(); }
        let messages = state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap();
        let hidden = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap();
        let ask = |hidden_after: Option<u64>| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(3), before: None,
                before_id: None, status_view: None, sealed: true, hidden_after, req: None, search_cursor: None }, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            let mut out = None;
            while let Ok(ev) = own.try_recv() { if let crate::ServerEvent::LogLines { lines, covered, hidden_after, .. } = ev { out = Some((lines, covered, hidden_after)); } }
            out.expect("answered")
        } };
        // Without a saved position (codex-rx11): the newest page of earlier rows comes too — but
        // never a Signal one from before its first message (codex-rx36: with the older page).
        let (lines, _, from) = ask(None).await;
        assert!(from == Some(0) && lines.iter().all(|l| l.id != hidden[0].id));
        // With one (the first message): where the rows start; the Signal reaction before the
        // page's first message comes with the older page (codex-rx36).
        let (lines, covered, from) = ask(Some(messages[0].id)).await;
        assert_eq!(from, Some(messages[0].id));
        assert!(lines.iter().all(|l| l.id != hidden[0].id));
        assert_eq!(lines.iter().filter(|l| !crate::logs::is_hidden_kind(&l.kind)).count(), 3, "the page's messages as before");
        assert!(covered.is_some());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx10: the "status" log's answers to a CryptIRC page go to the asking socket only
    /// and name the window that asked, so another page's console answer never takes the private
    /// chat's place. Clear All Data says where it cleared up to.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn status_answers_name_their_window_and_clear_all_data_its_mark() {
        let user = "rx-status-view";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        dispatch_line(&state, user, conn_id, &conn, ":irc.example.net NOTICE me :Welcome", false, false, chrono::Utc::now().timestamp()).await.unwrap();
        let mut broadcast = state.user_subscribe(user);
        for (view, sealed) in [("server", false), ("query", true)] {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "status".into(), limit: Some(50), before: None,
                before_id: None, status_view: Some(view.into()), sealed, hidden_after: None, req: None, search_cursor: None }, user, &state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            let mut seen = None;
            while let Ok(ev) = own.try_recv() { if let crate::ServerEvent::LogLines { view: v, .. } = ev { seen = Some(v); } }
            assert_eq!(seen, Some(Some(view.to_string())), "{view}: to the asking socket, naming its window");
        }
        assert!(!std::iter::from_fn(|| broadcast.try_recv().ok()).any(|ev| matches!(ev, crate::ServerEvent::LogLines { .. })), "not to the others");
        let (tx, _own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::ClearAllData {}, user, &state, &tx, crate::CommandSource::WebSocket {
            outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let cleared = std::iter::from_fn(|| broadcast.try_recv().ok()).find_map(|ev| match ev { crate::ServerEvent::DataCleared { mark } => Some(mark), _ => None });
        assert!(matches!(cleared, Some(Some(m)) if m > 0), "{cleared:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx9: the network's console has no encrypted reactions: its history answers carry
    /// no position (only the private chat with the user "status" has one).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_console_gets_no_reaction_position() {
        let user = "rx-console";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        dispatch_line(&state, user, conn_id, &conn, ":irc.example.net NOTICE me :Welcome", false, false, chrono::Utc::now().timestamp()).await.unwrap();
        let mut broadcast = state.user_subscribe(user);
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "status".into(), limit: Some(50), before: None,
            before_id: None, status_view: Some("server".into()), sealed: true, hidden_after: None, req: None, search_cursor: None }, user, &state, &tx, crate::CommandSource::WebSocket {
            outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let mut covered = Some(Some(0));
        while let Ok(ev) = own.try_recv() { if let crate::ServerEvent::LogLines { covered: c, .. } = ev { covered = Some(c); } }
        while let Ok(ev) = broadcast.try_recv() { if let crate::ServerEvent::LogLines { covered: c, .. } = ev { covered = Some(c); } }
        assert_eq!(covered, Some(None), "an answer, with no position");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx8: a catch-up after a backlog longer than the server reads at once still gives
    /// the newest messages (as every catch-up did before hidden rows), covering nothing, instead
    /// of an empty answer the browser could never go on from.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_catch_up_past_the_read_budget_still_brings_the_messages() {
        let user = "rx-sync-budget";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        // Past the read budget: the day file holds more than the reader takes at once (here,
        // unreadable filler).
        let day = std::fs::read_dir(tmp.join("logs")).unwrap().flatten()
            .flat_map(|c| std::fs::read_dir(c.path()).into_iter().flatten().flatten())
            .flat_map(|t| std::fs::read_dir(t.path()).into_iter().flatten().flatten())
            .map(|f| f.path()).find(|p| p.extension().is_some_and(|x| x == "log")).expect("its day file");
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&day).unwrap();
            let filler = format!("{}\n", "x".repeat(1 << 20));
            for _ in 0..17 { f.write_all(filler.as_bytes()).unwrap(); }
        }
        // (codex-rx11: a reaction in that stretch comes with them, first.)
        dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :e2r1:{}.0.1.{}", "A".repeat(87), "B".repeat(40)), false, false, recv).await.unwrap();
        for i in 0..3u32 {
            dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :[e2edm2]bmV3ZXI{i}="), false, false, recv).await.unwrap();
        }
        let (tx, mut own) = tokio::sync::mpsc::channel(64);
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "bob".into(), after_id: 0, status_view: None,
            reactions_after: None, sealed: true, hidden_after: None, req: None }, user, &state, &tx, crate::CommandSource::WebSocket {
            outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
        let mut answer = None;
        while let Ok(ev) = own.try_recv() { if let crate::ServerEvent::SyncLines { lines, covered, .. } = ev { answer = Some((lines, covered)); } }
        let (lines, covered) = answer.expect("answered");
        // (The final review's rule: its messages are exactly production's newest-window answer.)
        assert_eq!(lines.iter().filter(|l| !crate::logs::is_hidden_kind(&l.kind)).count(), 3, "the newest messages");
        assert!(crate::logs::is_hidden_kind(&lines[0].kind), "after the reaction of that stretch, first");
        assert!(covered.is_some(), "the reactions' page says how far it covers");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx8: the sweep of encrypted-reaction records unused for 31 days removes only the
    /// records of chats with no history left; a quiet chat whose messages are kept keeps its.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_quiet_chat_keeps_its_reaction_record() {
        let user = "rx-sweep";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, chrono::Utc::now().timestamp()).await.unwrap();
        let store = &state.e2e_store;
        let kept = crate::e2e::E2EStore::reaction_record_name(conn_id, "bob");
        let gone = crate::e2e::E2EStore::reaction_record_name(conn_id, "nobody");
        for name in [&kept, &gone] {
            let mut permit = None;
            for version in [3, 2, 1] { if let Some(p) = store.write_permit(user, version).await { permit = Some(p); break; } }
            store.store_session_cas(user, name, "e2e3.r", "", 0, permit.unwrap()).await.unwrap();
        }
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 86_400);
        for f in std::fs::read_dir(tmp.join("e2e")).unwrap().flatten().flat_map(|u| std::fs::read_dir(u.path().join("sessions")).into_iter().flatten().flatten()) {
            if f.file_name().to_string_lossy().starts_with("__rx_") { std::fs::File::options().write(true).open(f.path()).unwrap().set_modified(old).unwrap(); }
        }
        let live = crate::live_reaction_records(&state.logger).await.expect("every chat named");
        assert_eq!(store.sweep_reaction_records(crate::logs::RX_RETENTION_DAYS + 1, &live).await, 1);
        assert!(store.load_session(user, &kept).await.is_some(), "bob's chat has history: its record stays");
        assert!(store.load_session(user, &gone).await.is_none());
        // codex-rx9: a chat whose directory holds a hash of its long name cannot be named — then
        // nothing is swept at all.
        let long = format!("#{}", "c".repeat(300));
        assert!(state.logger.append(user, conn_id, &long, chrono::Utc::now().timestamp(), "carol", "hi", "privmsg").await > 0);
        assert!(crate::live_reaction_records(&state.logger).await.is_none());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx8: a reaction whose IRC time is past the live hour (a bouncer's playback that
    /// marks itself no other way) goes to the browsers as history, like a batch's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_old_reaction_line_is_history_however_it_comes() {
        let user = "rx-old-stamp";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":bob!u@h PRIVMSG me :[e2edm2]Zmlyc3Q=", false, false, recv).await.unwrap();
        let mut events = state.user_subscribe(user);
        let stamp = |secs: i64| chrono::DateTime::from_timestamp(recv - secs, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        for (age, n) in [(7200, 1), (60, 2)] {
            dispatch_line(&state, user, conn_id, &conn, &format!("@time={} :bob!u@h PRIVMSG me :e2r1:{}.0.{n}.{}", stamp(age), "A".repeat(87), "B".repeat(40)),
                false, false, recv).await.unwrap();
        }
        let mut seen = Vec::new();
        while let Ok(ev) = events.try_recv() { if let crate::ServerEvent::SealedReaction { history, .. } = ev { seen.push(history); } }
        assert_eq!(seen, vec![true, false], "two hours old: history; a minute old: live");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// codex-rx8: the first reaction of a chat whose first message is still held (the vault is
    /// locked, so the chat has no directory yet) waits behind that message and is written
    /// after it at unlock, not lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reaction_waits_behind_its_chats_first_held_message() {
        let user = "rx-held-first";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        state.e2e_store.store_session(user, &format!("@{conn_id}:carol"), "sealed-session").await.unwrap();
        let recv = chrono::Utc::now().timestamp();
        state.crypto.lock(user).await;
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG me :[e2edm2]aGVsbG8=", false, false, recv).await.unwrap();
        dispatch_line(&state, user, conn_id, &conn, &format!(":carol!u@h PRIVMSG me :e2r1:{}.0.1.{}", "A".repeat(87), "B".repeat(40)), false, false, recv).await.unwrap();
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        flush_held_logs(&state, user).await;
        assert_eq!(state.logger.read_logs(user, conn_id, "carol", 10).await.unwrap().len(), 1);
        let hidden = state.logger.hidden_rows(user, conn_id, "carol", 0, None, None).await.unwrap();
        assert_eq!(hidden.len(), 1, "the reaction is kept, after its message");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The history a browser asks for with `sealed` carries the hidden rows among its lines in
    /// log order (the newest page: from its oldest line on; an older page: up to its cursor; a
    /// catch-up: after the browser's position) and goes only to the asking socket. Without it
    /// (the terminal client, older pages), the answer is the messages only, as before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn history_answers_carry_hidden_rows_only_to_the_asking_browser() {
        let user = "rx-away-history";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let signal = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        for i in 0..6u32 {
            dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :[e2edm2]bWVzc2FnZS{i}="), false, false, recv).await.unwrap();
            dispatch_line(&state, user, conn_id, &conn, &format!(":bob!u@h PRIVMSG me :{}", signal(i)), false, false, recv).await.unwrap();
        }
        let messages = state.logger.read_logs(user, conn_id, "bob", 50).await.unwrap();
        let hidden = state.logger.hidden_rows(user, conn_id, "bob", 0, None, None).await.unwrap();
        assert_eq!((messages.len(), hidden.len()), (6, 6));
        let mut broadcast = state.user_subscribe(user);
        let ask = |cmd: crate::ClientMessage, browser: bool| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(cmd, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser }).await;
            let mut out = Vec::new();
            while let Ok(ev) = own.try_recv() { out.push(ev); }
            out
        } };
        let lines_of = |events: &[crate::ServerEvent]| events.iter().find_map(|e| match e {
            crate::ServerEvent::LogLines { lines, .. } | crate::ServerEvent::SyncLines { lines, .. } =>
                Some(lines.iter().map(|l| (l.id, l.kind.clone())).collect::<Vec<_>>()),
            _ => None,
        });
        let kinds = |rows: &[(u64, String)]| rows.iter().filter(|(_, k)| k == crate::logs::SEALED_REACTION_KIND).count();
        // The newest page of 4 messages: the hidden rows from its oldest line on, in order (a
        // first visit's two earlier Signal ones come with the older page, codex-rx36).
        let newest = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(4), before: None,
            before_id: None, status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }, true).await;
        let page = lines_of(&newest).expect("answered to the asking socket");
        assert!(page.windows(2).all(|w| w[0].0 < w[1].0), "log order: {page:?}");
        assert_eq!((page.len() - kinds(&page), kinds(&page)), (4, 4), "{page:?}");
        assert!(broadcast.try_recv().is_err(), "not to the account's other sockets");
        // An older page up to its cursor (the page's oldest message): the rest.
        let cursor = page.iter().find(|(_, k)| k != crate::logs::SEALED_REACTION_KIND).unwrap().0;
        let older = ask(crate::ClientMessage::GetLogs { conn_id: conn_id.into(), target: "bob".into(), limit: Some(4), before: Some(recv),
            before_id: Some(cursor), status_view: None, sealed: true, hidden_after: None, req: None, search_cursor: None }, true).await;
        let older = lines_of(&older).unwrap();
        assert!(older.iter().all(|(id, _)| *id < cursor));
        assert_eq!((older.len() - kinds(&older), kinds(&older)), (2, 2), "{older:?}");
        // A catch-up after a position: what is newer, both kinds.
        let after = hidden[3].id;
        let sync = ask(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "bob".into(), after_id: after, status_view: None,
            reactions_after: None, sealed: true, hidden_after: None, req: None }, true).await;
        let sync = lines_of(&sync).unwrap();
        assert!(sync.iter().all(|(id, _)| *id > after) && kinds(&sync) == 2 && sync.len() == 4, "{sync:?}");
        // Without `sealed`, or from a client that is not a CryptIRC page: messages only, to
        // every socket of the account, as before.
        for (sealed, browser) in [(false, true), (true, false)] {
            let own = ask(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "bob".into(), after_id: 0, status_view: None,
                reactions_after: None, sealed, hidden_after: None, req: None }, browser).await;
            assert!(lines_of(&own).is_none());
            let mut seen = None;
            while let Ok(ev) = broadcast.try_recv() {
                if let crate::ServerEvent::SyncLines { lines, .. } = ev { seen = Some(lines); }
            }
            let seen = seen.expect("broadcast");
            assert_eq!(seen.len(), 6);
            assert!(seen.iter().all(|l| !crate::logs::is_hidden_kind(&l.kind)));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A catch-up covers one committed range for messages and hidden rows alike and goes on
    /// page by page: with more hidden rows than a page, the answer ends at its last row (its
    /// messages too) and says so; going on from there gives the rest. The browser's position
    /// in the hidden rows is its own: a newer message never moves it past a reaction.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn catch_ups_page_through_one_committed_range() {
        let user = "rx-away-pages";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        let mut feed = Vec::new();
        for i in 0..300u32 {
            if i % 50 == 0 { feed.push(format!(":carol!u@h PRIVMSG #secret :sd8~message{i}")); }
            feed.push(format!(":carol!u@h PRIVMSG #secret :e2r1p:{}.{}.1700000000.0", format!("{:016}", i).replace('0', "A"), "B".repeat(40)));
        }
        for line in &feed { dispatch_line(&state, user, conn_id, &conn, line, false, false, recv).await.unwrap(); }
        let ask = |after_id: u64, hidden_after: Option<u64>| { let state = &state; async move {
            let (tx, mut own) = tokio::sync::mpsc::channel(64);
            let mut basis = crate::preferences::SocketBasis::default();
            crate::handle_command(crate::ClientMessage::Sync { conn_id: conn_id.into(), target: "#secret".into(), after_id, status_view: None,
                reactions_after: None, sealed: true, hidden_after, req: None }, user, state, &tx, crate::CommandSource::WebSocket {
                outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
            let mut out = None;
            while let Ok(ev) = own.try_recv() {
                if let crate::ServerEvent::SyncLines { lines, covered, more, .. } = ev { out = Some((lines, covered, more)); }
            }
            out.expect("answered")
        } };
        let (lines, covered, more) = ask(0, None).await;
        let covered = covered.unwrap();
        assert!(more, "more than a page");
        assert!(lines.iter().all(|l| l.id <= covered) && lines.iter().any(|l| l.kind == "privmsg"));
        assert_eq!(lines.iter().filter(|l| crate::logs::is_hidden_kind(&l.kind)).count(), 256);
        let (rest, end, more2) = ask(covered, Some(covered)).await;
        assert!(!more2);
        let mut seen: Vec<u64> = lines.iter().chain(rest.iter()).map(|l| l.id).collect();
        let n = seen.len();
        seen.sort(); seen.dedup();
        assert_eq!((n, seen.len()), (306, 306), "every message and reaction once");
        assert!(rest.iter().all(|l| l.id > covered && l.id <= end.unwrap()));
        // A newer message does not move the hidden position: asked with its own position, the
        // reactions after it come although messages after them were already seen.
        let reaction = rest.iter().find(|l| crate::logs::is_hidden_kind(&l.kind)).unwrap().id;
        let (again, _, _) = ask(end.unwrap(), Some(reaction - 1)).await;
        assert!(again.iter().any(|l| l.id == reaction));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A line whose write failed stays held; a later line of the same conversation waits behind
    /// it (not written ahead with a smaller id), so the conversation keeps its arrival order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_line_keeps_later_lines_of_its_conversation_behind_it() {
        let user = "rx-away-held";
        let (state, conn, tmp) = rx_state(user).await;
        let conn_id = "11111111-2222-3333-4444-555555555555";
        let recv = chrono::Utc::now().timestamp();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG #secret :sd8~first", false, false, recv).await.unwrap();
        state.crypto.lock(user).await;
        // (Played back with yesterday's time: it goes to yesterday's day file.)
        let yesterday = chrono::Utc::now() - chrono::Duration::hours(30);
        let tag = yesterday.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        dispatch_line(&state, user, conn_id, &conn, &format!("@time={tag} :carol!u@h PRIVMSG #secret :sd8~held"), false, false, recv).await.unwrap();
        state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
        // That day file cannot be written now (a disk error): the flush keeps the held line,
        // while today's file takes the later line as usual.
        let file = tmp.join("logs").join(conn_id).join("_23secret").join(format!("{}.log", yesterday.date_naive()));
        std::fs::write(&file, "").unwrap();
        let mut perms = std::fs::metadata(&file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&file, perms.clone()).unwrap();
        dispatch_line(&state, user, conn_id, &conn, ":carol!u@h PRIVMSG #secret :sd8~later", false, false, recv).await.unwrap();
        perms.set_readonly(false);
        std::fs::set_permissions(&file, perms).unwrap();
        flush_held_logs(&state, user).await;
        let lines = state.logger.read_logs(user, conn_id, "#secret", 50).await.unwrap();
        let texts: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, vec!["sd8~first", "sd8~held", "sd8~later"], "in arrival order, by id");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ── R4: f1 fragments of long encrypted messages ─────────────────────────────────────

    fn r4_events(rx: &mut tokio::sync::broadcast::Receiver<crate::ServerEvent>) -> Vec<crate::ServerEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() { out.push(ev); }
        out
    }
    fn r4_messages(events: &[crate::ServerEvent]) -> Vec<(String, String)> {
        events.iter().filter_map(|e| match e {
            crate::ServerEvent::IrcMessage { from, text, .. } => Some((from.clone(), text.clone())),
            _ => None,
        }).collect()
    }

    /// R4: the fragments of one message (any order, other lines between them) become ONE
    /// line: one browser event, one log line, one push. A repeated fragment changes nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_fragments_become_one_line_logged_and_pushed_once() {
        let user = "r4-join";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut rx = state.user_subscribe(user);
        let group = crate::e2e_frag::test_group("[e2edm2]", "AbCdEf01", 4, 900);
        assert!(crate::e2e_wire_structure_ok(&group), "a complete group passes the server's own check");
        let parts: Vec<&str> = group.split(' ').collect();
        let lines: Vec<String> = [3, 0, 2, 0, 1].iter().map(|&i| format!(":bob!u@h PRIVMSG me :{}", parts[i])).collect();
        r3s_feed(&state, user, &conn, &lines[..2]).await;
        r3s_feed(&state, user, &conn, &[":carol!u@h PRIVMSG me :between".to_string()]).await;
        r3s_feed(&state, user, &conn, &lines[2..]).await;
        let events = r4_events(&mut rx);
        assert_eq!(r4_messages(&events), vec![("carol".to_string(), "between".to_string()), ("bob".to_string(), group.clone())]);
        let log = state.logger.read_logs(user, "c-r3s-1", "bob", 50).await.unwrap();
        assert_eq!(log.iter().filter(|l| l.text.starts_with("[e2edm2]")).map(|l| l.text.clone()).collect::<Vec<_>>(), vec![group.clone()]);
        let pushes = r3s_pushes(&state).await;
        assert_eq!(pushes.iter().filter(|p| p.contains("<bob>")).count(), 1, "{pushes:?}");
        assert!(pushes.iter().all(|p| !p.contains("~f1.")), "no ciphertext in a push: {pushes:?}");
        // A shared-key channel message likewise.
        {
            let mut c = conn.lock().await;
            c.channels.insert("#sec".into(), ChannelState { name: "#sec".into(), topic: String::new(), names: vec!["me".into(), "dave".into()], key: None });
        }
        let psk = crate::e2e_frag::test_group("sd8~", "ZZZZzzzz", 3, 600);
        let lines: Vec<String> = psk.split(' ').map(|f| format!(":dave!u@h PRIVMSG #sec :{f}")).collect();
        r3s_feed(&state, user, &conn, &lines).await;
        assert_eq!(r4_messages(&r4_events(&mut rx)), vec![("dave".to_string(), psk)]);
        assert_eq!(conn.lock().await.frag.assembler.held(), (0, 0));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R4: two people sending long messages at the same time (their fragments interleave on
    /// IRC, each person's possibly two messages in a row): every message comes out whole, once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_interleaved_long_messages_from_both_sides_join_correctly() {
        let user = "r4-both";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        {
            let mut c = conn.lock().await;
            c.channels.insert("#sec".into(), ChannelState { name: "#sec".into(), topic: String::new(), names: vec!["me".into(), "dave".into(), "erin".into()], key: None });
        }
        let mut rx = state.user_subscribe(user);
        let d1 = crate::e2e_frag::test_group("sd8~", "Dave0001", 4, 1000);
        let d2 = crate::e2e_frag::test_group("sd8~", "Dave0002", 3, 700);
        let e1 = crate::e2e_frag::test_group("sd8~", "Erin0001", 5, 1300);
        let mut queue: Vec<(String, std::collections::VecDeque<String>)> = vec![
            ("dave".into(), d1.split(' ').chain(d2.split(' ')).map(str::to_string).collect()),
            ("erin".into(), e1.split(' ').map(str::to_string).collect()),
        ];
        let mut lines = Vec::new();
        while queue.iter().any(|(_, q)| !q.is_empty()) {
            for (from, q) in queue.iter_mut() {
                if let Some(f) = q.pop_front() { lines.push(format!(":{from}!u@h PRIVMSG #sec :{f}")); }
            }
        }
        r3s_feed(&state, user, &conn, &lines).await;
        let mut got = r4_messages(&r4_events(&mut rx));
        got.sort();
        let mut want = vec![("dave".to_string(), d1), ("dave".to_string(), d2), ("erin".to_string(), e1)];
        want.sort();
        assert_eq!(got, want);
        assert_eq!(conn.lock().await.frag.assembler.held(), (0, 0));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R4: a message whose fragments do not all arrive is handed on with the ones that did
    /// (the browser shows "incomplete"), when the per-sender bound pushes it out — never held
    /// for ever, never more than a few per sender.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_incomplete_messages_are_handed_on_and_bounded() {
        let user = "r4-incomplete";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut rx = state.user_subscribe(user);
        let mut first = None;
        for k in 0..5 {
            let group = crate::e2e_frag::test_group("[e2edm2]", &format!("Flood{k:03}"), 3, 700);
            let frag = group.split(' ').next().unwrap().to_string();
            if k == 0 { first = Some(frag.clone()); }
            r3s_feed(&state, user, &conn, &[format!(":eve!u@h PRIVMSG me :{frag}")]).await;
        }
        let msgs = r4_messages(&r4_events(&mut rx));
        assert_eq!(msgs, vec![("eve".to_string(), first.unwrap())], "the oldest is handed on, incomplete");
        assert_eq!(conn.lock().await.frag.assembler.held().0, 4);
        // A new IRC session drops what was being joined.
        conn.lock().await.reset_irc_session();
        assert_eq!(conn.lock().await.frag.assembler.held(), (0, 0));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R4: our own echoed fragments (echo-message) are joined too, then handled as our own
    /// echo (the send handler logged the message); the echo teaches our relayed user@host.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_own_echo_is_joined_and_teaches_our_userhost() {
        let user = "r4-echo";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        conn.lock().await.echo_message_enabled = true;
        let mut rx = state.user_subscribe(user);
        let group = crate::e2e_frag::test_group("[e2edm2]", "Echo0001", 2, 400);
        let lines: Vec<String> = group.split(' ').map(|f| format!("@msgid=m1 :me!~me@cloak-1234.example PRIVMSG bob :{f}")).collect();
        r3s_feed(&state, user, &conn, &lines).await;
        let events = r4_events(&mut rx);
        assert!(r4_messages(&events).is_empty(), "our own echo is not shown as a message: {:?}", r4_messages(&events));
        assert!(events.iter().any(|e| matches!(e, crate::ServerEvent::SelfUserhost { len, .. } if *len == "~me@cloak-1234.example".len())));
        assert_eq!(conn.lock().await.frag.relay_userhost, "~me@cloak-1234.example");
        // 396 (a cloak set later): the new host with our user.
        r3s_feed(&state, user, &conn, &[":irc.example 396 me some.much.longer.virtual.host.example :is now your displayed host".to_string()]).await;
        assert_eq!(conn.lock().await.frag.relay_userhost, "~me@some.much.longer.virtual.host.example");
        // A new IRC session: unknown again (sized for the worst case) until learned.
        conn.lock().await.reset_irc_session();
        assert_eq!(conn.lock().await.frag.relay_userhost, "");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R4: without echo-message (ircd-ratbox, Bahamut), our user@host comes from a WHO of
    /// ourselves, asked once after registration (its reply is not shown), or our own JOIN.
    /// The server software picks the pacing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_who_of_ourselves_and_the_pacing_profile() {
        let user = "r4-who";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut rx = state.user_subscribe(user);
        r3s_feed(&state, user, &conn, &[":irc.efnet.example 004 me irc.efnet.example ircd-ratbox-3.0.10 oiwszcrkfydnxbauglZCD biklmnopstveI bkloveI".to_string()]).await;
        {
            let c = conn.lock().await;
            assert!(c.frag.asked_who && c.frag.who_self_pending);
            assert_eq!(c.e2e_bridge.pacer.profile, crate::e2e_bridge::PaceProfile::Lines);
        }
        let _ = r4_events(&mut rx);
        r3s_feed(&state, user, &conn, &[
            ":irc.efnet.example 352 me * ~me host-1-2-3-4.example.net irc.efnet.example me H :0 Me".to_string(),
            ":irc.efnet.example 315 me me :End of /WHO list.".to_string(),
        ]).await;
        let events = r4_events(&mut rx);
        assert!(r4_messages(&events).is_empty(), "the automatic WHO is not shown");
        assert_eq!(conn.lock().await.frag.relay_userhost, "~me@host-1-2-3-4.example.net");
        // A user-typed /who afterwards is shown as before.
        r3s_feed(&state, user, &conn, &[":irc.efnet.example 352 me * ~me host-1-2-3-4.example.net irc.efnet.example me H :0 Me".to_string()]).await;
        assert_eq!(r4_messages(&r4_events(&mut rx)).len(), 1);
        // Bahamut and UnrealIRCd: byte-based pacing.
        for (v, profile) in [("bahamut-2.2.4", crate::e2e_bridge::PaceProfile::Bahamut), ("UnrealIRCd-6.2.7.1", crate::e2e_bridge::PaceProfile::Unreal)] {
            conn.lock().await.reset_irc_session();
            r3s_feed(&state, user, &conn, &[format!(":srv 004 me srv {v} iow biklmnopstv")]).await;
            assert_eq!(conn.lock().await.e2e_bridge.pacer.profile, profile, "{v}");
        }
        // Our own JOIN also teaches it.
        r3s_feed(&state, user, &conn, &[":me!u2@other.host JOIN #chan".to_string()]).await;
        assert_eq!(conn.lock().await.frag.relay_userhost, "u2@other.host");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R4: an f1 message goes out as one IRC line per fragment, each checked against what the
    /// recipients receive; a fragment that would not fit, or an incomplete set, is refused
    /// (nothing sent) — the ciphertext is never cut.
    #[test]
    fn r4_fit_outgoing_line_sends_every_fragment_or_nothing() {
        let group = crate::e2e_frag::test_group("[e2edm2]", "Fit00001", 3, 600);
        let lines = fit_outgoing_line(&format!("PRIVMSG bob :{group}"), "alice", "~alice@host.example").unwrap();
        assert_eq!(lines, group.split(' ').map(|f| format!("PRIVMSG bob :{f}")).collect::<Vec<_>>());
        let longest = group.split(' ').map(str::len).max().unwrap();
        let long_uh = format!("u@{}", "h".repeat(510 - longest - 30));
        assert!(fit_outgoing_line(&format!("PRIVMSG bob :{group}"), "alice", &long_uh).unwrap_err().contains("Nothing was sent"));
        let partial: Vec<&str> = group.split(' ').collect();
        assert!(fit_outgoing_line(&format!("PRIVMSG bob :{} {}", partial[0], partial[2]), "alice", "").is_err());
        assert!(!crate::e2e_wire_structure_ok(&format!("{} {}", partial[0], partial[1])), "an incomplete set is not E2E wire");
    }

    // ── R4FX-S: the review findings (REVIEW-R4-B-tests.patch, adapted, and new ones) ────────

    /// REVIEW (flaky r3s_a_burst_from_one_sender_pushes_once): which line of a burst is pushed
    /// used to depend on the order in which the DETACHED push tasks reached claim_burst, not
    /// on arrival order. Adapted: the decisions are now submitted to the account's push queue,
    /// here in reverse — they are still decided in arrival order (tickets taken in `incoming`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn review_burst_push_text_depends_on_task_order() {
        let user = "rv-order";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut pending = Vec::new();
        for i in 1..=4 {
            let text = format!("part {i} of a long message");
            let chat = crate::notifications::IncomingChat { username: user, user_nick: "me", conn_id: "c-r3s-1", net_label: "",
                conversation: "erin", from: "erin", prefix: Some("erin!u@h"), text: &text, ts: 0, notice: false, push_ok: true, away: true, msg_id: 0 };
            pending.push(state.notifier.incoming(chat).expect("may push"));
        }
        for p in pending.into_iter().rev() { p.submit(); }
        let pushes = r3s_pushes(&state).await;
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(pushes, vec!["CryptIRC — DM from erin | <erin> part 1 of a long message"]);
    }

    /// A push carries the line's log id, so a tap on it finds exactly that line (two lines from
    /// one sender in the same second have the same time).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_push_carries_the_lines_log_id() {
        let user = "rv-msgid";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let chat = crate::notifications::IncomingChat { username: user, user_nick: "me", conn_id: "c-r3s-1", net_label: "",
            conversation: "erin", from: "erin", prefix: Some("erin!u@h"), text: "hello", ts: 0, notice: false, push_ok: true, away: true, msg_id: 42 };
        state.notifier.incoming(chat).expect("may push").submit();
        state.notifier.settled().await;
        let pushes = state.notifier.captured_pushes();
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0]["msg_id"], 42);
    }

    /// R4FX-S: a decision that is never submitted (dropped) does not hold up later ones.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_push_decision_does_not_block_the_queue() {
        let user = "rv-drop";
        let (state, _conn, tmp) = r3s_setup(user, r3s_on()).await;
        let chat = |from: &'static str, text: &'static str| crate::notifications::IncomingChat { username: user, user_nick: "me", conn_id: "c-r3s-1", net_label: "",
            conversation: from, from, prefix: None, text, ts: 0, notice: false, push_ok: true, away: true, msg_id: 0 };
        let first = state.notifier.incoming(chat("ann", "dropped")).expect("may push");
        let second = state.notifier.incoming(chat("ben", "kept")).expect("may push");
        second.submit();
        drop(first);
        let pushes = r3s_pushes(&state).await;
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(pushes, vec!["CryptIRC — DM from ben | <ben> kept"]);
    }

    /// REVIEW R4-5: our own nick changes while our long message is on the lane: its echoed
    /// fragments come from two nicks. They used to become two incomplete groups, and the one
    /// from the old nick was handed on as a message FROM someone else (logged in a query named
    /// after our old nick, shown, maybe pushed). Now the open message follows the nick change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn review_r4_nick_change_mid_message() {
        let user = "rv-nick";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        conn.lock().await.echo_message_enabled = true;
        let mut rx = state.user_subscribe(user);
        let group = crate::e2e_frag::test_group("[e2edm2]", "Nick0001", 4, 900);
        let parts: Vec<&str> = group.split(' ').collect();
        r3s_feed(&state, user, &conn, &[
            format!(":me!u@h PRIVMSG bob :{}", parts[0]), format!(":me!u@h PRIVMSG bob :{}", parts[1]),
            ":me!u@h NICK me2".to_string(),
            format!(":me2!u@h PRIVMSG bob :{}", parts[2]), format!(":me2!u@h PRIVMSG bob :{}", parts[3]),
        ]).await;
        assert_eq!(conn.lock().await.nick, "me2");
        let events = r4_events(&mut rx);
        let gone = conn.lock().await.frag.assembler.take_expired(Instant::now() + crate::e2e_frag::FRAG_IDLE);
        let split = gone.len();
        for g in gone { dispatch_group(&state, user, "c-r3s-1", &conn, g).await.unwrap(); }
        let shown: Vec<_> = r4_messages(&events.into_iter().chain(r4_events(&mut rx)).collect::<Vec<_>>())
            .into_iter().filter(|(_, text)| text.contains("~f1.")).collect();
        let log = state.logger.read_logs(user, "c-r3s-1", "me", 50).await.unwrap_or_default();
        let pushes = r3s_pushes(&state).await;
        eprintln!("REVIEW nick: groups={split} shown={shown:?} log_rows_in_query_me={} pushes={pushes:?}", log.len());
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(split, 0, "the message completed across the nick change");
        assert!(shown.is_empty() && log.is_empty() && pushes.is_empty(),
            "our own long message, echoed across our nick change, is shown/logged/pushed as someone else's: shown={shown:?} log={} pushes={pushes:?}", log.len());
    }

    /// REVIEW R4-5, the other side: the SENDER changes nick mid-message: the recipient gets it
    /// whole, from the new nick, once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_senders_nick_change_mid_message_keeps_it_whole() {
        let user = "rv-nick2";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut rx = state.user_subscribe(user);
        let group = crate::e2e_frag::test_group("[e2edm2]", "Nick0002", 3, 700);
        let parts: Vec<&str> = group.split(' ').collect();
        r3s_feed(&state, user, &conn, &[
            format!(":bob!u@h PRIVMSG me :{}", parts[0]), ":bob!u@h NICK Bobby".to_string(),
            format!(":Bobby!u@h PRIVMSG me :{}", parts[1]), format!(":Bobby!u@h PRIVMSG me :{}", parts[2]),
        ]).await;
        assert_eq!(r4_messages(&r4_events(&mut rx)), vec![("Bobby".to_string(), group)]);
        assert_eq!(conn.lock().await.frag.assembler.held(), (0, 0));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    async fn rv_lane_wait(conn: &Arc<Mutex<IrcConnection>>) {
        for _ in 0..400 { if !conn.lock().await.frag.lane.running { break; } tokio::time::sleep(Duration::from_millis(50)).await; }
        assert!(!conn.lock().await.frag.lane.running, "the lane ended");
    }
    fn rv_failed(events: &[crate::ServerEvent]) -> Vec<(u64, usize, usize, Option<String>, String)> {
        events.iter().filter_map(|e| match e {
            crate::ServerEvent::SendFailed { msg_id, sent, total, unsent_wire, text, .. } => Some((*msg_id, *sent, *total, unsent_wire.clone(), text.clone())),
            _ => None,
        }).collect()
    }
    /// A connection whose lines reach a fake irc-core (the receiver).
    async fn rv_linked(conn: &Arc<Mutex<IrcConnection>>) -> tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let c = conn.lock().await;
        *c.ipc_out.lock().await = Some(tx);
        rx
    }
    fn rv_sent(rx: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(m) = rx.try_recv() { if let cryptirc::ipc::IpcMessage::RawSend { line, .. } = m { out.push(line.trim_end().to_string()); } }
        out
    }

    /// REVIEW R4-1 (High): the lane used to pop a line even when it could not be handed to
    /// irc-core (link down) and only log a warning: the message had already been logged and
    /// echoed as sent, and nobody was told. Now the rest of that message is dropped and the
    /// browsers get `send_failed` (its log id, the wire for Restore draft), and a record
    /// without content is kept for browsers that connect later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn review_r4_lane_send_failure_is_silent() {
        let user = "rv-lane";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        conn.lock().await.e2e_bridge.pacer.profile = crate::e2e_bridge::PaceProfile::Lines;
        assert!(conn.lock().await.ipc_out.lock().await.is_none(), "no irc-core link");
        let mut rx = state.user_subscribe(user);
        let group = crate::e2e_frag::test_group("[e2edm2]", "Lane0001", 3, 600);
        let lines = fit_outgoing_line(&format!("PRIVMSG bob :{group}"), "me", "~me@h").unwrap();
        {
            let mut c = conn.lock().await;
            c.frag.relay_userhost = "~me@h".into();
            let serial = lane_send(&mut c, "bob", &lines, &group, crate::e2e_frag::LaneKind::Encrypted, Some("cTest".into())).unwrap();
            lane_ready(&state, user, "c-r3s-1", &conn, &mut c, serial, 77);
        }
        rv_lane_wait(&conn).await;
        let events = r4_events(&mut rx);
        let failed = rv_failed(&events);
        let records = crate::outbox::records_for_test(user);
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(events.iter().any(|e| matches!(e, crate::ServerEvent::SendFailed { client_id: Some(id), kind, .. } if id == "cTest" && kind == "encrypted")),
            "the browser's row id is echoed (R4FX-B contract)");
        assert!(!events.iter().any(|e| matches!(e, crate::ServerEvent::IrcDeliveryWarning { .. })), "one notice, not two");
        assert_eq!(failed.len(), 1, "no part reached irc-core, yet no warning: {failed:?}");
        assert_eq!((failed[0].0, failed[0].1, failed[0].2, failed[0].3.as_deref()), (77, 0, 3, Some(group.as_str())));
        assert!(failed[0].4.contains("not sent completely") && failed[0].4.contains("could not hand"), "{}", failed[0].4);
        assert_eq!(records.iter().map(|r| (r.msg_id, r.sent, r.total, r.target.as_str())).collect::<Vec<_>>(), vec![(77, 0, 3, "bob")]);
        assert!(crate::outbox::events_for_connect(user).is_empty(), "a connected browser was told: not reported again");
        // Nobody connected (a restart, a closed page): the next browser to connect is told, once.
        drop(rx);
        crate::outbox::report_failed(&state, user, crate::outbox::Failed { conn_id: "c-r3s-1".into(), target: "bob".into(),
            client_id: Some("cLater".into()), msg_id: 78, sent: 1, total: 3, kind: "encrypted", reason: "x".into(), text: "t".into(), unsent_wire: Some(group.clone()) });
        let later = crate::outbox::events_for_connect(user);
        assert!(matches!(later.as_slice(), [crate::ServerEvent::SendFailed { msg_id: 78, unsent_wire: None, client_id: Some(_), .. }]), "{later:?}");
        assert!(crate::outbox::events_for_connect(user).is_empty());
        assert!(serde_json::to_string(&crate::outbox::records_for_test(user)).unwrap().find("~f1.").is_none(), "no content is kept");
    }

    /// R4-1 / REVIEW-R4-C M4: the IRC session ends mid-message: the rest is dropped, and the
    /// warning carries the wire (Restore draft), says how much went out, and names a plain
    /// long message as such.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_that_ends_mid_lane_reports_the_message() {
        let user = "rv-lane-drop";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut irc = rv_linked(&conn).await;
        let mut rx = state.user_subscribe(user);
        let plain = "word ".repeat(300);
        let lines = fit_outgoing_line(&format!("PRIVMSG bob :{plain}"), "me", "~me@h").unwrap();
        assert!(lines.len() > 2);
        {
            let mut c = conn.lock().await;
            c.frag.relay_userhost = "~me@h".into();
            c.e2e_bridge.pacer.assume_busy(Instant::now()); // the first line goes at once, the next after ~2 s
            let serial = lane_send(&mut c, "bob", &lines, &plain, crate::e2e_frag::LaneKind::Plain, None).unwrap();
            lane_ready(&state, user, "c-r3s-1", &conn, &mut c, serial, 5);
        }
        for _ in 0..100 { if !rv_sent(&mut irc).is_empty() { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        conn.lock().await.registration_epoch += 1; // a new IRC session
        rv_lane_wait(&conn).await;
        let failed = rv_failed(&r4_events(&mut rx));
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!((failed[0].0, failed[0].1, failed[0].2), (5, 1, lines.len()));
        assert_eq!(failed[0].3.as_deref(), Some(plain.as_str()), "the wire to restore");
        assert!(failed[0].4.contains("long message") && !failed[0].4.contains("encrypted") && failed[0].4.contains("cut off"), "{}", failed[0].4);
    }

    /// REVIEW R4-9: a lane line is checked again right before it goes: our nick (or host)
    /// grew meanwhile and the rest no longer fits: dropped and reported, never cut by IRC.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lane_line_that_no_longer_fits_is_not_sent() {
        let user = "rv-lane-fit";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut irc = rv_linked(&conn).await;
        let mut rx = state.user_subscribe(user);
        let group = crate::e2e_frag::test_group("[e2edm2]", "Fits0001", 2, 600);
        let longest = group.split(' ').map(str::len).max().unwrap();
        // Sized for nick "me" and a user@host that leaves 5 bytes to spare.
        let uh = format!("u@{}", "h".repeat(510 - (1 + 2 + 1 + 10 + 1 + 7 + 1 + 3 + 2) - longest - 5 - 2));
        let lines = fit_outgoing_line(&format!("PRIVMSG bob :{group}"), "me", &uh).unwrap();
        {
            let mut c = conn.lock().await;
            c.frag.relay_userhost = uh.clone();
            c.nick = "me_with_a_longer_nick".into();
            let serial = lane_send(&mut c, "bob", &lines, &group, crate::e2e_frag::LaneKind::Encrypted, Some("cTest".into())).unwrap();
            lane_ready(&state, user, "c-r3s-1", &conn, &mut c, serial, 9);
        }
        rv_lane_wait(&conn).await;
        let sent = rv_sent(&mut irc);
        let failed = rv_failed(&r4_events(&mut rx));
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(sent.iter().all(|l| !l.contains("~f1.")), "nothing of it went out: {sent:?}");
        assert_eq!(failed.len(), 1);
        assert!(failed[0].4.contains("nick or host changed"), "{}", failed[0].4);
    }

    /// REVIEW R4-8: the refusal window of an f1 DM starts when its lines go out (the lane),
    /// not when it was queued: a 401 after the lane still warns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lane_notes_each_encrypted_line_it_sends() {
        let user = "rv-lane-401";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut irc = rv_linked(&conn).await;
        let mut rx = state.user_subscribe(user);
        let group = crate::e2e_frag::test_group("[e2edm2]", "Note0001", 2, 300);
        let lines = fit_outgoing_line(&format!("PRIVMSG bob :{group}"), "me", "~me@h").unwrap();
        {
            let mut c = conn.lock().await;
            c.frag.relay_userhost = "~me@h".into();
            let serial = lane_send(&mut c, "bob", &lines, &group, crate::e2e_frag::LaneKind::Encrypted, Some("cTest".into())).unwrap();
            lane_ready(&state, user, "c-r3s-1", &conn, &mut c, serial, 3);
        }
        rv_lane_wait(&conn).await;
        assert_eq!(rv_sent(&mut irc).len(), 2);
        let _ = r4_events(&mut rx);
        r3s_feed(&state, user, &conn, &[":irc.example 401 me bob :No such nick/channel".to_string()]).await;
        let warned = r4_events(&mut rx).iter().any(|e| matches!(e, crate::ServerEvent::IrcDeliveryWarning { target, .. } if target == "bob"));
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(warned, "the refusal of a line the lane sent is reported");
    }

    /// REVIEW-R4-C M2: a typed line waits for the long message ahead of it (never past it,
    /// whatever the wait), and CTCP key answers / bot lines wait for the typed line.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_typed_line_waits_for_the_lane_and_automatic_lines_for_it() {
        let user = "rv-order-lane";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let _irc = rv_linked(&conn).await;
        {
            let mut c = conn.lock().await;
            c.frag.relay_userhost = "~me@h".into();
            c.e2e_bridge.pacer.profile = crate::e2e_bridge::PaceProfile::Lines;
            let group = crate::e2e_frag::test_group("[e2edm2]", "Wait0001", 8, 2000);
            let lines = fit_outgoing_line(&format!("PRIVMSG bob :{group}"), "me", "~me@h").unwrap();
            let serial = lane_send(&mut c, "bob", &lines, &group, crate::e2e_frag::LaneKind::Encrypted, Some("cTest".into())).unwrap();
            lane_ready(&state, user, "c-r3s-1", &conn, &mut c, serial, 1);
        }
        let t0 = Instant::now();
        let conn2 = conn.clone();
        let state2 = state.clone();
        let typed = tokio::spawn(async move { let turn = pace_wait(&state2, &conn2, 40).await; (turn.is_some(), Instant::now(), conn2.lock().await.frag.lane.pending()) });
        tokio::time::sleep(Duration::from_millis(300)).await;
        {
            let c = conn.lock().await;
            assert_eq!(c.pace_wait_for(crate::e2e_bridge::PaceClass::Bulk, Instant::now(), 100), Duration::MAX, "an automatic line waits");
        }
        let (go, at, left) = typed.await.unwrap();
        assert!(go && left == 0, "the typed line went after the whole long message");
        assert!(at.duration_since(t0) >= Duration::from_secs(3), "8 lines at 1 s after a burst of 4");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R4FX-S: a shutdown that cannot wait for the lane: the rest is reported as not sent
    /// (CryptIRC restarted), and so is a typed line still waiting its turn.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_reports_what_could_not_be_sent() {
        let user = "rv-shutdown";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut irc = rv_linked(&conn).await;
        let mut rx = state.user_subscribe(user);
        let group = crate::e2e_frag::test_group("sd8~", "Stop0001", 6, 2000);
        {
            let mut c = conn.lock().await;
            c.frag.relay_userhost = "~me@h".into();
            c.e2e_bridge.pacer.profile = crate::e2e_bridge::PaceProfile::Bahamut;
            let lines = fit_outgoing_line(&format!("PRIVMSG #sec :{group}"), "me", "~me@h").unwrap();
            let serial = lane_send(&mut c, "#sec", &lines, &group, crate::e2e_frag::LaneKind::Encrypted, Some("cTest".into())).unwrap();
            lane_ready(&state, user, "c-r3s-1", &conn, &mut c, serial, 42);
        }
        let (s2, c2) = (state.clone(), conn.clone());
        let typed = tokio::spawn(async move { pace_wait(&s2, &c2, 40).await.is_some() });
        crate::outbox::shutdown(&state.outbox, Duration::from_millis(500)).await;
        assert!(!typed.await.unwrap(), "the waiting typed line is given up (and reported by the send handler)");
        assert!(!conn.lock().await.frag.lane.running);
        let sent = rv_sent(&mut irc).len();
        let failed = rv_failed(&r4_events(&mut rx));
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(sent >= 1 && sent < 6, "{sent}");
        assert_eq!(failed.len(), 1);
        assert_eq!((failed[0].0, failed[0].1, failed[0].2), (42, sent, 6));
        assert!(failed[0].4.contains("CryptIRC restarted"), "{}", failed[0].4);
    }

    /// REVIEW R4-7: after a web restart the pacing profile comes back: from a replayed 004, else
    /// from the reply to a VERSION asked once (consumed with the ISUPPORT lines after it); the
    /// pacer starts as if the IRC server still held lag.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_pacing_profile_survives_a_web_restart() {
        let user = "rv-profile";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let mut irc = rv_linked(&conn).await;
        let mut rx = state.user_subscribe(user);
        let conn_id = "c-r3s-1";
        // A replayed 004 (the Attach replay).
        dispatch_line(&state, user, conn_id, &conn, ":srv 004 me srv bahamut-2.2.4 iow biklmnopstv", true, false, 0).await.unwrap();
        assert_eq!(conn.lock().await.e2e_bridge.pacer.profile, crate::e2e_bridge::PaceProfile::Bahamut);
        relearn_after_attach(&mut *conn.lock().await).await;
        assert!(rv_sent(&mut irc).iter().all(|l| l != "VERSION"), "known: not asked");
        assert!(conn.lock().await.e2e_bridge.pacer.lag(Instant::now()) > Duration::from_secs(2), "starts busy");
        // No 004 in the ring: asked, and its reply consumed.
        conn.lock().await.e2e_bridge = Default::default();
        relearn_after_attach(&mut *conn.lock().await).await;
        assert_eq!(rv_sent(&mut irc), vec!["VERSION".to_string()]);
        let _ = r4_events(&mut rx);
        r3s_feed(&state, user, &conn, &[
            ":srv 351 me bahamut-2.2.4(07).1 srv :FhiIRSTs".to_string(),
            ":srv 005 me NETWORK=Test CASEMAPPING=rfc1459 :are supported".to_string(),
            ":srv 005 me WATCH=128 :are supported".to_string(),
            ":carol!u@h PRIVMSG me :after".to_string(),
        ]).await;
        let msgs = r4_messages(&r4_events(&mut rx));
        assert_eq!(conn.lock().await.e2e_bridge.pacer.profile, crate::e2e_bridge::PaceProfile::Bahamut);
        assert_eq!(msgs, vec![("carol".to_string(), "after".to_string())], "the VERSION reply is not shown");
        // A VERSION the user types later is shown as before.
        r3s_feed(&state, user, &conn, &[":srv 351 me bahamut-2.2.4(07).1 srv :FhiIRSTs".to_string()]).await;
        assert_eq!(r4_messages(&r4_events(&mut rx)).len(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// REVIEW R4-10: a fragment only held in the assembler is held in irc-core too (its daemon
    /// line kept), until its message is handed on — and with a locked vault, until that
    /// message's log line is written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn held_fragments_keep_their_daemon_lines() {
        let user = "rv-acks";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        state.crypto.lock(user).await;
        let group = crate::e2e_frag::test_group("[e2edm2]", "Acks0001", 3, 600);
        let parts: Vec<&str> = group.split(' ').collect();
        for (seq, p) in parts.iter().enumerate() {
            let ctx = AckCtx { link: 9, seq: 100 + seq as u64, replay: false };
            let line = format!(":bob!u@h PRIVMSG me :{p}");
            ACK_CTX.scope(std::cell::Cell::new(ctx), async {
                if seq < 2 {
                    let step = frag_intercept(&conn, &line, false, false, 0).await.unwrap();
                    assert!(step.held && step.ready.is_empty());
                } else {
                    dispatch_line(&state, user, "c-r3s-1", &conn, &line, false, false, 0).await.unwrap();
                }
            }).await;
        }
        let held: Vec<Vec<(u64, u64)>> = held_logs().get(user).map(|h| h.lines.iter().map(|l| l.acks().collect()).collect()).unwrap_or_default();
        discard_held_logs(user, None, None).await;
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(held, vec![vec![(9, 102), (9, 100), (9, 101)]], "the message's log line holds every fragment's daemon line");
    }

    /// REVIEW-R4-C M2: a chat line that has to wait (here: behind a long message on the lane)
    /// waits in its network's send task: submitting it returns at once (the WebSocket read loop
    /// goes on), another network's line goes meanwhile, and the line itself still goes after
    /// the long message, in order. A typing notice behind waiting lines is dropped; a full
    /// queue refuses visibly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_waiting_line_never_blocks_the_socket_or_other_networks() {
        let user = "rv-sender";
        let (state, conn, tmp) = r3s_setup(user, r3s_on()).await;
        let conn2 = r3s_conn(&state, user, "c-r3s-2");
        let mut irc = rv_linked(&conn).await;
        let mut irc2 = rv_linked(&conn2).await;
        let group = crate::e2e_frag::test_group("[e2edm2]", "Sock0001", 6, 1500);
        {
            let mut c = conn.lock().await;
            c.frag.relay_userhost = "~me@h".into();
            c.e2e_bridge.pacer.profile = crate::e2e_bridge::PaceProfile::Lines;
            let lines = fit_outgoing_line(&format!("PRIVMSG bob :{group}"), "me", "~me@h").unwrap();
            let serial = lane_send(&mut c, "bob", &lines, &group, crate::e2e_frag::LaneKind::Encrypted, Some("cTest".into())).unwrap();
            lane_ready(&state, user, "c-r3s-1", &conn, &mut c, serial, 1);
        }
        let (socket_tx, mut socket_rx) = tokio::sync::mpsc::channel::<crate::ServerEvent>(512);
        let mut senders = std::collections::HashMap::new();
        let send = |conn_id: &str, raw: &str| crate::ClientMessage::Send { conn_id: conn_id.into(), raw: raw.into(),
            e2e_identity_revision: None, e2e_plain_revision: None, e2e_lookup_timeout: None, e2e_clear_ok: false, client_id: None };
        let t0 = Instant::now();
        for (conn_id, raw) in [("c-r3s-1", "PRIVMSG bob :after the long one"), ("c-r3s-1", "@+typing=active TAGMSG bob"), ("c-r3s-2", "PRIVMSG carol :other network")] {
            let cmd = send(conn_id, raw);
            crate::conn_sender_for(&mut senders, &cmd, &state, user, &socket_tx, false, true).expect("a send task").submit(cmd, &state, user, &socket_tx);
        }
        assert!(t0.elapsed() < Duration::from_millis(200), "submitting never waits: {:?}", t0.elapsed());
        for _ in 0..100 { if !rv_sent(&mut irc2).is_empty() { break; } tokio::time::sleep(Duration::from_millis(20)).await; }
        let early = rv_sent(&mut irc);
        assert!(early.iter().all(|l| !l.contains("after the long one")), "not before the long message");
        // Fill the waiting network's queue: past CONN_SENDER_QUEUE a line is refused, visibly.
        for i in 0..(crate::CONN_SENDER_QUEUE + 5) {
            let cmd = send("c-r3s-1", &format!("PRIVMSG bob :queued {i}"));
            crate::conn_sender_for(&mut senders, &cmd, &state, user, &socket_tx, false, true).unwrap().submit(cmd, &state, user, &socket_tx);
        }
        let mut refused = 0;
        while let Ok(ev) = socket_rx.try_recv() {
            if let crate::ServerEvent::SendFailed { unsent_wire: Some(w), .. } = ev { assert!(w.starts_with("queued ")); refused += 1; }
        }
        assert!(refused >= 4, "{refused}");
        rv_lane_wait(&conn).await;
        let mut all = early;
        for _ in 0..200 {
            all.extend(rv_sent(&mut irc));
            if all.iter().any(|l| l.contains("after the long one")) { break; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = std::fs::remove_dir_all(&tmp);
        let pos = |needle: &str| all.iter().position(|l| l.contains(needle));
        assert_eq!(all.iter().filter(|l| l.contains("~f1.")).count(), 6);
        assert!(pos("after the long one").unwrap() > all.iter().rposition(|l| l.contains("~f1.")).unwrap(), "{all:?}");
        assert!(pos("TAGMSG").is_none(), "the typing notice behind a waiting line is dropped");
    }

    // FBL group F. fbl_f_guard / fbl_f_keys: the audit's failures reproduced (these two
    // files also run against the release before the fix, where they fail); *_fix: what only
    // exists with the fix.
    mod fbl_f_guard;
    mod fbl_f_guard_fix;
    mod fbl_f_keys;
    mod fbl_f_keys_fix;
    // FBL group H: perform commands on irc-core's own reconnects (the rest of FBL-7-4).
    // fbl_h_perform reproduces the failure (it also runs against the tree before the fix).
    mod fbl_h_perform;
    mod fbl_h_perform_fix;
    // Second Fable audit, area 5 (key requests). fb2_m reproduces the failures (it also runs
    // against the tree before the fix); fb2_m_fix: what only exists with the fix.
    mod fb2_m;
    mod fb2_m_fix;
    // Round 2 of area 5 (after the review of the first fix); also runs against the tree before it.
    mod fb2_m2;
    // Second E2E audit, area 7 (fixer O). fb2_o_guard reproduces the failures (it also runs
    // against the tree before the fix); fb2_o_guard_fix: what only exists with the fix.
    mod fb2_o_guard;
    mod fb2_o_guard_fix;
    // Live-test triage after round 2 (T2): a "ready" overtook the answer it follows.
    mod fb2_t2;
    // A reaction to a message said once refused as "The same words were sent again later".
    mod same_words;
    // codex-rx13: a reaction sent without echo-message and a clear waited for each other.
    mod reaction_clear_locks;
}
