//! e2e.rs — End-to-end encryption storage layer
//!
//! Fixes in this pass:
//!   S1 — bundle endpoint now authenticated (fix in main.rs)
//!   S2 — consume_one_time_prekey uses per-user Mutex to eliminate TOCTOU race
//!
//! The server stores ONLY:
//!   - Public key bundles (identity keys, signed prekeys, one-time prekeys)
//!   - Encrypted private key blobs (encrypted client-side with e2e_enc_key)
//!   - Encrypted ratchet session states
//!   - Encrypted channel PSKs
//!
//! No plaintext private key material or message content ever lives here.
//!
//! Layout:
//!   data/e2e/{username}/
//!     identity.enc           — encrypted identity key blob
//!     bundle.json            — public key bundle
//!     otpk/{id}.json         — one-time prekey public halves
//!     sessions/{partner}.enc — encrypted ratchet/spk/otpk blobs
//!     channels/{chan}.enc    — encrypted channel PSK

// #93: `bail` was imported but never used — dropped to clear the compiler warning.
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc, time::{Duration, Instant}};
use tokio::sync::Mutex;
use tracing::warn;

// FBL-3-4: changing the master key and recovery code (staging, commit, recovery).
#[path = "e2e_rekey.rs"]
mod rekey;
pub use rekey::{RekeyCommit, RekeyEntry, RekeyPut, FRAME_KEYRING};

// #27: Bound the rate at which any third party can drain a given user's
// one-time-prekey (OTPK) pool. Each `fetch_bundle` consumes one OTPK, and the
// fetch is reachable by any authenticated user against any target, so without a
// throttle an attacker can pre-drain a victim's OTPKs and silently downgrade all
// of their future sessions to a 3-DH handshake (no one-time-prekey forward
// secrecy). The throttle is keyed on the TARGET user (the resource being
// drained), independent of the caller, so it caps drain rate regardless of how
// many distinct attacker identities are used. When the budget is exceeded we
// still return the bundle but WITHOUT consuming an OTPK — identical behaviour to
// an empty pool (the initiator falls back to 3-DH) — so legitimate lookups never
// fail, only the drain primitive is rate-limited.
const OTPK_CONSUME_WINDOW: Duration = Duration::from_secs(60);
// #23: lowered from 5 to 2. At 5/min a single attacker drains MAX_OTPK_TOTAL=1024
// in <9 min; 2/min raises that to >8h while staying well above any legitimate
// rate (a real initiator consumes one OTPK per new conversation).
const OTPK_CONSUME_MAX_PER_WINDOW: u32 = 2;
// r5 (codex P1 e2e.rs:523): the budget above is now per (REQUESTER, target) — keyed by the
// target alone, one account fetching a victim's bundle twice a minute used every other
// requester's OTPK and pushed every legitimate handshake to the 3-DH fallback while the
// pool stayed full. This per-target ceiling still bounds how fast many accounts together
// can drain a pool (1024 OTPKs > 30 min at 30/min) and is far above legitimate demand, so
// one (or a few) accounts can no longer starve the others.
const OTPK_CONSUME_MAX_PER_TARGET_WINDOW: u32 = 30;
// DS-3-3: requesters arriving over the IRC bridge (`@irc:<host>`) need no CryptIRC account,
// so any IRC user can be many of them. All of them together may take at most this many of
// one target's one-time prekeys per day; beyond it they get the bundle without one (the
// same 3-DH fallback as an empty pool). Real clients keep a pool of about 20, so the bridge
// alone can no longer empty it while its owner is offline. Cross-server first contacts are
// rare, so legitimate use stays within the budget.
const OTPK_BRIDGE_WINDOW: Duration = Duration::from_secs(24 * 3600);
const OTPK_BRIDGE_MAX_PER_TARGET_WINDOW: u32 = 10;
// DSE-5-6 / DSE-7-5: the same daily limits for requesters that need no conversation with
// the target: one IRC host over the bridge (an unauthenticated key request) or one account
// over GET /e2e/bundle/:username (`@http:<caller>`; the app itself asks over the WebSocket).
// One such requester may take at most this many of a target's one-time prekeys a day, and
// HTTP requesters together at most OTPK_BRIDGE_MAX_PER_TARGET_WINDOW. A real first contact
// takes one; past the limit the bundle comes without one (the 3-DH fallback), never an error.
const OTPK_DAILY_MAX_PER_REQUESTER: u32 = 3;
pub(crate) const OTPK_HTTP_PREFIX: &str = "@http:";
// FBL-1-5: an account asking over the WebSocket has the same daily limit per target
// (OTPK_DAILY_MAX_PER_REQUESTER). It had only the per-minute one, so one account on this
// server emptied an offline user's pool of about 20 in ten minutes. No shared daily cap for
// accounts: one account must not be able to use up what the others get.
// FBL-5-4: over IRC, everyone shares OTPK_BRIDGE_MAX_PER_TARGET_WINDOW a day, which four
// hosts can use up. A requester the account knows (`@irck:<nick>!<host>`, see
// e2e_bridge::decide: a saved session, a chat encrypted on purpose, the allow list) draws
// on this small reserve first, per (host, nick), and only then on the shared budget, so
// strangers cannot take a contact's one-time prekeys. IRC as a whole stays below a real
// pool of about 20 (10 + 5).
const OTPK_KNOWN_RESERVE_PER_TARGET_WINDOW: u32 = 5;
pub(crate) const OTPK_IRC_KNOWN_PREFIX: &str = "@irck:";

// HIGH: cap the number of one-time-prekey files written per call. A single
// publish/add carrying an unbounded `Vec<OneTimePrekey>` would create one inode
// per key, letting any authenticated user exhaust disk/inodes. Real clients
// publish at most a small bounded refill batch (256), so any input above this is
// abusive. This is the belt-and-suspenders write-loop bound; the command
// handlers also truncate the incoming vector before reaching the store.
const MAX_OTPK_WRITES_PER_CALL: usize = 256;

// MEDIUM/HIGH: per-user on-disk caps to bound disk/inode growth. Each of these
// bounds the number of records/files a single user can accumulate. Real clients
// never approach these limits (a few trusted nicks, a handful of active sessions
// and channels), so a generous reject/evict-when-exceeded policy is
// behaviour-preserving for legitimate use while denying a disk/inode-exhaustion
// DoS primitive.
const MAX_SESSION_FILES: usize = 4096;
const MAX_OTPK_TOTAL: usize = 1024;
const MAX_CHANNEL_KEY_FILES: usize = 4096;
/// Name prefix of a scoped shared key's network opt-out marker (`~off:@<network>:<chan>`).
pub(crate) const PSK_OFF_PREFIX: &str = "~off:";
/// Opt-out markers may use this many slots beyond MAX_CHANNEL_KEY_FILES, so a scoped key
/// can still be turned off when the channel-key directory is full: the marker is saved
/// before the key is removed. Bounded, so the directory can never exceed
/// MAX_CHANNEL_SLOT_FILES; ordinary keys still stop at MAX_CHANNEL_KEY_FILES.
const PSK_OFF_MARKER_RESERVE: usize = 64;
const MAX_CHANNEL_SLOT_FILES: usize = MAX_CHANNEL_KEY_FILES + PSK_OFF_MARKER_RESERVE;
/// r8 (codex P1 e2e.rs:658): the private half of a one-time prekey is the session slot
/// `__otpk__<key_id>`. A private half whose public half is no longer published (consumed
/// by a bundle fetch whose handshake never came, or never published) used to stay forever,
/// so fetches without handshakes filled the account's MAX_SESSION_FILES and every new
/// session — and every new private half — was refused. Only the newest
/// MAX_UNPUBLISHED_OTPK_PRIVS of them are kept once the session directory is full (a
/// consumed key counts as new from the moment it was handed out). It equals the published
/// pool's cap: an account that is offline cannot have more than its pool handed out, so a
/// handshake started while it was away is not pushed out before it is back.
const OTPK_PRIV_PREFIX: &str = "__otpk__";
const MAX_UNPUBLISHED_OTPK_PRIVS: usize = MAX_OTPK_TOTAL;
fn otpk_priv_slot(key_id: u32) -> SlotName {
    slot_name(&format!("{}{}", OTPK_PRIV_PREFIX, key_id), partner_is_safe)
}

// FBL-7: the names senders that cannot encrypt are held to (guard_names, the browser's
// report, nick changes the server saw). A child module: it uses this file's storage helpers.
#[path = "e2e_guard.rs"]
mod guard;
#[cfg(test)]
mod fbl_f_tests;
#[cfg(test)]
mod fbl_f_fix_tests;
// FB2-5-2: one account is one requester on every route (also runs against the tree before the fix).
#[cfg(test)]
mod fb2_m_tests;

// ─── Public key bundle types ──────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyBundle {
    pub identity_sign_key: String,
    pub identity_dh_key:   String,
    pub signed_prekey:     SignedPrekey,
    pub one_time_prekeys:  Vec<OneTimePrekey>,
    /// Post-quantum (PQXDH) last-resort prekey: an ML-KEM-768 encapsulation key signed by
    /// the identity signing key. Optional: bundles of earlier releases have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_prekey:         Option<SignedPrekey>,
}

/// ML-KEM-768 encapsulation key size (FIPS 203).
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = 1184;
/// Session slot holding the current post-quantum prekey's private half (and `<prefix><id>`).
pub const PQ_PREKEY_SLOT: &str = "__pqspk__";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPrekey {
    pub key_id:     u32,
    pub public_key: String,
    pub signature:  String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneTimePrekey {
    pub key_id:     u32,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchedBundle {
    pub identity_sign_key: String,
    pub identity_dh_key:   String,
    pub signed_prekey:     SignedPrekey,
    pub one_time_prekey:   Option<OneTimePrekey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_prekey:         Option<SignedPrekey>,
}

// ─── FBL-1-4: rotating the signed prekey and the post-quantum prekey ──────────
// The browser publishes a fresh pair on a schedule and keeps the previous private halves
// (`__spk__<id>`, `__pqspk__<id>`) only while an offer made against them can still be valid;
// then it has them deleted here. Which halves are kept, and until when, is written by the
// browser into the sealed `__spk__` blob (the current signed prekey); the server only
// compares and swaps that blob, so two devices of one account cannot both rotate at once.

/// Session slot holding the current signed prekey's private half (and `<prefix><id>`).
pub const SPK_SLOT: &str = "__spk__";
/// Sealed prekey blobs: the signed-prekey record carries the list of kept halves, the
/// post-quantum one an ML-KEM-768 private key (2400 bytes) and its public key.
const MAX_SEALED_PREKEY_BYTES: usize = 16 * 1024;
const MAX_PREKEY_RETIRE: usize = 64;
const MAX_LEGACY_SLOTS_LISTED: usize = 512;

/// What a browser needs to decide about rotation (`E2EStore::prekey_status`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrekeyStatus {
    /// The sealed `__spk__` blob ("" = none stored).
    pub alias: String,
    /// The pair the published bundle names (and the signed prekey's public key: a record
    /// from before prekeys had ids is recognised by it).
    pub spk_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spk_pub: Option<String>,
    pub pq_id: Option<u32>,
    /// Every stored private half, by id.
    pub spk_slots: Vec<u32>,
    pub pq_slots: Vec<u32>,
    /// Archived pre-upgrade ratchets (`__legacy__<chat>`): they can hold a copy of an old
    /// signed prekey's private half.
    pub legacy: Vec<String>,
}

/// A new signed prekey (and post-quantum prekey) with its sealed private halves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrekeyRotation {
    pub signed_prekey: SignedPrekey,
    pub spk_blob: String,
    #[serde(default)] pub pq_prekey: Option<SignedPrekey>,
    #[serde(default)] pub pq_blob: Option<String>,
    #[serde(default)] pub pq_alias: Option<String>,
}

/// Private halves to delete (ids).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrekeyRetire {
    #[serde(default)] pub spk: Vec<u32>,
    #[serde(default)] pub pq: Vec<u32>,
}

/// The signed prekey the record names so far, sealed for its own id. Accounts from before
/// prekeys were stored by id hold it only in the `__spk__` record: before that record is
/// replaced, the private half is stored under its id (if nothing is there), so an offer
/// made against it still finds it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrekeyKeep {
    pub id: u32,
    pub blob: String,
}

/// `<prefix><id>` with the id in its one decimal form (what the browser writes).
fn prekey_slot_id(name: &str, prefix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?;
    rest.parse::<u32>().ok().filter(|id| id.to_string() == rest)
}

fn sealed_prekey_ok(blob: &str) -> bool {
    blob.starts_with("e2e3.") && blob.len() <= MAX_SEALED_PREKEY_BYTES
}

// ─── E2E Store ────────────────────────────────────────────────────────────────

/// The account's Signal-encryption choice for private messages (see E2EStore::dm_policy).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DmPolicy {
    /// None until the account answers the one-time question; only Some(true) turns
    /// automatic encryption on.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// The one-time question was shown (on any device).
    #[serde(default)]
    pub asked: bool,
    /// Private chats the user encrypted on purpose (/encrypt on), as the browser's chat
    /// keys ("nick" or "@<network id>:nick", lowercase). They stay encrypted when the
    /// account has encryption off.
    #[serde(default)]
    pub explicit: Vec<String>,
    /// Private chats whose other person does not accept encryption (they keep it off),
    /// learned from the server or their CryptIRC. Messages to them are sent normally
    /// unless the chat is in `explicit`; cleared when they send an encrypted message again.
    #[serde(default)]
    pub plain: Vec<String>,
    /// When each `plain` entry was learned by the server (Unix seconds), or 0 when the
    /// account's user confirmed it in the browser. A learned entry expires after
    /// `PLAIN_LEARNED_TTL_SECS` (one without a record, from before this field, or dated in
    /// the future counts as expired): whoever held the nick then may not hold it now, and the
    /// claim can't be verified, so the next message checks again instead of going out in
    /// clear for good (C-NEW-1, remote path).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub plain_learned: std::collections::BTreeMap<String, u64>,
    /// BUG5-B (P16): private chats the account's user turned off (/encrypt off) while
    /// encrypting automatically. A key request from that person is answered like one to an
    /// account with encryption off (no keys; their CryptIRC asks the user: Turn on / Not
    /// now), until the chat is encrypted on purpose again (`explicit`). Without this, their
    /// re-enable got keys, and their messages arrived where this chat reads "Signal is off".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off: Vec<String>,
}

/// How long a learned "keeps encryption off" mark lasts (see `DmPolicy::plain_learned`).
pub const PLAIN_LEARNED_TTL_SECS: u64 = 6 * 3600;

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Whether an account takes encryption from someone (see E2EStore::encryption_admission).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission { Accepted, Declined, Unavailable }

#[derive(Debug, Default)]
pub struct DmPolicyChange {
    pub enabled: Option<bool>,
    pub asked: Option<bool>,
    pub explicit_add: Vec<String>,
    pub explicit_remove: Vec<String>,
    pub plain_add: Vec<String>,
    pub plain_remove: Vec<String>,
    /// The `plain_add` entries were learned by the server (they expire), not confirmed by
    /// the account's user.
    pub plain_learned: bool,
    /// BUG5-B (P16): chats turned off by the user (see `DmPolicy::off`).
    pub off_add: Vec<String>,
}

impl DmPolicy {
    pub const MAX_EXPLICIT: usize = 512;

    pub fn opted_in(&self) -> bool { self.enabled == Some(true) }

    /// Whether this account accepts encryption from `peer` (a chat key, slot name or nick).
    pub fn allows_peer(&self, peer: &str) -> bool {
        (self.opted_in() && !Self::listed(&self.off, peer)) || Self::listed(&self.explicit, peer)
    }

    /// The chat with `peer` was encrypted on purpose (/encrypt on).
    pub fn explicit_for(&self, peer: &str) -> bool { Self::listed(&self.explicit, peer) }

    /// Whether this account's messages to `peer` are encrypted: on purpose, or automatically
    /// when encryption is on and the other person accepts it.
    pub fn encrypts_with(&self, peer: &str) -> bool {
        self.explicit_for(peer) || (self.opted_in() && !Self::listed(&self.plain, peer))
    }

    /// The other person in this chat keeps encryption off (and it is not encrypted on purpose).
    pub fn peer_plain(&self, peer: &str) -> bool { Self::listed(&self.plain, peer) }

    /// The user chose to send to `peer` normally because they keep encryption off
    /// (/encrypt peer-off): a "keeps encryption off" mark the user confirmed, not one the
    /// server learned (those expire and prove nothing about the other person's choice).
    pub fn plain_confirmed(&self, peer: &str) -> bool {
        self.plain.iter().any(|e| Self::released_by(std::slice::from_ref(e), peer) && self.plain_learned.get(e).copied().unwrap_or(0) == 0)
    }

    /// Whether an entry of `list` (an "off" or a confirmed "send normally") is about exactly
    /// this chat: the same network-scoped key, or for an old nick-only session the same
    /// nick-only entry. A nick-only entry (an old chat turned off) is not about a chat on a
    /// known network, and one scoped to a network is not about an old nick-only session: the
    /// same nick elsewhere may be another person, so neither releases the other.
    fn released_by(list: &[String], peer: &str) -> bool {
        let peer = peer.to_lowercase();
        list.iter().any(|e| *e == peer)
    }

    /// A saved Signal session with `peer` keeps that chat encrypted whatever auto-encrypt
    /// says (it only decides how chats start), until the user turns encryption off for that
    /// person (/encrypt off) or chooses to send normally because they keep it off
    /// (/encrypt peer-off).
    pub fn keeps_session(&self, peer: &str) -> bool {
        !Self::released_by(&self.off, peer) && !self.plain_confirmed(peer)
    }
    /// The nick part of a policy key ("@<connection>:nick", or a bare "nick").
    pub fn key_nick(key: &str) -> &str {
        key.strip_prefix('@').and_then(|rest| rest.split_once(':')).map_or(key, |(_, nick)| nick)
    }

    // A chat key may be scoped to a network ("@<id>:nick") or not ("nick"); a bare nick
    // matches either form.
    // "@<network>:nick" matches itself and a bare "nick" entry; a bare nick (network
    // unknown, e.g. another account's nick) matches that nick on any network. The same
    // nick on two different networks is two different people.
    pub(crate) fn listed(list: &[String], peer: &str) -> bool {
        let peer = peer.to_lowercase();
        let scoped = |k: &str| k.strip_prefix('@').and_then(|rest| rest.split_once(':')).map(|(_, nick)| nick.to_string());
        match scoped(&peer) {
            Some(nick) => list.iter().any(|e| e == &peer || e == &nick),
            None => list.iter().any(|e| e == &peer || scoped(e).as_deref() == Some(peer.as_str())),
        }
    }

    fn clean_name(name: &str) -> Option<String> {
        let name = name.trim().to_lowercase();
        (!name.is_empty() && name.len() <= 200 && !name.starts_with("__")
            && !name.chars().any(|c| c.is_control() || c.is_whitespace())).then_some(name)
    }

    fn sanitized(mut self) -> Self {
        let clean = |list: &[String]| {
            let mut seen = Vec::new();
            for name in list.iter().filter_map(|n| Self::clean_name(n)) {
                if !seen.contains(&name) { seen.push(name); }
            }
            if seen.len() > Self::MAX_EXPLICIT { seen.drain(..seen.len() - Self::MAX_EXPLICIT); }
            seen
        };
        self.explicit = clean(&self.explicit);
        self.plain = clean(&self.plain);
        self.off = clean(&self.off);
        self.expire_learned(unix_now_secs());
        self
    }

    /// Drops `plain` entries past their lifetime, without a time, or dated in the future.
    fn expire_learned(&mut self, now: u64) {
        let learned = &self.plain_learned;
        self.plain.retain(|name| learned.get(name).is_some_and(|at| *at == 0 || (*at <= now.saturating_add(60) && at.saturating_add(PLAIN_LEARNED_TTL_SECS) > now)));
        let plain = &self.plain;
        self.plain_learned.retain(|name, _| plain.contains(name));
    }

    /// When each learned mark expires (Unix seconds), for the browser.
    pub fn plain_expires(&self) -> std::collections::BTreeMap<String, u64> {
        self.plain_learned.iter().filter(|(_, at)| **at > 0).map(|(name, at)| (name.clone(), at.saturating_add(PLAIN_LEARNED_TTL_SECS))).collect()
    }
}


pub struct E2EStore {
    data_dir: String,
    /// Serializes the cross-account identity ownership check with bundle publication.
    bundle_identity_lock: Mutex<()>,
    /// S2: per-user mutex prevents TOCTOU races on OTPK consumption.
    /// DashMap<username, Mutex<()>>
    otpk_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
    /// Serializes keyring changes with encrypted slot writes for the same account.
    slot_locks: DashMap<String, Arc<Mutex<()>>>,
    /// r3: per-user mutex for creating NEW session / channel-key slots (cap check +
    /// write), see `store_slot`.
    cap_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
    #[cfg(unix)]
    protected_slot_cache: DashMap<PathBuf, ((u64, u64, i64, i64, i64, i64), Vec<String>)>,
    /// #27: per-target sliding-window counter of OTPK consumptions. Keyed by the
    /// target username (the pool being drained). Value is (window_start, count).
    /// r5: the target-wide ceiling (OTPK_CONSUME_MAX_PER_TARGET_WINDOW).
    otpk_consume_rate: Arc<DashMap<String, (Instant, u32)>>,
    /// r5 (codex P1 e2e.rs:523): the same counter per (target, requester) — the
    /// OTPK_CONSUME_MAX_PER_WINDOW budget.
    otpk_pair_rate: Arc<DashMap<(String, String), (Instant, u32)>>,
    /// DS-3-3: per-target counter shared by every bridge requester (OTPK_BRIDGE_*), keyed
    /// `irc\n<target>`; DSE-7-5: `http\n<target>` for the HTTP route's requesters.
    otpk_bridge_rate: Arc<DashMap<String, (Instant, u32)>>,
    /// DSE-5-6 / DSE-7-5: per (target, requester) daily counter for bridge and HTTP
    /// requesters (OTPK_DAILY_MAX_PER_REQUESTER).
    otpk_daily_pair_rate: Arc<DashMap<(String, String), (Instant, u32)>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SessionConflict {
    pub current: String,
    pub floor_blob: Option<String>,
}

#[derive(Debug)]
pub struct SessionIdentityChanged;

impl std::fmt::Display for SessionIdentityChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the account encryption identity changed")
    }
}

impl std::error::Error for SessionIdentityChanged {}

/// #41: outcome of an OTPK rate-budget check. `Blocked { first }` carries whether
/// this is the FIRST over-budget hit in the current window, so the per-victim warn
/// is emitted at most once per window (prevents log-spam keyed on victim identity).
enum OtpkBudget {
    Allowed,
    Blocked { first: bool },
}

impl E2EStore {
    pub fn new(data_dir: &str) -> Self {
        // #32/#142: create e2e/ with mode 0700 (secret-bearing) and surface failures.
        let e2e_dir = format!("{}/e2e", data_dir);
        #[cfg(unix)]
        let res = {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&e2e_dir)
        };
        #[cfg(not(unix))]
        let res = std::fs::create_dir_all(&e2e_dir);
        if let Err(e) = res { warn!("[E2E] could not create {} (0700): {}", e2e_dir, e); }
        let _ = NETNAMES_FILE.set(PathBuf::from(&e2e_dir).join("network_names.json"));
        Self {
            data_dir:          data_dir.to_string(),
            bundle_identity_lock: Mutex::new(()),
            otpk_locks:        Arc::new(DashMap::new()),
            slot_locks:        DashMap::new(),
            cap_locks:         Arc::new(DashMap::new()),
            #[cfg(unix)]
            protected_slot_cache: DashMap::new(),
            otpk_consume_rate: Arc::new(DashMap::new()),
            otpk_pair_rate:    Arc::new(DashMap::new()),
            otpk_bridge_rate:  Arc::new(DashMap::new()),
            otpk_daily_pair_rate: Arc::new(DashMap::new()),
        }
    }

    fn user_dir(&self, username: &str) -> PathBuf {
        let safe: String = username.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(64).collect();
        PathBuf::from(&self.data_dir).join("e2e").join(safe)
    }

    /// S2: acquire the per-user OTPK lock.
    fn otpk_lock(&self, username: &str) -> Arc<Mutex<()>> {
        self.otpk_locks
            .entry(username.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// #27/#41: consult (and, when allowed, charge) the OTPK rate budget for consuming
    /// one of `username`'s OTPKs on behalf of `requester`. Sliding 60s windows: at most
    /// OTPK_CONSUME_MAX_PER_WINDOW per (target, requester) — r5, it was per target only —
    /// and OTPK_CONSUME_MAX_PER_TARGET_WINDOW per target in all. Returns `Allowed` when the
    /// caller may consume an OTPK (both counters are charged); otherwise `Blocked` and the
    /// caller MUST NOT consume (it falls back to a 3-DH bundle instead). `Blocked { first }`
    /// is true only on the first over-budget hit of a window, so the warn is logged at most
    /// once per window. MUST be called only after confirming the pool is non-empty, so
    /// budget is charged solely when an OTPK actually exists to be consumed. Called under
    /// the target's otpk_lock (atomic with the consume).
    fn otpk_consume_allowed(&self, username: &str, requester: &str) -> OtpkBudget {
        // FBL-5-4: a known contact's reserve is used up: the shared IRC budget of its host.
        if let Some(rest) = requester.strip_prefix(OTPK_IRC_KNOWN_PREFIX) {
            let now = Instant::now();
            let used = self.otpk_bridge_rate.get(&format!("irck\n{username}")).map(|e| *e)
                .filter(|(ws, _)| now.duration_since(*ws) < OTPK_BRIDGE_WINDOW).map_or(0, |(_, n)| n);
            if used >= OTPK_KNOWN_RESERVE_PER_TARGET_WINDOW {
                return self.otpk_budget(username, &format!("@irc:{}", rest.split_once('!').map_or(rest, |(_, host)| host)));
            }
        }
        self.otpk_budget(username, requester)
    }

    fn otpk_budget(&self, username: &str, requester: &str) -> OtpkBudget {
        let now = Instant::now();
        // Bound the maps: an attacker querying many distinct targets would otherwise grow
        // them without limit. Drop fully-expired windows (which would be reset to a fresh
        // window on next access anyway, so no rate decision changes). Done BEFORE taking
        // the entry guards to avoid a same-map deadlock.
        if self.otpk_consume_rate.len() > 4096 {
            self.otpk_consume_rate.retain(|_, (ws, _)| now.duration_since(*ws) < OTPK_CONSUME_WINDOW);
        }
        if self.otpk_pair_rate.len() > 4096 {
            self.otpk_pair_rate.retain(|_, (ws, _)| now.duration_since(*ws) < OTPK_CONSUME_WINDOW);
        }
        if self.otpk_bridge_rate.len() > 4096 {
            self.otpk_bridge_rate.retain(|_, (ws, _)| now.duration_since(*ws) < OTPK_BRIDGE_WINDOW);
        }
        if self.otpk_daily_pair_rate.len() > 4096 {
            self.otpk_daily_pair_rate.retain(|_, (ws, _)| now.duration_since(*ws) < OTPK_BRIDGE_WINDOW);
        }
        // Current counts (an expired window counts as 0).
        let live = |v: Option<(Instant, u32)>| match v {
            Some((ws, n)) if now.duration_since(ws) < OTPK_CONSUME_WINDOW => (ws, n),
            _ => (now, 0),
        };
        // FB2-5-2: an account is one requester, whichever route it asks by (the WebSocket:
        // its name; GET /e2e/bundle: `@http:` + its name). Counted apart, one account took
        // three a day on each.
        let pair_key = (username.to_string(), requester.strip_prefix(OTPK_HTTP_PREFIX).unwrap_or(requester).to_string());
        let (pws, pn) = live(self.otpk_pair_rate.get(&pair_key).map(|e| *e));
        let (tws, tn) = live(self.otpk_consume_rate.get(username).map(|e| *e));
        // Requesters without a conversation (an IRC host over the bridge, an account over
        // the HTTP route) have daily budgets: per class and target, and per requester.
        // FBL-1-5: the daily budget per requester also applies to an account asking over
        // the WebSocket (no class: accounts share no daily cap).
        let class = if requester.starts_with("@irc:") { Some("irc") }
            else if requester.starts_with(OTPK_IRC_KNOWN_PREFIX) { Some("irck") }
            else if requester.starts_with(OTPK_HTTP_PREFIX) { Some("http") } else { None };
        let bridge = class.is_some();
        let class_cap = if class == Some("irck") { OTPK_KNOWN_RESERVE_PER_TARGET_WINDOW } else { OTPK_BRIDGE_MAX_PER_TARGET_WINDOW };
        let class_key = format!("{}\n{}", class.unwrap_or(""), username);
        let daily = |v: Option<(Instant, u32)>| match v {
            Some((ws, n)) if now.duration_since(ws) < OTPK_BRIDGE_WINDOW => (ws, n),
            _ => (now, 0),
        };
        let (bws, bn) = if bridge { daily(self.otpk_bridge_rate.get(&class_key).map(|e| *e)) } else { (now, 0) };
        let (dws, dn) = daily(self.otpk_daily_pair_rate.get(&pair_key).map(|e| *e));
        let bridge_ok = (!bridge || bn < class_cap) && dn < OTPK_DAILY_MAX_PER_REQUESTER;
        if pn < OTPK_CONSUME_MAX_PER_WINDOW && tn < OTPK_CONSUME_MAX_PER_TARGET_WINDOW && bridge_ok {
            self.otpk_pair_rate.insert(pair_key.clone(), (pws, pn + 1));
            self.otpk_consume_rate.insert(username.to_string(), (tws, tn + 1));
            if bridge { self.otpk_bridge_rate.insert(class_key, (bws, bn + 1)); }
            self.otpk_daily_pair_rate.insert(pair_key, (dws, dn + 1));
            return OtpkBudget::Allowed;
        }
        // Over budget — count on the exhausted counter so the first block of its window is
        // distinguishable (log once); the caller still gets a 3-DH fallback.
        if pn >= OTPK_CONSUME_MAX_PER_WINDOW {
            self.otpk_pair_rate.insert(pair_key, (pws, pn.saturating_add(1)));
            OtpkBudget::Blocked { first: pn == OTPK_CONSUME_MAX_PER_WINDOW }
        } else if tn >= OTPK_CONSUME_MAX_PER_TARGET_WINDOW {
            self.otpk_consume_rate.insert(username.to_string(), (tws, tn.saturating_add(1)));
            OtpkBudget::Blocked { first: tn == OTPK_CONSUME_MAX_PER_TARGET_WINDOW }
        } else if bridge && bn >= class_cap {
            self.otpk_bridge_rate.insert(class_key, (bws, bn.saturating_add(1)));
            OtpkBudget::Blocked { first: bn == class_cap }
        } else {
            self.otpk_daily_pair_rate.insert(pair_key, (dws, dn.saturating_add(1)));
            OtpkBudget::Blocked { first: dn == OTPK_DAILY_MAX_PER_REQUESTER }
        }
    }

    // ── Identity blob ─────────────────────────────────────────────────────────

    pub async fn store_identity_enc(&self, username: &str, blob: &str) -> Result<()> {
        self.store_identity_enc_cas(username, blob, None).await.map(|_| ())
    }

    /// r3 (codex-p3 MED e2e.js:1129): conditional identity store, so two devices doing
    /// their first unlock at the same time can't both install an identity (each kept its
    /// own in memory and published its own bundle; one of them silently lost after a
    /// reload). `expect`: None = unconditional (older clients, /encrypt reset-identity),
    /// Some("") = only if no identity is stored yet, Some(b) = only if the stored blob is
    /// exactly `b`. The compare and the write happen under the file's write lock.
    /// Returns Some(current blob) when nothing was written because of a conflict; storing
    /// the blob that is already there (a retried request) is a success.
    pub async fn store_identity_enc_cas(&self, username: &str, blob: &str, expect: Option<&str>) -> Result<Option<String>> {
        let dir = self.user_dir(username);
        create_dir_secure(&dir).await?;
        let path = dir.join("identity.enc");
        let lock = slot_lock(&path);
        let _g = lock.lock().await;
        let cur = match tokio::fs::read_to_string(&path).await {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error.into()),
        };
        if cur == blob { return Ok(None); }
        if expect.is_some_and(|exp| cur != exp) { return Ok(Some(cur)); }
        if cur.starts_with("e2e3.") && blob.starts_with("e2e3.") {
            // Once an identity has rotated, cached clients must prove which
            // stored identity their ratchet uses. Persist this before rotation.
            write_secret(&dir.join("identity-rotated"), b"1").await?;
            // Stop advertising the retired identity even if the rotating
            // browser closes before it can publish the new bundle.
            remove_secret_checked(&dir.join("bundle.json")).await?;
            #[cfg(unix)]
            tokio::fs::File::open(&dir).await?.sync_all().await?;
        }
        write_secret_locked(&path, blob.as_bytes()).await?;
        Ok(None)
    }

    /// r3: SHA-256 (hex) of the stored identity blob, or None without one. A bundle
    /// published by a current client names the identity blob it belongs to, so a bundle
    /// for an identity that lost the create race (or was replaced) is refused.
    pub async fn identity_blob_hash(&self, username: &str) -> Option<String> {
        use sha2::{Digest, Sha256};
        let b = self.load_identity_enc(username).await?;
        if b.is_empty() { return None; }
        Some(Sha256::digest(b.as_bytes()).iter().map(|x| format!("{:02x}", x)).collect())
    }

    pub async fn load_identity_enc(&self, username: &str) -> Option<String> {
        self.read_identity(username).await.ok().flatten()
    }

    pub async fn read_identity(&self, username: &str) -> Result<Option<String>> {
        match tokio::fs::read_to_string(self.user_dir(username).join("identity.enc")).await {
            Ok(blob) if blob.is_empty() => anyhow::bail!("empty encryption identity"),
            Ok(blob) => Ok(Some(blob)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn dm_policy_path(&self, username: &str) -> PathBuf {
        self.user_dir(username).join("dm_policy.json")
    }

    /// The account's choice about Signal encryption for private messages. It is plain
    /// account metadata (no key material), readable while the vault and E2E are locked,
    /// so every device and the server agree on it before anything is sent. A missing or
    /// unreadable record means "not turned on": encryption is opt-in.
    pub async fn dm_policy(&self, username: &str) -> DmPolicy {
        match tokio::fs::read(self.dm_policy_path(username)).await {
            Ok(bytes) => serde_json::from_slice::<DmPolicy>(&bytes).map(DmPolicy::sanitized).unwrap_or_default(),
            Err(_) => DmPolicy::default(),
        }
    }

    /// The same, but an existing record that can't be read or parsed is an error (only a
    /// missing record is "not turned on"): for checks that would let plain text through.
    pub async fn dm_policy_checked(&self, username: &str) -> Result<DmPolicy> {
        match tokio::fs::read(self.dm_policy_path(username)).await {
            Ok(bytes) => Ok(serde_json::from_slice::<DmPolicy>(&bytes).map(DmPolicy::sanitized)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DmPolicy::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Changes the policy under the slot lock that the protected-target checks hold, so
    /// a send authorized by the old policy finishes before the new one applies.
    pub async fn update_dm_policy(&self, username: &str, change: DmPolicyChange) -> Result<DmPolicy> {
        let _guard = self.slot_update_lock(username).await;
        // A record that exists but can't be read is never replaced by the default plus this
        // change (that would silently drop the account's choices).
        let policy = self.dm_policy_checked(username).await?;
        self.write_dm_policy_change(username, policy, change).await
    }

    /// Whether `username` accepts encryption from `peer` (a chat key or nick). A policy that
    /// can't be read counts as accepting: an error never turns encrypted chats plain.
    /// A saved session with exactly this chat keeps it accepted when auto-encrypt is off
    /// (see `DmPolicy::keeps_session`): its key requests are answered and its encrypted
    /// messages are taken. Only a network-scoped session counts: an old nick-only session
    /// would answer that nick on every network, and the same nick elsewhere may be someone
    /// else.
    pub async fn accepts_encryption_from(&self, username: &str, peer: &str) -> bool {
        self.encryption_admission(username, peer).await == Admission::Accepted
    }

    /// accepts_encryption_from with its third answer: Unavailable when the account's policy or
    /// session list can't be read. Then nothing is handed out (no keys, and no "keeps
    /// encryption off", which carries the identity keys too) and protection stays on
    /// (protected_names fails closed).
    pub async fn encryption_admission(&self, username: &str, peer: &str) -> Admission {
        // Handing out the account's keys (a new setup) needs auto-encrypt or the chat encrypted
        // on purpose. A saved session alone is not enough: the nick may belong to someone else
        // now. Their CryptIRC is answered "setup" instead and the user is asked (Turn on / Not
        // now); messages on the saved session still get through (session_traffic_admission).
        let Ok(policy) = self.dm_policy_checked(username).await else { return Admission::Unavailable };
        if policy.allows_peer(peer) { Admission::Accepted } else { Admission::Declined }
    }

    /// Messages on the saved session with exactly this chat (an established ratchet, not a new
    /// setup): taken unless the user turned the chat off (/encrypt off). A temporary "send
    /// normally" (/encrypt peer-off) does not stop them: their next encrypted message is how
    /// the user's page learns they encrypt again and ends that choice.
    pub async fn session_traffic_admission(&self, username: &str, peer: &str) -> Admission {
        let Ok(policy) = self.dm_policy_checked(username).await else { return Admission::Unavailable };
        if policy.allows_peer(peer) { return Admission::Accepted; }
        let peer = peer.to_lowercase();
        if !peer.starts_with('@') || DmPolicy::released_by(&policy.off, &peer) { return Admission::Declined; }
        // Their nick may have changed since the session was saved: messages on an established
        // session are let through to the user's page (which authenticates them or shows them as
        // unreadable) when the account has any saved session on that network. Handing out keys
        // still needs the exact chat (encryption_admission).
        match self.session_peers(username).await {
            Ok(sessions) => {
                let net = peer.split_once(':').map_or("", |(n, _)| n);
                let nick = DmPolicy::key_nick(&peer).to_string();
                // (An old nick-only session with this nick counts too: its messages get through.)
                if sessions.iter().any(|s| { let s = s.to_lowercase(); s == peer || s == nick || s.split_once(':').is_some_and(|(n, _)| n == net) }) {
                    Admission::Accepted
                } else { Admission::Declined }
            }
            Err(_) => Admission::Unavailable,
        }
    }

    /// Adds `key` to the "they keep encryption off" list when the account encrypts
    /// automatically and the chat is not encrypted on purpose and has no saved session,
    /// all decided under the slot lock (a session created meanwhile is seen). None: nothing
    /// was added.
    pub async fn add_peer_plain_checked(&self, username: &str, key: &str) -> Result<Option<DmPolicy>> {
        let _guard = self.slot_update_lock(username).await;
        let policy = self.dm_policy_checked(username).await?;
        if !policy.opted_in() || policy.explicit_for(key) || policy.peer_plain(key) { return Ok(None); }
        let sessions = self.protected_slots(self.user_dir(username).join("sessions"), partner_is_safe, MAX_SESSION_FILES).await?;
        if sessions.iter().any(|p| !p.starts_with("__") && DmPolicy::listed(std::slice::from_ref(p), key)) { return Ok(None); }
        let change = DmPolicyChange { plain_add: vec![key.to_string()], plain_learned: true, ..Default::default() };
        self.write_dm_policy_change(username, policy, change).await.map(Some)
    }

    /// Applies `change` to `policy` and saves it. The caller holds the slot lock.
    async fn write_dm_policy_change(&self, username: &str, mut policy: DmPolicy, change: DmPolicyChange) -> Result<DmPolicy> {
        let before = policy.clone();
        if let Some(enabled) = change.enabled { policy.enabled = Some(enabled); }
        if let Some(asked) = change.asked { policy.asked = policy.asked || asked; }
        for name in change.explicit_remove.iter().filter_map(|n| DmPolicy::clean_name(n)) {
            // A network-scoped key also removes a bare entry for that nick (the browser drops
            // both, so a chat it shows as not encrypted on purpose is not). A bare key removes
            // only itself: the same nick on another network is another person.
            if name.starts_with('@') { policy.explicit.retain(|e| !DmPolicy::listed(std::slice::from_ref(e), &name)); }
            else { policy.explicit.retain(|e| e != &name); }
        }
        for name in change.off_add.iter().filter_map(|n| DmPolicy::clean_name(n)) {
            // Turned off: no longer encrypted on purpose either, in the same save (a mark
            // another device added meanwhile must not keep handing out keys for it). The same
            // rule as explicit_remove; an explicit_add in this change (encrypted again) wins below.
            if name.starts_with('@') { policy.explicit.retain(|e| !DmPolicy::listed(std::slice::from_ref(e), &name)); }
            else { policy.explicit.retain(|e| e != &name); }
            if !policy.off.contains(&name) {
                if policy.off.len() >= DmPolicy::MAX_EXPLICIT { policy.off.remove(0); }
                policy.off.push(name);
            }
        }
        for name in change.explicit_add.iter().filter_map(|n| DmPolicy::clean_name(n)) {
            // Encrypted on purpose again: no longer turned off (BUG5-B).
            policy.off.retain(|e| !DmPolicy::listed(std::slice::from_ref(e), &name));
            if !policy.explicit.contains(&name) {
                if policy.explicit.len() >= DmPolicy::MAX_EXPLICIT { policy.explicit.remove(0); }
                policy.explicit.push(name);
            }
        }
        for name in change.plain_remove.iter().filter_map(|n| DmPolicy::clean_name(n)) {
            // A scoped key removes itself and a bare entry for that nick; a bare nick removes
            // every spelling of it.
            policy.plain.retain(|e| !DmPolicy::listed(std::slice::from_ref(e), &name));
        }
        let now = unix_now_secs();
        for name in change.plain_add.iter().filter_map(|n| DmPolicy::clean_name(n)) {
            if !policy.plain.contains(&name) {
                if policy.plain.len() >= DmPolicy::MAX_EXPLICIT { policy.plain.remove(0); }
                policy.plain_learned.insert(name.clone(), if change.plain_learned { now } else { 0 });
                policy.plain.push(name);
            } else if !change.plain_learned {
                // The user confirmed a mark the server had learned: it no longer expires.
                policy.plain_learned.insert(name.clone(), 0);
            }
        }
        let listed = policy.plain.clone();
        policy.plain_learned.retain(|name, _| listed.contains(name));
        if policy != before || tokio::fs::metadata(self.dm_policy_path(username)).await.is_err() {
            let dir = self.user_dir(username);
            create_dir_secure(&dir).await?;
            write_secret_locked(&self.dm_policy_path(username), &serde_json::to_vec(&policy)?).await?;
        }
        Ok(policy)
    }

    /// An existing or unreadable identity/bundle is an unavailable-key case,
    /// since asking a configured contact to start over can disrupt their sessions.
    pub async fn needs_bundle_setup(&self, username: &str) -> bool {
        let dir = self.user_dir(username);
        for file in ["identity.enc", "bundle.json"] {
            if !matches!(tokio::fs::metadata(dir.join(file)).await, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
                return false;
            }
        }
        true
    }

    // The browser wraps its E2E master key with its own recovery code. The
    // server holds the wrapped keyring and the migration status for v1 blobs.
    fn keyring_path(&self, username: &str) -> PathBuf {
        self.user_dir(username).join("keyring.json")
    }

    /// Returns (blob, migrated) when the user has stored a client keyring.
    #[cfg(test)]
    async fn load_keyring(&self, username: &str) -> Option<(String, bool)> {
        self.read_keyring(username).await.ok().flatten()
    }

    pub async fn read_keyring(&self, username: &str) -> Result<Option<(String, bool)>> {
        let json = match tokio::fs::read_to_string(self.keyring_path(username)).await {
            Ok(json) => json,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        #[derive(serde::Deserialize)]
        struct Keyring {
            blob: String,
            #[serde(default)]
            migrated: bool,
        }
        let record: Keyring = serde_json::from_str(&json)?;
        anyhow::ensure!(record.blob.starts_with("e2k2.") || record.blob.starts_with("e2k3."), "unrecognized encryption keyring");
        Ok(Some((record.blob, record.migrated)))
    }

    /// True once the user's E2E data was re-wrapped under the client-held key.
    /// r3 (agy-P1 e2e.rs/main.rs:5106, fail closed): also true when there is no readable
    /// keyring but the identity blob is already in the client-held-key format. An
    /// upgraded client always stores the keyring BEFORE it writes any "e2e2." blob, so
    /// this state only arises when keyring.json was lost or damaged; legacy-format
    /// writes (a stale tab regenerating an identity it can't read) and the legacy key
    /// stay withheld instead of being handed out again.
    #[cfg(test)]
    async fn is_migrated(&self, username: &str) -> bool {
        match self.load_keyring(username).await {
            Some((_, m)) => m,
            None => self.stored_identity_version(username).await != Some(1),
        }
    }

    /// A missing identity allows first setup. An unreadable file leaves the version unknown.
    pub async fn stored_identity_version(&self, username: &str) -> Option<u32> {
        let prefix = read_blob_prefix(&self.user_dir(username).join("identity.enc")).await.ok()?;
        match prefix.as_deref() {
            Some([]) => None,
            Some(p) if p.starts_with(b"e2e3.") => Some(3),
            Some(p) if p.starts_with(b"e2e2.") => Some(2),
            _ => Some(1),
        }
    }

    /// r3 (codex-p3 HIGH main.rs:5003 / agy-P1 main.rs:5170): has an upgraded client
    /// ever run for this account (a keyring, or any "e2e2." identity)? The outdated-tab
    /// send guard applies from then on.
    #[cfg(test)]
    async fn has_upgraded_e2e(&self, username: &str) -> bool {
        // keyring.json present at all (even unparseable) counts.
        tokio::fs::metadata(self.keyring_path(username)).await.is_ok()
            || self.stored_identity_version(username).await != Some(1)
    }

    /// Serializes keyring changes with encrypted slot writes.
    async fn slot_update_lock(&self, username: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self.slot_locks.entry(username.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        lock.lock_owned().await
    }

    pub async fn write_permit(&self, username: &str, version: u32) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let permit = self.slot_update_lock(username).await;
        let minimum = self.minimum_slot_version(username).await?;
        // FBL-3-4: under the lock, a frame that names another keyring than the current one
        // (the key was changed while it waited here, or just before) writes nothing.
        if !self.frame_names_keyring(username).await { return None; }
        (version >= minimum && (version < 3 || minimum == 3)).then_some(permit)
    }

    // Call with the slot lock held so a migration cannot change the answer
    // between this check and the protected operation.
    pub(crate) async fn minimum_slot_version(&self, username: &str) -> Option<u32> {
        // FBL-3-4: no sealed write while a committed key change still has files to move.
        if self.rekey_blocked(username).await { return None; }
        match self.read_keyring(username).await.ok()? {
            Some((blob, _)) if blob.starts_with("e2k3.") => Some(3),
            Some((_, true)) => Some(2),
            Some((_, false)) => Some(1),
            None => self.stored_identity_version(username).await,
        }
    }

    /// Replace an old ciphertext only while it is still the current slot value.
    /// Normal slot writes and deletes acquire the same per-user lock.
    pub async fn rewrap_v2_blob(&self, username: &str, slot: &str, name: &str, expect: &str, blob: &str) -> Result<bool> {
        if !expect.starts_with("e2e2.") || !blob.starts_with("e2e3.") {
            anyhow::bail!("invalid E2E rewrap");
        }
        let Some(_permit) = self.write_permit(username, 3).await else { return Ok(false) };
        let already_rewrapped = |current: Option<&str>| {
            current.is_none_or(|b| b.starts_with("e2e3."))
        };
        match slot {
            "identity" => {
                let conflict = self.store_identity_enc_cas(username, blob, Some(expect)).await?;
                Ok(conflict.as_ref().is_none_or(|current| current.is_empty() || already_rewrapped(Some(current))))
            }
            "session" | "channel" => {
                // Keep private-prekey slots stable against quota eviction during rewrap.
                let cap_lock = self.cap_lock(username);
                let _cap = cap_lock.lock().await;
                let (dir, safe): (&str, fn(u8) -> bool) = if slot == "session" {
                    ("sessions", partner_is_safe)
                } else {
                    ("channels", channel_is_safe)
                };
                let dir = self.user_dir(username).join(dir);
                let disk_name = slot_name(name, safe);
                let current = load_slot(&dir, &disk_name).await;
                if current.as_deref() != Some(expect) {
                    return Ok(already_rewrapped(current.as_deref()));
                }
                write_slot(&dir, &disk_name, name, blob).await?;
                Ok(true)
            }
            _ => anyhow::bail!("unknown E2E slot"),
        }
    }

    async fn has_stored_blob_matching(&self, username: &str, matches: impl Fn(&[u8]) -> bool) -> Result<bool> {
        let dir = self.user_dir(username);
        if let Some(prefix) = read_blob_prefix(&dir.join("identity.enc")).await? {
            if matches(&prefix) { return Ok(true); }
        }
        for sub in ["sessions", "channels"] {
            let mut entries = match tokio::fs::read_dir(dir.join(sub)).await {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            while let Some(entry) = entries.next_entry().await? {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("enc") { continue; }
                if let Some(prefix) = read_blob_prefix(&path).await? {
                    if matches(&prefix) { return Ok(true); }
                }
            }
        }
        Ok(false)
    }

    pub async fn needs_legacy_key(&self, username: &str) -> Result<bool> {
        self.has_stored_blob_matching(username,
            |p| !p.is_empty() && !p.starts_with(b"e2e2.") && !p.starts_with(b"e2e3.")).await
    }

    fn recovery_keyring_has_previous(blob: &str) -> Result<bool> {
        let bytes = STANDARD.decode(&blob["e2k3.".len()..])?;
        let body: serde_json::Value = serde_json::from_slice(&bytes)?;
        let decode = |name: &str| -> Result<Vec<u8>> {
            let value = body[name].as_str().ok_or_else(|| anyhow::anyhow!("invalid E2E keyring field"))?;
            Ok(STANDARD.decode(value)?)
        };
        let wrapped = decode("w")?.len();
        if body["v"].as_u64() != Some(3) || decode("s")?.len() != 16
            || decode("c")?.len() != 52 || !matches!(wrapped, 60 | 92)
        {
            anyhow::bail!("invalid E2E recovery keyring");
        }
        Ok(wrapped == 92)
    }

    /// Store the wrapped keyring. `migrated` can only move false -> true; a request
    /// with migrated=false never un-migrates an already-migrated user.
    ///
    /// r2 (codex-p1 HIGH e2e.rs:269): compare-and-swap. `expect` is the keyring blob
    /// the client believes is current: `Some("")` = create only if none exists (first
    /// unlock), `Some(b)` = replace only if the stored blob is exactly `b` (re-wrap,
    /// marking migrated). If the stored keyring differs, NOTHING is written and the
    /// current one is returned so the client adopts it — two devices doing their first
    /// upgraded unlock at the same time can no longer replace each other's master key
    /// (blobs migrated under the losing key would become unreadable). `None` = a
    /// client from before this change (unconditional replace, as before).
    /// Returns (effective migrated flag, Some(current blob) on a CAS conflict).
    /// Atomic tmp+rename (write_secret).
    pub async fn store_keyring(&self, username: &str, blob: &str, migrated: bool, expect: Option<&str>) -> Result<(bool, Option<String>)> {
        if !(blob.starts_with("e2k2.") || blob.starts_with("e2k3.")) || blob.len() > 4096
            || !blob.bytes().all(|b| b.is_ascii_graphic()) {
            anyhow::bail!("invalid keyring");
        }
        let _g = self.slot_update_lock(username).await;
        let cur = self.read_keyring(username).await?;
        let prev_migrated = matches!(cur, Some((_, true)));
        if blob.starts_with("e2k3.") {
            if expect.is_none() { anyhow::bail!("E2E recovery keyring requires a compare-and-swap"); }
            if cur.is_none() && self.stored_identity_version(username).await != Some(1) {
                anyhow::bail!("E2E keyring is missing for an existing identity");
            }
        } else if matches!(&cur, Some((old, _)) if old.starts_with("e2k3.")) {
            anyhow::bail!("E2E keyring downgrade refused");
        }

        if let Some(exp) = expect {
            let cur_blob = cur.as_ref().map(|(b, _)| b.as_str()).unwrap_or("");
            if cur_blob != exp {
                if cur_blob == blob {
                    // Our own earlier store (a retried request whose reply was lost):
                    // idempotent success, still honouring the migrated upgrade below.
                } else {
                    return Ok((prev_migrated, Some(cur_blob.to_string())));
                }
            }
        }
        if blob.starts_with("e2k3.") {
            let previous = Self::recovery_keyring_has_previous(blob)?;
            let finalized = match &cur {
                Some((old, _)) if old.starts_with("e2k3.") => !Self::recovery_keyring_has_previous(old)?,
                _ => false,
            };
            if previous && finalized {
                anyhow::bail!("E2E keyring migration rollback refused");
            }
            // FBL-3-4: a final keyring is replaced only by a key change (rekey_commit), which
            // moves every sealed record to the new key in the same step.
            if finalized && matches!(&cur, Some((old, _)) if old != blob) {
                anyhow::bail!("E2E keyring replacement needs a key change");
            }
            if !previous && !finalized
                && self.has_stored_blob_matching(username, |p| p.starts_with(b"e2e2.")).await?
            {
                anyhow::bail!("E2E data still needs the previous key");
            }
        }
        let eff = prev_migrated || (migrated && !self.needs_legacy_key(username).await?);
        if migrated && !eff {
            warn!("[E2E] not marking E2E data migrated yet: a legacy-format blob is still stored (written by an outdated tab?)");
        }
        let dir = self.user_dir(username);
        create_dir_secure(&dir).await?;
        write_secret(&self.keyring_path(username), self.keyring_record(username, blob, eff).await?).await?;
        Ok((eff, None))
    }

    /// Names of every stored session blob (peer ratchets AND the reserved
    /// __spk__/__otpk__/__state__ blobs), decoded back to the names the client used.
    /// Used by the one-time client-side re-wrap migration. Capped.
    pub async fn list_sessions(&self, username: &str) -> Vec<String> {
        list_slots(&self.user_dir(username).join("sessions"), partner_is_safe, MAX_SESSION_FILES).await
    }

    /// r3 (agy-P1 LOW e2e.rs:512): per-user lock for the "is this a NEW slot, and is
    /// there room for it" decision + the write that creates it.
    fn cap_lock(&self, username: &str) -> Arc<Mutex<()>> {
        self.cap_locks
            .entry(username.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Store one slot file (sessions/<partner>.enc or channels/<chan>.enc).
    /// Overwriting an existing slot is always allowed; a NEW slot is created only while
    /// the directory holds fewer than `max` slots. r3: that check and the creating write
    /// run under the per-user cap lock (two new slots written at once could both pass
    /// the count before), and only real slots are counted (not in-flight temp files or
    /// long-name sidecars).
    async fn store_slot(&self, username: &str, sub: &str, name: &str, is_safe: fn(u8) -> bool,
                        blob: &str, max: usize, what: &str) -> Result<()> {
        let dir = self.user_dir(username).join(sub);
        create_dir_secure(&dir).await?;
        let sn = slot_name(name, is_safe);
        if slot_exists(&dir, &sn).await {
            return write_slot(&dir, &sn, name, blob).await;
        }
        // A chat name ("@<connection id>:" + an IRC nick or channel) is far below this. A
        // longer new name is refused: hashed names keep a sidecar that every protected-name
        // check re-reads, so thousands of huge names would stall every send of the account.
        if name.len() > MAX_SLOT_NAME_BYTES {
            anyhow::bail!("{} name too long", what);
        }
        let lock = self.cap_lock(username);
        let _g = lock.lock().await;
        if !slot_exists(&dir, &sn).await && count_slot_files(&dir).await >= max {
            // r8: a full session directory first sheds stale one-time-prekey private halves.
            let freed = if sub == "sessions" { self.evict_unpublished_otpk_privs(username, &dir).await } else { 0 };
            if freed == 0 || count_slot_files(&dir).await >= max {
                warn!("[E2E] {} file cap ({}) reached for '{}' — rejecting a new one", what, max, username);
                anyhow::bail!("{} storage limit reached", what);
            }
        }
        write_slot(&dir, &sn, name, blob).await
    }

    /// r8 (see MAX_UNPUBLISHED_OTPK_PRIVS): remove all but the newest
    /// MAX_UNPUBLISHED_OTPK_PRIVS private halves `__otpk__<id>` in `sessions` whose public
    /// half `otpk/<id>.json` is not published. Called under the cap lock when the directory
    /// is full; takes the OTPK lock so a fetch cannot hand out a key between the two
    /// listings. Returns how many were removed.
    async fn evict_unpublished_otpk_privs(&self, username: &str, sessions: &std::path::Path) -> usize {
        let lock = self.otpk_lock(username);
        let _g = lock.lock().await;
        // An incomplete list of the published keys would make their private halves look
        // stale: on any read error nothing is removed.
        let mut published = std::collections::HashSet::new();
        match tokio::fs::read_dir(self.user_dir(username).join("otpk")).await {
            Ok(mut rd) => loop {
                match rd.next_entry().await {
                    Ok(Some(e)) => {
                        let p = e.path();
                        if p.extension().and_then(|x| x.to_str()) != Some("json") { continue; }
                        if let Some(id) = p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u32>().ok()) {
                            published.insert(id);
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return 0,
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return 0,
        }
        let mut stale: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
        let Ok(mut rd) = tokio::fs::read_dir(sessions).await else { return 0 };
        while let Ok(Some(e)) = rd.next_entry().await {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("enc") { continue; }
            let Some(id) = p.file_stem().and_then(|s| s.to_str())
                .and_then(|s| s.strip_prefix(OTPK_PRIV_PREFIX))
                .and_then(|s| s.parse::<u32>().ok()) else { continue };
            if published.contains(&id) { continue; }
            let mt = e.metadata().await.ok().and_then(|m| m.modified().ok()).unwrap_or(std::time::UNIX_EPOCH);
            stale.push((mt, p));
        }
        if stale.len() <= MAX_UNPUBLISHED_OTPK_PRIVS { return 0; }
        stale.sort();   // oldest first
        let n = stale.len() - MAX_UNPUBLISHED_OTPK_PRIVS;
        for (_, p) in stale.into_iter().take(n) { remove_secret(&p).await; }
        warn!("[E2E] session file cap reached: removed {} stale one-time prekey private half(s)", n);
        n
    }

    // ── Public key bundle ─────────────────────────────────────────────────────

    /// Called with the account write permit. Concurrent recovering devices
    /// must leave a matching live bundle and its signed prekey together.
    pub async fn repair_bundle(&self, username: &str, bundle: &KeyBundle, by_id: &str, current: &str) -> Result<()> {
        anyhow::ensure!(valid_key_field(&bundle.identity_sign_key) && valid_key_field(&bundle.identity_dh_key)
            && valid_signed_prekey(&bundle.signed_prekey) && bundle.one_time_prekeys.is_empty(), "invalid repair bundle");
        // FBL-1-4: the current-prekey record also lists the earlier private halves still kept.
        anyhow::ensure!(by_id.starts_with("e2e3.") && by_id.len() <= 4096 && sealed_prekey_ok(current),
            "invalid sealed signed prekey");
        if self.bundle_identity_keys(username).await.as_ref().is_some_and(|(dh, sign)|
            *dh == bundle.identity_dh_key && *sign == bundle.identity_sign_key) { return Ok(()); }
        let slot = format!("__spk__{}",bundle.signed_prekey.key_id);
        let dir = self.user_dir(username).join("sessions");
        let existing = read_session_revision(&dir, &slot_name(&slot, partner_is_safe)).await?;
        anyhow::ensure!(existing.is_empty() || existing == by_id, "signed prekey ID is already in use");
        self.store_session(username, &slot, by_id).await?;
        self.store_session(username, "__spk__", current).await?;
        self.store_bundle(username, bundle).await
    }

    pub async fn store_bundle(&self, username: &str, bundle: &KeyBundle) -> Result<()> {
        // #88: reject malformed/oversized key material before persisting it.
        let Some(dh) = decode_key_field(&bundle.identity_dh_key) else { anyhow::bail!("Invalid key bundle"); };
        let Some(sign) = decode_key_field(&bundle.identity_sign_key) else { anyhow::bail!("Invalid key bundle"); };
        if !valid_signed_prekey(&bundle.signed_prekey)
            || bundle.pq_prekey.as_ref().is_some_and(|pq| !valid_pq_prekey(pq)) {
            anyhow::bail!("Invalid key bundle");
        }
        let dir = self.user_dir(username);
        create_dir_secure(&dir).await?;

        // Store main bundle without one-time prekeys. A post-quantum prekey is published
        // only with its private half stored (like one-time prekeys): otherwise every
        // handshake on it would fail.
        let mut b = bundle.clone();
        b.one_time_prekeys = vec![];
        if let Some(pq) = &b.pq_prekey {
            let slot = slot_name(&format!("{}{}", PQ_PREKEY_SLOT, pq.key_id), partner_is_safe);
            if !slot_exists(&dir.join("sessions"), &slot).await {
                warn!("[E2E] post-quantum prekey not published: its private half is not stored");
                b.pq_prekey = None;
            }
        }
        {
            let _identity_guard = self.bundle_identity_lock.lock().await;
            let lock = self.otpk_lock(username);
            let _bundle_guard = lock.lock().await;
            // Compare key bytes, preserving each client's wire encoding. Republishing the
            // existing identity of this account remains allowed.
            let republish = self.bundle_identity_keys(username).await.is_some_and(|(old_dh, old_sign)|
                decode_key_field(&old_dh).as_deref() == Some(dh.as_slice()) &&
                decode_key_field(&old_sign).as_deref() == Some(sign.as_slice()));
            if !republish && self.identity_owner(&dh, &sign, username).await.is_some() {
                warn!("[E2E] refusing a key bundle with an identity another account published");
                anyhow::bail!("This encryption identity belongs to another account");
            }
            write_secret(&dir.join("bundle.json"), serde_json::to_string(&b)?).await?;
        }

        // Store one-time prekeys individually
        let otpk_dir = dir.join("otpk");
        create_dir_secure(&otpk_dir).await?;
        // HIGH: bound the OTPK writes by BOTH the per-call cap AND the per-user TOTAL cap
        // (MAX_OTPK_TOTAL). Like add_one_time_prekeys, the per-call cap alone is bypassable
        // by repeated E2EPublishBundle calls (each carrying fresh, non-colliding key_ids),
        // which would accumulate ~256 files per call and exhaust inodes/disk on the shared
        // data volume. Serialize the count→headroom→write block under the same per-user
        // OTPK lock that consume/add take, so the total cap is correct under multi-device
        // concurrency. The main bundle.json (identity + signed prekey) is always written
        // above regardless, so republishing still refreshes the public keys — only OTPKs
        // beyond the total cap are dropped.
        let lock = self.otpk_lock(username);
        let _guard = lock.lock().await;
        let existing = self.otpk_count(username).await;
        let headroom = MAX_OTPK_TOTAL.saturating_sub(existing);
        let limit = headroom.min(MAX_OTPK_WRITES_PER_CALL);
        self.publish_otpks_with_private_half(username, bundle.one_time_prekeys.iter(), limit).await
    }

    /// Adds (or replaces) the published post-quantum prekey of an existing bundle (accounts
    /// set up before PQXDH). Its private half must already be stored. Under the lock the
    /// bundle writes take, so a concurrent republish isn't overwritten with an old copy.
    pub async fn store_pq_prekey(&self, username: &str, pq: &SignedPrekey) -> Result<()> {
        anyhow::ensure!(valid_pq_prekey(pq), "invalid post-quantum prekey");
        let dir = self.user_dir(username);
        let slot = slot_name(&format!("{}{}", PQ_PREKEY_SLOT, pq.key_id), partner_is_safe);
        anyhow::ensure!(slot_exists(&dir.join("sessions"), &slot).await, "post-quantum prekey private half is not stored");
        let lock = self.otpk_lock(username);
        let _guard = lock.lock().await;
        let json = tokio::fs::read_to_string(dir.join("bundle.json")).await?;
        let mut bundle: KeyBundle = serde_json::from_str(&json)?;
        bundle.pq_prekey = Some(pq.clone());
        write_secret(&dir.join("bundle.json"), serde_json::to_string(&bundle)?).await?;
        Ok(())
    }

    /// FBL-1-4: the stored signed-prekey record, the pair the bundle names, and every stored
    /// private half. Names only; the blobs are sealed by the browser.
    pub async fn prekey_status(&self, username: &str) -> Result<PrekeyStatus> {
        let dir = self.user_dir(username);
        let sessions = dir.join("sessions");
        let alias = read_slot(&sessions, &slot_name(SPK_SLOT, partner_is_safe)).await?.unwrap_or_default();
        let bundle = match tokio::fs::read_to_string(dir.join("bundle.json")).await {
            Ok(json) => serde_json::from_str::<KeyBundle>(&json).ok(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let mut status = PrekeyStatus {
            alias,
            spk_id: bundle.as_ref().map(|b| b.signed_prekey.key_id),
            spk_pub: bundle.as_ref().map(|b| b.signed_prekey.public_key.clone()),
            pq_id: bundle.and_then(|b| b.pq_prekey).filter(valid_pq_prekey).map(|pq| pq.key_id),
            ..Default::default()
        };
        for name in list_slots(&sessions, partner_is_safe, MAX_SESSION_FILES).await {
            if let Some(id) = prekey_slot_id(&name, SPK_SLOT) { status.spk_slots.push(id); }
            else if let Some(id) = prekey_slot_id(&name, PQ_PREKEY_SLOT) { status.pq_slots.push(id); }
            else if name.starts_with("__legacy__") && status.legacy.len() < MAX_LEGACY_SLOTS_LISTED { status.legacy.push(name); }
        }
        status.spk_slots.sort_unstable();
        status.pq_slots.sort_unstable();
        Ok(status)
    }

    /// FBL-1-4: one step of prekey upkeep, all or nothing for the caller: replace the sealed
    /// signed-prekey record `alias` if it is still the revision the browser read (`expect`,
    /// SHA-256 hex, "" = none), and with it publish a new pair (`rotate`) and/or delete
    /// private halves that are no longer needed (`retire`). Ok(false) = another device
    /// changed the record first; nothing was written.
    ///
    /// Called with the account write permit (it serializes every slot and bundle write of
    /// the account). Order, so that a crash in between leaves nothing unusable: the private
    /// half the record named so far under its id (`keep`, only if none is stored), the new
    /// private halves, then the bundle that names them, then the deletions, then the record
    /// (the browser repeats the step from whatever it finds). The pair the bundle names is
    /// never deleted. The directory is synced before the answer, so a power loss cannot
    /// bring a deleted private half back.
    pub async fn update_prekeys(&self, username: &str, identity_revision: &str, expect: &str, alias: &str,
                                rotate: Option<&PrekeyRotation>, retire: &PrekeyRetire, keep: Option<&PrekeyKeep>) -> Result<bool> {
        anyhow::ensure!(valid_session_revision(expect) && sealed_prekey_ok(alias), "invalid signed prekey record");
        anyhow::ensure!(retire.spk.len() + retire.pq.len() <= MAX_PREKEY_RETIRE, "too many prekeys to delete at once");
        anyhow::ensure!(self.identity_blob_hash(username).await.as_deref() == Some(identity_revision),
            "the encryption identity was changed on another device");
        let dir = self.user_dir(username);
        let sessions = dir.join("sessions");
        let current = read_session_revision(&sessions, &slot_name(SPK_SLOT, partner_is_safe)).await?;
        // A repeated request (its answer was lost) finds its own record and is completed again.
        if current != alias && !session_revision_matches(&current, expect) { return Ok(false); }
        let json = tokio::fs::read_to_string(dir.join("bundle.json")).await?;
        let mut bundle: KeyBundle = serde_json::from_str(&json)?;
        if let Some(keep) = keep {
            anyhow::ensure!(sealed_prekey_ok(&keep.blob), "invalid sealed signed prekey");
            let name = format!("{}{}", SPK_SLOT, keep.id);
            if read_session_revision(&sessions, &slot_name(&name, partner_is_safe)).await?.is_empty() {
                self.store_session(username, &name, &keep.blob).await?;
            }
        }
        if let Some(new) = rotate {
            anyhow::ensure!(valid_signed_prekey(&new.signed_prekey) && sealed_prekey_ok(&new.spk_blob), "invalid signed prekey");
            let pq = match (&new.pq_prekey, &new.pq_blob, &new.pq_alias) {
                (Some(pq), Some(by_id), Some(cur)) => {
                    anyhow::ensure!(valid_pq_prekey(pq) && sealed_prekey_ok(by_id) && sealed_prekey_ok(cur), "invalid post-quantum prekey");
                    Some((pq, by_id, cur))
                }
                (None, None, None) => None,
                _ => anyhow::bail!("incomplete post-quantum prekey"),
            };
            // A bundle that offers post-quantum setup keeps offering it.
            anyhow::ensure!(pq.is_some() || bundle.pq_prekey.is_none(), "the new prekeys must include a post-quantum prekey");
            let spk_name = format!("{}{}", SPK_SLOT, new.signed_prekey.key_id);
            let pq_name = pq.map(|(pq, _, _)| format!("{}{}", PQ_PREKEY_SLOT, pq.key_id));
            // An id names one key for good: a private half already stored under it is never replaced.
            let stored = read_session_revision(&sessions, &slot_name(&spk_name, partner_is_safe)).await?;
            anyhow::ensure!(stored.is_empty() || stored == new.spk_blob, "signed prekey ID is already in use");
            if let (Some((_, by_id, _)), Some(name)) = (pq, &pq_name) {
                let stored = read_session_revision(&sessions, &slot_name(name, partner_is_safe)).await?;
                anyhow::ensure!(stored.is_empty() || stored == **by_id, "post-quantum prekey ID is already in use");
            }
            self.store_session(username, &spk_name, &new.spk_blob).await?;
            if let (Some((pq_prekey, by_id, cur)), Some(name)) = (pq, &pq_name) {
                self.store_session(username, name, by_id).await?;
                self.store_session(username, PQ_PREKEY_SLOT, cur).await?;
                bundle.pq_prekey = Some(pq_prekey.clone());
            }
            bundle.signed_prekey = new.signed_prekey.clone();
            #[cfg(unix)]
            sync_slot_directory(&sessions).await?;   // the private halves are durable before the bundle names them
            {
                let lock = self.otpk_lock(username);
                let _guard = lock.lock().await;
                write_secret(&dir.join("bundle.json"), serde_json::to_string(&bundle)?).await?;
            }
            #[cfg(unix)]
            sync_slot_directory(&dir).await?;
        }
        let (live_spk, live_pq) = (bundle.signed_prekey.key_id, bundle.pq_prekey.as_ref().map(|pq| pq.key_id));
        for id in retire.spk.iter().filter(|id| **id != live_spk) {
            delete_slot(&sessions, &slot_name(&format!("{}{}", SPK_SLOT, id), partner_is_safe)).await?;
        }
        for id in retire.pq.iter().filter(|id| Some(**id) != live_pq) {
            delete_slot(&sessions, &slot_name(&format!("{}{}", PQ_PREKEY_SLOT, id), partner_is_safe)).await?;
        }
        if current != alias { self.store_session(username, SPK_SLOT, alias).await?; }
        #[cfg(unix)]
        sync_slot_directory(&sessions).await?;
        Ok(true)
    }

    /// r8 (codex P1 e2e.rs:658): write up to `limit` OTPK public halves, but only those
    /// whose private half (session slot `__otpk__<id>`, stored by the client just before)
    /// exists — a key whose private half could not be stored (e.g. session storage full)
    /// was still published and handed to initiators, and every handshake on it failed.
    /// Caller holds the OTPK lock.
    async fn publish_otpks_with_private_half<'a>(&self, username: &str,
            keys: impl Iterator<Item = &'a OneTimePrekey>, limit: usize) -> Result<()> {
        let dir = self.user_dir(username);
        let (otpk_dir, sessions) = (dir.join("otpk"), dir.join("sessions"));
        let (mut written, mut unbacked) = (0usize, 0usize);
        for opk in keys.filter(|o| valid_key_field(&o.public_key)) {   // #88
            if written >= limit { break; }
            if !slot_exists(&sessions, &otpk_priv_slot(opk.key_id)).await { unbacked += 1; continue; }
            write_secret(&otpk_dir.join(format!("{}.json", opk.key_id)), serde_json::to_string(opk)?).await?;
            written += 1;
        }
        if unbacked > 0 {
            warn!("[E2E] {} one-time prekey(s) not published: their private half is not stored", unbacked);
        }
        Ok(())
    }

    /// Fetch a bundle and atomically consume one OTPK.
    /// Check if a user has a published key bundle (without consuming an OTPK).
    pub async fn has_bundle(&self, username: &str) -> bool {
        let dir = self.user_dir(username);
        tokio::fs::metadata(dir.join("bundle.json")).await.is_ok()
    }

    /// #49: return this user's published identity keys as `(identity_dh_key,
    /// identity_sign_key)` (base64), or None if they have no published bundle.
    /// Used to cross-check a relayed X3DH header against what the sender actually
    /// published, so a responder cannot be made to pin a divergent identity.
    /// Reads the bundle WITHOUT consuming an OTPK (unlike `fetch_bundle`).
    pub async fn bundle_identity_keys(&self, username: &str) -> Option<(String, String)> {
        let dir  = self.user_dir(username);
        let json = tokio::fs::read_to_string(dir.join("bundle.json")).await.ok()?;
        let bundle: KeyBundle = serde_json::from_str(&json).ok()?;
        Some((bundle.identity_dh_key, bundle.identity_sign_key))
    }

    /// Another account (not `except`) whose published bundle has either of these public
    /// identity keys. Publishing is rare (setup, repair), so a directory scan is fine.
    async fn identity_owner(&self, dh: &[u8], sign: &[u8], except: &str) -> Option<String> {
        let mut dir = tokio::fs::read_dir(PathBuf::from(&self.data_dir).join("e2e")).await.ok()?;
        let own_dir = self.user_dir(except);
        let mut seen = 0usize;
        while let Ok(Some(entry)) = dir.next_entry().await {
            seen += 1;
            if seen > 100_000 { break; }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
            if own_dir.file_name().is_some_and(|me| me == entry.file_name().as_os_str()) || name.starts_with('.') { continue; }
            if let Some((other_dh, other_sign)) = self.bundle_identity_keys(&name).await {
                if decode_key_field(&other_dh).as_deref() == Some(dh) || decode_key_field(&other_sign).as_deref() == Some(sign) { return Some(name); }
            }
        }
        None
    }

    /// Whether the published bundle carries a (valid) post-quantum prekey.
    pub async fn bundle_has_pq_prekey(&self, username: &str) -> bool {
        let Ok(json) = tokio::fs::read_to_string(self.user_dir(username).join("bundle.json")).await else { return false };
        serde_json::from_str::<KeyBundle>(&json).ok().and_then(|b| b.pq_prekey).is_some_and(|pq| valid_pq_prekey(&pq))
    }

    /// `requester` = the account asking (r5: the OTPK budget is per requester and target).
    pub async fn fetch_bundle(&self, username: &str, requester: &str) -> Option<FetchedBundle> {
        let dir  = self.user_dir(username);
        let json = tokio::fs::read_to_string(dir.join("bundle.json")).await.ok()?;
        let bundle: KeyBundle = serde_json::from_str(&json).ok()?;

        // #27/#23/#41: throttle OTPK consumption per target so a third party cannot
        // drain the victim's pool on demand. The rate budget is charged ONLY when an
        // OTPK is actually consumed: peek the pool first and, on an empty pool, serve
        // the bundle without an OTPK (3-DH fallback) WITHOUT charging the budget or
        // emitting a per-victim log — the same wire response an over-budget fetch
        // produces, so empty-pool / over-budget / consumed cases are indistinguishable
        // at the budget layer. Over budget → same 3-DH fallback, with the per-victim
        // warn emitted at most once per window. The check MUST run INSIDE the
        // otpk_lock critical section (atomic with the consume) — checking it before
        // acquiring the lock let concurrent fetches diverge the recorded budget from
        // actual consumption (#23).
        let lock = self.otpk_lock(username);
        let _guard = lock.lock().await;
        let otpk = if self.otpk_count(username).await == 0 {
            // Empty pool: nothing to consume — don't charge the budget, don't log.
            None
        } else {
            match self.otpk_consume_allowed(username, requester) {
                OtpkBudget::Allowed => self.consume_one_time_prekey_locked(username).await,
                OtpkBudget::Blocked { first } => {
                    if first {
                        // r2 (v-e2e INFO-1): no username — "someone fetched X's
                        // bundle" is E2E contact metadata.
                        warn!("[E2E] OTPK consume rate limit hit — serving 3-DH bundle (no OTPK consumed)");
                    }
                    None
                }
            }
        };
        drop(_guard);

        Some(FetchedBundle {
            identity_sign_key: bundle.identity_sign_key,
            identity_dh_key:   bundle.identity_dh_key,
            signed_prekey:     bundle.signed_prekey,
            one_time_prekey:   otpk,
            pq_prekey:         bundle.pq_prekey.filter(valid_pq_prekey),
        })
    }

    /// Must be called while holding the OTPK lock for this user.
    async fn consume_one_time_prekey_locked(&self, username: &str) -> Option<OneTimePrekey> {
        let otpk_dir = self.user_dir(username).join("otpk");
        let mut rd   = tokio::fs::read_dir(&otpk_dir).await.ok()?;
        while let Ok(Some(entry)) = rd.next_entry().await {
            let path = entry.path();
            if path.extension().map(|e| e == "json").unwrap_or(false) {
                if let Ok(json) = tokio::fs::read_to_string(&path).await {
                    if let Ok(opk) = serde_json::from_str::<OneTimePrekey>(&json) {
                        // S2: remove before returning — no window for a second caller to grab it
                        if tokio::fs::remove_file(&path).await.is_ok() {
                            // r8: the private half now waits for a handshake; date it to
                            // this moment so eviction (oldest first) keeps it longest.
                            let priv_half = self.user_dir(username).join("sessions")
                                .join(format!("{}.enc", otpk_priv_slot(opk.key_id).stem));
                            let _ = tokio::task::spawn_blocking(move || {
                                std::fs::File::options().write(true).open(&priv_half)
                                    .and_then(|f| f.set_modified(std::time::SystemTime::now()))
                            }).await;
                            return Some(opk);
                        }
                    }
                }
            }
        }
        // r2 (v-e2e INFO-1): no username (this fires when SOMEONE ELSE fetches the
        // user's bundle — contact metadata).
        tracing::debug!("[E2E] no one-time prekeys remaining");
        None
    }

    pub async fn add_one_time_prekeys(&self, username: &str, keys: Vec<OneTimePrekey>) -> Result<()> {
        let otpk_dir = self.user_dir(username).join("otpk");
        create_dir_secure(&otpk_dir).await?;
        // MEDIUM: the per-call cap (MAX_OTPK_WRITES_PER_CALL) is bypassable by
        // repeated E2EAddOTPKs calls, so cap the TOTAL OTPK files held per user.
        // Count what already exists and only write up to the remaining headroom.
        // Consumption (fetch_bundle) removes files and frees slots, so legitimate
        // refill is unaffected; a flood is simply truncated at the total cap.
        //
        // The count→headroom→write block must hold the per-user OTPK lock (the same one
        // consume and store_bundle take): a single WS recv_task is sequential, but a user
        // can open multiple sockets (multi-device), and two concurrent E2EAddOTPKs would
        // otherwise both read the same `existing`, both compute the same headroom, and each
        // write up to MAX_OTPK_WRITES_PER_CALL distinct-key_id files — overshooting
        // MAX_OTPK_TOTAL by up to (N-1)*256 and defeating the inode/disk bound. No deadlock:
        // this path never recurses into consume/store_bundle and vice versa.
        let lock = self.otpk_lock(username);
        let _guard = lock.lock().await;
        let existing = self.otpk_count(username).await;
        let headroom = MAX_OTPK_TOTAL.saturating_sub(existing);
        if headroom == 0 {
            warn!(
                "[E2E] OTPK total cap ({}) reached for '{}' — dropping refill batch",
                MAX_OTPK_TOTAL, username
            );
            return Ok(());
        }
        // HIGH: bound the write loop so an oversized batch can't exhaust
        // inodes/disk. Caps at MAX_OTPK_WRITES_PER_CALL files per call and at the
        // remaining total headroom, whichever is smaller.
        let limit = headroom.min(MAX_OTPK_WRITES_PER_CALL);
        self.publish_otpks_with_private_half(username, keys.iter(), limit).await
    }

    pub async fn otpk_count(&self, username: &str) -> usize {
        let otpk_dir = self.user_dir(username).join("otpk");
        let Ok(mut rd) = tokio::fs::read_dir(&otpk_dir).await else { return 0; };
        let mut n = 0;
        while let Ok(Some(e)) = rd.next_entry().await {
            if e.path().extension().map(|x| x == "json").unwrap_or(false) { n += 1; }
        }
        n
    }

    // ── Session blobs (ratchet state, SPK, OTPKs — all browser-encrypted) ────

    pub async fn store_session(&self, username: &str, partner: &str, blob: &str) -> Result<()> {
        // MEDIUM: one session file per partner with no cap lets a user create an
        // unbounded number of session files (one inode each). Only a NEW partner file
        // grows the set — overwriting an existing partner is always allowed — and a new
        // one is refused once the per-user cap is reached (store_slot). Legitimate users
        // have a bounded set of active conversations and never hit this.
        self.store_slot(username, "sessions", partner, partner_is_safe, blob, MAX_SESSION_FILES, "session").await
    }

    /// Keep the identity check, revision comparison and write under the account's
    /// existing write permit. Older clients omit their document revision.
    pub(crate) async fn store_account_state(&self, username: &str, blob: &str, expected: Option<&str>,
                                            identity_revision: Option<&str>, _permit: tokio::sync::OwnedMutexGuard<()>)
                                            -> Result<Option<String>> {
        self.check_session_identity(username, identity_revision).await?;
        let Some(expected) = expected else {
            self.store_session(username, "__state__", blob).await?;
            return Ok(None);
        };
        anyhow::ensure!(valid_session_revision(expected), "invalid account state revision");
        let dir = self.user_dir(username).join("sessions");
        let current = read_session_revision(&dir, &slot_name("__state__", partner_is_safe)).await?;
        if current != blob {
            if !session_revision_matches(&current, expected) {
                return Ok(Some(current));
            }
            self.store_session(username, "__state__", blob).await?;
        }
        // A retry can find its own completed rename after a directory sync failed.
        #[cfg(unix)]
        {
            sync_slot_directory(&dir).await?;
            if expected.is_empty() { sync_slot_directory(&self.user_dir(username)).await?; }
        }
        Ok(None)
    }

    /// (Kept beside reaction_record_name: see record_fold.)
    /// The name of the account's record of one chat's encrypted reactions (static/reactions.js
    /// sealedRecordName): "__rx_" + the first 16 bytes (hex) of SHA-256 of
    /// `["rx-record-v1", <network id>, <chat folded under the network's case rules>]`. Not a
    /// secret: the server removes the record with the chat's history (Clear History).
    pub(crate) fn reaction_record_name(conn_id: &str, folded_chat: &str) -> String {
        use sha2::{Digest, Sha256};
        let json = serde_json::to_string(&["rx-record-v1", conn_id, folded_chat]).unwrap_or_default();
        let digest = Sha256::digest(json.as_bytes());
        format!("__rx_{}", digest[..16].iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    /// Clear History of a chat (or Clear All Data, `names` None) at log position `position` (the
    /// account's newest message id then): the chat's records of encrypted reactions are removed,
    /// and the position is kept as the chat's clear mark, under the same lock as every record
    /// write. From then on a write is taken only from a browser that knows this mark (it read
    /// the record after the clear: store_session_cas), so nothing written before the clear,
    /// and nothing a browser kept from before it, comes back. Not secret (log positions).
    /// A mark that cannot be saved: nothing is removed (the caller says the clear failed).
    pub(crate) async fn clear_reaction_records(&self, username: &str, names: Option<&[String]>, position: u64) -> Result<()> {
        let _lock = self.slot_update_lock(username).await;
        let mut marks = self.reaction_clears(username).await?;
        match names {
            Some(list) => for name in list {
                let mark = marks.names.entry(name.clone()).or_default();
                *mark = (*mark).max(position);
            },
            None => { marks.all = marks.all.max(position); marks.names.clear(); }
        }
        // (Bounded: the lowest marks give way.)
        while marks.names.len() > 4096 {
            let Some(lowest) = marks.names.iter().min_by_key(|(_, p)| **p).map(|(n, _)| n.clone()) else { break };
            marks.names.remove(&lowest);
        }
        let dir = self.user_dir(username);
        create_dir_secure(&dir).await?;
        write_secret(&dir.join("rx_clears.json"), serde_json::to_vec(&marks)?).await?;
        let all = self.list_sessions(username).await;
        for name in all.iter().filter(|n| n.starts_with("__rx_") && names.map_or(true, |list| list.contains(n))) {
            self.delete_session(username, name).await?;
        }
        Ok(())
    }

    /// An `__rx_` record and its clear mark, read together under the account's lock (the lock a
    /// clear and every record write take): a clear is seen whole or not at all.
    pub(crate) async fn load_reaction_record(&self, username: &str, name: &str) -> Result<(String, u64)> {
        let _guard = self.slot_update_lock(username).await;
        Ok((self.load_session(username, name).await.unwrap_or_default(), self.reaction_clear(username, name).await?))
    }

    /// (Only a missing file is "never cleared": one that cannot be read or understood is an
    /// error, never taken for no clear at all, codex-rx12.)
    async fn reaction_clears(&self, username: &str) -> Result<ReactionClears> {
        match tokio::fs::read(self.user_dir(username).join("rx_clears.json")).await {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ReactionClears::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// The clear mark of the account's record `name` (0: never cleared).
    pub(crate) async fn reaction_clear(&self, username: &str, name: &str) -> Result<u64> {
        let marks = self.reaction_clears(username).await?;
        Ok(marks.names.get(name).copied().unwrap_or(0).max(marks.all))
    }

    /// Records of encrypted reactions whose chat has no history on this server any more (`live`:
    /// the names of every chat that has, main.rs) and that nobody wrote for `days`: removed, for
    /// every account. A chat whose messages are still kept keeps its record. Returns how many.
    pub(crate) async fn sweep_reaction_records(&self, days: i64, live: &std::collections::HashSet<String>) -> usize {
        let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs((days.max(1) as u64) * 86_400);
        let mut removed = 0;
        let Ok(mut users) = tokio::fs::read_dir(PathBuf::from(&self.data_dir).join("e2e")).await else { return 0 };
        while let Ok(Some(user)) = users.next_entry().await {
            // Under the account's lock (as every record write and a recovery-code change take
            // it), its age seen there: a record replaced meanwhile is new, not swept.
            let Some(name) = user.file_name().to_str().map(str::to_string) else { continue };
            if self.user_dir(&name) != user.path() { continue; }
            let _guard = self.slot_update_lock(&name).await;
            let Ok(mut files) = tokio::fs::read_dir(user.path().join("sessions")).await else { continue };
            while let Ok(Some(f)) = files.next_entry().await {
                let name = f.file_name();
                let Some(name) = name.to_str() else { continue };
                if !name.starts_with("__rx_") || !name.ends_with(".enc") || live.contains(name.trim_end_matches(".enc")) { continue; }
                let old = f.metadata().await.ok().and_then(|m| m.modified().ok()).is_some_and(|t| t < cutoff);
                if old && tokio::fs::remove_file(f.path()).await.is_ok() { removed += 1; }
            }
        }
        removed
    }

    /// A key record replaced only while it is still the revision the browser read (compare
    /// and swap under the account's write permit): the account's record of one chat's
    /// encrypted reactions (`__rx_…`, static/reactions.js), which several browsers update.
    /// Some(current) when it was not the one expected.
    /// (`clear`: the clear mark the browser's write is based on; one older than the record's
    /// is refused like a stale revision: clear_reaction_records.)
    pub(crate) async fn store_session_cas(&self, username: &str, partner: &str, blob: &str, expected: &str, clear: u64,
                                          _permit: tokio::sync::OwnedMutexGuard<()>) -> Result<Option<(String, u64)>> {
        anyhow::ensure!(valid_session_revision(expected), "invalid record revision");
        let dir = self.user_dir(username).join("sessions");
        let current = read_session_revision(&dir, &slot_name(partner, partner_is_safe)).await?;
        if current != blob {
            let mark = self.reaction_clear(username, partner).await?;
            if !session_revision_matches(&current, expected) || clear < mark {
                return Ok(Some((current, mark)));
            }
            self.store_session(username, partner, blob).await?;
        }
        #[cfg(unix)]
        sync_slot_directory(&dir).await?;
        Ok(None)
    }

    /// One acknowledged transition of a peer ratchet. The same per-user permit also
    /// serializes migration and deletion. Only an authenticated browser can open the blob.
    pub async fn commit_session(&self, username: &str, partner: &str, blob: &str, expected: &str, create: bool,
                                floor_expect: Option<&str>, identity_revision: Option<&str>,
                                mut previous_for_live_receivers: Option<&mut String>) -> Result<Option<SessionConflict>> {
        if let Some(previous) = previous_for_live_receivers.as_deref_mut() { previous.clear(); }
        let version = if blob.starts_with("e2e3.") { 3 } else if blob.starts_with("e2e2.") { 2 } else { anyhow::bail!("invalid session format") };
        let _permit = self.write_permit(username, version).await.ok_or_else(|| anyhow::anyhow!("outdated session format"))?;
        if version == 3 { self.check_session_identity(username, identity_revision).await?; }
        let dir = self.user_dir(username).join("sessions");
        let slot = slot_name(partner, partner_is_safe);
        let current = read_session_revision(&dir, &slot).await?;
        if current != blob {
            if (current.is_empty() && !create) || !session_revision_matches(&current, expected) {
                return Ok(Some(SessionConflict { current, floor_blob: None }));
            }
            // A close can race a fresh launch on a different device or contact.
            // A live ratchet keeps its own epoch regardless of other conversations.
            if current.is_empty() && create {
                let floor = self.read_close_floor(username).await?;
                if !session_revision_matches(&floor, floor_expect.unwrap_or("")) {
                    return Ok(Some(SessionConflict { current, floor_blob: Some(floor) }));
                }
            }
            self.store_session(username, partner, blob).await?;
        }
        // The rename may have succeeded before a directory write failed. An
        // idempotent retry must confirm that the new ratchet will survive reboot
        // before the browser can release its ciphertext.
        #[cfg(unix)]
        {
            sync_slot_directory(&dir).await?;
            // At first use, the sessions directory itself may also be new.
            // Confirm its entry in the account directory on creation and retry.
            if create { sync_slot_directory(&self.user_dir(username)).await?; }
        }
        // A sibling may already be handling this live IRC message while its
        // explicit Resume request is still in flight. The web process can
        // forward the exact opaque revision it just replaced to open sockets.
        if let Some(previous) = previous_for_live_receivers {
            if current != blob && current.starts_with("e2e3.") { *previous = current; }
        }
        Ok(None)
    }

    /// Retire the exact observed revision. Persist the account's encrypted
    /// generation floor before removing the last record of the old ratchet.
    pub async fn close_session(&self, username: &str, partner: &str, version: u32, expected: &str,
                               floor_expect: Option<&str>, next_floor: Option<&str>, identity_revision: Option<&str>) -> Result<Option<SessionConflict>> {
        let _permit = self.write_permit(username, version).await.ok_or_else(|| anyhow::anyhow!("outdated session format"))?;
        if version == 3 { self.check_session_identity(username, identity_revision).await?; }
        let dir = self.user_dir(username).join("sessions");
        let slot = slot_name(partner, partner_is_safe);
        let current = read_session_revision(&dir, &slot).await?;
        let canonical = !partner.starts_with("__legacy__");
        let floor = if canonical { Some(self.read_close_floor(username).await?) } else { None };
        if !session_revision_matches(&current, expected)
            || floor.as_ref().is_some_and(|value| !session_revision_matches(value, floor_expect.unwrap_or(""))) {
            return Ok(Some(SessionConflict { current, floor_blob: floor }));
        }
        if let Some(floor) = floor {
            let account = self.user_dir(username);
            if !current.is_empty() && version == 3 && (floor_expect.is_none() || (floor.is_empty() && next_floor.is_none())) {
                anyhow::bail!("reload CryptIRC to close this encrypted conversation");
            }
            if let Some(blob) = next_floor {
                anyhow::ensure!(!current.is_empty() && version == 3 && floor_expect.is_some() && valid_close_floor(blob),
                                "invalid session close floor");
                create_dir_secure(&account).await?;
                write_secret(&account.join("session-close-floor.enc"), blob).await?;
            }
            // A prior attempt may have written this exact floor and failed its
            // directory sync. A retry must confirm durability before deleting
            // the live slot, even when the floor no longer needs rewriting.
            #[cfg(unix)]
            if !current.is_empty() && version == 3 {
                tokio::fs::File::open(&account).await?.sync_all().await?;
            }
        } else {
            anyhow::ensure!(floor_expect.is_none() && next_floor.is_none(), "unexpected floor for archived session");
        }
        delete_slot(&dir, &slot).await?;
        // A repeated close can find an already unlinked slot after the first
        // directory sync failed. Confirm the deletion on both attempts.
        #[cfg(unix)]
        if let Err(error) = sync_slot_directory(&dir).await {
            if error.kind() != std::io::ErrorKind::NotFound { return Err(error.into()); }
        }
        Ok(None)
    }

    /// Keep identity rotation ordered with the final IRC handoff of a queued
    /// Signal message or reaction. Callers hold the permit through that write.
    pub(crate) async fn signal_delivery_permit(&self, username: &str, revision: Option<&str>, outdated_browser: bool) -> Result<tokio::sync::OwnedMutexGuard<()>> {
        let permit = self.slot_update_lock(username).await;
        let minimum = self.minimum_slot_version(username).await.ok_or_else(|| anyhow::anyhow!("identity unavailable"))?;
        anyhow::ensure!(!outdated_browser || minimum < 3, "reload CryptIRC before sending");
        self.check_session_identity(username, revision).await?;
        Ok(permit)
    }

    pub(crate) async fn check_session_identity(&self, username: &str, expected: Option<&str>) -> Result<()> {
        let dir = self.user_dir(username);
        if let Some(revision) = expected {
            let current = tokio::fs::read_to_string(dir.join("identity.enc")).await?;
            if !current.is_empty() && session_revision_matches(&current, revision) { return Ok(()); }
        } else if !tokio::fs::try_exists(dir.join("identity-rotated")).await? {
            return Ok(()); // A cached client on an account which has never rotated.
        }
        Err(SessionIdentityChanged.into())
    }

    async fn read_close_floor(&self, username: &str) -> Result<String> {
        let path = self.user_dir(username).join("session-close-floor.enc");
        match tokio::fs::read_to_string(path).await {
            Ok(blob) if valid_close_floor(&blob) => Ok(blob),
            Ok(_) => anyhow::bail!("unreadable session close floor"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(error) => Err(error.into()),
        }
    }

    pub async fn load_session_with_floor(&self, username: &str, partner: &str) -> Result<(String, String, bool)> {
        let _guard = self.slot_update_lock(username).await;
        let unconfigured = match self.minimum_slot_version(username).await {
            Some(3) => false,
            Some(1) if self.read_keyring(username).await?.is_none() && self.read_identity(username).await?.is_none() => true,
            _ => anyhow::bail!("could not confirm current session format"),
        };
        let dir = self.user_dir(username).join("sessions");
        let current = read_session_revision(&dir, &slot_name(partner, partner_is_safe)).await?;
        let floor = self.read_close_floor(username).await?;
        // A new account can confirm a deliberate plaintext send before setting up
        // encryption. Existing slot data or a close floor contradicts that state.
        if unconfigured {
            let (channels, sessions) = self.protected_names(username).await?;
            anyhow::ensure!(current.is_empty() && floor.is_empty() && channels.is_empty() && sessions.is_empty(), "unexpected encrypted account data");
        }
        Ok((current, floor, unconfigured))
    }

    // Unlike generic session reads, trust state must never treat a storage error
    // (or an empty file) as an account with no settings.
    pub(crate) async fn read_account_state(&self, username: &str) -> Result<String> {
        read_session_revision(&self.user_dir(username).join("sessions"), &slot_name("__state__", partner_is_safe)).await
    }

    pub async fn load_session(&self, username: &str, partner: &str) -> Option<String> {
        load_slot(&self.user_dir(username).join("sessions"), &slot_name(partner, partner_is_safe)).await
    }

    pub async fn delete_session(&self, username: &str, partner: &str) -> Result<()> {
        let dir = self.user_dir(username).join("sessions");
        let slot = slot_name(partner, partner_is_safe);
        // Cached clients may still request an unconditional delete. Keep this
        // operation for migrations and private prekeys. A live v3 peer ratchet
        // can only be retired by the revision-checked close operation.
        if !partner.starts_with("__") {
            let current = read_session_revision(&dir, &slot).await?;
            anyhow::ensure!(!current.starts_with("e2e3."), "reload CryptIRC to close this encrypted conversation");
        }
        delete_slot(&dir, &slot).await?;
        // FBL-1-4: a deleted private key half (`__otpk__<id>`, `__spk__<id>`, `__pqspk__<id>`)
        // must stay deleted: without this a power loss right after the answer could bring
        // the file back. No directory = nothing was stored = nothing to make durable.
        #[cfg(unix)]
        if partner.starts_with("__") {
            match sync_slot_directory(&dir).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(())
    }

    // ── Channel PSKs ──────────────────────────────────────────────────────────

    pub async fn store_channel_key(&self, username: &str, channel: &str, blob: &str) -> Result<()> {
        // MEDIUM: same per-user file cap as sessions (only a NEW channel grows the set).
        self.store_slot(username, "channels", channel, channel_is_safe, blob, MAX_CHANNEL_KEY_FILES, "channel key").await
    }

    /// DSE-4-3: store a channel key only if the slot still holds the blob the browser
    /// based its new generation on (`expected`: SHA-256 hex of it, "" = no key). Two
    /// devices rotating at once then get successive generations instead of one write
    /// silently replacing the other. Some(current blob, "" if none) on a conflict.
    /// Call with the account's write permit held.
    pub(crate) async fn store_channel_key_cas(&self, username: &str, channel: &str, blob: &str, expected: &str) -> Result<Option<String>> {
        anyhow::ensure!(valid_session_revision(expected), "invalid channel key revision");
        let current = self.load_channel_key(username, channel).await.unwrap_or_default();
        if current != blob && !session_revision_matches(&current, expected) { return Ok(Some(current)); }
        self.store_channel_key(username, channel, blob).await?;
        Ok(None)
    }

    /// Save the network opt-out marker of a scoped shared key (`channel` without the
    /// prefix). Unlike store_channel_key it may use the bounded marker reserve.
    pub(crate) async fn store_psk_off_marker(&self, username: &str, channel: &str) -> Result<()> {
        let marker = format!("{PSK_OFF_PREFIX}{channel}");
        self.store_slot(username, "channels", &marker, channel_is_safe, "e2e3.", MAX_CHANNEL_SLOT_FILES, "channel key opt-out").await
    }

    pub async fn load_channel_key(&self, username: &str, channel: &str) -> Option<String> {
        load_slot(&self.user_dir(username).join("channels"), &slot_name(channel, channel_is_safe)).await
    }

    pub async fn delete_channel_key(&self, username: &str, channel: &str) -> Result<()> {
        delete_slot(&self.user_dir(username).join("channels"), &slot_name(channel, channel_is_safe)).await
    }

    pub async fn list_channel_keys(&self, username: &str) -> Vec<String> {
        // #89: only real `.enc` channel-key files (skip strays) and a capped vector so a
        // reconnect can't trigger an unbounded fan-out of load round-trips.
        list_slots(&self.user_dir(username).join("channels"), channel_is_safe, MAX_CHANNEL_SLOT_FILES).await
    }

    /// The file a channel-key slot is stored in (for storage-failure fixtures).
    #[cfg(test)]
    pub(crate) fn channel_slot_file(&self, username: &str, channel: &str) -> PathBuf {
        self.user_dir(username).join("channels").join(format!("{}.enc", slot_name(channel, channel_is_safe).stem))
    }

    pub(crate) async fn protected_names(&self, username: &str) -> Result<(Vec<String>, Vec<String>)> {
        let dir = self.user_dir(username);
        let mut peers = self.protected_slots(dir.join("sessions"), partner_is_safe, MAX_SESSION_FILES).await?;
        // A saved session keeps its chat protected whatever auto-encrypt says (it only
        // decides how chats start), until the user turns encryption off for that person or
        // chooses to send normally because they keep it off (DmPolicy::keeps_session). So an
        // old page, a locked device or a forged "auto-encrypt off" can't send such a chat in
        // clear. Old nick-only sessions stay protected here (they protect that nick
        // everywhere: fail closed). Internal slots ("__state__") are not chats and stay
        // listed. An unreadable policy protects every saved session (fail closed).
        if let Ok(policy) = self.dm_policy_checked(username).await {
            // (The user's /encrypt off wins over auto-encrypt too; encrypted on purpose again
            // clears it, see write_dm_policy_change.)
            peers.retain(|p| p.starts_with("__") || policy.explicit_for(p) || policy.keeps_session(p));
        }
        Ok((self.protected_channel_names(username).await?, peers))
    }

    /// protected_names, read under the slot lock that every protection change holds.
    /// The caller keeps the guard through the operation the snapshot authorizes. Never
    /// call this while already holding a permit of the same account (not reentrant).
    /// The private chats this account has a saved Signal session with (slot names).
    /// An error when the list can't be read: callers that would turn a chat plain must
    /// then assume a session exists.
    pub(crate) async fn session_peers(&self, username: &str) -> Result<Vec<String>> {
        Ok(self.protected_slots(self.user_dir(username).join("sessions"), partner_is_safe, MAX_SESSION_FILES).await?
            .into_iter().filter(|p| !p.starts_with("__")).collect())
    }

    /// FBL-9-8: the nicks (lower case) for which some account on this server holds a LEARNED
    /// "keeps encryption off" mark (one that expires: recorded from a lookup or from the
    /// nick holder's signal, not confirmed by the user). Reads every policy file once.
    pub(crate) async fn learned_plain_nicks(&self) -> Vec<String> {
        let mut out = Vec::new();
        for account in self.policy_accounts().await {
            let Ok(policy) = self.dm_policy_checked(&account).await else { continue };
            for (key, at) in &policy.plain_learned {
                if *at > 0 && policy.peer_plain(key) { out.push(DmPolicy::key_nick(key).to_lowercase()); }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Accounts on this server with an encryption policy file (at most 10 000).
    pub(crate) async fn policy_accounts(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Ok(mut dir) = tokio::fs::read_dir(PathBuf::from(&self.data_dir).join("e2e")).await else { return out };
        while let Ok(Some(entry)) = dir.next_entry().await {
            if let Some(name) = entry.file_name().to_str() {
                if tokio::fs::metadata(entry.path().join("dm_policy.json")).await.is_ok() { out.push(name.to_string()); }
            }
            if out.len() >= 10_000 { break; }
        }
        out
    }

    pub(crate) async fn protected_names_permit(&self, username: &str)
        -> Result<(tokio::sync::OwnedMutexGuard<()>, Vec<String>, Vec<String>)> {
        let guard = self.slot_update_lock(username).await;
        let (channels, peers) = self.protected_names(username).await?;
        Ok((guard, channels, peers))
    }

    pub(crate) async fn protected_channel_names(&self, username: &str) -> Result<Vec<String>> {
        self.protected_slots(self.user_dir(username).join("channels"), channel_is_safe, MAX_CHANNEL_SLOT_FILES).await
    }

    pub(crate) async fn check_plain_reply(&self, username: &str, cold: bool,
        unprotected: impl FnOnce(Vec<String>, Vec<String>) -> bool,
    ) -> Result<Option<(String, Option<String>)>> {
        let _guard = self.slot_update_lock(username).await;
        let (channels, peers) = self.protected_names(username).await?;
        if !unprotected(channels, peers) { return Ok(None); }
        let keyring = if cold {
            let Some((blob, true)) = self.read_keyring(username).await? else { return Ok(None); };
            if !blob.starts_with("e2k3.") { return Ok(None); }
            Some(blob)
        } else { None };
        let slots = self.user_dir(username).join("sessions");
        let settings = read_session_revision(&slots, &slot_name("__state__", partner_is_safe)).await?;
        Ok(Some((settings, keyring)))
    }

    pub(crate) async fn plain_reply_permit(&self, username: &str, revision: &str,
        unprotected: impl FnOnce(Vec<String>, Vec<String>) -> bool,
    ) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>> {
        let (settings_revision, ring_revision) = revision.split_once('.')
            .map_or((revision, None), |(settings, ring)| (settings, Some(ring)));
        if !valid_session_revision(settings_revision) || ring_revision.is_some_and(|ring| ring.len()!=64 || !valid_session_revision(ring)) {
            return Ok(None);
        }
        let guard = self.slot_update_lock(username).await;
        if let Some(ring) = ring_revision {
            let Some((blob, true)) = self.read_keyring(username).await? else { return Ok(None); };
            if !blob.starts_with("e2k3.") || !session_revision_matches(&blob, ring) { return Ok(None); }
        }
        let slots = self.user_dir(username).join("sessions");
        let settings = read_session_revision(&slots, &slot_name("__state__", partner_is_safe)).await?;
        if !session_revision_matches(&settings, settings_revision) { return Ok(None); }
        let (channels, peers) = self.protected_names(username).await?;
        Ok(unprotected(channels, peers).then_some(guard))
    }

    async fn protected_slots(&self, dir: PathBuf, is_safe: fn(u8) -> bool, cap: usize) -> Result<Vec<String>> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let stamp = |m: &std::fs::Metadata| (m.dev(), m.ino(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
            let metadata = match tokio::fs::metadata(&dir).await {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.protected_slot_cache.remove(&dir);
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e.into()),
            };
            // Rapid directory changes can share one timestamp. Wait for coarse
            // filesystem clocks to advance before trusting a cached inventory.
            let cache_before = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap_or_default()
                .as_secs().saturating_sub(2) as i64;
            if metadata.mtime().max(metadata.ctime()) >= cache_before {
                self.protected_slot_cache.remove(&dir);
                return list_slots_checked(&dir, is_safe, cap, true).await;
            }
            let before = stamp(&metadata);
            if let Some(cached) = self.protected_slot_cache.get(&dir) {
                if cached.0 == before { return Ok(cached.1.clone()); }
            }
            let names = list_slots_checked(&dir, is_safe, cap, true).await?;
            // The directory stamp tracks name changes. Long names depend on
            // sidecar contents as well, so they always use the strict scan.
            if names.iter().all(|name| !slot_name(name, is_safe).hashed)
                && tokio::fs::metadata(&dir).await.ok().as_ref().map(stamp) == Some(before)
            {
                self.protected_slot_cache.insert(dir, (before, names.clone()));
            } else {
                self.protected_slot_cache.remove(&dir);
            }
            Ok(names)
        }
        #[cfg(not(unix))]
        list_slots_checked(&dir, is_safe, cap, true).await
    }

    /// Confirmed pins live in encrypted client state. Older releases also kept
    /// an unauthenticated mirror. Retire those files, including old fallback copies.
    pub async fn remove_legacy_trust_mirrors(&self) -> std::io::Result<()> {
        let mut users = match tokio::fs::read_dir(PathBuf::from(&self.data_dir).join("e2e")).await {
            Ok(users) => users,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        while let Some(user) = users.next_entry().await? {
            match user.file_type().await {
                Ok(kind) if kind.is_dir() => {}
                Ok(_) => continue,
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        warn!("[E2E] could not check account directory {}: {}", user.path().display(), e);
                    }
                    continue;
                }
            }
            for filename in ["trust.json", "trust.json.corrupt", "trust.json.oversized"] {
                let path = user.path().join(filename);
                if let Err(e) = tokio::fs::remove_file(&path).await {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        warn!("[E2E] could not remove legacy trust mirror {}: {}", path.display(), e);
                    }
                }
            }
        }
        Ok(())
    }
}

// ─── Network identity for E2E nick resolution (F10/F11) ───────────────────────
//
// E2E bundle fetches and X3DH relays name a peer by IRC nick. A nick only means
// something on one IRC network, so lookups are scoped to the caller's network. Two
// CryptIRC users are "on the same network" when both connections reported the same
// ISUPPORT NETWORK= name (005), or — when either name is unknown (e.g. right after a
// web restart re-attached to a live daemon) — when their configured server hosts share
// a registrable domain (irc.libera.chat ~ irc.eu.libera.chat).

// The map is persisted (e2e/network_names.json, conn_id → name) because the web
// process restarts on every update while irc_core keeps the IRC connections — the 005
// line is not seen again until the next reconnect.
static NETNAMES_FILE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

fn network_names() -> &'static DashMap<String, String> {
    static M: std::sync::OnceLock<DashMap<String, String>> = std::sync::OnceLock::new();
    M.get_or_init(|| {
        let m = DashMap::new();
        if let Some(f) = NETNAMES_FILE.get() {
            if let Ok(json) = std::fs::read_to_string(f) {
                if let Ok(v) = serde_json::from_str::<std::collections::HashMap<String, String>>(&json) {
                    for (k, n) in v.into_iter().take(65536) { m.insert(k, n); }
                }
            }
        }
        m
    })
}

/// r5: connections whose server announced UTF8MAPPING=rfc8265 (see note_isupport).
fn utf8mappings() -> &'static DashMap<String, ()> {
    static M: std::sync::OnceLock<DashMap<String, ()>> = std::sync::OnceLock::new();
    M.get_or_init(DashMap::new)
}

/// r5: did `conn_id`'s server announce UTF8MAPPING=rfc8265 (in this web process)?
pub fn utf8mapping_is_rfc8265(conn_id: &str) -> bool {
    utf8mappings().contains_key(conn_id)
}

/// Record the NETWORK= token of a 005 (RPL_ISUPPORT) line for `conn_id`.
/// r2 (v-irc I2): no blocking disk I/O here (this runs on a tokio worker for every 005,
/// replays included). A change only marks the map dirty; one debounced background task
/// persists the snapshot with async I/O.
pub fn note_isupport(conn_id: &str, params: &[String]) {
    let mut changed = false;
    for p in params {
        // r5 (codex P1 main.rs:7399): UTF8MAPPING (Ergo with casemapping precis announces
        // UTF8MAPPING=rfc8265 next to CASEMAPPING=ascii), for the E2E nick fold. In memory
        // only: after a web restart it is unknown until the next 005, and the fold is then
        // the narrower CASEMAPPING one (a resolution can fail, never match wider).
        if let Some((k, v)) = p.split_once('=') {
            if k.eq_ignore_ascii_case("UTF8MAPPING") && crate::auth::validate_uuid(conn_id).is_some() {
                let m = utf8mappings();
                if v.eq_ignore_ascii_case("rfc8265") {
                    if m.len() > 65536 { m.clear(); }
                    m.insert(conn_id.to_string(), ());
                } else {
                    m.remove(conn_id);
                }
            }
        }
        if let Some((_, name)) = p.split_once('=').filter(|(key, _)| key.eq_ignore_ascii_case("NETWORK")) {
            let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect::<String>().to_lowercase();
            if name.is_empty() || crate::auth::validate_uuid(conn_id).is_none() { continue; }
            let m = network_names();
            if m.get(conn_id).map(|v| *v == name).unwrap_or(false) { continue; }
            if m.len() > 65536 { m.clear(); }
            m.insert(conn_id.to_string(), name);
            changed = true;
        }
    }
    if changed { persist_network_names_soon(); }
}

fn persist_network_names_soon() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static PENDING: AtomicBool = AtomicBool::new(false);
    let Some(f) = NETNAMES_FILE.get().cloned() else { return };
    if PENDING.swap(true, Ordering::AcqRel) { return; } // a write is already scheduled
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        PENDING.store(false, Ordering::Release);
        return;
    };
    rt.spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        PENDING.store(false, Ordering::Release); // later changes schedule another write
        let snapshot: std::collections::HashMap<String, String> =
            network_names().iter().map(|e| (e.key().clone(), e.value().clone())).collect();
        if let Ok(body) = serde_json::to_string(&snapshot) {
            let _ = write_secret(&f, body).await;
        }
    });
}

pub fn network_name(conn_id: &str) -> Option<String> {
    network_names().get(conn_id).map(|v| v.clone())
}

pub(crate) fn forget_network_name(conn_id: &str) {
    if network_names().remove(conn_id).is_some() { persist_network_names_soon(); }
}

/// r2 (security review, option B): NO registrable-domain / public-suffix guessing —
/// a hand-made suffix list can't fail closed (unknown ccTLD second levels, private
/// suffixes like dyndns / github.io all yield a "domain" shared by strangers). Two
/// different host NAMES are only treated as one network when both lie under the same
/// entry of this small allowlist of domains that IRC networks themselves own (nobody
/// else can create hosts under them). Anything else needs the exact same host.
const KNOWN_NETWORK_DOMAINS: &[&[&str]] = &[
    &["libera.chat"], &["oftc.net"], &["efnet.org"], &["rizon.net"], &["quakenet.org"],
    &["undernet.org"], &["dal.net"], &["ircnet.net"], &["esper.net"], &["snoonet.org"],
    &["hackint.org"], &["geekshed.net"], &["swiftirc.net"], &["irchighway.net"],
    &["slashnet.org"], &["ergo.chat"], &["twistednet.org"],
    // r3 (w-web scoping note): the remaining built-in presets (app.js NET_PRESETS:
    // irc.gamesurge.net, irc.2600.net, irc.anonops.com, irc.chat4all.org,
    // irc.tilde.chat) — each the network's own domain.
    &["gamesurge.net"], &["2600.net"], &["anonops.com"], &["chat4all.org"], &["tilde.chat"],
];

fn norm_host(h: &str) -> String { h.trim().trim_end_matches('.').to_lowercase() }

/// Index of the allowlisted network whose domain `host` is (or is under).
fn known_network_of(host: &str) -> Option<usize> {
    let h = norm_host(host);
    KNOWN_NETWORK_DOMAINS.iter().position(|ds| ds.iter().any(|d| h == *d || h.ends_with(&format!(".{}", d))))
}

/// Network identity of a connection: ISUPPORT NETWORK= name (if seen), configured
/// server host (normalised: lowercase, no trailing dot) and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetIdent {
    pub name: Option<String>,
    pub host: String,
    pub port: u16,
}

impl NetIdent {
    pub fn new(name: Option<String>, host: &str, port: u16) -> Self {
        NetIdent { name, host: norm_host(host), port }
    }
}

/// How strongly connection `b` is on the same IRC network as `a` (0 = not at all):
///   3 — the same server: the exact same host and port;
///   2 — the exact same host on another port when BOTH report the same NETWORK= name
///       (plain + TLS port of one ircd), or two hosts under the same allowlisted
///       network domain (irc.libera.chat ~ irc.eu.libera.chat).
/// Differing NETWORK= names veto everything. A NETWORK= name alone never links two
/// hosts (any ircd can advertise any name — NEW-4), two ircds on one host/IP without
/// matching names are not one network (NEW-5), and nothing is inferred from DNS
/// suffixes (security review).
pub fn network_match_tier(a: &NetIdent, b: &NetIdent) -> u8 {
    if a.host.is_empty() || b.host.is_empty() { return 0; }
    let names_known = a.name.is_some() && b.name.is_some();
    let names_equal = names_known && a.name == b.name;
    if names_known && !names_equal { return 0; }
    if a.host == b.host {
        if a.port == b.port { return 3; }
        return if names_equal { 2 } else { 0 };
    }
    match (known_network_of(&a.host), known_network_of(&b.host)) {
        (Some(x), Some(y)) if x == y => 2,
        _ => 0,
    }
}

#[cfg(test)]
pub fn same_network(a: &NetIdent, b: &NetIdent) -> bool { network_match_tier(a, b) > 0 }

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// audit #45: best-effort chmod 0700 on a per-user e2e dir/subdir so the
/// world-traversable data dir cannot let other local users enumerate accounts,
/// reconstruct a contact graph from session/channel filenames, or read trust.json.
/// No-op on non-unix. Mirrors certs.rs::set_dir_mode.
async fn set_dir_mode(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).await;
    }
    #[cfg(not(unix))]
    { let _ = path; }
}

/// audit #45: create an e2e dir recursively, then tighten it AND its per-user
/// parent to 0700 (create_dir_all honors the umask and never re-chmods an
/// existing dir on upgrade).
async fn create_dir_secure(dir: &std::path::Path) -> std::io::Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    set_dir_mode(dir).await;
    if let Some(parent) = dir.parent() { set_dir_mode(parent).await; }
    Ok(())
}

/// r2 (codex-p1 MED e2e.rs:777): per-file write lock. Every write / delete of one E2E
/// file (identity, a session or channel-key slot, the keyring, trust.json, the bundle)
/// is serialised, so two sockets saving the same slot can't interleave.
fn slot_lock(path: &std::path::Path) -> Arc<Mutex<()>> {
    static LOCKS: std::sync::OnceLock<DashMap<PathBuf, Arc<Mutex<()>>>> = std::sync::OnceLock::new();
    let m = LOCKS.get_or_init(DashMap::new);
    if m.len() > 8192 { m.retain(|_, l| Arc::strong_count(l) > 1); }
    m.entry(path.to_path_buf()).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
}

/// audit #45 + r2 (codex-p1 MED e2e.rs:777): write an e2e file ATOMICALLY with mode
/// 0600. The bytes go to a fresh temp file in the same directory (created 0600,
/// fsync'd), which is then renamed over the target — a crash, a full disk or a
/// concurrent save can no longer leave an empty or half-written identity / ratchet /
/// PSK file (it used to be truncated in place by tokio::fs::write). Serialised per
/// file (slot_lock).
async fn write_secret(path: &std::path::Path, bytes: impl AsRef<[u8]>) -> std::io::Result<()> {
    let lock = slot_lock(path);
    let _g = lock.lock().await;
    write_secret_locked(path, bytes.as_ref()).await
}

/// The body of write_secret, for a caller that already holds slot_lock(path).
/// r3 (agy-P1 HIGH e2e.rs:864): the temp name is a FIXED-length hidden name
/// (".tmp-" + 16 hex = 21 bytes) instead of "<target name>.tmp-<32 hex>", which pushed
/// a long (percent-encoded) slot name past NAME_MAX (255 bytes) so its write failed
/// with ENAMETOOLONG. It has no ".enc"/".json"/".name" extension (a leading-dot name
/// has none), so listings and counters never mistake a leftover for a slot.
/// r3 (w-web INFO): the directory is fsync'd after the rename (best effort), so a
/// power loss right after a save can't bring back the previous file.
async fn write_secret_locked(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut rnd = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
    let tmp = path.with_file_name(format!(".tmp-{}", rnd.iter().map(|b| format!("{:02x}", b)).collect::<String>()));
    let res: std::io::Result<()> = async {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp).await?;
        f.write_all(bytes).await?;
        f.sync_all().await?;
        drop(f);
        tokio::fs::rename(&tmp, path).await
    }.await;
    if res.is_err() { let _ = tokio::fs::remove_file(&tmp).await; return res; }
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(d) = tokio::fs::File::open(parent).await { let _ = d.sync_all().await; }
    }
    res
}

/// Delete an e2e file under the same per-file lock as write_secret.
async fn remove_secret(path: &std::path::Path) {
    let _ = remove_secret_checked(path).await;
}

async fn remove_secret_checked(path: &std::path::Path) -> Result<()> {
    let lock = slot_lock(path);
    let _g = lock.lock().await;
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

async fn read_blob_prefix(path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;
    let file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut buf = Vec::with_capacity(8);
    file.take(8).read_to_end(&mut buf).await?;
    Ok(Some(buf))
}

/// Count the slot files (`*.enc`) in a directory, for the per-user file caps. A
/// missing directory counts as 0 (first write always allowed). r3 (agy-P1 LOW
/// e2e.rs:512): only slots are counted — in-flight temp files and long-name sidecars
/// used to count too, so an update in flight could make a user at cap-1 look full.
async fn count_slot_files(dir: &std::path::Path) -> usize {
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return 0; };
    let mut n = 0;
    while let Ok(Some(e)) = rd.next_entry().await {
        if e.path().extension().and_then(|x| x.to_str()) == Some("enc") { n += 1; }
    }
    n
}

// ─── Slot file names (r3, agy-P1 HIGH e2e.rs:864) ─────────────────────────────
//
// A slot (session partner / channel) is stored as <stem>.enc, stem = the injective
// percent-encoding of its name (fs_encode_full). That encoding is used verbatim, exactly
// as before, whenever it is shorter than FS_VERBATIM_MAX bytes — every name that ever
// fitted, i.e. every real nick / channel. Longer encodings used to be TRUNCATED at ~248
// bytes, so two long names sharing a prefix (e.g. ~72 non-ASCII bytes) collided on one
// file and overwrote each other's key. They now get a collision-proof stem:
//   <first ≤160 bytes of the encoding> "~" <first 32 hex of SHA-256(name)>
// ('~' never occurs in an encoding, so such a stem can't be mistaken for one), plus a
// sidecar <stem>.name holding the exact name (so listings still return it). A file
// stored under the OLD truncated name stays readable: loads fall back to it, the next
// write of that name moves it to the new stem (removing the old file, which is exactly
// what the old code's overwrite did), and a delete removes both.

const FS_VERBATIM_MAX: usize = 248;
const FS_HASHED_PREFIX: usize = 160;

struct SlotName {
    /// File stem the slot is written under.
    stem: String,
    /// The stem the pre-r3 code used for this name when it differs (truncated encoding).
    legacy: Option<String>,
    /// `stem` is a hashed long-name stem (has a .name sidecar).
    hashed: bool,
}

fn session_revision_matches(blob: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    if blob.is_empty() { expected.is_empty() } else { format!("{:x}", Sha256::digest(blob.as_bytes())) == expected }
}

fn valid_close_floor(blob: &str) -> bool {
    // Twelve nonce bytes, a decimal safe integer and a 16-byte GCM tag.
    blob.len() <= 128 && blob.strip_prefix("e2e3.").is_some_and(|body|
        STANDARD.decode(body).is_ok_and(|sealed| (29..=44).contains(&sealed.len())))
}

async fn read_session_revision(dir: &std::path::Path, slot: &SlotName) -> Result<String> {
    match read_slot(dir, slot).await? {
        Some(value) if value.is_empty() => anyhow::bail!("empty session file"),
        value => Ok(value.unwrap_or_default()),
    }
}

pub(crate) fn valid_peer_revision(partner: &str, expected: &str) -> bool {
    !partner.is_empty() && !partner.starts_with("__") && partner.len() <= 256 && valid_session_revision(expected)
}

fn valid_session_revision(expected: &str) -> bool {
    expected.is_empty() || (expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A chat's name folded as the browsers fold it when they name its reaction record
/// (static/reactions.js sealedRecordFold): by the network's case rule exactly — ASCII letters,
/// and the punctuation RFC1459 and strict-rfc1459 pair up — and no other letter (codex-rx13: on
/// an ASCII network `#Ä` and `#ä` are two channels, with two records). The one naming rule for
/// writes, clears and the sweep.
pub(crate) fn record_fold(mapping: cryptirc::ircproto::CaseMapping, name: &str) -> String {
    mapping.fold(name)
}

/// The clear marks of the account's records of encrypted reactions (clear_reaction_records).
#[derive(Serialize, Deserialize, Default)]
struct ReactionClears {
    #[serde(default)] all: u64,
    #[serde(default)] names: std::collections::BTreeMap<String, u64>,
}

/// The longest name a NEW key slot may have (bytes).
const MAX_SLOT_NAME_BYTES: usize = 512;

fn slot_name(name: &str, is_safe: fn(u8) -> bool) -> SlotName {
    use sha2::{Digest, Sha256};
    let full = fs_encode_full(name, is_safe);
    if full.len() < FS_VERBATIM_MAX {
        return SlotName { stem: full, legacy: None, hashed: false };
    }
    // Cut the readable prefix on an escape boundary (never inside "%XX").
    let b = full.as_bytes();
    let mut cut = FS_HASHED_PREFIX.min(b.len());
    while cut > 0 && ((cut >= 1 && b[cut - 1] == b'%') || (cut >= 2 && b[cut - 2] == b'%')) { cut -= 1; }
    let h: String = Sha256::digest(name.as_bytes()).iter().take(16).map(|x| format!("{:02x}", x)).collect();
    SlotName { stem: format!("{}~{}", &full[..cut], h), legacy: Some(fs_encode(name, is_safe)), hashed: true }
}

async fn slot_exists(dir: &std::path::Path, sn: &SlotName) -> bool {
    if tokio::fs::metadata(dir.join(format!("{}.enc", sn.stem))).await.is_ok() { return true; }
    match &sn.legacy {
        Some(l) => tokio::fs::metadata(dir.join(format!("{}.enc", l))).await.is_ok(),
        None => false,
    }
}

async fn write_slot(dir: &std::path::Path, sn: &SlotName, name: &str, blob: &str) -> Result<()> {
    if sn.hashed {
        write_secret(&dir.join(format!("{}.name", sn.stem)), name.as_bytes()).await?;
    }
    write_secret(&dir.join(format!("{}.enc", sn.stem)), blob).await?;
    if let Some(l) = &sn.legacy {
        remove_secret(&dir.join(format!("{}.enc", l))).await;
    }
    Ok(())
}

async fn load_slot(dir: &std::path::Path, sn: &SlotName) -> Option<String> {
    read_slot(dir, sn).await.ok().flatten()
}

async fn read_slot(dir: &std::path::Path, sn: &SlotName) -> std::io::Result<Option<String>> {
    for name in std::iter::once(&sn.stem).chain(sn.legacy.as_ref()) {
        match tokio::fs::read_to_string(dir.join(format!("{name}.enc"))).await {
            Ok(blob) => return Ok(Some(blob)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

#[cfg(unix)]
async fn sync_slot_directory(dir: &std::path::Path) -> std::io::Result<()> {
    tokio::fs::File::open(dir).await?.sync_all().await
}

async fn delete_slot(dir: &std::path::Path, sn: &SlotName) -> Result<()> {
    if let Some(l) = &sn.legacy {
        remove_secret_checked(&dir.join(format!("{}.enc", l))).await?;
    }
    remove_secret_checked(&dir.join(format!("{}.enc", sn.stem))).await?;
    if sn.hashed {
        remove_secret_checked(&dir.join(format!("{}.name", sn.stem))).await?;
    }
    Ok(())
}

/// The client-side names of the slots in `dir` (≤ cap). A hashed stem is reported by
/// its sidecar name (only when the sidecar really maps to that stem); one without a
/// valid sidecar is skipped.
async fn list_slots(dir: &std::path::Path, is_safe: fn(u8) -> bool, cap: usize) -> Vec<String> {
    list_slots_checked(dir, is_safe, cap, false).await.unwrap_or_default()
}

async fn list_slots_checked(dir: &std::path::Path, is_safe: fn(u8) -> bool, cap: usize, strict: bool) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut rd = match tokio::fs::read_dir(dir).await {
        Ok(rd) => rd,
        Err(e) if !strict || e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    loop {
        let e = match rd.next_entry().await {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(_) if !strict => break,
            Err(e) => return Err(e.into()),
        };
        let path = e.path();
        if path.extension().and_then(|x| x.to_str()) != Some("enc") { continue; }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            if strict { anyhow::bail!("Unreadable E2E slot name"); }
            continue;
        };
        if stem.contains('~') {
            let name = match tokio::fs::read_to_string(dir.join(format!("{}.name", stem))).await {
                Ok(name) => name,
                Err(_) if !strict => continue,
                Err(e) => return Err(e.into()),
            };
            let sn = slot_name(&name, is_safe);
            if !sn.hashed || sn.stem != stem {
                if strict { anyhow::bail!("Invalid E2E slot name"); }
                continue;
            }
            out.push(name);
        } else {
            out.push(fs_decode(stem));
        }
        if strict {
            if out.len() > cap { anyhow::bail!("Too many E2E slots"); }
        } else if out.len() >= cap {
            break;
        }
    }
    Ok(out)
}

/// #88: validate a client-supplied base64 public-key / signature field before it is
/// written to disk. The store persists these strings verbatim, ×MAX_OTPK_TOTAL files,
/// so an unbounded field is a disk-amplification primitive. We require valid base64
/// decoding to a small, sane byte length (covers raw 32-byte X25519/Ed25519 keys,
/// 65-byte uncompressed P-256 points, and 64-byte signatures) and reject anything
/// larger. Empty is rejected.
fn valid_key_field(s: &str) -> bool {
    decode_key_field(s).is_some()
}

fn decode_key_field(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    if s.is_empty() || s.len() > 256 { return None; }
    base64::engine::general_purpose::STANDARD.decode(s)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .ok().filter(|b| (1..=128).contains(&b.len()))
}

fn valid_signed_prekey(spk: &SignedPrekey) -> bool {
    valid_key_field(&spk.public_key) && valid_key_field(&spk.signature)
}

/// A post-quantum prekey: exactly an ML-KEM-768 encapsulation key, and an ordinary-size
/// signature (the browser verifies it against the identity signing key).
pub(crate) fn valid_pq_prekey(pq: &SignedPrekey) -> bool {
    use base64::Engine;
    if pq.public_key.len() > 1600 { return false; }
    let dec = base64::engine::general_purpose::STANDARD.decode(&pq.public_key);
    matches!(dec, Ok(b) if b.len() == MLKEM768_PUBLIC_KEY_BYTES) && valid_key_field(&pq.signature)
}

// Finding #13/#36: ONE canonical, injective encoding for on-disk partner/channel
// filenames. Previously names were STRIPPED of "unsafe" chars in two DIVERGENT
// layers (main.rs kept Unicode alnum, e2e stripped to ASCII), so distinct nicks or
// channels that differ only by non-ASCII homoglyphs (and IRC-legal `[nick]`)
// collapsed onto a SINGLE `.enc` file, letting one peer's/channel's ratchet, trust,
// replay-guard, or PSK state silently overwrite another's. We percent-encode
// instead: bytes in the allow-set pass through verbatim (identity on the old safe
// set, so every file already on disk stays reachable and the ASCII case — including
// the reserved `__spk__`/`__otpk__<id>` blobs — is byte-for-byte unchanged), while
// every other byte, including the escape byte `%`, becomes `%XX`. That makes the map
// injective (losslessly decodable): distinct names can never collide, which closes
// the channel-key collision of #36 as well. Output is capped so a pathological name
// can't exceed the filesystem's per-name byte limit.
fn fs_encode(name: &str, is_safe: fn(u8) -> bool) -> String {
    // r3: this is the pre-r3 TRUNCATING encoding, kept only to find files written
    // under it (SlotName::legacy); new names come from slot_name / fs_encode_full.
    let mut out = String::new();
    for &b in name.as_bytes() {
        push_enc(&mut out, b, is_safe);
        if out.len() >= 248 { break; }
    }
    out
}

/// The full (untruncated) percent-encoding of `name`.
fn fs_encode_full(name: &str, is_safe: fn(u8) -> bool) -> String {
    let mut out = String::with_capacity(name.len());
    for &b in name.as_bytes() { push_enc(&mut out, b, is_safe); }
    out
}

fn push_enc(out: &mut String, b: u8, is_safe: fn(u8) -> bool) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if b != b'%' && is_safe(b) {
        out.push(b as char);
    } else {
        out.push('%');
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
}

/// Inverse of `fs_encode`; used only to report stored channel names back to the
/// client verbatim. Identity on names with no `%` escape (all pre-existing ASCII
/// channel files), so behavior for real channels is unchanged.
fn fs_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) =
                ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16))
            {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn partner_is_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn channel_is_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'#' || b == b'&'
}


#[cfg(test)]
mod keyring_tests {
    use super::*;

    /// r5: plant a published bundle + `n` one-time prekeys for `user`.
    fn plant_bundle(dir: &str, user: &str, n: u32) {
        let base = std::path::Path::new(dir).join("e2e").join(user);
        std::fs::create_dir_all(base.join("otpk")).unwrap();
        let b = KeyBundle {
            identity_sign_key: "sig".into(), identity_dh_key: "dh".into(),
            signed_prekey: SignedPrekey { key_id: 1, public_key: "spk".into(), signature: "s".into() },
            one_time_prekeys: vec![],
            pq_prekey: None,
        };
        std::fs::write(base.join("bundle.json"), serde_json::to_string(&b).unwrap()).unwrap();
        for i in 0..n {
            let o = OneTimePrekey { key_id: i, public_key: format!("opk{i}") };
            std::fs::write(base.join("otpk").join(format!("{i}.json")), serde_json::to_string(&o).unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn dm_encryption_is_opt_in_and_only_chats_encrypted_on_purpose_stay_protected() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        // No record: not asked yet, encryption off.
        let p = store.dm_policy("alice").await;
        assert_eq!((p.enabled, p.asked, p.explicit.len()), (None, false, 0));
        assert!(!p.opted_in());
        store.store_session("alice", "bob", "e2e3.a").await.unwrap();
        store.store_session("alice", "@0f7e3c1a-1111-4222-8333-944455556666:carol", "e2e3.b").await.unwrap();
        store.store_session("alice", "__state__", "e2e3.s").await.unwrap();
        // A saved session keeps its chat protected whatever auto-encrypt says, until the user
        // turns encryption off for that person (keeps_session).
        let (_, mut peers) = store.protected_names("alice").await.unwrap();
        peers.sort();
        assert_eq!(peers, vec!["@0f7e3c1a-1111-4222-8333-944455556666:carol".to_string(), "__state__".to_string(), "bob".to_string()],
            "saved sessions stay protected with encryption off");
        // /encrypt on carol (scoped key) keeps that one protected; the bare nick matches too.
        let p = store.update_dm_policy("alice", DmPolicyChange {
            explicit_add: vec!["@0F7E3C1A-1111-4222-8333-944455556666:Carol".into(), " ".into(), "__state__".into()],
            asked: Some(true), enabled: Some(false), ..Default::default() }).await.unwrap();
        assert_eq!(p.explicit, vec!["@0f7e3c1a-1111-4222-8333-944455556666:carol".to_string()]);
        assert!(p.asked && !p.opted_in());
        let (_, mut peers) = store.protected_names("alice").await.unwrap();
        peers.sort();
        assert_eq!(peers.len(), 3);
        assert!(p.allows_peer("carol") && !p.allows_peer("bob") && !p.allows_peer("@0f7e3c1a-1111-4222-8333-000000000000:carol"));
        // /encrypt off bob releases his saved session.
        store.update_dm_policy("alice", DmPolicyChange { off_add: vec!["bob".into()], ..Default::default() }).await.unwrap();
        let (_, mut peers) = store.protected_names("alice").await.unwrap();
        peers.sort();
        assert_eq!(peers, vec!["@0f7e3c1a-1111-4222-8333-944455556666:carol".to_string(), "__state__".to_string()]);
        // Turning it on keeps the saved chats protected, but bob stays turned off (the user's
        // /encrypt off wins over auto-encrypt); asked never goes back.
        let p = store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), asked: Some(false), ..Default::default() }).await.unwrap();
        assert!(p.opted_in() && p.asked);
        let (_, peers) = store.protected_names("alice").await.unwrap();
        assert_eq!(peers.len(), 2, "{peers:?}");
        // Survives a reload; removing a chat works; a damaged record reads as "off".
        let p = store.update_dm_policy("alice", DmPolicyChange {
            explicit_remove: vec!["@0f7e3c1a-1111-4222-8333-944455556666:carol".into()], ..Default::default() }).await.unwrap();
        assert!(p.explicit.is_empty());
        assert_eq!(E2EStore::new(&dir).dm_policy("alice").await, p);
        std::fs::write(std::path::Path::new(&dir).join("e2e/alice/dm_policy.json"), b"{nope").unwrap();
        assert!(!store.dm_policy("alice").await.opted_in());
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    /// Auto-encrypt only decides how chats start: a saved session keeps its chat protected and
    /// accepted with auto-encrypt off, until the user turns encryption off for that person or
    /// chooses to send normally because they keep it off. A learned "keeps it off" mark
    /// (server-side, it expires) releases nothing. An old nick-only session stays protected
    /// but is never a reason to answer that nick (on any network) with the account's keys.
    #[tokio::test]
    async fn a_saved_session_outlives_auto_encrypt_off_until_turned_off_for_that_person() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let net = "@0f7e3c1a-1111-4222-8333-944455556666:";
        let other = "@0f7e3c1a-1111-4222-8333-000000000000:";
        for peer in [format!("{net}bob"), format!("{net}carol"), format!("{net}dave"), "erin".to_string()] {
            store.store_session("alice", &peer, "e2e3.s").await.unwrap();
        }
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), asked: Some(true), ..Default::default() }).await.unwrap();
        async fn protected(store: &E2EStore) -> Vec<String> {
            let (_, mut peers) = store.protected_names("alice").await.unwrap();
            peers.sort();
            peers
        }
        assert_eq!(protected(&store).await, vec![format!("{net}bob"), format!("{net}carol"), format!("{net}dave"), "erin".to_string()]);
        // (Keys are handed out only with auto-encrypt or on purpose: a saved session alone gets
        // their CryptIRC a "setup" answer and the user a Turn on / Not now question.)
        assert!(!store.accepts_encryption_from("alice", &format!("{net}BOB")).await, "a saved session alone hands out no keys");
        assert_eq!(store.session_traffic_admission("alice", &format!("{net}BOB")).await, Admission::Accepted, "its messages get through");
        assert!(!store.accepts_encryption_from("alice", &format!("{other}bob")).await, "the same nick on another network is someone else");
        assert!(!store.accepts_encryption_from("alice", &format!("{net}erin")).await, "a nick-only session never answers a nick");
        assert!(!store.accepts_encryption_from("alice", &format!("{net}frank")).await, "no session, auto-encrypt off: not accepted");
        // carol: the server learned that she keeps encryption off (expiring): nothing changes.
        store.update_dm_policy("alice", DmPolicyChange { plain_add: vec![format!("{net}carol")], plain_learned: true, ..Default::default() }).await.unwrap();
        // dave: the user chose to send normally (/encrypt peer-off): released.
        store.update_dm_policy("alice", DmPolicyChange { plain_add: vec![format!("{net}dave")], ..Default::default() }).await.unwrap();
        // bob: the user turned encryption off for him (/encrypt off): released.
        let p = store.update_dm_policy("alice", DmPolicyChange { off_add: vec![format!("{net}bob")], ..Default::default() }).await.unwrap();
        assert!(p.keeps_session(&format!("{net}carol")) && !p.keeps_session(&format!("{net}dave")) && !p.keeps_session(&format!("{net}bob")));
        assert_eq!(protected(&store).await, vec![format!("{net}carol"), "erin".to_string()]);
        assert_eq!(store.session_traffic_admission("alice", &format!("{net}carol")).await, Admission::Accepted);
        assert_eq!(store.session_traffic_admission("alice", &format!("{net}bob")).await, Admission::Declined, "turned off: nothing");
        assert_eq!(store.session_traffic_admission("alice", &format!("{net}dave")).await, Admission::Accepted, "send normally: their encrypted messages end it");
        // Encrypted on purpose again (/encrypt on bob): protected and accepted again.
        store.update_dm_policy("alice", DmPolicyChange { explicit_add: vec![format!("{net}bob")], ..Default::default() }).await.unwrap();
        assert!(protected(&store).await.contains(&format!("{net}bob")) && store.accepts_encryption_from("alice", &format!("{net}bob")).await);
        // Auto-encrypt on again: dave (sent normally) and an /encrypt off stay released; off wins.
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), off_add: vec![format!("{net}carol")], ..Default::default() }).await.unwrap();
        assert_eq!(protected(&store).await, vec![format!("{net}bob"), "erin".to_string()]);
        // An "off" for erin on one network is about that nick there, not the old nick-only
        // session: it stays protected (it may be another person's chat on another network).
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), off_add: vec![format!("{net}erin")], plain_add: vec![format!("{other}erin")], ..Default::default() }).await.unwrap();
        assert!(protected(&store).await.contains(&"erin".to_string()));
        // Only a nick-only "off" (the user turned that very chat off) releases it.
        store.update_dm_policy("alice", DmPolicyChange { off_add: vec!["erin".into()], ..Default::default() }).await.unwrap();
        assert!(!protected(&store).await.contains(&"erin".to_string()));
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    /// Who is taken: a new setup needs the account to accept encryption (auto-encrypt, on
    /// purpose, or a saved session not released); messages on a saved ratchet are taken unless
    /// the chat was turned off (a temporary "send normally" ends with their next encrypted
    /// message). Releases are exact: a nick-only "off" does not touch a chat on a known network.
    /// An unreadable policy is a third answer: nothing handed out, nothing claimed.
    #[tokio::test]
    async fn admission_has_three_answers_and_releases_are_exact() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let bob = "@0f7e3c1a-1111-4222-8333-944455556666:bob";
        store.store_session("alice", bob, "e2e3.s").await.unwrap();
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), asked: Some(true), ..Default::default() }).await.unwrap();
        assert_eq!(store.encryption_admission("alice", bob).await, Admission::Declined, "a saved session alone hands out no keys");
        assert_eq!(store.session_traffic_admission("alice", bob).await, Admission::Accepted);
        // A nick-only "off" (an old chat with that nick) releases nothing on a known network.
        store.update_dm_policy("alice", DmPolicyChange { off_add: vec!["bob".into()], ..Default::default() }).await.unwrap();
        assert!(store.protected_names("alice").await.unwrap().1.contains(&bob.to_string()));
        assert_eq!(store.session_traffic_admission("alice", bob).await, Admission::Accepted);
        // Send normally (/encrypt peer-off): the saved ratchet's messages get through, which is
        // how the choice ends (a new setup asks the user).
        store.update_dm_policy("alice", DmPolicyChange { plain_add: vec![bob.into()], ..Default::default() }).await.unwrap();
        assert_eq!(store.encryption_admission("alice", bob).await, Admission::Declined);
        assert_eq!(store.session_traffic_admission("alice", bob).await, Admission::Accepted);
        assert!(!store.protected_names("alice").await.unwrap().1.contains(&bob.to_string()), "but nothing is protected meanwhile");
        // Turned off (/encrypt off): neither.
        store.update_dm_policy("alice", DmPolicyChange { off_add: vec![bob.into()], ..Default::default() }).await.unwrap();
        assert_eq!(store.encryption_admission("alice", bob).await, Admission::Declined);
        assert_eq!(store.session_traffic_admission("alice", bob).await, Admission::Declined);
        // An unreadable policy: can't tell.
        std::fs::write(std::path::Path::new(&dir).join("e2e/alice/dm_policy.json"), b"{nope").unwrap();
        assert_eq!(store.encryption_admission("alice", bob).await, Admission::Unavailable);
        assert_eq!(store.session_traffic_admission("alice", bob).await, Admission::Unavailable);
        assert!(!store.accepts_encryption_from("alice", bob).await, "no keys on a storage error");
        // The page's policy event always lists `off`, also when it is empty (an absent field
        // means a server from before it, and the page would not wait for its "off" then).
        let event = serde_json::to_value(crate::dm_policy_event(DmPolicy::default())).unwrap();
        assert_eq!(event.get("off"), Some(&serde_json::json!([])), "{event}");
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    /// Seventh review: turning a chat off also drops its "on purpose" mark in the same save, and
    /// messages on an established session still reach the page after the sender's nick changed.
    #[tokio::test]
    async fn off_drops_the_mark_and_ratchet_traffic_follows_a_nick_change() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let net = "@0f7e3c1a-1111-4222-8333-944455556666:";
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), asked: Some(true), explicit_add: vec![format!("{net}bob")], ..Default::default() }).await.unwrap();
        let p = store.update_dm_policy("alice", DmPolicyChange { off_add: vec![format!("{net}bob")], ..Default::default() }).await.unwrap();
        assert!(p.explicit.is_empty() && p.off == vec![format!("{net}bob")]);
        assert_eq!(store.encryption_admission("alice", &format!("{net}bob")).await, Admission::Declined);
        // /encrypt on again in the same change wins.
        let p = store.update_dm_policy("alice", DmPolicyChange { off_add: vec![format!("{net}carl")], explicit_add: vec![format!("{net}carl")], ..Default::default() }).await.unwrap();
        assert!(p.explicit.contains(&format!("{net}carl")) && !p.off.contains(&format!("{net}carl")));
        // A saved session with dave; dave is now dave_ on the same network.
        store.store_session("alice", &format!("{net}dave"), "e2e3.s").await.unwrap();
        assert_eq!(store.session_traffic_admission("alice", &format!("{net}dave_")).await, Admission::Accepted, "ciphertext reaches the page");
        assert_eq!(store.encryption_admission("alice", &format!("{net}dave_")).await, Admission::Declined, "but no keys for the new nick");
        assert_eq!(store.session_traffic_admission("alice", "@0f7e3c1a-1111-4222-8333-000000000000:dave_").await, Admission::Declined, "another network: no");
        // An old nick-only session (no network known): its messages get through too.
        store.store_session("alice", "erin", "e2e3.s").await.unwrap();
        assert_eq!(store.session_traffic_admission("alice", "@0f7e3c1a-1111-4222-8333-000000000000:erin").await, Admission::Accepted);
        store.update_dm_policy("alice", DmPolicyChange { off_add: vec![format!("{net}dave_")], ..Default::default() }).await.unwrap();
        assert_eq!(store.session_traffic_admission("alice", &format!("{net}dave_")).await, Admission::Declined, "turned off: no");
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    /// The account's keys are never handed out because its session list can't be read.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreadable_session_list_answers_no_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let bob = "@0f7e3c1a-1111-4222-8333-944455556666:bob";
        store.store_session("alice", bob, "e2e3.s").await.unwrap();
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), asked: Some(true), ..Default::default() }).await.unwrap();
        assert_eq!(store.session_traffic_admission("alice", bob).await, Admission::Accepted);
        let sessions = store.user_dir("alice").join("sessions");
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = std::fs::read_dir(&sessions).is_err();   // (root can read it anyway)
        if unreadable {
            assert_eq!(store.session_traffic_admission("alice", bob).await, Admission::Unavailable, "nothing on a storage error");
            assert!(store.protected_names("alice").await.is_err(), "and the guard fails closed");
        }
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn first_dm_policy_save_tightens_existing_encryption_directories() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let user_dir = store.user_dir("alice");
        let root = user_dir.parent().unwrap();
        std::fs::create_dir_all(&user_dir).unwrap();
        for path in [root, &user_dir] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        store.update_dm_policy("alice", DmPolicyChange { asked: Some(true), ..Default::default() }).await.unwrap();
        for path in [root, &user_dir] {
            assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let policy_path = store.dm_policy_path("alice");
        assert_eq!(std::fs::metadata(policy_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(store.dm_policy("alice").await.asked);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_chat_encrypts_only_when_both_people_accept_it() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let net = "@0f7e3c1a-1111-4222-8333-944455556666:";
        store.store_session("alice", "bob", "e2e3.a").await.unwrap();
        store.store_session("alice", &format!("{net}carol"), "e2e3.b").await.unwrap();
        let p = store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), ..Default::default() }).await.unwrap();
        assert!(p.encrypts_with("bob") && p.encrypts_with(&format!("{net}carol")) && p.allows_peer("anyone"));
        // Carol keeps encryption off: Alice's messages to her go out normally (any spelling).
        let p = store.update_dm_policy("alice", DmPolicyChange { plain_add: vec![format!("{net}CAROL")], ..Default::default() }).await.unwrap();
        assert!(p.peer_plain("carol") && p.peer_plain(&format!("{net}carol")) && !p.encrypts_with("carol"));
        assert!(p.allows_peer("carol"), "Alice still accepts encryption from Carol");
        let (_, mut peers) = store.protected_names("alice").await.unwrap();
        peers.sort();
        assert_eq!(peers, vec!["bob".to_string()]);
        // Encrypting the chat on purpose wins over "they keep it off".
        let p = store.update_dm_policy("alice", DmPolicyChange { explicit_add: vec!["carol".into()], ..Default::default() }).await.unwrap();
        assert!(p.encrypts_with(&format!("{net}carol")));
        assert_eq!(store.protected_names("alice").await.unwrap().1.len(), 2);
        // She encrypts again: removed (by bare nick too), and the list is cleaned on load.
        let p = store.update_dm_policy("alice", DmPolicyChange { explicit_remove: vec!["carol".into()], plain_remove: vec!["carol".into()], ..Default::default() }).await.unwrap();
        assert!(p.plain.is_empty() && p.encrypts_with("carol"));
        // Off for the account: only chats encrypted on purpose.
        let p = store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), explicit_add: vec!["bob".into()], ..Default::default() }).await.unwrap();
        assert!(p.encrypts_with("bob") && !p.encrypts_with("carol") && p.allows_peer("bob") && !p.allows_peer("carol"));
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    // BUG5-B (P16): a chat the user turned off while encrypting automatically is answered like
    // an account with encryption off (their re-enable asks the user instead of getting keys for
    // a chat that reads "Signal is off"), until it is encrypted on purpose again.
    #[tokio::test]
    async fn a_chat_turned_off_is_not_offered_keys_until_turned_on_again() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let net = "@0f7e3c1a-1111-4222-8333-944455556666:";
        let alice = format!("{net}alice");
        store.update_dm_policy("bob", DmPolicyChange { enabled: Some(true), explicit_add: vec![alice.clone()], ..Default::default() }).await.unwrap();
        assert!(store.accepts_encryption_from("bob", &alice).await);
        // /encrypt off alice: explicit_remove + off_add.
        let p = store.update_dm_policy("bob", DmPolicyChange { explicit_remove: vec![alice.clone()], off_add: vec![alice.to_uppercase()], ..Default::default() }).await.unwrap();
        assert!(!p.allows_peer(&alice) && !store.accepts_encryption_from("bob", &alice).await, "not offered keys");
        assert!(p.allows_peer(&format!("{net}carol")) && p.opted_in(), "everyone else still is");
        assert!(store.dm_policy("bob").await.off.contains(&alice), "kept (lowercase)");
        // Turn on (the prompt, or /encrypt on alice): encrypted on purpose, no longer off.
        let p = store.update_dm_policy("bob", DmPolicyChange { explicit_add: vec![alice.clone()], ..Default::default() }).await.unwrap();
        assert!(p.off.is_empty() && p.allows_peer(&alice));
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    // C-NEW-1 (remote path): a "keeps encryption off" mark expires, so a nick squatter can't
    // leave a lasting "send in clear" mark behind for the real person.
    #[tokio::test]
    async fn plain_marks_expire() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let net = "@0f7e3c1a-1111-4222-8333-944455556666:";
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), ..Default::default() }).await.unwrap();
        let p = store.add_peer_plain_checked("alice", &format!("{net}dave")).await.unwrap().expect("marked");
        assert!(p.peer_plain(&format!("{net}dave")));
        let at = *p.plain_learned.get(&format!("{net}dave")).expect("recorded time");
        assert_eq!(p.plain_expires().get(&format!("{net}dave")), Some(&(at + PLAIN_LEARNED_TTL_SECS)));
        // Confirmed by the user in the browser: kept, and not sent as expiring.
        let p = store.update_dm_policy("alice", DmPolicyChange { plain_add: vec![format!("{net}erin")], ..Default::default() }).await.unwrap();
        assert_eq!(p.plain_learned.get(&format!("{net}erin")), Some(&0));
        assert!(!p.plain_expires().contains_key(&format!("{net}erin")));
        let path = std::path::Path::new(&dir).join("e2e/alice/dm_policy.json");
        let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        // Past its lifetime, from before this update (no time), or dated in the future: gone.
        raw["plain"] = serde_json::json!([format!("{net}dave"), format!("{net}erin"), format!("{net}frank"), format!("{net}gus")]);
        raw["plain_learned"] = serde_json::json!({
            format!("{net}dave"): unix_now_secs() - PLAIN_LEARNED_TTL_SECS - 1,
            format!("{net}erin"): 0,
            format!("{net}gus"): unix_now_secs() + 86_400,
            format!("{net}hal"): unix_now_secs() - 10,
        });
        raw["plain"].as_array_mut().unwrap().push(serde_json::json!(format!("{net}hal")));
        std::fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
        let p = store.dm_policy("alice").await;
        assert_eq!(p.plain, vec![format!("{net}erin"), format!("{net}hal")]);
        assert_eq!(p.plain_learned.len(), 2);
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn account_state_read_distinguishes_absence_and_keeps_the_stored_revision() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        assert_eq!(store.read_account_state("alice").await.unwrap(), "");
        store.store_session("alice", "__state__", "e2e3.fixture").await.unwrap();
        assert_eq!(store.read_account_state("alice").await.unwrap(), "e2e3.fixture");
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn removes_only_legacy_trust_mirrors() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let user = store.user_dir("alice");
        tokio::fs::create_dir_all(&user).await.unwrap();
        for filename in ["trust.json", "trust.json.corrupt", "trust.json.oversized"] {
            tokio::fs::write(user.join(filename), "legacy mirror").await.unwrap();
        }
        store.store_session("alice", "__state__", "e2e3.encrypted").await.unwrap();
        store.remove_legacy_trust_mirrors().await.unwrap();
        store.remove_legacy_trust_mirrors().await.unwrap();
        for filename in ["trust.json", "trust.json.corrupt", "trust.json.oversized"] {
            assert!(!user.join(filename).exists());
        }
        assert_eq!(store.load_session("alice", "__state__").await.as_deref(), Some("e2e3.encrypted"));
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    /// r5 (codex P1 e2e.rs:523): one account fetching a victim's bundle over and over can
    /// no longer use up every other requester's one-time prekeys (the budget was keyed by
    /// the target only, so the next legitimate handshake got the 3-DH fallback); many
    /// accounts together are still bounded by the per-target ceiling.
    #[tokio::test]
    async fn otpk_budget_is_per_requester_with_a_target_ceiling() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        plant_bundle(&d, "victim", 60);
        let mut mallory = 0;
        for _ in 0..6 {
            if st.fetch_bundle("victim", "mallory").await.unwrap().one_time_prekey.is_some() { mallory += 1; }
        }
        assert_eq!(mallory, OTPK_CONSUME_MAX_PER_WINDOW as usize, "one requester: its own budget only");
        for who in ["alice", "bob"] {
            let b = st.fetch_bundle("victim", who).await.unwrap();
            assert!(b.one_time_prekey.is_some(), "{who}'s handshake still gets a one-time prekey");
        }
        // Many requesters: at most the per-target ceiling per window in all.
        let before = st.otpk_count("victim").await;
        for i in 0..40 { let _ = st.fetch_bundle("victim", &format!("u{i}")).await; }
        let consumed_total = 60 - st.otpk_count("victim").await;
        assert_eq!(consumed_total, OTPK_CONSUME_MAX_PER_TARGET_WINDOW as usize, "target-wide ceiling (before the burst: {} left)", before);
        // Over budget is still a successful (3-DH) bundle, never an error.
        assert!(st.fetch_bundle("victim", "carol").await.is_some());
        let _ = std::fs::remove_dir_all(d);
    }

    /// DS-3-3: requesters arriving over the IRC bridge (no account, any IRC host) share one
    /// per-target budget, so many hosts cannot empty a real 20-key pool; account requesters
    /// keep getting one-time prekeys.
    #[tokio::test]
    async fn bridge_requesters_share_one_small_otpk_budget() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        plant_bundle(&d, "victim", 20);
        let mut bridged = 0;
        for i in 0..40 {
            // Two per host stays inside each host's own per-minute budget.
            if st.fetch_bundle("victim", &format!("@irc:host{}.example", i / 2)).await.unwrap().one_time_prekey.is_some() {
                bridged += 1;
            }
        }
        assert_eq!(bridged, OTPK_BRIDGE_MAX_PER_TARGET_WINDOW as usize, "all bridge hosts together");
        assert_eq!(st.otpk_count("victim").await, 20 - OTPK_BRIDGE_MAX_PER_TARGET_WINDOW as usize, "the pool is not emptied");
        let b = st.fetch_bundle("victim", "@irc:fresh.example").await.unwrap();
        assert!(b.one_time_prekey.is_none(), "over the bridge budget: the 3-DH bundle, never an error");
        assert!(st.fetch_bundle("victim", "alice").await.unwrap().one_time_prekey.is_some(),
                "an account requester still gets a one-time prekey");
        let _ = std::fs::remove_dir_all(d);
    }

    /// DSE-5-6 / DSE-7-5: one bridge host or one HTTP caller (no conversation with the
    /// target needed) takes at most OTPK_DAILY_MAX_PER_REQUESTER one-time prekeys a day,
    /// however slowly it asks; HTTP callers together at most the daily per-target budget.
    /// Account requesters over the WebSocket are unaffected. Over budget is still a bundle.
    #[tokio::test]
    async fn bridge_hosts_and_http_callers_have_daily_per_requester_budgets() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        plant_bundle(&d, "victim", 60);
        // A new minute: only the per-minute windows reset, never the daily ones.
        let next_minute = |st: &E2EStore| { st.otpk_pair_rate.clear(); st.otpk_consume_rate.clear(); };
        for requester in ["@irc:prober.example", &format!("{OTPK_HTTP_PREFIX}mallory")] {
            let mut got = 0;
            for _ in 0..10 {
                if st.fetch_bundle("victim", requester).await.unwrap().one_time_prekey.is_some() { got += 1; }
                next_minute(&st);
            }
            assert_eq!(got, OTPK_DAILY_MAX_PER_REQUESTER as usize, "{requester}: its daily budget only");
            assert!(st.fetch_bundle("victim", requester).await.is_some(), "over budget: still a (3-DH) bundle");
        }
        let mut http = OTPK_DAILY_MAX_PER_REQUESTER as usize;
        for i in 0..20 {
            if st.fetch_bundle("victim", &format!("{OTPK_HTTP_PREFIX}u{i}")).await.unwrap().one_time_prekey.is_some() { http += 1; }
            next_minute(&st);
        }
        assert_eq!(http, OTPK_BRIDGE_MAX_PER_TARGET_WINDOW as usize, "HTTP callers together: the daily per-target budget");
        assert!(st.fetch_bundle("victim", "alice").await.unwrap().one_time_prekey.is_some(),
                "a WebSocket account requester still gets a one-time prekey");
        let _ = std::fs::remove_dir_all(d);
    }

    fn tmpdir() -> String {
        let d = std::env::temp_dir().join(format!("cryptirc-e2e-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }


    fn recovery_keyring(wrapped_len: usize) -> String {
        let body = serde_json::json!({
            "v": 3,
            "s": STANDARD.encode([0; 16]),
            "w": STANDARD.encode(vec![0; wrapped_len]),
            "c": STANDARD.encode([0; 52]),
        });
        format!("e2k3.{}", STANDARD.encode(body.to_string()))
    }

    #[tokio::test]
    async fn account_state_writers_merge_independent_edits_after_a_revision_conflict() {
        use sha2::{Digest, Sha256};

        async fn save(store: &E2EStore, blob: &str, expected: Option<&str>) -> Result<Option<String>> {
            let permit = store.write_permit("alice", 3).await.unwrap();
            store.store_account_state("alice", blob, expected, None, permit).await
        }

        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.store_identity_enc("alice", "e2e3.fixture-identity").await.unwrap();
        let digest = |s: &str| format!("{:x}", Sha256::digest(s.as_bytes()));
        let base = "e2e3.initial-settings";
        let base_revision = digest(base);
        let left = "e2e3.first-display-flag";
        let right = "e2e3.second-display-flag";
        let merged = "e2e3.both-display-flags";
        assert_eq!(save(&store, left, Some(&base_revision)).await.unwrap().as_deref(), Some(""));
        assert_eq!(save(&store, base, Some("")).await.unwrap(), None);
        assert_eq!(save(&store, left, Some("")).await.unwrap().as_deref(), Some(base));

        let (a, b) = tokio::join!(save(&store, left, Some(&base_revision)), save(&store, right, Some(&base_revision)));
        let winner = match (a.unwrap(), b.unwrap()) {
            (None, Some(current)) if current == left => current,
            (Some(current), None) if current == right => current,
            other => panic!("expected one commit and the winning document in the other reply: {other:?}"),
        };
        assert_eq!(store.load_session("alice", "__state__").await.as_deref(), Some(winner.as_str()));
        let winning_revision = digest(&winner);
        assert_eq!(save(&store, merged, Some(&winning_revision)).await.unwrap(), None);
        assert_eq!(save(&store, merged, Some(&winning_revision)).await.unwrap(), None);
        assert_eq!(store.load_session("alice", "__state__").await.as_deref(), Some(merged));

        let permit = store.write_permit("alice", 3).await.unwrap();
        let rejected = store.store_account_state("alice", left, Some(&base_revision), Some(&digest("retired")), permit).await;
        assert!(rejected.unwrap_err().is::<SessionIdentityChanged>());
        assert_eq!(save(&store, base, None).await.unwrap(), None);
        let file = store.user_dir("alice").join("sessions").join("__state__.enc");
        let backup = file.with_extension("original");
        std::fs::rename(&file, &backup).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(save(&store, left, Some("")).await.unwrap_err().is::<std::io::Error>());
        assert!(file.is_dir());
        assert_eq!(std::fs::read_to_string(backup).unwrap(), base);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_close_cannot_discard_a_newer_ratchet_that_the_device_has_never_seen() {
        use sha2::{Digest, Sha256};
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.store_identity_enc("alice", "e2e3.identity").await.unwrap();
        let revision = |s: &str| format!("{:x}", Sha256::digest(s.as_bytes()));
        let old = "e2e3.epoch_three";
        let new = "e2e3.epoch_seven";
        let old_revision = revision(old);
        let new_revision = revision(new);
        let floor = format!("e2e3.{}", STANDARD.encode([7u8; 40]));
        let floor_revision = revision(&floor);
        for n in 0..16 {
            let peer = format!("peer-{n}");
            let account = format!("user{n}");
            store.store_identity_enc(&account, "e2e3.identity").await.unwrap();
            store.commit_session(&account, &peer, old, "", true, Some(""), None, None).await.unwrap();
            let (sent, closed) = tokio::join!(
                store.commit_session(&account, &peer, new, &old_revision, false, None, None, None),
                store.close_session(&account, &peer, 3, &old_revision, Some(""), Some(&floor), None),
            );
            match (sent.unwrap(), closed.unwrap()) {
                (None, Some(current)) => {
                    assert_eq!(current.current, new);
                    assert_eq!(current.floor_blob.as_deref(), Some(""));
                    assert_eq!(store.load_session(&account, &peer).await.as_deref(), Some(new));
                    assert_eq!(store.close_session(&account, &peer, 3, &new_revision, Some(""), Some(&floor), None).await.unwrap(), None);
                }
                (Some(missing), None) => assert!(missing.current.is_empty()),
                other => panic!("send and close both accepted or both refused: {other:?}"),
            }
            let conflict = store.close_session(&account, &peer, 3, &new_revision, Some(""), None, None).await.unwrap().unwrap();
            assert_eq!(conflict.current, "");
            assert_eq!(conflict.floor_blob.as_deref(), Some(floor.as_str()));
            assert_eq!(store.close_session(&account, &peer, 3, "", Some(&floor_revision), None, None).await.unwrap(), None);
        }
        let unreadable = store.user_dir("alice").join("sessions").join("broken.enc");
        tokio::fs::create_dir_all(&unreadable).await.unwrap();
        assert!(store.close_session("alice", "broken", 3, "", Some(""), None, None).await.is_err());
        assert!(unreadable.is_dir());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn live_receivers_get_the_exact_revision_replaced_by_a_successful_commit() {
        use sha2::{Digest, Sha256};
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let old = "e2e3.before";
        let new = "e2e3.after";
        let expected = format!("{:x}", Sha256::digest(old.as_bytes()));
        let mut previous = String::new();
        store.store_identity_enc("alice", "e2e3.identity").await.unwrap();
        assert!(store.commit_session("alice", "bob", old, "", true, None, None, Some(&mut previous)).await.unwrap().is_none());
        assert!(previous.is_empty());
        assert!(store.commit_session("alice", "bob", new, "", false, None, None, Some(&mut previous)).await.unwrap().is_some());
        assert!(previous.is_empty());
        assert!(store.commit_session("alice", "bob", new, &expected, false, None, None, Some(&mut previous)).await.unwrap().is_none());
        assert_eq!(previous, old);
        assert!(store.commit_session("alice", "bob", new, &expected, false, None, None, Some(&mut previous)).await.unwrap().is_none());
        assert!(previous.is_empty());
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some(new));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn identity_rotation_retires_writes_from_open_devices_before_session_cleanup() {
        use sha2::{Digest, Sha256};
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let revision = |blob: &str| format!("{:x}",Sha256::digest(blob.as_bytes()));
        let previous = "e2e3.previous_identity";
        let current = "e2e3.current_identity";
        let session = "e2e3.session";
        store.store_identity_enc("alice", previous).await.unwrap();
        store.store_identity_enc("carol", previous).await.unwrap();
        assert_eq!(store.commit_session("alice","bob",session,"",true,None,Some(&revision(previous)), None).await.unwrap(),None);
        assert_eq!(store.store_identity_enc_cas("alice",current,Some(previous)).await.unwrap(),None);
        drop(store);
        let store = E2EStore::new(&dir);
        for stale in [None,Some(revision(previous))] {
            assert!(store.commit_session("alice","bob","e2e3.stale",&revision(session),false,None,stale.as_deref(), None)
                .await.unwrap_err().is::<SessionIdentityChanged>());
            assert!(store.close_session("alice","bob",3,&revision(session),Some(""),None,stale.as_deref())
                .await.unwrap_err().is::<SessionIdentityChanged>());
            assert_eq!(store.load_session("alice","bob").await.as_deref(),Some(session));
        }
        assert_eq!(store.commit_session("alice","bob","e2e3.replacement",&revision(session),true,None,Some(&revision(current)), None).await.unwrap(),None);
        assert_eq!(store.commit_session("carol","bob",session,"",true,None,None, None).await.unwrap(),None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn signal_handoff_tracks_migration_and_interrupted_bundle_publication() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.store_identity_enc("legacy","legacy").await.unwrap();
        assert!(store.signal_delivery_permit("legacy",None,true).await.is_ok());
        store.store_keyring("v2","e2k2.test",true,Some("")).await.unwrap();
        assert!(store.signal_delivery_permit("v2",None,true).await.is_ok());
        let old = "e2e3.first";
        let new = "e2e3.second";
        store.store_identity_enc("alice",old).await.unwrap();
        plant_bundle(&dir,"alice",0);
        assert!(store.signal_delivery_permit("alice",None,true).await.is_err());
        store.store_identity_enc_cas("alice",new,Some(old)).await.unwrap();
        assert!(store.fetch_bundle("alice","bob").await.is_none());
        assert!(store.signal_delivery_permit("alice",None,false).await.is_err());
        let revision = store.identity_blob_hash("alice").await.unwrap();
        let permit = store.signal_delivery_permit("alice",Some(&revision),false).await.unwrap();
        let bundle = KeyBundle {identity_sign_key:"U0lH".into(),identity_dh_key:"REg=".into(),
            signed_prekey:SignedPrekey {key_id:27,public_key:"U1BL".into(),signature:"U0lH".into()},one_time_prekeys:vec![],pq_prekey:None};
        store.repair_bundle("alice",&bundle,"e2e3.numbered","e2e3.current").await.unwrap();
        store.repair_bundle("alice",&bundle,"e2e3.other","e2e3.other-current").await.unwrap();
        assert_eq!(store.load_session("alice","__spk__27").await.as_deref(),Some("e2e3.numbered"));
        assert_eq!(store.load_session("alice","__spk__").await.as_deref(),Some("e2e3.current"));
        assert_eq!(store.bundle_identity_keys("alice").await,Some((bundle.identity_dh_key,bundle.identity_sign_key)));
        drop(permit);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_unconfigured_account_can_confirm_only_an_empty_contact_slot() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        assert_eq!(store.load_session_with_floor("new", "bob").await.unwrap(), (String::new(), String::new(), true));
        assert!(store.write_permit("new", 3).await.is_none());
        store.store_channel_key("orphan", "other-peer", "old-channel-key").await.unwrap();
        assert!(store.load_session_with_floor("orphan", "bob").await.is_err());
        assert!(store.store_keyring("enrolled", &recovery_keyring(60), true, Some("")).await.unwrap().0);
        assert_eq!(store.load_session_with_floor("enrolled", "bob").await.unwrap(), (String::new(), String::new(), false));
        store.store_session("new", "bob", "legacy-slot").await.unwrap();
        assert!(store.load_session_with_floor("new", "bob").await.is_err());
        tokio::fs::create_dir_all(store.user_dir("legacy")).await.unwrap();
        tokio::fs::write(store.user_dir("legacy").join("identity.enc"), "legacy-identity").await.unwrap();
        assert!(store.load_session_with_floor("legacy", "bob").await.is_err());
        tokio::fs::create_dir_all(store.user_dir("broken")).await.unwrap();
        tokio::fs::write(store.keyring_path("broken"), "{}").await.unwrap();
        assert!(store.load_session_with_floor("broken", "bob").await.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn sealed_close_floor_survives_restart_and_only_guards_new_ratchets() {
        use sha2::{Digest, Sha256};
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let seal = |n: u8| format!("e2e3.{}", STANDARD.encode([n; 40]));
        let revision = |s: &str| format!("{:x}", Sha256::digest(s.as_bytes()));
        let first = seal(1);
        let later = seal(2);
        for account in ["alice", "carol"] {
            store.store_identity_enc(account, "e2e3.identity").await.unwrap();
            for peer in ["bob", "dave"] {
                assert_eq!(store.commit_session(account, peer, "e2e3.live", "", true, None, None, None).await.unwrap(), None);
            }
        }
        let live = revision("e2e3.live");
        assert!(store.close_session("alice", "bob", 3, &live, None, None, None).await.is_err());
        assert!(store.close_session("alice", "bob", 3, &live, Some(""), Some("unsealed"), None).await.is_err());
        assert_eq!(store.load_session_with_floor("alice", "bob").await.unwrap(), ("e2e3.live".into(), "".into(), false));
        assert_eq!(store.close_session("alice", "bob", 3, &live, Some(""), Some(&first), None).await.unwrap(), None);
        drop(store); // All process-local locks and caches are gone.
        let store = E2EStore::new(&dir);
        assert_eq!(store.load_session_with_floor("alice", "bob").await.unwrap(), ("".into(), first.clone(), false));
        assert!(store.close_session("alice", "bob", 3, "", Some(&revision(&first)), Some(&later), None).await.is_err());
        assert_eq!(store.load_session_with_floor("alice", "bob").await.unwrap(), ("".into(), first.clone(), false));
        assert_eq!(store.load_session_with_floor("carol", "bob").await.unwrap(), ("e2e3.live".into(), "".into(), false));
        let stale = store.close_session("alice", "dave", 3, &live, Some(""), Some(&later), None).await.unwrap().unwrap();
        assert_eq!(stale.current, "e2e3.live");
        assert_eq!(stale.floor_blob.as_deref(), Some(first.as_str()));
        for stale_floor in [None, Some("")] {
            let stale = store.commit_session("alice", "bob", "e2e3.too_old", "", true, stale_floor, None, None).await.unwrap().unwrap();
            assert!(stale.current.is_empty());
            assert_eq!(stale.floor_blob.as_deref(), Some(first.as_str()));
        }
        assert_eq!(store.commit_session("alice", "bob", "e2e3.fresh", "", true, Some(&revision(&first)), None, None).await.unwrap(), None);
        assert_eq!(store.commit_session("alice", "dave", "e2e3.next", &live, false, None, None, None).await.unwrap(), None);
        assert_eq!(store.close_session("alice", "dave", 3, &revision("e2e3.next"), Some(&revision(&first)), Some(&later), None).await.unwrap(), None);
        // An earlier successful create can retry its identical sealed revision.
        assert_eq!(store.commit_session("alice", "bob", "e2e3.fresh", "", true, Some(&revision(&first)), None, None).await.unwrap(), None);
        assert_eq!(store.load_session_with_floor("alice", "bob").await.unwrap(), ("e2e3.fresh".into(), later, false));
        assert!(store.list_sessions("alice").await.iter().all(|peer| peer == "bob"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn unreadable_close_floor_leaves_the_live_session_in_place() {
        use sha2::{Digest, Sha256};
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.store_identity_enc("alice", "e2e3.identity").await.unwrap();
        store.store_session("alice", "bob", "e2e3.live").await.unwrap();
        let path = store.user_dir("alice").join("session-close-floor.enc");
        let live = format!("{:x}", Sha256::digest(b"e2e3.live"));
        let floor = format!("e2e3.{}", STANDARD.encode([3; 40]));
        tokio::fs::create_dir(&path).await.unwrap();
        assert!(store.close_session("alice", "bob", 3, &live, Some(""), Some(&floor), None).await.is_err());
        assert!(store.load_session_with_floor("alice", "other").await.is_err());
        tokio::fs::remove_dir(&path).await.unwrap();
        tokio::fs::write(&path, b"").await.unwrap();
        assert!(store.close_session("alice", "bob", 3, &live, Some(""), Some(&floor), None).await.is_err());
        assert!(store.commit_session("alice", "other", "e2e3.new", "", true, Some(""), None, None).await.is_err());
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.live"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn closing_a_legacy_peer_revision_is_scoped_to_its_account_and_slot() {
        use sha2::{Digest, Sha256};
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let archived = "__legacy__bob";
        let blob = "e2e3.archived";
        let revision = format!("{:x}", Sha256::digest(blob.as_bytes()));
        for account in ["alice", "carol"] {
            store.store_identity_enc(account, "e2e3.identity").await.unwrap();
            store.store_session(account, archived, blob).await.unwrap();
            store.store_session(account, "bob", "e2e3.active").await.unwrap();
        }
        assert_eq!(store.close_session("alice", archived, 3, &revision, None, None, None).await.unwrap(), None);
        assert_eq!(store.load_session("alice", archived).await, None);
        assert_eq!(store.load_session("carol", archived).await.as_deref(), Some(blob));
        for account in ["alice", "carol"] {
            assert_eq!(store.load_session(account, "bob").await.as_deref(), Some("e2e3.active"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn peer_session_commits_are_conditional_and_retryable() {
        use sha2::{Digest, Sha256};
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.store_identity_enc("alice", "e2e3.identity").await.unwrap();
        let (a, b) = tokio::join!(
            store.commit_session("alice", "bob", "e2e3.left", "", true, None, None, None),
            store.commit_session("alice", "bob", "e2e3.right", "", true, None, None, None),
        );
        let stored = store.load_session("alice", "bob").await.unwrap();
        let outcomes = [a.unwrap(), b.unwrap()];
        assert_eq!(outcomes.iter().filter(|result| result.is_none()).count(), 1);
        assert_eq!(outcomes.into_iter().flatten().map(|r| r.current).collect::<Vec<_>>(), [stored.clone()]);
        assert_eq!(store.commit_session("alice", "bob", &stored, "", true, None, None, None).await.unwrap(), None);
        let revision = format!("{:x}", Sha256::digest(stored.as_bytes()));
        assert_eq!(store.commit_session("alice", "bob", "e2e3.next", &revision, false, None, None, None).await.unwrap(), None);
        assert_eq!(store.commit_session("alice", "bob", "e2e3.stale", &revision, false, None, None, None).await.unwrap().map(|c| c.current).as_deref(), Some("e2e3.next"));
        assert!(store.delete_session("alice", "bob").await.is_err());
        let floor = format!("e2e3.{}", STANDARD.encode([8u8; 40]));
        let last_revision = format!("{:x}", Sha256::digest(b"e2e3.next"));
        store.close_session("alice", "bob", 3, &last_revision, Some(""), Some(&floor), None).await.unwrap();
        let floor_revision = format!("{:x}", Sha256::digest(floor.as_bytes()));
        assert_eq!(store.commit_session("alice", "bob", "e2e3.stale", &revision, false, None, None, None).await.unwrap().map(|c| c.current).as_deref(), Some(""));
        // A previously saved device record without a revision is still a
        // continuation. It cannot recreate a session deleted on another device.
        assert_eq!(store.commit_session("alice", "bob", "e2e3.unversioned", "", false, None, None, None).await.unwrap().map(|c| c.current).as_deref(), Some(""));
        assert_eq!(store.load_session("alice", "bob").await, None);
        assert!(store.load_session("alice", "bob").await.is_none());
        let contenders: Vec<_> = (0..50).map(|i| format!("e2e3.contender-{i}")).collect();
        let results = futures_util::future::join_all(contenders.iter().map(|blob|
            store.commit_session("alice", "other", blob, "", true, Some(&floor_revision), None, None))).await;
        let chosen = store.load_session("alice", "other").await.unwrap();
        let outcomes: Vec<_> = results.into_iter().map(Result::unwrap).collect();
        assert_eq!(outcomes.iter().filter(|r| r.is_none()).count(), 1);
        assert!(outcomes.iter().flatten().all(|conflict| conflict.current == chosen));
        let file = store.user_dir("alice").join("sessions").join("bob.enc");
        tokio::fs::create_dir(&file).await.unwrap();
        assert!(store.commit_session("alice", "bob", "e2e3.new", "", true, None, None, None).await.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// DSE-4-3: two devices rotating from the same stored key: only the first write
    /// lands; the second gets the current blob back and writes nothing.
    #[tokio::test]
    async fn channel_key_store_compares_and_swaps() {
        use sha2::{Digest, Sha256};
        let rev = |b: &str| format!("{:x}", Sha256::digest(b.as_bytes()));
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        assert_eq!(store.store_channel_key_cas("alice", "#ops", "e2e3.g1", "").await.unwrap(), None);
        // A second "first" key is refused: the slot is no longer empty.
        assert_eq!(store.store_channel_key_cas("alice", "#ops", "e2e3.other", "").await.unwrap(), Some("e2e3.g1".into()));
        let base = rev("e2e3.g1");
        assert_eq!(store.store_channel_key_cas("alice", "#ops", "e2e3.laptop-g2", &base).await.unwrap(), None);
        assert_eq!(store.store_channel_key_cas("alice", "#ops", "e2e3.phone-g2", &base).await.unwrap(), Some("e2e3.laptop-g2".into()));
        assert_eq!(store.load_channel_key("alice", "#ops").await.as_deref(), Some("e2e3.laptop-g2"));
        // The loser retries on top of the winner; repeating an applied write is not a conflict.
        assert_eq!(store.store_channel_key_cas("alice", "#ops", "e2e3.phone-g3", &rev("e2e3.laptop-g2")).await.unwrap(), None);
        assert_eq!(store.store_channel_key_cas("alice", "#ops", "e2e3.phone-g3", &rev("e2e3.laptop-g2")).await.unwrap(), None);
        assert!(store.store_channel_key_cas("alice", "#ops", "e2e3.x", "not-a-revision").await.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn recovery_keyring_rewrap_preserves_current_slots_and_refuses_downgrades() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.store_keyring("alice", "e2k2.test", true, Some("")).await.unwrap();
        store.store_identity_enc("alice", "e2e2.identity").await.unwrap();
        store.store_session("alice", "bob", "e2e2.session").await.unwrap();
        store.store_channel_key("alice", "#chat", "e2e2.channel").await.unwrap();
        let transitional = recovery_keyring(92);
        let final_blob = recovery_keyring(60);
        assert!(store.store_keyring("alice", &final_blob, true, Some("e2k2.test")).await.is_err());
        assert_eq!(store.store_keyring("alice", &transitional, true, Some("e2k2.test")).await.unwrap(), (true, None));
        assert!(store.write_permit("alice", 2).await.is_none());
        assert!(store.write_permit("alice", 3).await.is_some());
        assert!(store.store_keyring("alice", &final_blob, true, Some(&transitional)).await.is_err());

        assert!(!store.rewrap_v2_blob("alice", "identity", "", "e2e2.stale", "e2e3.identity").await.unwrap());
        assert!(!store.rewrap_v2_blob("alice", "channel", "#chat", "e2e2.stale", "e2e3.channel").await.unwrap());
        assert!(store.rewrap_v2_blob("alice", "identity", "", "e2e2.identity", "e2e3.identity").await.unwrap());
        store.store_session("alice", "bob", "e2e3.newer").await.unwrap();
        store.rewrap_v2_blob("alice", "session", "bob", "e2e2.session", "e2e3.old").await.unwrap();
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.newer"));
        store.rewrap_v2_blob("alice", "channel", "#chat", "e2e2.channel", "e2e3.channel").await.unwrap();
        assert_eq!(store.load_identity_enc("alice").await.as_deref(), Some("e2e3.identity"));
        assert_eq!(store.load_channel_key("alice", "#chat").await.as_deref(), Some("e2e3.channel"));
        assert_eq!(store.store_keyring("alice", &final_blob, true, Some(&transitional)).await.unwrap(), (true, None));
        assert_eq!(store.store_keyring("alice", &final_blob, true, Some(&transitional)).await.unwrap(), (true, None));
        assert!(store.store_keyring("alice", "e2k2.test", true, None).await.is_err());
        assert!(store.store_keyring("alice", &transitional, true, Some(&final_blob)).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn protection_snapshot_tracks_slot_changes_and_errors() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        assert!(store.protected_names("alice").await.unwrap().0.is_empty());
        store.store_channel_key("alice", "#chat", "e2e3.channel").await.unwrap();
        assert_eq!(store.protected_names("alice").await.unwrap().0, ["#chat"]);
        assert_eq!(store.protected_names("alice").await.unwrap().0, ["#chat"]);
        let invalid = store.user_dir("alice").join("channels/invalid~slot.enc");
        std::fs::write(&invalid, "test").unwrap();
        assert!(store.protected_names("alice").await.is_err());
        std::fs::remove_file(invalid).unwrap();
        store.delete_channel_key("alice", "#chat").await.unwrap();
        assert!(store.protected_names("alice").await.unwrap().0.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn corrupt_keyring_refuses_slot_writes() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.store_identity_enc("alice", "e2e2.identity").await.unwrap();
        assert!(store.write_permit("alice", 2).await.is_some());
        std::fs::write(store.keyring_path("alice"), "invalid keyring").unwrap();
        assert!(store.write_permit("alice", 2).await.is_none());
        assert!(store.write_permit("alice", 3).await.is_none());
        assert!(store.store_keyring("alice", "e2k2.replacement", false, Some("")).await.is_err());
        assert_eq!(std::fs::read_to_string(store.keyring_path("alice")).unwrap(), "invalid keyring");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unknown_identity_format_holds_legacy_operations_until_storage_recovers() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let identity = store.user_dir("alice").join("identity.enc");
        std::fs::create_dir_all(&identity).unwrap();
        assert!(store.write_permit("alice", 1).await.is_none());
        assert!(store.signal_delivery_permit("alice", None, true).await.is_err());
        assert!(store.needs_legacy_key("alice").await.is_err());

        std::fs::remove_dir(&identity).unwrap();
        std::fs::write(&identity, []).unwrap();
        assert!(store.stored_identity_version("alice").await.is_none());
        assert!(store.read_identity("alice").await.is_err());
        store.store_identity_enc("alice", "bGVnYWN5").await.unwrap();
        assert!(store.write_permit("alice", 1).await.is_some());
        assert!(store.signal_delivery_permit("alice", None, true).await.is_ok());
        assert!(store.needs_legacy_key("alice").await.unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn keyring_roundtrip_and_migrated_never_downgrades() {
        let dir = tmpdir();
        let st = E2EStore::new(&dir);
        assert!(st.load_keyring("alice").await.is_none());
        assert!(!st.is_migrated("alice").await);
        // pending (migrated=false)
        assert_eq!(st.store_keyring("alice", "e2k2.AAAA", false, None).await.unwrap(), (false, None));
        assert_eq!(st.load_keyring("alice").await, Some(("e2k2.AAAA".to_string(), false)));
        assert!(!st.is_migrated("alice").await);
        // complete
        assert_eq!(st.store_keyring("alice", "e2k2.BBBB", true, None).await.unwrap(), (true, None));
        assert!(st.is_migrated("alice").await);
        // a later re-wrap (passphrase change) sent with migrated=false must not un-migrate
        assert_eq!(st.store_keyring("alice", "e2k2.CCCC", false, None).await.unwrap(), (true, None));
        assert_eq!(st.load_keyring("alice").await, Some(("e2k2.CCCC".to_string(), true)));
        // other users unaffected
        assert!(!st.is_migrated("bob").await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn keyring_rejects_garbage() {
        let dir = tmpdir();
        let st = E2EStore::new(&dir);
        assert!(st.store_keyring("alice", "not-a-keyring", true, None).await.is_err());
        assert!(st.store_keyring("alice", "e2k2.has space", true, Some("")).await.is_err());
        assert!(st.store_keyring("alice", &format!("e2k2.{}", "A".repeat(5000)), true, None).await.is_err());
        assert!(!st.is_migrated("alice").await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn list_sessions_returns_client_names() {
        let dir = tmpdir();
        let st = E2EStore::new(&dir);
        for p in ["__spk__", "__otpk__42", "__state__", "bob", "[x]y"] {
            st.store_session("alice", p, "e2e2.blob").await.unwrap();
        }
        let mut got = st.list_sessions("alice").await;
        got.sort();
        let mut want: Vec<String> = ["__spk__", "__otpk__42", "__state__", "bob", "[x]y"].iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(got, want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pepper_is_distinct_and_survives_passphrase_change() {
        let dir = tmpdir();
        let cm = crate::crypto::CryptoManager::new(&dir).unwrap();
        assert!(cm.derive_e2e_kek_pepper("alice").await.is_err()); // locked
        cm.unlock("alice", "correct horse").await.unwrap();
        let legacy = cm.derive_e2e_enc_key("alice").await.unwrap();
        let pepper = cm.derive_e2e_kek_pepper("alice").await.unwrap();
        assert_ne!(legacy, pepper);
        cm.change_passphrase("alice", "correct horse", "battery staple").await.unwrap();
        assert_eq!(cm.derive_e2e_kek_pepper("alice").await.unwrap(), pepper);
        cm.lock("alice").await;
        assert!(cm.unlock("alice", "correct horse").await.is_err());
        cm.unlock("alice", "battery staple").await.unwrap();
        assert_eq!(cm.derive_e2e_kek_pepper("alice").await.unwrap(), pepper);
        // re-verifying an already-unlocked vault (what UnlockVault now does) keeps the key
        assert!(cm.unlock("alice", "wrong").await.is_err());
        assert!(cm.is_unlocked("alice").await);
        assert_eq!(cm.derive_e2e_kek_pepper("alice").await.unwrap(), pepper);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_scope_matching() {
        let n = |name: Option<&str>, h: &str, p: u16| NetIdent::new(name.map(|s| s.to_string()), h, p);
        let d = |h: &str| n(None, h, 6697);
        // the same server (exact host, case / trailing dot normalised, same port)
        assert_eq!(network_match_tier(&d("irc.libera.chat"), &d("IRC.Libera.Chat.")), 3);
        assert_eq!(network_match_tier(&n(None, "127.0.0.1", 24201), &n(None, "127.0.0.1", 24201)), 3);
        // allowlisted network domains: different hosts of one network
        assert_eq!(network_match_tier(&d("libera.chat"), &d("irc.libera.chat")), 2);
        assert_eq!(network_match_tier(&d("irc.libera.chat"), &d("irc.eu.libera.chat")), 2);
        assert_eq!(network_match_tier(&n(Some("efnet"), "irc.efnet.org", 6667), &n(Some("efnet"), "irc2.efnet.org", 7000)), 2);
        assert!(!same_network(&d("irc.libera.chat"), &d("irc.oftc.net")));
        // differing names veto even the same host / an allowlisted domain
        assert!(!same_network(&n(Some("a"), "irc.x.org", 1), &n(Some("b"), "irc.x.org", 1)));
        assert!(!same_network(&n(Some("a"), "irc.libera.chat", 1), &n(Some("b"), "irc.eu.libera.chat", 1)));
        // same host, other port: only when both report the same network name
        assert_eq!(network_match_tier(&n(Some("x"), "127.0.0.1", 6667), &n(Some("x"), "127.0.0.1", 6697)), 2);
        assert_eq!(network_match_tier(&n(Some("x"), "irc.example.org", 6667), &n(Some("x"), "irc.example.org", 6697)), 2);
        assert!(!same_network(&n(None, "irc.example.org", 6667), &n(None, "irc.example.org", 6697)));
        // NEW-5: two ircds on one IP (different ports, no NETWORK=) are not one network
        assert!(!same_network(&n(None, "127.0.0.1", 24206), &n(None, "127.0.0.1", 24207)));
        // NEW-4: a NETWORK= name never links different hosts — IP or DNS, look-alike or not
        assert!(!same_network(&n(Some("ergotest"), "127.0.0.3", 24204), &n(Some("ergotest"), "127.0.0.1", 24201)));
        assert!(!same_network(&n(Some("ergotest"), "127.0.0.2", 24201), &n(Some("ergotest"), "127.0.0.1", 24201)));
        assert!(!same_network(&n(Some("libera.chat"), "irc.evil.example", 6697), &n(Some("libera.chat"), "irc.libera.chat", 6697)));
        assert!(!same_network(&n(Some("libera"), "libera.attacker.example", 6697), &n(Some("libera"), "irc.libera.chat", 6697)));
        assert!(!same_network(&d("libera.chat.attacker.example"), &d("irc.libera.chat")));
        assert!(!same_network(&d("evillibera.chat"), &d("irc.libera.chat")));
        assert!(!same_network(&n(Some("efnet"), "irc.efnet.org", 6667), &n(Some("efnet"), "efnet.port80.se", 6667)));
        // no suffix inference at all: public and private suffixes never link strangers
        for (x, y) in [("x.co.uk", "y.co.uk"), ("irc.x.co.uk", "irc2.x.co.uk"), ("a.com.br", "b.com.br"),
                       ("a.com.zz", "b.com.zz"), ("irc.a.com.zz", "irc.b.com.zz"), ("x.net.qq", "y.net.qq"),
                       ("a.duckdns.org", "b.duckdns.org"), ("irc.a.dyndns.org", "irc.b.dyndns.org"),
                       ("a.github.io", "b.github.io"), ("libera.xy.de", "irc.libera.chat")] {
            assert!(!same_network(&d(x), &d(y)), "{} ~ {}", x, y);
        }
        let cid = "8b78156c-a07c-4615-b550-4b85ed1eece1";
        note_isupport(cid, &["me".into(), "CHANTYPES=#".into(), "NETWORK=EFnet".into(), "are supported".into()]);
        assert_eq!(network_name(cid).as_deref(), Some("efnet"));
        note_isupport("not-a-uuid", &["NETWORK=x".into()]);
        assert_eq!(network_name("not-a-uuid"), None);
    }

    #[tokio::test]
    async fn keyring_cas_first_writer_wins() {
        let dir = tmpdir();
        let st = E2EStore::new(&dir);
        // two devices both saw "no keyring" and race to create one
        assert_eq!(st.store_keyring("alice", "e2k2.AAAA", false, Some("")).await.unwrap(), (false, None));
        let (m, conflict) = st.store_keyring("alice", "e2k2.BBBB", false, Some("")).await.unwrap();
        assert!(!m);
        assert_eq!(conflict.as_deref(), Some("e2k2.AAAA"));
        assert_eq!(st.load_keyring("alice").await, Some(("e2k2.AAAA".to_string(), false)));
        // the loser can't mark migrated over the winner either
        let (_, conflict) = st.store_keyring("alice", "e2k2.BBBB", true, Some("e2k2.BBBB")).await.unwrap();
        assert_eq!(conflict.as_deref(), Some("e2k2.AAAA"));
        assert!(!st.is_migrated("alice").await);
        // a retried create of the SAME blob (lost reply) is idempotent
        assert_eq!(st.store_keyring("alice", "e2k2.AAAA", false, Some("")).await.unwrap(), (false, None));
        // the winner marks migrated with its own blob as the expected value
        assert_eq!(st.store_keyring("alice", "e2k2.AAAA", true, Some("e2k2.AAAA")).await.unwrap(), (true, None));
        // re-wrap (passphrase change) replaces only the expected blob
        assert_eq!(st.store_keyring("alice", "e2k2.CCCC", false, Some("e2k2.AAAA")).await.unwrap(), (true, None));
        assert_eq!(st.load_keyring("alice").await, Some(("e2k2.CCCC".to_string(), true)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r3_long_names_no_enametoolong_no_collisions_and_old_files_readable() {
        let dir = tmpdir();
        let st = E2EStore::new(&dir);
        // '#' + 72 Cyrillic bytes-pairs: 219 bytes encoded (failed with ENAMETOOLONG
        // before: ".enc.tmp-<32hex>" pushed the temp name past 255 bytes)
        let a = format!("#{}", "ж".repeat(36));
        st.store_channel_key("alice", &a, "e2e2.A").await.unwrap();
        assert_eq!(st.load_channel_key("alice", &a).await.as_deref(), Some("e2e2.A"));
        // two long names sharing a long prefix used to collide on one truncated file
        let p = "ж".repeat(60);
        let (x, y) = (format!("#{}x", p), format!("#{}y", p));
        st.store_channel_key("alice", &x, "e2e2.X").await.unwrap();
        st.store_channel_key("alice", &y, "e2e2.Y").await.unwrap();
        assert_eq!(st.load_channel_key("alice", &x).await.as_deref(), Some("e2e2.X"));
        assert_eq!(st.load_channel_key("alice", &y).await.as_deref(), Some("e2e2.Y"));
        let mut l = st.list_channel_keys("alice").await; l.sort();
        let mut want = vec![a.clone(), x.clone(), y.clone()]; want.sort();
        assert_eq!(l, want);
        // every file name fits NAME_MAX
        let cdir = std::path::Path::new(&dir).join("e2e/alice/channels");
        for e in std::fs::read_dir(&cdir).unwrap() { assert!(e.unwrap().file_name().len() <= 255); }
        // a file written by the OLD code under its truncated name stays readable, moves
        // to the new name on the next write, and a delete removes it
        let z = format!("#{}z", "ж".repeat(80));
        let old = cdir.join(format!("{}.enc", fs_encode(&z, channel_is_safe)));
        std::fs::write(&old, "e2e2.OLD").unwrap();
        assert_eq!(st.load_channel_key("alice", &z).await.as_deref(), Some("e2e2.OLD"));
        st.store_channel_key("alice", &z, "e2e2.NEW").await.unwrap();
        assert!(!old.exists());
        assert_eq!(st.load_channel_key("alice", &z).await.as_deref(), Some("e2e2.NEW"));
        st.delete_channel_key("alice", &z).await.unwrap();
        assert_eq!(st.load_channel_key("alice", &z).await, None);
        // short names are byte-for-byte the old file names
        st.store_session("alice", "[bob]", "e2e2.s").await.unwrap();
        assert!(std::path::Path::new(&dir).join("e2e/alice/sessions/%5Bbob%5D.enc").exists());
        let long_nick = "ñ".repeat(50);
        st.store_session("alice", &long_nick, "e2e2.n").await.unwrap();
        assert!(st.list_sessions("alice").await.contains(&long_nick));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r3_slot_cap_is_atomic_and_ignores_temp_files() {
        let dir = tmpdir();
        let st = std::sync::Arc::new(E2EStore::new(&dir));
        let sdir = std::path::Path::new(&dir).join("e2e/alice/sessions");
        for i in 0..(MAX_SESSION_FILES - 2) {
            st.store_session("alice", &format!("p{}", i), "e2e2.x").await.unwrap();
        }
        // leftovers of interrupted writes / sidecars do not count
        std::fs::write(sdir.join(".tmp-0123456789abcdef"), "x").unwrap();
        std::fs::write(sdir.join("zz~0123.name"), "x").unwrap();
        st.store_session("alice", "new1", "e2e2.x").await.unwrap();
        // 2 slots left → many concurrent new partners: exactly 1 more fits
        let mut hs = Vec::new();
        for i in 0..20 {
            let st = st.clone();
            hs.push(tokio::spawn(async move { st.store_session("alice", &format!("race{}", i), "e2e2.x").await.is_ok() }));
        }
        let mut ok = 0;
        for h in hs { if h.await.unwrap() { ok += 1; } }
        assert_eq!(ok, 1);
        assert_eq!(count_slot_files(&sdir).await, MAX_SESSION_FILES);
        // overwriting an existing slot at the cap still works
        st.store_session("alice", "p0", "e2e2.y").await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r3_legacy_writes_are_atomic_with_the_migration_flip() {
        let dir = tmpdir();
        let st = std::sync::Arc::new(E2EStore::new(&dir));
        st.store_identity_enc("alice", "e2e2.id").await.unwrap();
        st.store_keyring("alice", "e2k2.K", false, Some("")).await.unwrap();
        // a stale tab holds a legacy-write permit while the flip is requested: the flip
        // waits for it, then sees the legacy blob and is NOT done
        let permit = st.write_permit("alice", 1).await.expect("not migrated yet");
        let st2 = st.clone();
        let flip = tokio::spawn(async move { st2.store_keyring("alice", "e2k2.K", true, Some("e2k2.K")).await.unwrap() });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!flip.is_finished(), "flip must wait for the in-flight legacy write");
        st.store_session("alice", "bob", "LEGACYBLOB").await.unwrap();
        drop(permit);
        assert_eq!(flip.await.unwrap(), (false, None));
        assert!(!st.is_migrated("alice").await);
        // once every blob is v2 the flip happens, and later legacy writes are refused
        st.store_session("alice", "bob", "e2e2.b").await.unwrap();
        assert_eq!(st.store_keyring("alice", "e2k2.K", true, Some("e2k2.K")).await.unwrap(), (true, None));
        assert!(st.write_permit("alice", 1).await.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r3_identity_create_if_absent_and_fail_closed_migration_state() {
        let dir = tmpdir();
        let st = E2EStore::new(&dir);
        // two devices race their first identity: one wins, the other is told which
        assert_eq!(st.store_identity_enc_cas("alice", "e2e2.A", Some("")).await.unwrap(), None);
        assert_eq!(st.store_identity_enc_cas("alice", "e2e2.B", Some("")).await.unwrap().as_deref(), Some("e2e2.A"));
        assert_eq!(st.load_identity_enc("alice").await.as_deref(), Some("e2e2.A"));
        // a retried create of the same blob is a success
        assert_eq!(st.store_identity_enc_cas("alice", "e2e2.A", Some("")).await.unwrap(), None);
        // unconditional (reset-identity / older clients) still replaces
        st.store_identity_enc("alice", "e2e2.C").await.unwrap();
        assert_eq!(st.load_identity_enc("alice").await.as_deref(), Some("e2e2.C"));
        assert!(st.identity_blob_hash("alice").await.unwrap().len() == 64);
        // no keyring but an e2e2. identity (keyring lost): treated as upgraded+migrated
        assert!(st.load_keyring("alice").await.is_none());
        assert!(st.is_migrated("alice").await && st.has_upgraded_e2e("alice").await);
        assert!(st.write_permit("alice", 1).await.is_none());
        // legacy-only account (never upgraded): neither
        st.store_identity_enc("bob", "bGVnYWN5").await.unwrap();
        assert!(!st.is_migrated("bob").await && !st.has_upgraded_e2e("bob").await);
        // an unparseable keyring.json still counts as upgraded for the send guard
        std::fs::write(std::path::Path::new(&dir).join("e2e/bob/keyring.json"), "{not json").unwrap();
        assert!(st.has_upgraded_e2e("bob").await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_preset_domains_allowlisted() {
        let d = |h: &str| NetIdent::new(None, h, 6697);
        for (a, b) in [("irc.gamesurge.net", "eu.gamesurge.net"), ("irc.2600.net", "irc2.2600.net"),
                       ("irc.anonops.com", "x.anonops.com"), ("irc.chat4all.org", "irc2.chat4all.org"),
                       ("irc.tilde.chat", "ctrl-c.tilde.chat")] {
            assert_eq!(network_match_tier(&d(a), &d(b)), 2, "{} ~ {}", a, b);
        }
        assert!(!same_network(&d("irc.tilde.chat"), &d("irc.tilde.team")));
        assert!(!same_network(&d("gamesurge.net.evil.example"), &d("irc.gamesurge.net")));
    }

    #[tokio::test]
    async fn writes_are_atomic_and_leave_no_temp_files() {
        let dir = tmpdir();
        let st = E2EStore::new(&dir);
        st.store_identity_enc("alice", "e2e2.one").await.unwrap();
        // many concurrent saves of one slot: the file always holds one complete blob
        let mut hs = Vec::new();
        let st = std::sync::Arc::new(st);
        for i in 0..40 {
            let st = st.clone();
            hs.push(tokio::spawn(async move {
                st.store_session("alice", "bob", &format!("e2e2.{}{}", i, "x".repeat(2000))).await.unwrap();
            }));
        }
        for h in hs { h.await.unwrap(); }
        let b = st.load_session("alice", "bob").await.unwrap();
        assert!(b.starts_with("e2e2.") && b.ends_with(&"x".repeat(2000)));
        assert_eq!(st.load_identity_enc("alice").await.as_deref(), Some("e2e2.one"));
        let sess_dir = std::path::Path::new(&dir).join("e2e/alice/sessions");
        let names: Vec<String> = std::fs::read_dir(&sess_dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["bob.enc".to_string()], "{:?}", names);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(sess_dir.join("bob.enc")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(st.list_sessions("alice").await, vec!["bob".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod srv_b_r8_otpk_tests {
    use super::*;

    fn tmpdir() -> String {
        let d = std::env::temp_dir().join(format!("cryptirc-e2e-r8-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }
    fn set_mtime(p: &std::path::Path, t: std::time::SystemTime) {
        std::fs::File::options().write(true).open(p).unwrap().set_modified(t).unwrap();
    }
    fn opk(id: u32) -> OneTimePrekey { OneTimePrekey { key_id: id, public_key: "AAAA".into() } }

    /// An identity belongs to one account: a bundle copying another account's published
    /// identity keys is refused; republishing one's own identity is fine.
    #[tokio::test]
    async fn identity_keys_cannot_be_published_by_another_account() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let bundle = |dh: &str, sign: &str| KeyBundle {
            identity_sign_key: sign.into(), identity_dh_key: dh.into(),
            signed_prekey: SignedPrekey { key_id: 1, public_key: "AAAA".into(), signature: "AAAA".into() },
            one_time_prekeys: vec![], pq_prekey: None };
        st.store_bundle("bob", &bundle("Qk9CREg=", "Qk9CU0lH")).await.unwrap();
        st.store_bundle("bob", &bundle("Qk9CREg=", "Qk9CU0lH")).await.unwrap();   // bob republishes
        assert!(st.store_bundle("mallory", &bundle("Qk9CREg=", "Qk9CU0lH")).await.is_err(), "copied identity");
        assert!(st.store_bundle("mallory", &bundle("TUFMREg=", "Qk9CU0lH")).await.is_err(), "copied signing key");
        assert!(st.store_bundle("mallory", &bundle("Qk9CREg=", "TUFMU0lH")).await.is_err(), "copied DH key");
        st.store_bundle("mallory", &bundle("TUFMREg=", "TUFMU0lH")).await.unwrap();
        assert_eq!(st.bundle_identity_keys("mallory").await, Some(("TUFMREg=".into(), "TUFMU0lH".into())));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn identity_ownership_uses_key_bytes() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let bundle = |dh: &str, sign: &str| KeyBundle {
            identity_sign_key: sign.into(), identity_dh_key: dh.into(),
            signed_prekey: SignedPrekey { key_id: 1, public_key: "AAAA".into(), signature: "AAAA".into() },
            one_time_prekeys: vec![], pq_prekey: None,
        };
        store.store_bundle("first", &bundle("AQI=", "AwQ=")).await.unwrap();
        store.store_bundle("first", &bundle("AQI", "AwQ")).await.unwrap();
        assert!(store.store_bundle("second", &bundle("AQI=", "BQY=")).await.is_err());
        assert!(store.store_bundle("second", &bundle("Bwg=", "AwQ=")).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn simultaneous_bundle_publications_have_one_owner() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let bundle = KeyBundle {
            identity_sign_key: "AwQ=".into(), identity_dh_key: "AQI=".into(),
            signed_prekey: SignedPrekey { key_id: 1, public_key: "AAAA".into(), signature: "AAAA".into() },
            one_time_prekeys: vec![], pq_prekey: None,
        };
        let (first, second) = tokio::join!(store.store_bundle("first", &bundle), store.store_bundle("second", &bundle));
        assert_ne!(first.is_ok(), second.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// PQXDH: the post-quantum prekey is published only with its private half stored, has to
    /// be exactly an ML-KEM-768 key, can be added to an existing bundle, and is handed out by
    /// bundle fetches (a key answer over IRC drops it when too large, see e2e_bridge::fit_bundle).
    #[tokio::test]
    async fn post_quantum_prekey_publication() {
        use base64::Engine;
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let b64 = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![7u8; n]);
        let pq = |id: u32, n: usize| SignedPrekey { key_id: id, public_key: b64(n), signature: "AAAA".into() };
        let bundle = |pq_prekey| KeyBundle {
            identity_sign_key: "AAAA".into(), identity_dh_key: "AAAA".into(),
            signed_prekey: SignedPrekey { key_id: 1, public_key: "AAAA".into(), signature: "AAAA".into() },
            one_time_prekeys: vec![], pq_prekey };
        assert!(valid_pq_prekey(&pq(1, MLKEM768_PUBLIC_KEY_BYTES)));
        assert!(!valid_pq_prekey(&pq(1, 1183)) && !valid_pq_prekey(&pq(1, 1568)), "only ML-KEM-768 keys");
        assert!(st.store_bundle("alice", &bundle(Some(pq(1, 100)))).await.is_err(), "a malformed key refuses the bundle");
        // No private half stored yet: the bundle is published without the key.
        st.store_bundle("alice", &bundle(Some(pq(5, MLKEM768_PUBLIC_KEY_BYTES)))).await.unwrap();
        assert!(!st.bundle_has_pq_prekey("alice").await);
        assert!(st.fetch_bundle("alice", "bob").await.unwrap().pq_prekey.is_none());
        assert!(st.store_pq_prekey("alice", &pq(5, MLKEM768_PUBLIC_KEY_BYTES)).await.is_err(), "private half missing");
        // With the private half stored it is added to the existing bundle and handed out.
        st.store_session("alice", "__pqspk__5", "e2e3.pq").await.unwrap();
        st.store_pq_prekey("alice", &pq(5, MLKEM768_PUBLIC_KEY_BYTES)).await.unwrap();
        assert!(st.bundle_has_pq_prekey("alice").await);
        let fetched = st.fetch_bundle("alice", "bob").await.unwrap();
        assert_eq!(fetched.pq_prekey.map(|p| p.key_id), Some(5));
        // A republished bundle keeps a key whose private half exists.
        st.store_bundle("alice", &bundle(Some(pq(5, MLKEM768_PUBLIC_KEY_BYTES)))).await.unwrap();
        assert!(st.bundle_has_pq_prekey("alice").await);
        // Earlier bundles (no pq_prekey field on disk) still load.
        let base = std::path::Path::new(&d).join("e2e/carol");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("bundle.json"), r#"{"identity_sign_key":"AAAA","identity_dh_key":"AAAA","signed_prekey":{"key_id":1,"public_key":"AAAA","signature":"AAAA"},"one_time_prekeys":[]}"#).unwrap();
        assert!(st.fetch_bundle("carol", "bob").await.is_some_and(|b| b.pq_prekey.is_none()));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// r8 (codex P1 e2e.rs:658): private halves of one-time prekeys that were handed out by
    /// bundle fetches whose handshake never came used to pile up until the account's
    /// session cap (4096 files) was full; then every new session and every new private half
    /// was refused, for good. Now the oldest of them make room (the newest 1024 are kept,
    /// and a key counts as new from the moment it was handed out).
    #[tokio::test]
    async fn unused_bundle_fetches_cannot_exhaust_the_session_quota() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let base = std::path::Path::new(&d).join("e2e/victim");
        let sess = base.join("sessions");
        st.store_session("victim", "bob", "e2e2.bob").await.unwrap();
        st.store_session("victim", "__spk__", "e2e2.spk").await.unwrap();
        // one published key whose private half is old: the next fetch hands it out
        std::fs::create_dir_all(base.join("otpk")).unwrap();
        std::fs::write(base.join("bundle.json"), serde_json::to_string(&KeyBundle {
            identity_sign_key: "sig".into(), identity_dh_key: "dh".into(),
            signed_prekey: SignedPrekey { key_id: 1, public_key: "spk".into(), signature: "s".into() },
            one_time_prekeys: vec![],
            pq_prekey: None,
        }).unwrap()).unwrap();
        std::fs::write(base.join("otpk/7.json"), serde_json::to_string(&opk(7)).unwrap()).unwrap();
        st.store_session("victim", "__otpk__7", "e2e2.p7").await.unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(86_400);
        set_mtime(&sess.join("__otpk__7.enc"), old - Duration::from_secs(86_400));
        // the aftermath of the attack: the directory is full of private halves of keys that
        // fetches took and nobody used
        let n_stale = MAX_SESSION_FILES - 3;
        for i in 0..n_stale {
            let p = sess.join(format!("__otpk__{}.enc", 100_000 + i));
            std::fs::write(&p, "e2e2.stale").unwrap();
            set_mtime(&p, old + Duration::from_secs(i as u64));
        }
        // a legitimate initiator fetches the bundle: key 7 is handed out now
        let got = st.fetch_bundle("victim", "alice").await.unwrap();
        assert_eq!(got.one_time_prekey.map(|o| o.key_id), Some(7));
        // a new conversation can still be stored
        let r = st.store_session("victim", "carol", "e2e2.carol").await;
        assert!(r.is_ok(), "a new session is refused once unused prekeys fill the session cap: {:?}", r.err());
        let stale_left = std::fs::read_dir(&sess).unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("__otpk__1")).count();
        assert_eq!(stale_left, 1024 - 1, "the newest unused private halves are kept, the oldest go");
        for keep in ["bob.enc", "__spk__.enc", "carol.enc", "__otpk__7.enc"] {
            assert!(sess.join(keep).exists(), "{keep} must survive (7 = the key handed out a moment ago)");
        }
        // the kept stale ones are the newest
        assert!(!sess.join(format!("__otpk__{}.enc", 100_000)).exists());
        assert!(sess.join(format!("__otpk__{}.enc", 100_000 + n_stale - 1)).exists());
        // and new private halves fit again
        assert!(st.store_session("victim", "__otpk__900001", "e2e2.new").await.is_ok());
        let _ = std::fs::remove_dir_all(d);
    }

    /// r8 (codex P1 e2e.rs:658): a refill (or a bundle) published every public half even
    /// when the private half could not be stored, so initiators were handed keys nobody
    /// holds and each of those handshakes failed. Only keys whose private half is stored
    /// are published now.
    #[tokio::test]
    async fn a_prekey_without_its_private_half_is_never_published() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let otpk = std::path::Path::new(&d).join("e2e/victim/otpk");
        st.store_session("victim", "__otpk__11", "e2e2.p11").await.unwrap();
        st.add_one_time_prekeys("victim", vec![opk(11), opk(12)]).await.unwrap();
        assert!(otpk.join("11.json").exists(), "a key with its private half stored is published");
        assert!(!otpk.join("12.json").exists(), "a key whose private half is missing was published");
        st.store_session("victim", "__otpk__21", "e2e2.p21").await.unwrap();
        st.store_bundle("victim", &KeyBundle {
            identity_sign_key: "AAAA".into(), identity_dh_key: "AAAA".into(),
            signed_prekey: SignedPrekey { key_id: 1, public_key: "AAAA".into(), signature: "AAAA".into() },
            one_time_prekeys: vec![opk(21), opk(22)],
            pq_prekey: None,
        }).await.unwrap();
        assert!(otpk.join("21.json").exists());
        assert!(!otpk.join("22.json").exists(), "a bundle published a key whose private half is missing");
        assert_eq!(st.otpk_count("victim").await, 2);
        // a refused private half (storage full of real sessions) leaves its key unpublished
        let sess = std::path::Path::new(&d).join("e2e/victim/sessions");
        for i in 0..MAX_SESSION_FILES { std::fs::write(sess.join(format!("peer{i}.enc")), "e2e2.x").unwrap(); }
        assert!(st.store_session("victim", "__otpk__31", "e2e2.p31").await.is_err());
        st.add_one_time_prekeys("victim", vec![opk(31)]).await.unwrap();
        assert!(!otpk.join("31.json").exists(), "published although its private half was refused");
        let _ = std::fs::remove_dir_all(d);
    }
}

#[cfg(test)]
mod fbl_d_prekey_tests {
    //! FBL-1-4: rotating the signed prekey and the post-quantum prekey, and deleting the
    //! private halves of retired ones. (The browser side: scripts/test-e2e-fbl-D.mjs.)
    use super::*;
    use base64::Engine;

    fn tmpdir() -> String {
        let d = std::env::temp_dir().join(format!("cryptirc-e2e-fbl-d-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }
    fn spk(id: u32) -> SignedPrekey { SignedPrekey { key_id: id, public_key: "AAAA".into(), signature: "AAAA".into() } }
    fn pq(id: u32) -> SignedPrekey {
        SignedPrekey { key_id: id, public_key: base64::engine::general_purpose::STANDARD.encode(vec![7u8; MLKEM768_PUBLIC_KEY_BYTES]), signature: "AAAA".into() }
    }
    fn revision(blob: &str) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(blob.as_bytes()))
    }
    fn rotation(id: u32) -> PrekeyRotation {
        PrekeyRotation { signed_prekey: spk(id), spk_blob: format!("e2e3.spk{id}"), pq_prekey: Some(pq(id)),
            pq_blob: Some(format!("e2e3.pq{id}")), pq_alias: Some(format!("e2e3.pqcur{id}")) }
    }
    /// An account as 0.5.49 left it: identity, one signed prekey (id 1) and one post-quantum
    /// prekey (id 77), both published, their private halves stored. Returns the identity revision.
    async fn account(st: &E2EStore, user: &str) -> String {
        st.store_identity_enc(user, "e2e3.identity").await.unwrap();
        st.store_session(user, "__spk__", "e2e3.cur1").await.unwrap();
        st.store_session(user, "__spk__1", "e2e3.spk1").await.unwrap();
        st.store_session(user, "__pqspk__77", "e2e3.pq77").await.unwrap();
        st.store_session(user, "__pqspk__", "e2e3.pqcur77").await.unwrap();
        st.store_session(user, "bob", "e2e3.bob").await.unwrap();
        st.store_session(user, "__legacy__@net:carol", "e2e3.archived").await.unwrap();
        st.store_bundle(user, &KeyBundle { identity_sign_key: "U0lH".into(), identity_dh_key: "REg=".into(),
            signed_prekey: spk(1), one_time_prekeys: vec![], pq_prekey: Some(pq(77)) }).await.unwrap();
        st.identity_blob_hash(user).await.unwrap()
    }

    #[tokio::test]
    async fn status_names_the_published_pair_and_every_stored_private_half() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        assert_eq!(st.prekey_status("nobody").await.unwrap().spk_id, None, "no bundle, no pair");
        account(&st, "alice").await;
        let s = st.prekey_status("alice").await.unwrap();
        assert_eq!((s.alias.as_str(), s.spk_id, s.pq_id), ("e2e3.cur1", Some(1), Some(77)));
        assert_eq!((s.spk_slots, s.pq_slots), (vec![1], vec![77]), "ids only; the `__spk__` / `__pqspk__` records are not ids");
        assert_eq!(s.legacy, vec!["__legacy__@net:carol".to_string()]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The fix for "never rotated": a new pair is published, an offer made against the
    /// previous pair still finds its private halves, and fetches hand out the new pair.
    #[tokio::test]
    async fn a_rotation_publishes_a_new_pair_and_keeps_the_previous_private_halves() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let id = account(&st, "alice").await;
        assert!(st.update_prekeys("alice", &id, &revision("e2e3.cur1"), "e2e3.cur500", Some(&rotation(500)), &PrekeyRetire::default(), None).await.unwrap());
        let fetched = st.fetch_bundle("alice", "bob").await.unwrap();
        assert_eq!((fetched.signed_prekey.key_id, fetched.pq_prekey.map(|p| p.key_id)), (500, Some(500)));
        assert_eq!((fetched.identity_dh_key.as_str(), fetched.identity_sign_key.as_str()), ("REg=", "U0lH"), "the identity stays");
        for (slot, blob) in [("__spk__", "e2e3.cur500"), ("__spk__500", "e2e3.spk500"), ("__pqspk__500", "e2e3.pq500"),
                             ("__pqspk__", "e2e3.pqcur500"), ("__spk__1", "e2e3.spk1"), ("__pqspk__77", "e2e3.pq77"), ("bob", "e2e3.bob")] {
            assert_eq!(st.load_session("alice", slot).await.as_deref(), Some(blob), "{slot}");
        }
        let s = st.prekey_status("alice").await.unwrap();
        assert_eq!((s.spk_id, s.pq_id, s.spk_slots, s.pq_slots), (Some(500), Some(500), vec![1, 500], vec![77, 500]));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Two devices of one account decide to rotate at the same moment: one wins, the other
    /// is told and nothing of its pair is stored or published.
    #[tokio::test]
    async fn only_the_device_that_read_the_latest_record_rotates() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let id = account(&st, "alice").await;
        let seen = revision("e2e3.cur1");
        assert!(st.update_prekeys("alice", &id, &seen, "e2e3.cur500", Some(&rotation(500)), &PrekeyRetire::default(), None).await.unwrap());
        assert!(!st.update_prekeys("alice", &id, &seen, "e2e3.cur600", Some(&rotation(600)), &PrekeyRetire::default(), None).await.unwrap(),
            "the second device read the record before the first one replaced it");
        assert_eq!(st.fetch_bundle("alice", "bob").await.unwrap().signed_prekey.key_id, 500);
        assert!(st.load_session("alice", "__spk__600").await.is_none() && st.load_session("alice", "__pqspk__600").await.is_none());
        assert_eq!(st.load_session("alice", "__spk__").await.as_deref(), Some("e2e3.cur500"));
        // The winner's request repeated (its answer was lost): completed again, nothing changes.
        assert!(st.update_prekeys("alice", &id, &seen, "e2e3.cur500", Some(&rotation(500)), &PrekeyRetire::default(), None).await.unwrap());
        assert_eq!(st.prekey_status("alice").await.unwrap().spk_slots, vec![1, 500]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The fix for "never deleted": retired private halves are removed from the server,
    /// the pair the bundle names never is, and deleting twice is fine (a retry after a crash).
    #[tokio::test]
    async fn retired_private_halves_are_deleted_but_never_the_published_pair() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let id = account(&st, "alice").await;
        assert!(st.update_prekeys("alice", &id, &revision("e2e3.cur1"), "e2e3.cur500", Some(&rotation(500)), &PrekeyRetire::default(), None).await.unwrap());
        let retire = PrekeyRetire { spk: vec![1, 500, 999], pq: vec![77, 500] };
        assert!(st.update_prekeys("alice", &id, &revision("e2e3.cur500"), "e2e3.cur500b", None, &retire, None).await.unwrap());
        let sessions = std::path::Path::new(&d).join("e2e/alice/sessions");
        assert!(!sessions.join("__spk__1.enc").exists() && !sessions.join("__pqspk__77.enc").exists(), "the retired halves are gone from disk");
        assert!(sessions.join("__spk__500.enc").exists() && sessions.join("__pqspk__500.enc").exists(), "the published pair stays");
        assert_eq!(st.load_session("alice", "__spk__").await.as_deref(), Some("e2e3.cur500b"));
        assert_eq!(st.load_session("alice", "bob").await.as_deref(), Some("e2e3.bob"), "chats are untouched");
        // Again, from the record it left (the browser repeats a step whose answer it missed).
        assert!(st.update_prekeys("alice", &id, &revision("e2e3.cur500b"), "e2e3.cur500c", None, &retire, None).await.unwrap());
        let s = st.prekey_status("alice").await.unwrap();
        assert_eq!((s.spk_slots, s.pq_slots), (vec![500], vec![500]));
        // The one-at-a-time delete the browser uses for one-time prekeys is durable too.
        st.store_session("alice", "__otpk__9", "e2e3.otpk").await.unwrap();
        st.delete_session("alice", "__otpk__9").await.unwrap();
        st.delete_session("alice", "__otpk__9").await.unwrap();
        assert!(!sessions.join("__otpk__9.enc").exists());
        st.delete_session("nobody", "__otpk__9").await.unwrap();   // no directory: nothing stored
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn an_update_is_refused_for_another_identity_a_used_id_or_malformed_keys() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let id = account(&st, "alice").await;
        let seen = revision("e2e3.cur1");
        let none = PrekeyRetire::default();
        assert!(st.update_prekeys("alice", &revision("e2e3.other"), &seen, "e2e3.cur500", Some(&rotation(500)), &none, None).await.is_err(), "another identity");
        // An id names one key for good: the stored half of id 1 is never replaced.
        let mut reuse = rotation(1);
        reuse.spk_blob = "e2e3.other-key".into();
        assert!(st.update_prekeys("alice", &id, &seen, "e2e3.cur1b", Some(&reuse), &none, None).await.is_err());
        assert_eq!(st.load_session("alice", "__spk__1").await.as_deref(), Some("e2e3.spk1"));
        // The bundle offers post-quantum setup: a rotation cannot take that away.
        let classic = PrekeyRotation { signed_prekey: spk(500), spk_blob: "e2e3.spk500".into(), pq_prekey: None, pq_blob: None, pq_alias: None };
        assert!(st.update_prekeys("alice", &id, &seen, "e2e3.cur500", Some(&classic), &none, None).await.is_err());
        let mut half = rotation(500);
        half.pq_blob = None;
        assert!(st.update_prekeys("alice", &id, &seen, "e2e3.cur500", Some(&half), &none, None).await.is_err(), "a public key without its private half");
        let mut legacy = rotation(500);
        legacy.spk_blob = "plain".into();
        assert!(st.update_prekeys("alice", &id, &seen, "e2e3.cur500", Some(&legacy), &none, None).await.is_err(), "unsealed private half");
        assert!(st.update_prekeys("alice", &id, &seen, "not-sealed", None, &none, None).await.is_err());
        assert!(st.update_prekeys("alice", &id, "zz", "e2e3.cur500", None, &none, None).await.is_err());
        let many = PrekeyRetire { spk: (0..65).collect(), pq: vec![] };
        assert!(st.update_prekeys("alice", &id, &seen, "e2e3.cur1b", None, &many, None).await.is_err());
        // Nothing of the refused requests was written or published.
        let s = st.prekey_status("alice").await.unwrap();
        assert_eq!((s.alias.as_str(), s.spk_id, s.pq_id, s.spk_slots, s.pq_slots), ("e2e3.cur1", Some(1), Some(77), vec![1], vec![77]));
        // An account without a bundle has nothing to rotate.
        st.store_identity_enc("dave", "e2e3.identity").await.unwrap();
        let dave = st.identity_blob_hash("dave").await.unwrap();
        assert!(st.update_prekeys("dave", &dave, "", "e2e3.cur500", Some(&rotation(500)), &none, None).await.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An account from before prekeys were stored by id holds its signed prekey only in the
    /// `__spk__` record. Rotating must not lose it: it is stored under its id first, and a
    /// private half that is already stored under that id is never replaced.
    #[tokio::test]
    async fn a_signed_prekey_stored_only_in_the_record_is_kept_under_its_id_before_the_record_is_replaced() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        let id = account(&st, "alice").await;
        st.delete_session("alice", "__spk__1").await.unwrap();   // as such an account is stored
        let status = st.prekey_status("alice").await.unwrap();
        assert_eq!((status.spk_id, status.spk_pub.as_deref(), status.spk_slots.clone()), (Some(1), Some("AAAA"), vec![]));
        let keep = PrekeyKeep { id: 1, blob: "e2e3.kept1".into() };
        assert!(st.update_prekeys("alice", &id, &revision("e2e3.cur1"), "e2e3.cur500", Some(&rotation(500)), &PrekeyRetire::default(), Some(&keep)).await.unwrap());
        assert_eq!(st.load_session("alice", "__spk__1").await.as_deref(), Some("e2e3.kept1"), "an offer made against the old prekey still finds it");
        assert_eq!(st.load_session("alice", "__spk__").await.as_deref(), Some("e2e3.cur500"));
        let other = PrekeyKeep { id: 1, blob: "e2e3.another".into() };
        assert!(st.update_prekeys("alice", &id, &revision("e2e3.cur500"), "e2e3.cur500b", None, &PrekeyRetire::default(), Some(&other)).await.unwrap());
        assert_eq!(st.load_session("alice", "__spk__1").await.as_deref(), Some("e2e3.kept1"), "never replaced");
        let unsealed = PrekeyKeep { id: 2, blob: "plain".into() };
        assert!(st.update_prekeys("alice", &id, &revision("e2e3.cur500b"), "e2e3.cur500c", None, &PrekeyRetire::default(), Some(&unsealed)).await.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A browser on 0.5.49 can still repair a lost bundle while the record lists kept halves.
    #[tokio::test]
    async fn bundle_repair_accepts_a_record_that_lists_kept_halves() {
        let d = tmpdir();
        let st = E2EStore::new(&d);
        st.store_identity_enc("alice", "e2e3.identity").await.unwrap();
        let bundle = KeyBundle { identity_sign_key: "U0lH".into(), identity_dh_key: "REg=".into(), signed_prekey: spk(27), one_time_prekeys: vec![], pq_prekey: None };
        let record = format!("e2e3.{}", "A".repeat(9000));
        st.repair_bundle("alice", &bundle, "e2e3.numbered", &record).await.unwrap();
        assert_eq!(st.load_session("alice", "__spk__").await, Some(record));
        assert!(st.repair_bundle("erin", &bundle, "e2e3.numbered", &format!("e2e3.{}", "A".repeat(MAX_SEALED_PREKEY_BYTES))).await.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn prekey_slot_ids_have_one_spelling() {
        assert_eq!(prekey_slot_id("__spk__12", SPK_SLOT), Some(12));
        assert_eq!(prekey_slot_id("__pqspk__4294967295", PQ_PREKEY_SLOT), Some(u32::MAX));
        for name in ["__spk__", "__spk__012", "__spk__+1", "__spk__4294967296", "__spk__1x", "__otpk__1", "__pqspk__7"] {
            assert_eq!(prekey_slot_id(name, SPK_SLOT), None, "{name}");
        }
    }
}
