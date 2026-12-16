/// notifications.rs — Web Push / VAPID notification engine
///
/// VAPID keys are generated once and stored in data/vapid.json.
/// Each user's push subscriptions are stored in data/push/{username}.json.
/// Notification preferences are stored in data/notif_prefs/{username}.json.
///
/// Push is sent when:
///   - A PRIVMSG arrives that mentions the user's current nick
///   - A DM (private query) arrives
///   - The user's pref allows it (all_messages / mentions_only / dms_only)
///   - The network/channel is not muted by the user
///   - At most once per message: a long encrypted message split into pieces pushes for
///     its first piece only, and a burst of lines from one sender in one conversation
///     pushes once (R3-S, see `note_line` / `claim_burst`)

use anyhow::{bail, Result};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};
use web_push::*;

/// Cap stored push subscriptions per user (#83). Each subscription is an
/// outbound POST target on every notification, so the list must be bounded.
const MAX_SUBSCRIPTIONS_PER_USER: usize = 20;

/// Aggregate deadline for the whole push fan-out in `maybe_notify` (#11). The
/// up-to-20 endpoints are sent CONCURRENTLY and the entire batch is bounded by
/// this timeout so a hung/black-holing endpoint cannot park the spawned task
/// (and thus delay dead-endpoint pruning) indefinitely. Each individual send
/// already has its own per-request timeout in `send_push`.
const FANOUT_DEADLINE: Duration = Duration::from_secs(12);

/// Per-user push rate limit (#11): at most this many pushes per user within
/// `RATE_WINDOW`. Bounds the outbound-POST amplification a chatty channel (or a
/// malicious peer flooding mentions) can drive through the server.
const RATE_MAX_PER_WINDOW: usize = 30;
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Cap on the number of per-username buckets held in `rate_state()` (#24). The
/// map keeps one entry per username that ever triggered a notify and never
/// reclaims it (even after account deletion). When it crosses this cap we sweep
/// buckets whose timestamps have all aged out of the window (see
/// `rate_limit_allow`). Mirrors the opportunistic cap-sweep on auth's
/// `login_fails` map and `otpk_low_should_notify`.
const MAX_RATE_KEYS: usize = 8192;

/// In-module per-user rate-limit state. Keyed by username; value is the list of
/// recent send timestamps within the sliding window. DashMap is concurrency-safe
/// and `'static`, so this needs no plumbing through other files.
fn rate_state() -> &'static DashMap<String, Vec<Instant>> {
    static STATE: OnceLock<DashMap<String, Vec<Instant>>> = OnceLock::new();
    STATE.get_or_init(DashMap::new)
}

/// Returns true if a push is allowed for `username` right now, recording the
/// send. Sliding-window: prunes timestamps older than `RATE_WINDOW`, then admits
/// only if under `RATE_MAX_PER_WINDOW`.
fn rate_limit_allow(username: &str) -> bool {
    let now = Instant::now();
    let state = rate_state();
    // #24: `state` keeps one bucket per username that ever triggered a notify and
    // never reclaims it (even after account deletion). When it crosses
    // MAX_RATE_KEYS, opportunistically drop any bucket whose timestamps have ALL
    // aged out of the window — such a bucket contributes nothing to a future
    // decision (its stale timestamps would be pruned on the next access anyway,
    // see the retain below), so removing it is behavior-preserving. Mirrors the
    // cap-sweep on auth's login_fails / the otpk_low map.
    if state.len() > MAX_RATE_KEYS {
        state.retain(|_, v| v.iter().any(|t| now.duration_since(*t) < RATE_WINDOW));
    }
    let mut entry = state.entry(username.to_string()).or_default();
    entry.retain(|t| now.duration_since(*t) < RATE_WINDOW);
    if entry.len() >= RATE_MAX_PER_WINDOW {
        return false;
    }
    entry.push(now);
    true
}

/// Outcome of an individual push send. Pruning decisions (#116) are made on the
/// HTTP status code, NOT on a substring of the error string (the endpoint URL is
/// attacker-controlled and could itself contain "410"/"404"/"Gone").
enum PushSendError {
    /// The push service reported the subscription is gone (410) or not found
    /// (404). The endpoint should be pruned from the user's subscription list.
    Gone,
    /// Any other failure (network error, build error, other HTTP status). The
    /// endpoint is kept; only logged.
    Other(anyhow::Error),
}

impl std::fmt::Display for PushSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PushSendError::Gone     => write!(f, "subscription gone (410/404)"),
            PushSendError::Other(e) => write!(f, "{}", e),
        }
    }
}

// ─── VAPID key storage ────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
pub struct VapidKeys {
    /// Base64url-encoded uncompressed P-256 public key (65 bytes)
    pub public_key:  String,
    /// Base64url-encoded P-256 private key (32 bytes)
    pub private_key: String,
}

/// Generate or load VAPID keys from data_dir/vapid.json
pub fn load_or_generate_vapid(data_dir: &str) -> Result<VapidKeys> {
    let path = PathBuf::from(data_dir).join("vapid.json");
    if path.exists() {
        let json = std::fs::read_to_string(&path)?;
        let keys: VapidKeys = serde_json::from_str(&json)?;
        // Re-tighten perms on an already-leaked on-disk key file (#7/#71).
        set_secret_mode_sync(&path);
        info!("Loaded VAPID keys from disk");
        return Ok(keys);
    }

    // Generate a new P-256 key pair for VAPID
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::rand_core::OsRng;
    let sk = SigningKey::random(&mut OsRng);
    let priv_bytes = sk.to_bytes();
    let pub_bytes  = sk.verifying_key().to_encoded_point(false);
    let priv_b64   = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        priv_bytes.as_slice(),
    );
    let pub_b64    = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        pub_bytes.as_bytes(),
    );
    let keys = VapidKeys { public_key: pub_b64, private_key: priv_b64 };
    // vapid.json holds the VAPID EC PRIVATE key in cleartext; create it 0600
    // ATOMICALLY so the world-traversable data dir cannot leak it to other local
    // users in the create→chmod window (which would let them forge web-push to
    // all users) — #7/#71/#101. L8: write_secret_file_sync uses
    // .create(true).truncate(true) (NOT create_new), so it does NOT guard against
    // clobbering a pre-existing file; that race is irrelevant here because this is
    // a single-process, startup-once generator. The security-relevant property —
    // the 0600 mode delivered atomically — is what matters.
    write_secret_file_sync(&path, serde_json::to_string_pretty(&keys)?.as_bytes())?;
    info!("Generated new VAPID keys");
    Ok(keys)
}

// ─── Push subscription ────────────────────────────────────────────────────────

/// Browser-supplied push subscription (from PushManager.subscribe())
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushSubscription {
    pub endpoint: String,
    pub keys:     PushKeys,
    /// Optional browser/device label set by the client
    pub label:    Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushKeys {
    pub p256dh: String,
    pub auth:   String,
}

// ─── Notification preferences ─────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NotifPrefs {
    pub enabled: bool,
    /// "mentions_only" | "dms_only" | "all_messages" | "mentions_and_dms"
    pub trigger: String,
    /// conn_ids that are muted
    pub muted_networks: Vec<String>,
    /// "conn_id/target" keys that are muted
    pub muted_channels: Vec<String>,
    /// Do Not Disturb (fix: mobile push must honor DND / quiet hours, previously
    /// client-only). `dnd` = manual DND on (suppress unconditionally). `dnd_start`
    /// / `dnd_end` = "HH:MM" scheduled quiet-hours window in the user's local time;
    /// `dnd_tz_offset` = the client's `Date.getTimezoneOffset()` (minutes to ADD to
    /// local to reach UTC) so the server can evaluate the window in the user's TZ.
    /// All `#[serde(default)]` so older clients / prefs files deserialize cleanly.
    #[serde(default)]
    pub dnd: bool,
    #[serde(default)]
    pub dnd_start: String,
    #[serde(default)]
    pub dnd_end: String,
    #[serde(default)]
    pub dnd_tz_offset: i64,
    /// The client's /ignore list (lower-cased `nick` or `nick!user@host` glob masks,
    /// same semantics as app.js isIgnored). Pushes from a matching sender are
    /// suppressed, so an ignored user can no longer reach the lock screen while the
    /// app is closed. Missing in older prefs files / PUT bodies → empty → no filter
    /// (today's behaviour).
    #[serde(default)]
    pub ignore: Vec<String>,
    /// Global PM Protection settings mirrored from the client (block_pms, cooldown,
    /// deliver-first, allow list). Default = disabled → no filter.
    #[serde(default)]
    pub pm_protect: PmProtect,
    /// Per-network PM Protection overrides (conn_id → settings). Only networks whose
    /// client-side override is ON are present; others fall back to `pm_protect`.
    #[serde(default)]
    pub pm_protect_net: std::collections::HashMap<String, PmProtect>,
}

/// PM Protection settings as the push engine needs them. Mirrors app.js
/// getPmSettings / isPmAllowedFor: when enabled, a DM from a sender that is not on
/// the allow list is dropped — except (deliver_first) the first one per
/// `cooldown_hours` window, which the client also lets through. The push engine pushes
/// such a "first" DM only when no browser can have dropped it (`pm_seen_state`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PmProtect {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_pm_cooldown_hours")]
    pub cooldown_hours: u32,
    #[serde(default = "default_true")]
    pub deliver_first: bool,
    /// Lower-cased nicks allowed to PM regardless of protection.
    #[serde(default)]
    pub allow: Vec<String>,
    /// "Turn off private messages": nobody but the allow list can write in private; each
    /// sender gets one short automatic reply (see `pm_off_reply_due`), even with no browser open.
    #[serde(default)]
    pub off: bool,
}
fn default_pm_cooldown_hours() -> u32 { 24 }
fn default_true() -> bool { true }
impl Default for PmProtect {
    fn default() -> Self {
        PmProtect { enabled: false, cooldown_hours: 24, deliver_first: true, allow: vec![], off: false }
    }
}

/// Body of `PUT /push/settings`. Every field is optional: a field that is absent
/// keeps its stored value, so a device that only changes its mutes no longer
/// overwrites the trigger/enabled/ignore settings another device saved (the old
/// handler replaced the whole file with the sender's possibly stale cached copy).
/// An old client that sends the full object still gets exactly today's behaviour.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct NotifPrefsPatch {
    pub enabled:        Option<bool>,
    pub trigger:        Option<String>,
    pub muted_networks: Option<Vec<String>>,
    pub muted_channels: Option<Vec<String>>,
    pub dnd:            Option<bool>,
    pub dnd_start:      Option<String>,
    pub dnd_end:        Option<String>,
    pub dnd_tz_offset:  Option<i64>,
    pub ignore:         Option<Vec<String>>,
    pub pm_protect:     Option<PmProtect>,
    pub pm_protect_net: Option<std::collections::HashMap<String, PmProtect>>,
}

/// Caps on what a push-settings PUT may store. The prefs file is re-read on every
/// candidate notification, so it must stay bounded; anything over a cap is
/// REJECTED with a clear message (the client shows it) instead of being silently
/// truncated or silently 413'd as before.
const MAX_MUTED_NETWORKS: usize = 256;
const MAX_MUTED_CHANNELS: usize = 2000;
const MAX_IGNORE_MASKS:   usize = 500;
const MAX_ALLOW_NICKS:    usize = 500;
const MAX_PM_NET:         usize = 64;
const MAX_KEY_LEN:        usize = 300;
const MAX_MASK_LEN:       usize = 256;
const MAX_NICK_LEN:       usize = 64;

/// Why a push-settings update was refused.
#[derive(Debug)]
pub enum PrefsUpdateError {
    /// The request exceeded a cap (maps to 413 with this message).
    TooLarge(String),
    /// Persisting failed (maps to 500).
    Io(anyhow::Error),
    /// r4 C1-5: the caller's session was revoked while the request waited (maps to 401).
    SessionGone,
}
impl std::fmt::Display for PrefsUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrefsUpdateError::TooLarge(m) => write!(f, "{}", m),
            PrefsUpdateError::Io(e)       => write!(f, "{}", e),
            PrefsUpdateError::SessionGone => write!(f, "{}", SUBSCRIBE_SESSION_GONE),
        }
    }
}

/// r4 C1-5: the session that asked was revoked (password reset / change, disable, account
/// deletion) before its push write could commit.
pub const SUBSCRIBE_SESSION_GONE: &str = "Not authenticated";

fn check_list(name: &str, v: &[String], max_items: usize, max_len: usize) -> std::result::Result<(), PrefsUpdateError> {
    if v.len() > max_items {
        return Err(PrefsUpdateError::TooLarge(format!("Too many {} ({} — max {})", name, v.len(), max_items)));
    }
    if v.iter().any(|s| s.len() > max_len) {
        return Err(PrefsUpdateError::TooLarge(format!("An entry in {} is too long (max {} bytes)", name, max_len)));
    }
    Ok(())
}

/// Normalise a mask/nick list the way the client compares it: trimmed, lower-cased,
/// non-empty, de-duplicated (order kept).
fn norm_list(v: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    v.into_iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .collect()
}

fn norm_pm_protect(mut p: PmProtect) -> std::result::Result<PmProtect, PrefsUpdateError> {
    check_list("PM allow-list nicks", &p.allow, MAX_ALLOW_NICKS, MAX_NICK_LEN)?;
    p.allow = norm_list(p.allow);
    // 0 would mean "never first again" — clamp to the client's own range (1h..1y).
    p.cooldown_hours = p.cooldown_hours.clamp(1, 24 * 365);
    Ok(p)
}

impl NotifPrefs {
    /// What `GET /push/settings` returns: everything except the client-owned push
    /// filters (ignore / PM Protection). The browser keeps those in its own synced
    /// prefs and only ever WRITES them here; leaving them out of the GET means a
    /// stale cached 0.5.7 app.js — which PUTs back the whole object it last GOT —
    /// can never echo an old copy over a newer one.
    pub fn client_view(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(o) = v.as_object_mut() {
            o.remove("ignore");
            o.remove("pm_protect");
            o.remove("pm_protect_net");
        }
        v
    }

    /// Apply a validated patch: present fields replace the stored value, absent
    /// fields are kept. Validation happens before any field is touched, so a
    /// rejected patch leaves `self` unchanged.
    pub fn apply_patch(&mut self, p: NotifPrefsPatch) -> std::result::Result<(), PrefsUpdateError> {
        if let Some(v) = &p.muted_networks { check_list("muted networks", v, MAX_MUTED_NETWORKS, MAX_KEY_LEN)?; }
        if let Some(v) = &p.muted_channels { check_list("muted channels/PMs", v, MAX_MUTED_CHANNELS, MAX_KEY_LEN)?; }
        if let Some(v) = &p.ignore         { check_list("ignore masks", v, MAX_IGNORE_MASKS, MAX_MASK_LEN)?; }
        if let Some(t) = &p.trigger { if t.len() > 32 { return Err(PrefsUpdateError::TooLarge("Invalid trigger".into())); } }
        for s in [&p.dnd_start, &p.dnd_end].into_iter().flatten() {
            if s.len() > 16 { return Err(PrefsUpdateError::TooLarge("Invalid Do Not Disturb time".into())); }
        }
        let pm_protect = match p.pm_protect { Some(x) => Some(norm_pm_protect(x)?), None => None };
        let pm_protect_net = match p.pm_protect_net {
            Some(m) => {
                if m.len() > MAX_PM_NET {
                    return Err(PrefsUpdateError::TooLarge(format!("Too many per-network PM Protection overrides (max {})", MAX_PM_NET)));
                }
                let mut out = std::collections::HashMap::new();
                for (k, v) in m {
                    if k.len() > MAX_KEY_LEN { return Err(PrefsUpdateError::TooLarge("Invalid network id".into())); }
                    out.insert(k, norm_pm_protect(v)?);
                }
                Some(out)
            }
            None => None,
        };
        if let Some(v) = p.enabled        { self.enabled = v; }
        if let Some(v) = p.trigger        { self.trigger = v; }
        if let Some(v) = p.muted_networks { self.muted_networks = v; }
        if let Some(v) = p.muted_channels { self.muted_channels = v; }
        if let Some(v) = p.dnd            { self.dnd = v; }
        if let Some(v) = p.dnd_start      { self.dnd_start = v; }
        if let Some(v) = p.dnd_end        { self.dnd_end = v; }
        if let Some(v) = p.dnd_tz_offset  { self.dnd_tz_offset = v; }
        if let Some(v) = p.ignore         { self.ignore = norm_list(v); }
        if let Some(v) = pm_protect       { self.pm_protect = v; }
        if let Some(v) = pm_protect_net   { self.pm_protect_net = v; }
        Ok(())
    }
}

// ─── Push filters: /ignore + PM Protection (server-side mirror of app.js) ─────

/// IRC glob match (`*` = any run, `?` = any one char), case already folded by the
/// caller. Iterative with single-star backtracking: O(len(p)·len(t)) worst case,
/// and both inputs are length-capped (masks ≤ MAX_MASK_LEN, prefixes ≤ 512).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1; ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi); mark = ti; pi += 1;
        } else if let Some(s) = star {
            pi = s + 1; mark += 1; ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' { pi += 1; }
    pi == p.len()
}

/// Mirrors app.js isIgnored(nick, prefix): an exact (case-insensitive) nick match,
/// or a glob mask (one containing `!`, `@`, `*` or `?`) matched against the full
/// `nick!user@host` prefix when known, else against the bare nick. When only the
/// nick is known, a `nick!*@*`-style mask (all-wildcard user@host) matches on its
/// nick part.
pub fn is_ignored(masks: &[String], nick: &str, prefix: Option<&str>) -> bool {
    if masks.is_empty() || nick.is_empty() { return false; }
    let lnick = nick.to_lowercase();
    let lpfx: Option<String> = prefix.map(|p| p.to_lowercase()).filter(|p| !p.is_empty() && p.len() <= 512);
    for mask in masks {
        let m = mask.to_lowercase();
        if m == lnick { return true; }
        // Argon P1 notifications.rs:409: `?` is a wildcard too (`/ignore guest?`); no IRC
        // nick can contain `?`, so such a mask was never an exact-nick entry.
        if m.contains('!') || m.contains('@') || m.contains('*') || m.contains('?') {
            let target = lpfx.as_deref().unwrap_or(&lnick);
            if glob_match(&m, target) { return true; }
            // A mask with no `!`/`@` is a nick mask: also try it on the nick itself, or
            // `guest?` could never match `guest1!u@h` (`guest*` only did by accident).
            if lpfx.is_some() && !m.contains('!') && !m.contains('@') && glob_match(&m, &lnick) { return true; }
            if lpfx.is_none() {
                if let Some((np, rest)) = m.split_once('!') {
                    if !rest.is_empty() && rest.chars().all(|c| c == '*' || c == '@') && glob_match(np, &lnick) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// The last private line (a PRIVMSG to us, or a private NOTICE that app.js counts) from
/// (user, network, sender nick), noted in arrival order by the IRC read loop for EVERY such
/// line — live or replayed, whether or not a push is wanted for it, whatever the push
/// settings say right now.
///
/// R3-S: app.js decides PM Protection per device (`bp:<conn>:<nick>` in localStorage): the
/// first DM of a cooldown window is delivered, every later one is dropped. The server used to
/// note a "first" DM only inside `maybe_notify`, i.e. only while the account was away and only
/// for a DM that passed the mute / trigger / DND checks. A stranger whose first DM arrived
/// while the user was at the keyboard (delivered by the browser, never noted here) therefore
/// got a push for the next DM, which the browser dropped. The server cannot know each device's
/// own window, so it pushes only when it is certain that NO browser drops the line: when this
/// sender wrote nothing private at all for a whole cooldown (+ a grace for the browser's own
/// processing delay). A browser's window always starts at one of the lines noted here, so a
/// line the server pushes is a "first message" in every browser. The cost is the other
/// direction: a stranger who keeps writing more often than the cooldown is delivered once per
/// cooldown by the browser but not pushed again.
///
/// In-memory: after a restart of the web process the daemon's replay ring refills it (replayed
/// lines are noted too); a stranger whose earlier lines are older than the ring gets at most
/// one push.
fn pm_seen_state() -> &'static DashMap<String, Instant> {
    static STATE: OnceLock<DashMap<String, Instant>> = OnceLock::new();
    STATE.get_or_init(DashMap::new)
}
const MAX_PM_SEEN_KEYS: usize = 32768;
/// How long after a browser received a line it may still be stamping its PM Protection
/// window with its own clock (decrypt queue, a slow device). Only ever blocks more.
const PM_PROTECT_GRACE: Duration = Duration::from_secs(120);

fn pm_seen_key(username: &str, conn_id: &str, from: &str) -> String {
    format!("{}\u{0}{}\u{0}{}", username, conn_id, from.to_lowercase())
}

/// Note one private line from `from` (see `pm_seen_state`); returns the previous one's time.
fn note_private_line(username: &str, conn_id: &str, from: &str, now: Instant) -> Option<Instant> {
    let state = pm_seen_state();
    if state.len() > MAX_PM_SEEN_KEYS {
        // Bound the map: entries older than the longest window the client UI offers
        // (7 days) can no longer block anything shorter. If a flood of new nicks still
        // overfills it, drop the oldest quarter (those senders may get one extra push).
        let keep = Duration::from_secs(7 * 24 * 3600) + PM_PROTECT_GRACE;
        state.retain(|_, t| now.saturating_duration_since(*t) < keep);
        if state.len() > MAX_PM_SEEN_KEYS {
            let mut ages: Vec<Instant> = state.iter().map(|e| *e.value()).collect();
            ages.sort_unstable();
            let cut = ages[ages.len() / 4];
            state.retain(|_, t| *t > cut);
        }
    }
    let key = pm_seen_key(username, conn_id, from);
    match state.entry(key) {
        dashmap::mapref::entry::Entry::Occupied(mut e) => {
            let prev = *e.get();
            if now > prev { e.insert(now); }
            Some(prev)
        }
        dashmap::mapref::entry::Entry::Vacant(e) => { e.insert(now); None }
    }
}

/// Tests: whether a private line from `from` was noted (see `note_private_line`).
#[cfg(test)]
pub(crate) fn private_line_noted_for_test(username: &str, conn_id: &str, from: &str) -> bool {
    pm_seen_state().contains_key(&pm_seen_key(username, conn_id, from))
}

/// True when PM Protection says this DM must NOT be pushed. Settings: the per-network
/// override, else the global ones (app.js getPmSettings / isPmAllowedFor); disabled or
/// allow-listed → push; without deliver-first → never; otherwise only a line with no private
/// line from the same sender within the cooldown before it (`prev`, see `pm_seen_state`).
fn pm_protect_blocks(prefs: &NotifPrefs, conn_id: &str, from: &str, prev: Option<Instant>, now: Instant) -> bool {
    if !pm_protect_stranger(prefs, conn_id, from) { return false; }
    let s = pm_settings(prefs, conn_id);
    if s.off || !s.deliver_first { return true; }
    let cooldown = Duration::from_secs(u64::from(s.cooldown_hours.max(1)) * 3600) + PM_PROTECT_GRACE;
    prev.is_some_and(|p| now.saturating_duration_since(p) <= cooldown)
}

/// BUG5-B (P16): `nick` is on the PM protection allow list that applies on `conn_id` (the
/// network's own list when it overrides the global settings), whether or not protection is on.
pub(crate) fn pm_allow_listed(prefs: &NotifPrefs, conn_id: &str, nick: &str) -> bool {
    let lf = nick.to_lowercase();
    pm_settings(prefs, conn_id).allow.iter().any(|a| a.to_lowercase() == lf)
}

/// The PM Protection settings that apply on `conn_id`: the network's override, else the
/// global ones (app.js getPmSettings).
fn pm_settings<'a>(prefs: &'a NotifPrefs, conn_id: &str) -> &'a PmProtect {
    prefs.pm_protect_net.get(conn_id).unwrap_or(&prefs.pm_protect)
}

/// Whether PM Protection treats `nick` as a stranger on `conn_id`: protection is on there and
/// `nick` is not on the allow list that applies (app.js `pm.enabled && !isPmAllowedFor`).
/// Deliver-first is not part of it: it lets a stranger's first private message through, it
/// does not make them less of a stranger. Used for private lines (`pm_protect_blocks`) and for
/// CTCP key requests (e2e_bridge, which never lets a request count as that first message).
pub(crate) fn pm_protect_stranger(prefs: &NotifPrefs, conn_id: &str, nick: &str) -> bool {
    let s = pm_settings(prefs, conn_id);
    (s.enabled || s.off) && !pm_allow_listed(prefs, conn_id, nick)
}

/// Private messages are turned off on `conn_id` and `nick` is not on the allow list there.
pub(crate) fn pm_off_for(prefs: &NotifPrefs, conn_id: &str, nick: &str) -> bool {
    pm_settings(prefs, conn_id).off && !pm_allow_listed(prefs, conn_id, nick)
}

/// The automatic reply of "private messages off" is due for `from` (once an hour per sender
/// and network, at most 20 an hour per account: a crowd or a flood cannot make the account
/// spam IRC). Reserves the reply when it is due (`pm_off_reply_release` gives it back when
/// it was not sent after all).
fn pm_off_limits() -> &'static std::sync::Mutex<(std::collections::HashMap<String, Instant>, std::collections::HashMap<String, Vec<Instant>>)> {
    static LIMITS: std::sync::OnceLock<std::sync::Mutex<(std::collections::HashMap<String, Instant>, std::collections::HashMap<String, Vec<Instant>>)>> = std::sync::OnceLock::new();
    LIMITS.get_or_init(Default::default)
}
const PM_OFF_PER_SENDER: Duration = Duration::from_secs(3600);
const PM_OFF_PER_ACCOUNT: usize = 20;
fn pm_off_key(username: &str, conn_id: &str, from: &str) -> String { format!("{username}\n{conn_id}\n{}", from.to_lowercase()) }
pub(crate) fn pm_off_reply_due(username: &str, conn_id: &str, from: &str, now: Instant) -> bool {
    let key = pm_off_key(username, conn_id, from);
    let mut guard = pm_off_limits().lock().unwrap_or_else(|e| e.into_inner());
    let (sent, account) = &mut *guard;
    if sent.get(&key).is_some_and(|t| now.saturating_duration_since(*t) < PM_OFF_PER_SENDER) { return false; }
    let recent = account.entry(username.to_string()).or_default();
    recent.retain(|t| now.saturating_duration_since(*t) < PM_OFF_PER_SENDER);
    if recent.len() >= PM_OFF_PER_ACCOUNT { return false; }
    recent.push(now);
    if sent.len() > 4096 { sent.retain(|_, t| now.saturating_duration_since(*t) < PM_OFF_PER_SENDER); }
    sent.insert(key, now);
    true
}

/// The reply reserved at `at` by `pm_off_reply_due` was not sent after all (paced out, refused,
/// the setting changed meanwhile): the sender's hour and the account's count are given back.
pub(crate) fn pm_off_reply_release(username: &str, conn_id: &str, from: &str, at: Instant) {
    let key = pm_off_key(username, conn_id, from);
    let mut guard = pm_off_limits().lock().unwrap_or_else(|e| e.into_inner());
    let (sent, account) = &mut *guard;
    if sent.get(&key) == Some(&at) { sent.remove(&key); }
    if let Some(recent) = account.get_mut(username) {
        if let Some(i) = recent.iter().position(|t| *t == at) { recent.remove(i); }
    }
}

/// The automatic reply's words (plain, polite, says it is automatic and that nothing arrived).
pub(crate) fn pm_off_reply_text(own_nick: &str) -> String {
    format!("Automatic reply: {own_nick} has private messages turned off right now, so your message was not delivered. Feel free to say hi in a shared channel instead.")
}

/// Whether a private line from `from` may get the automatic reply at all: not a service
/// (NickServ, …), not a server, not a bouncer (*status) or ourselves.
pub(crate) fn pm_off_reply_allowed(from: &str, own_nick: &str) -> bool {
    !from.is_empty() && !from.contains('.') && !from.starts_with('*') && !is_service_nick(from)
        && !from.eq_ignore_ascii_case(own_nick)
}

/// PM Protection as the browser stores it in the account's synced preferences (`pmBlock`,
/// `pmCooldown`, `pmDeliverFirst`, `pmAllow`, `pmNet`; app.js buildPrefsPayload), in the push
/// engine's shape (as app.js _gatherPushFilters builds it). The push copy (`PUT /push/settings`)
/// exists only while push is on; the synced preferences always do. Only the PM Protection
/// fields are filled.
pub(crate) fn pm_prefs_from_synced(fields: &serde_json::Map<String, serde_json::Value>) -> NotifPrefs {
    use serde_json::Value;
    let nicks = |list: Option<&Value>| list.and_then(Value::as_array).map(|a| a.iter()
        .filter_map(Value::as_str).map(str::to_lowercase).collect::<Vec<_>>());
    let hours = |v: Option<&Value>| v.and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
        .filter(|h| *h > 0).map_or(24, |h| h.min(24 * 365) as u32);
    let global_allow = nicks(fields.get("pmAllow")).unwrap_or_default();
    let mut prefs = NotifPrefs::default();
    prefs.pm_protect = PmProtect {
        enabled: fields.get("pmBlock").and_then(Value::as_bool) == Some(true),
        cooldown_hours: hours(fields.get("pmCooldown")),
        deliver_first: fields.get("pmDeliverFirst").and_then(Value::as_bool) != Some(false),
        allow: global_allow.clone(),
        off: fields.get("pmOff").and_then(Value::as_bool) == Some(true),
    };
    if let Some(net) = fields.get("pmNet").and_then(Value::as_object) {
        for (conn_id, n) in net.iter().take(256) {
            if n.get("override").and_then(Value::as_bool) != Some(true) { continue; }
            prefs.pm_protect_net.insert(conn_id.clone(), PmProtect {
                enabled: n.get("enabled").and_then(Value::as_bool) == Some(true),
                cooldown_hours: hours(n.get("cooldown")),
                deliver_first: n.get("deliverFirst").and_then(Value::as_bool) != Some(false),
                // app.js isPmAllowedFor: an override without its own list uses the global one.
                allow: nicks(n.get("allowList")).unwrap_or_else(|| global_allow.clone()),
                off: n.get("off").and_then(Value::as_bool) == Some(true),
            });
        }
    }
    prefs
}

/// The push filters, as one decision: `Some(reason)` = do not push. `pm_prev` is what
/// `note_private_line` returned for this line (None for a channel line).
fn push_filter_reason(
    prefs: &NotifPrefs, conn_id: &str, from: &str,
    prefix: Option<&str>, is_dm: bool, pm_prev: Option<Instant>, now: Instant,
) -> Option<&'static str> {
    if is_ignored(&prefs.ignore, from, prefix) { return Some("sender is on the ignore list"); }
    if is_dm && pm_protect_blocks(prefs, conn_id, from, pm_prev, now) { return Some("PM Protection"); }
    None
}

// ─── One push per message (R3-S) ──────────────────────────────────────────────

/// What kind of chat line this is, as far as push is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LineWire {
    /// Ordinary text.
    Plain,
    /// E2E ciphertext (Signal DM, shared key). `piece` = the clear v3 piece descriptor of one
    /// line of a split message (`id/count`), None for a whole message or an older (v2) piece.
    Encrypted { piece: Option<String> },
    /// X3DH session setup (`[e2ex3dh]…`, whole or a fragment): never a message, never shown,
    /// and app.js does not count it for PM Protection either.
    Setup,
    /// The wire of a sealed reaction (`e2r1:` / `e2r1p:`). irc.rs hides those in an
    /// encrypted chat; one that reaches the push path anyway (not recognised as this
    /// account's encrypted chat, inventory unreadable) is shown as text, but never pushed.
    SealedReaction,
}

fn line_wire(text: &str) -> LineWire {
    if text.starts_with("[e2ex3dh]") { return LineWire::Setup; }
    if crate::reactions::sealed_wire(text).is_some() { return LineWire::SealedReaction; }
    if !e2e_wire_like(text) { return LineWire::Plain; }
    LineWire::Encrypted { piece: wire_piece(text) }
}

/// DSE-4-1: a v3 line carries its piece descriptor `s = [id, index, count]` in the clear
/// envelope (it is authenticated as AEAD data, not encrypted): in the Signal envelope
/// `{h, s, c}` after `[e2edm2]`, and in the shared-key envelope `{v:3, …, s}` after `sd8~`.
/// Only a line the server's own structure check accepts counts. Returns `id/count`.
fn wire_piece(text: &str) -> Option<String> {
    // R4: an f1 message (the server joins its fragments into one line; one that timed out
    // incomplete, or late fragments of it, carry the same clear id and count).
    if crate::e2e_frag::is_frag_text(text) {
        return crate::e2e_frag::parse_group(text).map(|g| format!("f1:{}/{}", g.id, g.count));
    }
    let body = text.strip_prefix("[e2edm2]").or_else(|| text.strip_prefix("sd8~"))?;
    if !crate::e2e_wire_structure_ok(text) { return None; }
    let env = crate::e2e_wire_json(body)?;
    if !crate::e2e_wire_piece_ok(env.get("s")) { return None; }
    let s = env.get("s")?.as_array()?;
    Some(format!("{}/{}", s.first()?.as_str()?, s.get(2)?.as_u64()?))
}

/// Pieces of split encrypted messages already seen, per (user, network, conversation,
/// sender, piece id): only the first piece of a message may push.
fn piece_state() -> &'static DashMap<String, Instant> {
    static STATE: OnceLock<DashMap<String, Instant>> = OnceLock::new();
    STATE.get_or_init(DashMap::new)
}
const MAX_PIECE_KEYS: usize = 16384;
/// A split message's pieces go out back to back (the client's send queue, ~0.5 s a line).
const PIECE_MEMORY: Duration = Duration::from_secs(15 * 60);

/// True for the first line of a split message seen (any index: piece 0 may have been lost).
fn first_piece(username: &str, conn_id: &str, conversation: &str, from: &str, piece: &str, now: Instant) -> bool {
    let state = piece_state();
    if state.len() > MAX_PIECE_KEYS {
        state.retain(|_, t| now.saturating_duration_since(*t) < PIECE_MEMORY);
        if state.len() > MAX_PIECE_KEYS { state.clear(); }
    }
    let key = format!("{}\u{0}{}\u{0}{}\u{0}{}\u{0}{}", username, conn_id, conversation.to_lowercase(), from.to_lowercase(), piece);
    match state.entry(key) {
        dashmap::mapref::entry::Entry::Occupied(mut e) => {
            if now.saturating_duration_since(*e.get()) < PIECE_MEMORY { false } else { e.insert(now); true }
        }
        dashmap::mapref::entry::Entry::Vacant(e) => { e.insert(now); true }
    }
}

/// After a push for a conversation, further lines from the same sender there push again only
/// after this long (measured from the push, so a steady stream still pushes once per window
/// and nothing that comes later is ever lost). Encrypted lines all read "🔒 Encrypted message"
/// and an older (v2) sender's split message has no visible piece marker; ordinary text that the
/// browser or another client split into several lines (up to 4, ~0.5 s apart) carries none
/// either, so for text the window is shorter: it catches the pieces of one long line while a
/// question typed a little later still gets its own preview.
const COALESCE_ENCRYPTED: Duration = Duration::from_secs(10);
const COALESCE_PLAIN: Duration = Duration::from_secs(5);

fn burst_state() -> &'static DashMap<String, Instant> {
    static STATE: OnceLock<DashMap<String, Instant>> = OnceLock::new();
    STATE.get_or_init(DashMap::new)
}
const MAX_BURST_KEYS: usize = 16384;

/// Claim the push for this line, or None when a push for the same sender in the same
/// conversation went out less than `window` before (by arrival time, so lines that the
/// detached push tasks happen to handle out of order still coalesce).
fn claim_burst(username: &str, conn_id: &str, conversation: &str, from: &str, arrival: Instant, window: Duration) -> bool {
    let state = burst_state();
    if state.len() > MAX_BURST_KEYS {
        state.retain(|_, t| arrival.saturating_duration_since(*t) < COALESCE_ENCRYPTED);
        if state.len() > MAX_BURST_KEYS { state.clear(); }
    }
    let key = format!("{}\u{0}{}\u{0}{}\u{0}{}", username, conn_id, conversation.to_lowercase(), from.to_lowercase());
    match state.entry(key) {
        dashmap::mapref::entry::Entry::Occupied(mut e) => {
            let last = *e.get();
            let gap = if arrival >= last { arrival - last } else { last - arrival };
            if gap < window { false } else { e.insert(arrival.max(last)); true }
        }
        dashmap::mapref::entry::Entry::Vacant(e) => { e.insert(arrival); true }
    }
}

/// A highlight-only push dropped before it went out (see `send_push_raw`): its sender's window
/// is released, so a real mention right after it is not held back by a push nobody received.
fn release_burst(username: &str, conn_id: &str, conversation: &str, from: &str) {
    let key = format!("{}\u{0}{}\u{0}{}\u{0}{}", username, conn_id, conversation.to_lowercase(), from.to_lowercase());
    burst_state().remove(&key);
}

/// Mirrors app.js `_isServiceNick`: services and bouncer (`*status`) notices are never
/// private messages for PM Protection.
fn is_service_nick(nick: &str) -> bool {
    const SERVICES: [&str; 16] = ["nickserv", "chanserv", "memoserv", "operserv", "hostserv", "botserv", "saslserv",
        "helpserv", "groupserv", "infoserv", "statserv", "authserv", "alis", "global", "q", "x"];
    let n = nick.to_lowercase();
    SERVICES.contains(&n.as_str()) || n.starts_with('*')
}

fn is_channel_name(target: &str) -> bool { target.starts_with(['#', '&', '+', '!']) }

/// One chat line from someone else, as the IRC read loop hands it over (see
/// `NotificationManager::incoming`).
#[derive(Debug, Clone, Copy)]
pub struct IncomingChat<'a> {
    pub username:     &'a str,
    /// Our nick on this network (mentions).
    pub user_nick:    &'a str,
    pub conn_id:      &'a str,
    pub net_label:    &'a str,
    /// Where the line is shown: the channel, or the sender's nick for a private line.
    pub conversation: &'a str,
    pub from:         &'a str,
    pub prefix:       Option<&'a str>,
    /// The text (an ACTION's without its CTCP wrapper).
    pub text:         &'a str,
    pub ts:           i64,
    /// A NOTICE: counted for PM Protection (as app.js does), never pushed.
    pub notice:       bool,
    /// First time this web process handles the line (not a replay): may push.
    pub push_ok:      bool,
    /// No CryptIRC session of the account is active (none connected, or all idle).
    pub away:         bool,
    /// The line's log id (0 when not logged): a tap on its notification finds exactly this line.
    pub msg_id:       u64,
}

/// What the read loop learned about a line, in arrival order, for the detached push task.
#[derive(Debug, Clone, Copy)]
pub struct LineNote {
    arrival: Instant,
    /// PM Protection: the previous private line from this sender (`note_private_line`).
    pm_prev: Option<Instant>,
    /// Never push this line, and why.
    skip:    Option<&'static str>,
}

/// A push decision still to be made (prefs are on disk), detached from the read loop.
///
/// R4FX-S (REVIEW-R4-B T-1): one account's decisions are made one at a time, in the order the
/// lines arrived — `incoming` (called in arrival order) gives each a ticket, and `submit` hands
/// it to the account's push queue, which decides ticket after ticket whatever order the
/// submissions come in. "One push per burst" then always pushes the burst's first line, and a
/// decision reads the prefs only after every earlier line's decision was made. Delivery (the
/// HTTP fan-out) runs detached, so a slow push service never holds up the next decision.
pub struct PendingPush {
    manager:      Arc<NotificationManager>,
    username:     String,
    ticket:       u64,
    job:          Option<PushJob>,
}

struct PushJob {
    user_nick:    String,
    conn_id:      String,
    net_label:    String,
    conversation: String,
    from:         String,
    prefix:       Option<String>,
    text:         String,
    ts:           i64,
    msg_id:       u64,
    note:         LineNote,
}

/// One account's push decisions, by ticket (see PendingPush).
#[derive(Default)]
struct PushQueue {
    next_ticket: u64,
    next_run:    u64,
    /// Submitted tickets; None = dropped without a decision (skipped).
    ready:       std::collections::BTreeMap<u64, Option<PushJob>>,
    running:     bool,
}

impl PendingPush {
    /// Queue the decision (returns at once; see the type's notes).
    pub fn submit(mut self) {
        let job = self.job.take();
        self.manager.enqueue_push(&self.username, self.ticket, job);
    }
}

impl Drop for PendingPush {
    /// Never decided (not submitted): its turn is skipped, so later lines are not held up.
    fn drop(&mut self) {
        if self.job.is_some() { self.manager.enqueue_push(&self.username, self.ticket, None); }
    }
}

/// Note one line (no I/O, no await: called from the IRC read loop, so lines are noted in the
/// order they arrived).
fn note_line(chat: &IncomingChat<'_>, now: Instant) -> LineNote {
    let wire = line_wire(chat.text);
    // ("status" is the server window, except for a private line from the user named "status",
    // which the app shows and counts in that person's own chat.)
    let private = !is_channel_name(chat.conversation) && (chat.conversation != "status" || chat.from.eq_ignore_ascii_case("status"))
        && !chat.from.is_empty() && chat.from != "*"
        && !(chat.notice && (is_service_nick(chat.from) || chat.from.contains('.')));
    // app.js counts every private line it shows, except X3DH setup (never shown).
    let pm_prev = if private && wire != LineWire::Setup { note_private_line(chat.username, chat.conn_id, chat.from, now) } else { None };
    let skip = if chat.notice {
        Some("a notice")
    } else {
        match &wire {
            LineWire::Setup => Some("encryption setup, not a message"),
            LineWire::SealedReaction => Some("a sealed reaction"),
            LineWire::Encrypted { piece: Some(id) } if chat.push_ok
                && !first_piece(chat.username, chat.conn_id, chat.conversation, chat.from, id, now) => Some("a later piece of a split message"),
            _ => None,
        }
    };
    LineNote { arrival: now, pm_prev, skip }
}

// ─── Notification manager ─────────────────────────────────────────────────────

pub struct NotificationManager {
    data_dir:     String,
    vapid_keys:   VapidKeys,
    /// One async mutex per username, guarding the read-modify-write of that
    /// user's push/{username}.json and notif_prefs/{username}.json. Mirrors
    /// upload::user_record_lock so concurrent subscribe / dead-endpoint prune /
    /// pref writes cannot lose each other's updates (#21-style RMW race).
    user_locks:   DashMap<String, Arc<Mutex<()>>>,
    /// Tests: when set, a push decided by `maybe_notify_noted` lands here instead of being sent.
    #[cfg(test)]
    test_outbox:  std::sync::Mutex<Option<Vec<serde_json::Value>>>,
    /// R4FX-S: each account's push decisions, in arrival order (see PendingPush).
    push_queues:  DashMap<String, Arc<std::sync::Mutex<PushQueue>>>,
    /// PM Protection as the account's synced preferences last showed it (`note_synced_pm`),
    /// for decisions made while the vault is locked (see `synced_pm_fallback`).
    synced_pm:    DashMap<String, NotifPrefs>,
    /// The account's own highlight words (synced preferences `highlightWords`), read while the
    /// vault is open and kept in memory only, never written anywhere (see `note_highlight_words`).
    highlight_words: DashMap<String, Arc<Vec<String>>>,
    /// Per account: how many times its highlight words were dropped for a vault lock, and the
    /// preferences revision they were last taken from (a read that started before a lock, or
    /// that is older than what was already taken — a save overtook it — is not kept), and a
    /// digest of the words themselves (a highlight-only push goes out only while it is the same).
    highlight_gen: DashMap<String, (u64, u64, u64)>,
}

/// Which networks PM Protection is on for, as last seen in the account's synced preferences:
/// written next to the push prefs (no allow list, no nicks), so a web restart with the vault
/// still locked does not forget that protection is on (see `synced_pm_fallback`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PmGuardFlags {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    net: std::collections::BTreeMap<String, bool>,
    /// "Turn off private messages" (globally / per network): nothing from strangers is pushed
    /// while the settings cannot be read either.
    #[serde(default)]
    off: bool,
    #[serde(default)]
    net_off: std::collections::BTreeMap<String, bool>,
}

impl PmGuardFlags {
    fn of(p: &NotifPrefs) -> Self {
        PmGuardFlags { enabled: p.pm_protect.enabled, net: p.pm_protect_net.iter().map(|(k, v)| (k.clone(), v.enabled)).collect(),
            off: p.pm_protect.off, net_off: p.pm_protect_net.iter().map(|(k, v)| (k.clone(), v.off)).collect() }
    }
    fn prefs(&self) -> NotifPrefs {
        let mut p = NotifPrefs::default();
        p.pm_protect.enabled = self.enabled;
        p.pm_protect.off = self.off;
        for (conn_id, enabled) in &self.net {
            let off = self.net_off.get(conn_id).copied().unwrap_or(false);
            p.pm_protect_net.insert(conn_id.clone(), PmProtect { enabled: *enabled, off, ..PmProtect::default() });
        }
        p
    }
}

impl NotificationManager {
    pub fn new(data_dir: &str, vapid_keys: VapidKeys) -> Self {
        std::fs::create_dir_all(format!("{}/push", data_dir)).ok();
        std::fs::create_dir_all(format!("{}/notif_prefs", data_dir)).ok();
        Self {
            data_dir: data_dir.to_string(),
            vapid_keys,
            user_locks: DashMap::new(),
            #[cfg(test)]
            test_outbox: std::sync::Mutex::new(None),
            push_queues: DashMap::new(),
            synced_pm: DashMap::new(),
            highlight_words: DashMap::new(),
            highlight_gen: DashMap::new(),
        }
    }

    fn push_queue(&self, username: &str) -> Arc<std::sync::Mutex<PushQueue>> {
        self.push_queues.entry(username.to_string()).or_default().clone()
    }

    /// Hand ticket `ticket`'s decision (None: skipped) to `username`'s push queue and start its
    /// worker when the next ticket in line is there.
    fn enqueue_push(self: &Arc<Self>, username: &str, ticket: u64, job: Option<PushJob>) {
        let queue = self.push_queue(username);
        let start = {
            let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
            q.ready.insert(ticket, job);
            let start = !q.running && q.ready.contains_key(&q.next_run);
            if start { q.running = true; }
            start
        };
        if !start { return; }
        let (manager, username) = (Arc::clone(self), username.to_string());
        tokio::spawn(async move {
            loop {
                let job = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    let next = q.next_run;
                    match q.ready.remove(&next) {
                        Some(job) => { q.next_run += 1; job }
                        None => { q.running = false; return; }
                    }
                };
                let Some(job) = job else { continue };
                // A panic in one decision must not stop the account's queue for good.
                let decided = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(manager.maybe_notify_noted(&username,
                    &job.user_nick, &job.conn_id, &job.net_label, &job.conversation, &job.from, job.prefix.as_deref(), &job.text, job.ts, job.msg_id, job.note))).await;
                if let Ok(Some(payload)) = decided {
                    let (manager, username) = (Arc::clone(&manager), username.clone());
                    tokio::spawn(async move { manager.deliver(&username, payload).await });
                }
            }
        });
    }

    /// Tests: wait (bounded) until every account's push queue has decided everything submitted.
    #[cfg(test)]
    pub(crate) async fn settled(&self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let busy = self.push_queues.iter().any(|q| {
                let q = q.value().lock().unwrap_or_else(|e| e.into_inner());
                q.running || !q.ready.is_empty() || q.next_run != q.next_ticket
            });
            if !busy || std::time::Instant::now() > deadline { return; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Acquire (creating if needed) the per-user RMW lock.
    fn user_lock(&self, username: &str) -> Arc<Mutex<()>> {
        self.user_locks
            .entry(username.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// r9 (astra P4 resetpass.sh:717): the per-user lock AND the shared account lock
    /// (auth.rs ADMIN_LOCK_FILE). resetpass.sh deletes push/<user>.json and notif_prefs/<user>.json
    /// while it holds that lock exclusively — after it has stamped sessions_valid_after — so a
    /// writer holding it shared either finishes before the script starts (and the script deletes
    /// what it wrote) or starts after the script is done (and its session check, made under this
    /// lock, sees the revocation). The in-process mutex alone could not see the script. Same
    /// order as auth.rs lock_with_admin: the mutex is never held while waiting for the script.
    async fn lock_user_and_account(&self, username: &str)
        -> Result<(tokio::sync::OwnedMutexGuard<()>, crate::auth::AdminFileLock)>
    {
        let m = self.user_lock(username);
        let g = Arc::clone(&m).lock_owned().await;
        if let Some(held) = crate::auth::admin_lock_try_shared_in(&self.data_dir) { return Ok((g, held)); }
        drop(g);
        let held = crate::auth::admin_lock_shared_in(&self.data_dir).await?;
        Ok((m.lock_owned().await, held))
    }

    /// Persist a JSON value to `path` via temp-file + atomic rename so a crash
    /// mid-write cannot truncate the file and a concurrent reader never observes
    /// a partial file. Tightens perms after rename (push endpoints / muted lists
    /// are privacy-sensitive, #7). Returns the write result.
    async fn write_json_atomic<T: Serialize>(path: &std::path::Path, value: &T) -> Result<()> {
        let json = serde_json::to_string_pretty(value)?;
        let tmp = path.with_extension("json.tmp");
        // Create the temp file 0600 atomically (#101): the staged file holds the
        // same privacy-sensitive data (push endpoints / muted lists, #7), so it
        // must never be world-readable even for the instant before the rename.
        if write_secret_file_async(&tmp, json.as_bytes()).await.is_ok() {
            if tokio::fs::rename(&tmp, path).await.is_err() {
                // Rename can fail across some filesystems; fall back to direct write.
                write_secret_file_async(path, json.as_bytes()).await?;
                let _ = tokio::fs::remove_file(&tmp).await;
            }
        } else {
            // Could not stage the temp file; write directly so we still persist.
            write_secret_file_async(path, json.as_bytes()).await?;
        }
        Ok(())
    }

    /// Tests: collect decided pushes instead of sending them.
    #[cfg(test)]
    pub(crate) fn capture_pushes(&self) { *self.test_outbox.lock().unwrap() = Some(Vec::new()); }
    /// Tests: the pushes decided so far (`capture_pushes`).
    #[cfg(test)]
    pub(crate) fn captured_pushes(&self) -> Vec<serde_json::Value> {
        self.test_outbox.lock().unwrap().clone().unwrap_or_default()
    }

    pub fn vapid_public_key(&self) -> &str {
        &self.vapid_keys.public_key
    }

    // ── Subscriptions ─────────────────────────────────────────────────────────

    /// `still_authorized` (r4 C1-5, codex P1 notifications.rs:543): re-checked UNDER the
    /// per-user lock, after the endpoint's DNS resolution (which an attacker's name server can
    /// stall). The route passes "the caller's session still validates". A password reset /
    /// change / disable / deletion revokes the sessions and then purges the stored
    /// subscriptions under this same lock (purge_user), so a subscribe that was admitted
    /// before the revocation can no longer write its endpoint back afterwards. Refused with
    /// SUBSCRIBE_SESSION_GONE (the route answers 401).
    pub async fn save_subscription(&self, username: &str, sub: PushSubscription, still_authorized: impl FnOnce() -> bool) -> Result<()> {
        // r5 (codex P1 notifications.rs:1246): admission BEFORE the endpoint's DNS lookup — at
        // most SUBSCRIBE_INFLIGHT_PER_USER validations of one account at a time (and every
        // lookup is bounded process-wide and by a deadline, see resolve_push_host).
        let _inflight = SubscribeInFlight::acquire(username).ok_or_else(|| anyhow::anyhow!(SUBSCRIBE_BUSY))?;
        // #83: the endpoint is a client-supplied outbound URL that send_push will
        // POST to. Without validation an authenticated user could register an
        // internal target and turn the server into a blind-SSRF probe. Require
        // https and reject loopback/private/link-local/internal hosts.
        validate_push_endpoint(username, &sub.endpoint).await?;

        // Serialize the load→mutate→write window per user so a concurrent
        // subscribe and a notify-time dead-endpoint prune cannot clobber each
        // other (last-writer-wins data loss).
        let _locks = self.lock_user_and_account(username).await?;   // r9
        if !still_authorized() { bail!(SUBSCRIBE_SESSION_GONE); }

        let mut subs = self.load_subscriptions(username).await;
        // Replace existing subscription with same endpoint
        subs.retain(|s| s.endpoint != sub.endpoint);
        // #83: cap subscriptions per user so the endpoint store cannot grow
        // unbounded (each becomes an outbound POST target on every push).
        if subs.len() >= MAX_SUBSCRIPTIONS_PER_USER {
            // Drop the oldest to make room for the newest device.
            subs.remove(0);
        }
        subs.push(sub);
        let path = self.subs_path(username);
        Self::write_json_atomic(&path, &subs).await // push endpoints are privacy-sensitive (#7)
    }

    pub async fn remove_subscription(&self, username: &str, endpoint: &str) -> Result<()> {
        // r9: a prune that read the file before resetpass.sh deleted it would write the rest back.
        let _locks = self.lock_user_and_account(username).await?;

        let mut subs = self.load_subscriptions(username).await;
        let before = subs.len();
        subs.retain(|s| s.endpoint != endpoint);
        // r4 C1-5: nothing to remove → write nothing. A dead-endpoint prune that ran across a
        // purge_user used to re-create an (empty) push file for a purged / deleted account.
        if subs.len() == before { return Ok(()); }
        let path = self.subs_path(username);
        Self::write_json_atomic(&path, &subs).await // push endpoints are privacy-sensitive (#7)
    }

    /// r4 C1-5: remove the user's push subscriptions AND notification prefs, under the same
    /// per-user lock every subscription / prefs write takes. Used on password reset, password
    /// change, admin disable and account deletion (after their sessions were revoked).
    pub async fn purge_user(&self, username: &str) {
        let lock = self.user_lock(username);
        let _guard = lock.lock().await;
        let _ = tokio::fs::remove_file(self.subs_path(username)).await;
        let _ = tokio::fs::remove_file(self.prefs_path(username)).await;
        let _ = tokio::fs::remove_file(self.pm_guard_path(username)).await;
        self.synced_pm.remove(username);
        self.highlight_words.remove(username);
        self.highlight_gen.remove(username);
    }

    pub async fn load_subscriptions(&self, username: &str) -> Vec<PushSubscription> {
        let path = self.subs_path(username);
        let Ok(json) = tokio::fs::read_to_string(&path).await else { return vec![]; };
        match serde_json::from_str(&json) {
            Ok(subs) => subs,
            Err(e) => {
                // Do NOT silently default to empty (#116): a corrupt/forward-incompatible
                // file would otherwise look like "no subscriptions" and the cause would be
                // invisible. Surface it so it can be diagnosed, then degrade to empty.
                warn!("Failed to parse push subscriptions for {}: {}", username, e);
                vec![]
            }
        }
    }

    // ── Preferences ───────────────────────────────────────────────────────────

    pub async fn load_prefs(&self, username: &str) -> NotifPrefs {
        let path = self.prefs_path(username);
        let Ok(json) = tokio::fs::read_to_string(&path).await else {
            return NotifPrefs {
                enabled: false,
                trigger: "mentions_and_dms".to_string(),
                ..Default::default()
            };
        };
        match serde_json::from_str(&json) {
            Ok(prefs) => prefs,
            Err(e) => {
                // Surface parse failures rather than silently defaulting (#116). A
                // default NotifPrefs has enabled=false, so a corrupt file safely
                // disables notifications — but the operator gets told why.
                warn!("Failed to parse notification prefs for {}: {}", username, e);
                NotifPrefs::default()
            }
        }
    }

    #[allow(dead_code)] // kept for API stability; the PUT route now uses update_prefs
    pub async fn save_prefs(&self, username: &str, prefs: &NotifPrefs) -> Result<()> {
        let lock = self.user_lock(username);
        let _guard = lock.lock().await;

        let path = self.prefs_path(username);
        Self::write_json_atomic(&path, prefs).await // muted-channel list leaks metadata (#7)
    }

    /// Merge a partial update into the stored prefs under the per-user lock
    /// (load → apply_patch → atomic write), so concurrent PUTs from two devices
    /// each change only the fields they sent.
    /// `still_authorized`: re-checked under the lock, like save_subscription (r4 C1-5), so a
    /// PUT admitted before a reset / deletion can't re-create the purged prefs file.
    pub async fn update_prefs(&self, username: &str, patch: NotifPrefsPatch, still_authorized: impl FnOnce() -> bool) -> std::result::Result<(), PrefsUpdateError> {
        let _locks = self.lock_user_and_account(username).await.map_err(PrefsUpdateError::Io)?;   // r9
        if !still_authorized() { return Err(PrefsUpdateError::SessionGone); }
        let mut prefs = self.load_prefs(username).await;
        prefs.apply_patch(patch)?;
        let path = self.prefs_path(username);
        Self::write_json_atomic(&path, &prefs).await.map_err(PrefsUpdateError::Io)
    }

    // ── Send notification ─────────────────────────────────────────────────────

    /// R3-S: called by the IRC read loop for every chat line (PRIVMSG, ACTION, or a NOTICE)
    /// from someone else that reaches a conversation — live or replayed, whether the account
    /// is away or not — synchronously, so lines are noted in the order they arrived. Notes what
    /// PM Protection and "one push per message" need, and returns the push decision to run
    /// detached when this line may push (first seen, the account away).
    pub fn incoming(self: &Arc<Self>, chat: IncomingChat<'_>) -> Option<PendingPush> {
        let note = note_line(&chat, Instant::now());
        if !(chat.push_ok && chat.away) || chat.notice { return None; }
        if let Some(reason) = note.skip {
            debug!("Push skipped for {}: {}", chat.username, reason);
            return None;
        }
        // The ticket is taken here, in arrival order (see PendingPush).
        let ticket = {
            let queue = self.push_queue(chat.username);
            let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
            q.next_ticket += 1;
            q.next_ticket - 1
        };
        Some(PendingPush {
            manager: Arc::clone(self), username: chat.username.to_string(), ticket,
            job: Some(PushJob {
                user_nick: chat.user_nick.to_string(),
                conn_id: chat.conn_id.to_string(), net_label: chat.net_label.to_string(),
                conversation: chat.conversation.to_string(), from: chat.from.to_string(),
                prefix: chat.prefix.map(str::to_string), text: chat.text.to_string(), ts: chat.ts, msg_id: chat.msg_id, note,
            }),
        })
    }

    /// Decides whether to push one incoming line based on prefs. Kept for callers that
    /// don't have the sender's prefix; host-based ignore masks then match on the nick only
    /// (see `is_ignored`). The line is noted here (see `incoming`).
    #[allow(dead_code)]
    pub async fn maybe_notify(
        self: &Arc<Self>,
        username:  &str,
        user_nick: &str,
        conn_id:   &str,
        net_label: &str,
        target:    &str,
        from:      &str,
        text:      &str,
        ts:        i64,
    ) {
        let chat = IncomingChat { username, user_nick, conn_id, net_label, conversation: target, from, prefix: None,
            text, ts, notice: false, push_ok: true, away: true, msg_id: 0 };
        if let Some(push) = self.incoming(chat) { push.submit(); }
    }

    /// The push decision for a line `incoming` noted, with the sender's full
    /// `nick!user@host` prefix so `nick!*@host`-style ignore masks apply to push exactly as
    /// they do in the app.
    async fn maybe_notify_noted(
        &self,
        username:  &str,
        user_nick: &str,
        conn_id:   &str,
        net_label: &str,
        target:    &str,
        from:      &str,
        prefix:    Option<&str>,
        text:      &str,
        ts:        i64,
        msg_id:    u64,
        note:      LineNote,
    ) -> Option<String> {
        if note.skip.is_some() { return None; }
        // #117/#11: `prefs.enabled` is the cheapest gate, but it lives on disk.
        // We still must read prefs to know it; what we MUST avoid is the SECOND
        // disk read (subscriptions) plus the whole payload build + fan-out when
        // nothing is enabled. The early returns below short-circuit before the
        // subscription read for every disabled/muted/non-matching message (the
        // overwhelmingly common case on a busy channel).
        let prefs = self.load_prefs(username).await;
        if !prefs.enabled { return None; }

        // Check muted network
        if prefs.muted_networks.contains(&conn_id.to_string()) { return None; }
        // Check muted channel. Case-INSENSITIVE: IRC channel names (and nicks for
        // DM keys) are case-insensitive, and the client may store a mute key in a
        // different case than the wire target (a ZNC bouncer can echo a channel in
        // a different case than the JOIN, and DM mute keys are lowercased client-side).
        let chan_key = format!("{}/{}", conn_id, target);
        if prefs.muted_channels.iter().any(|c| c.eq_ignore_ascii_case(&chan_key)) { return None; }

        let is_dm      = !target.starts_with(['#', '&', '+', '!']);
        let mut is_mention = text_mentions_nick(text, user_nick);
        // The account's own highlight words count as a mention, as they do inside the app
        // (app.js checkMention), where the choice depends on one. Never in an encrypted chat:
        // not inside an encrypted line's wire text (a short word could turn up inside the
        // ciphertext), and not a readable line in a chat this account encrypts either (looked
        // up only when a word matched).
        let needs_mention = match prefs.trigger.as_str() {
            "all_messages" | "dms_only" => false,
            "mentions_only" => true,
            _ => !is_dm,
        };
        // The unlock session the words were read in, taken together with the match: a lock
        // (and a new unlock) while the chat is looked up ends it, and the push goes nowhere.
        let mut highlight_only = None;
        let mark = self.highlight_mark(username);
        // (The exact encryption wire forms only: a plain line that merely starts with "[e2e" is
        // matched, as the app matches it.)
        if needs_mention && !is_mention && !e2e_wire_exact(text) && self.highlight_hit(username, text)
            && !chat_is_encrypted(username, conn_id, target).await
            && !vault_locked(username) {
            // Words changed while the chat was looked up (same unlock session): the line is
            // checked against the words as they are now, not dropped for the change itself.
            let now = self.highlight_mark(username);
            if now == mark || (now.0 == mark.0 && self.highlight_hit(username, text)) {
                is_mention = true;
                highlight_only = Some(now);
            }
        }

        let should_notify = match prefs.trigger.as_str() {
            "all_messages"      => true,
            "mentions_only"     => is_mention,
            "dms_only"          => is_dm,
            "mentions_and_dms"  => is_mention || is_dm,
            _                   => is_mention || is_dm,
        };

        if !should_notify { return None; }

        // Honor Do Not Disturb / scheduled quiet hours (fix: DND was client-only, so
        // mobile push ignored it and fired during quiet hours — exactly when the app
        // is idle/closed and push actually sends). Server-authoritative now: the
        // client syncs its DND state + TZ offset into notif_prefs. Scoped to
        // DM/mention pushes; test/monitor sends are intentionally exempt.
        if dnd_active_now(&prefs) {
            return None;
        }

        // /ignore + PM Protection (previously client-only, so an ignored user or a
        // PM-Protection-dropped stranger still reached the lock screen while the app
        // was closed). The PM Protection state is noted for every private line by
        // `incoming` (R3-S), not here: app.js counts the lines it shows whatever the
        // push settings, so a "first message" must not depend on them either.
        if let Some(reason) = push_filter_reason(&prefs, conn_id, from, prefix, is_dm, note.pm_prev, note.arrival) {
            debug!("Push suppressed for {}: {}", username, reason);
            return None;
        }

        // R3-S: one push per burst from one sender in one conversation (see COALESCE_*).
        // After every filter, so only a push that really goes out starts a window.
        // (The encrypted interval for the exact wire forms only: a plain line that merely starts
        // like one is a plain line.)
        let window = if e2e_wire_exact(text) { COALESCE_ENCRYPTED } else { COALESCE_PLAIN };
        if !claim_burst(username, conn_id, target, from, note.arrival, window) {
            debug!("Push for {} coalesced with the previous one from the same sender", username);
            return None;
        }

        // #11: per-user rate limit BEFORE any subscription read / fan-out, so a
        // flood of matching messages cannot drive unbounded outbound POSTs.
        if !rate_limit_allow(username) {
            warn!("Push rate limit hit for {} — dropping notification", username);
            return None;
        }

        let mut payload = push_payload(conn_id, net_label, target, from, text, ts, is_dm, vault_locked(username));
        if msg_id > 0 { payload["msg_id"] = serde_json::json!(msg_id); }   // (a tap finds exactly this line)
        // Only a highlight word made this push: dropped at sending time if the vault is locked
        // by then (the words are gone with the key). The mark never leaves the server.
        // (With the words' revision: a change of the words since, or of anything saved with them,
        // drops it too.)
        if let Some((session, rev)) = highlight_only {
            payload[HIGHLIGHT_ONLY] = serde_json::json!([session, rev]);
            // (The line, to check it again against the words as they are when it goes out; kept
            // on the server only, removed with the mark.)
            payload[HIGHLIGHT_TEXT] = serde_json::json!(text);
        }

        #[cfg(test)]
        if let Some(outbox) = self.test_outbox.lock().unwrap().as_mut() { outbox.push(payload); return None; }
        Some(payload.to_string())
    }

    /// Deliver a decided push (detached from the account's push queue, see PendingPush).
    async fn deliver(&self, username: &str, payload: String) {
        let subs = self.load_subscriptions(username).await;
        if subs.is_empty() { debug!("Push for {}: no subscriptions", username); return; }

        // #11: send to all (up to MAX_SUBSCRIPTIONS_PER_USER) endpoints
        // CONCURRENTLY under a single aggregate deadline, instead of sequential
        // awaits. A slow endpoint no longer serializes behind the others, and the
        // whole batch can never outlive FANOUT_DEADLINE.
        let stale = self.fan_out(username, &subs, &payload).await;

        // Prune endpoints the push service reported as gone (410/404). Status-code
        // driven (#116), collected by the concurrent send above.
        for endpoint in &stale {
            let _ = self.remove_subscription(username, endpoint).await;
        }
    }

    /// Send `payload` to every subscription concurrently under an aggregate
    /// deadline (#11). Returns the endpoints the push service reported as gone
    /// (410/404) so the caller can prune them (#116). Shared by maybe_notify /
    /// monitor / test sends so all three fan out identically.
    async fn fan_out(
        &self,
        username: &str,
        subs: &[PushSubscription],
        payload: &str,
    ) -> Vec<String> {
        let sends = subs.iter().map(|sub| async move {
            match self.send_push(username, sub, payload).await {
                Ok(()) => None,
                Err(PushSendError::Gone) => {
                    warn!("Push endpoint gone for {}, pruning", username);
                    Some(sub.endpoint.clone())
                }
                Err(PushSendError::Other(e)) => {
                    warn!("Push send failed for {}: {}", username, e);
                    None
                }
            }
        });

        match tokio::time::timeout(FANOUT_DEADLINE, futures_util::future::join_all(sends)).await {
            Ok(results) => results.into_iter().flatten().collect(),
            Err(_) => {
                // Aggregate deadline hit: some endpoints were black-holing. Do NOT
                // prune anything (a timeout is not proof the subscription is gone).
                warn!("Push fan-out for {} exceeded {:?}; some sends abandoned", username, FANOUT_DEADLINE);
                vec![]
            }
        }
    }

    pub async fn send_monitor_notification(&self, username: &str, nick: &str, status: &str) {
        // #23: monitor pushes are client-triggered (MonitorPush WS msg) and each
        // fans out one signed web-push per endpoint. Route through the SAME
        // per-user rate limit as maybe_notify so a MonitorPush flood (across
        // sockets) cannot drive unbounded outbound POSTs / self-spam devices.
        // Every open page reports the same change: one push per nick and status a minute; Do Not
        // Disturb and push turned off apply too. (Checked before the shared push allowance is
        // charged, so duplicates do not use up the allowance chat pushes need.)
        // (Settings first: an alert held back by Do Not Disturb does not use up the minute.)
        let prefs = self.load_prefs(username).await;
        if !prefs.enabled || dnd_active_now(&prefs) { return; }
        if !monitor_push_due(username, nick, status, std::time::Instant::now()) { return; }
        if !rate_limit_allow(username) {
            warn!("Push rate limit hit for {} — dropping monitor notification", username);
            return;
        }
        let subs = self.load_subscriptions(username).await;
        if subs.is_empty() { return; }
        let icon = if status == "online" { "🟢" } else { "🔴" };
        let payload = serde_json::json!({
            "title": format!("CryptIRC — Monitor"),
            "body": format!("{} {} is {}", icon, nick, status),
            "tag": format!("monitor-{}", nick.to_lowercase()),
        }).to_string();
        let stale = self.fan_out(username, &subs, &payload).await;
        for endpoint in &stale {
            let _ = self.remove_subscription(username, endpoint).await;
        }
    }

    pub async fn send_test_notification(&self, username: &str) {
        // #23: gate the test send through the shared per-user push rate limit too
        // so every fan_out path is bounded uniformly (the HTTP route has its own
        // coarse push_test bucket; this is the same choke point as maybe_notify).
        if !rate_limit_allow(username) {
            warn!("Push rate limit hit for {} — dropping test notification", username);
            return;
        }
        let subs = self.load_subscriptions(username).await;
        if subs.is_empty() { return; }
        let payload = serde_json::json!({
            "title": "CryptIRC",
            "body": "Test notification — push is working!",
            "tag": "cryptirc-test",
        }).to_string();
        // #100: the test send must also prune 410/404 stale endpoints, mirroring
        // maybe_notify — otherwise a dead device lingers until a real message.
        let stale = self.fan_out(username, &subs, &payload).await;
        for endpoint in &stale {
            let _ = self.remove_subscription(username, endpoint).await;
        }
    }

    /// Send one push. Classifies a 410/404 response as `PushSendError::Gone` so
    /// the caller prunes on the HTTP STATUS CODE (#116), never on an error
    /// substring (the endpoint URL is attacker-controlled).
    async fn send_push(&self, username: &str, sub: &PushSubscription, payload: &str) -> std::result::Result<(), PushSendError> {
        match self.send_push_raw(username, sub, payload).await {
            Ok(status) if status.is_success() => Ok(()),
            Ok(status)
                if status == reqwest::StatusCode::GONE
                    || status == reqwest::StatusCode::NOT_FOUND =>
            {
                Err(PushSendError::Gone)
            }
            Ok(status) => {
                Err(PushSendError::Other(anyhow::anyhow!(
                    "Push to {} failed: {}",
                    endpoint_label(&sub.endpoint),
                    status
                )))
            }
            Err(e) => Err(PushSendError::Other(e)),
        }
    }

    /// Perform the actual signed/encrypted POST, returning the HTTP status (or a
    /// transport/build error). Status classification is the caller's job.
    async fn send_push_raw(&self, username: &str, sub: &PushSubscription, payload: &str) -> Result<reqwest::StatusCode> {
        // #83: re-validate the endpoint at SEND time, not just at registration,
        // AND pin the connection to the exact public IPs we validated. The
        // registration-time check is a TOCTOU window: a DNS name validated as
        // public can be re-pointed (DNS rebinding) at an internal address before
        // this later POST. The previous hyper-based WebPushClient re-resolved the
        // host at connect time with no pinning, so re-validating here was not
        // enough — the connect could still land on 169.254.169.254 / RFC1918.
        // We now resolve+validate once and pin reqwest to those addresses (same
        // approach as preview::build_pinned_client). Legit public push services
        // (FCM/Mozilla/Apple) resolve to public IPs, so this is transparent.
        let pinned = resolve_and_validate_push_endpoint(username, &sub.endpoint).await?;

        let subscription_info = SubscriptionInfo::new(
            &sub.endpoint,
            &sub.keys.p256dh,
            &sub.keys.auth,
        );

        let priv_key_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &self.vapid_keys.private_key,
        )?;

        let mut sig_builder = VapidSignatureBuilder::from_pem(
            std::io::Cursor::new(pem_from_raw_key(&priv_key_bytes)?),
            &subscription_info,
        )?;
        sig_builder.add_claim("sub", "https://github.com/gh0st68/CryptIRC");
        let signature = sig_builder.build()?;

        let mut builder = WebPushMessageBuilder::new(&subscription_info)?;
        // Checked again right before it is encrypted: a vault locked while the subscriptions
        // and the endpoint were being looked up sends no message text either.
        // A highlight-only push: its chat looked up again too (marked for encryption meanwhile).
        let highlight_chat = highlight_only_chat(payload);
        if let Some((conn_id, target, from)) = &highlight_chat {
            if chat_is_encrypted(username, conn_id, target).await {
                debug!("Highlight-only push for {} dropped: the chat is encrypted now", username);
                release_burst(username, conn_id, target, from);
                return Ok(reqwest::StatusCode::OK);
            }
        }
        // Words changed meanwhile in the same unlock session: still sent if the line matches the
        // words as they are now (editing another word does not cancel it).
        let mut mark_now = self.highlight_mark(username);
        if highlight_chat.is_some() {
            if let Some((decided, line)) = highlight_decided(payload) {
                if decided.0 == mark_now.0 && decided.1 != mark_now.1 && self.highlight_hit(username, &line) { mark_now = decided; }
            }
        }
        let Some(payload) = payload_for_now(username, payload, mark_now) else {
            debug!("Highlight-only push for {} dropped: the vault was locked or the words changed meanwhile", username);
            if let Some((conn_id, target, from)) = &highlight_chat { release_burst(username, conn_id, target, from); }
            return Ok(reqwest::StatusCode::OK);
        };
        builder.set_payload(ContentEncoding::Aes128Gcm, payload.as_bytes());
        builder.set_vapid_signature(signature);
        builder.set_ttl(86400); // 24 hours — push service will retry delivery
        let message = builder.build()?;

        // Convert the fully-signed/encrypted WebPushMessage into an HTTP request
        // (method=POST, endpoint URI, TTL/Urgency/Content-* + VAPID crypto
        // headers, AES128GCM body) using the crate's own request builder, so the
        // bytes on the wire are identical to what the hyper client would have
        // sent — only the transport (a pinned reqwest client) changes.
        let request = web_push::request_builder::build_request::<reqwest::Body>(message);
        let (parts, body) = request.into_parts();

        // Build a reqwest client pinned to the validated public IPs and with
        // redirects disabled, so neither DNS re-resolution nor a 3xx Location can
        // bounce the request to an internal target.
        // Bound both the connect phase and the total request, mirroring the preview
        // client (preview.rs). send_push is awaited INLINE inside the per-connection
        // IRC read loop (a hung/black-holing endpoint with no deadline would otherwise
        // park that loop indefinitely — server PINGs go unanswered until ping-timeout).
        // Real push providers (FCM/Mozilla/Apple) respond in well under a second, so
        // these deadlines never fire for legitimate endpoints; behavior is unchanged.
        let mut client_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            // Disable system-proxy auto-detection: an ambient HTTP(S)_PROXY/ALL_PROXY env
            // var would tunnel the push through a proxy that re-resolves the host, bypassing
            // the resolve_to_addrs pin + SSRF validation. A pinned client must go direct.
            .no_proxy()
            .timeout(std::time::Duration::from_secs(10))
            .connect_timeout(std::time::Duration::from_secs(5));
        if !pinned.is_ip_literal {
            client_builder = client_builder.resolve_to_addrs(&pinned.host, &pinned.addrs);
        }
        let client = client_builder
            .build()
            .map_err(|e| anyhow::anyhow!("Push client build failed: {}", e))?;

        // #118: the pin (resolve_to_addrs) is keyed on `pinned.host`. reqwest
        // derives the connect host from the request URL it parses out of
        // `sub.endpoint`. If those two host strings diverge (e.g. different
        // normalization), reqwest would NOT match the pin entry and would fall
        // back to a live DNS lookup — silently disabling the SSRF pin. Re-derive
        // the host the same way reqwest will and require it to equal the pinned
        // host before sending; bail if divergent rather than send unpinned.
        // (resolve_and_validate_push_endpoint already rejected userinfo, so the
        // authority here is host[:port] only.)
        let req_host = reqwest::Url::parse(sub.endpoint.as_str())
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()));
        match req_host {
            Some(h) if h == pinned.host => {}
            _ => {
                bail!("Push endpoint host diverged from pinned host; refusing to send unpinned");
            }
        }

        // web-push 0.9 builds its request with the `http` 0.2 types, while reqwest
        // 0.12 uses `http` 1.x, so copy the (all-ASCII) VAPID/crypto/TTL headers
        // across by name/bytes. Fail loudly rather than send a request missing one.
        let mut push_headers = reqwest::header::HeaderMap::with_capacity(parts.headers.len());
        for (name, value) in parts.headers.iter() {
            let n = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes())
                .map_err(|_| anyhow::anyhow!("Push header name not convertible: {}", name))?;
            let v = reqwest::header::HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_| anyhow::anyhow!("Push header value not convertible for {}", name))?;
            push_headers.append(n, v);
        }

        let resp = client
            .post(sub.endpoint.as_str())
            .headers(push_headers)
            .body(body)
            .send()
            .await
            .map_err(|e| {
                // r9 (astra P1 notifications.rs:1013): reqwest's error carries the full
                // request URL (its Debug output prints it), and the old 60-character prefix
                // already reached into the token — both went to the log via fan_out.
                anyhow::anyhow!("Push to {} failed: {:?}", endpoint_label(&sub.endpoint), e.without_url())
            })?;

        // Return the status; the caller (send_push) classifies success vs. the
        // 410/404 "gone" prune case (#116) from the code, not an error string.
        Ok(resp.status())
    }

    fn subs_path(&self, username: &str) -> PathBuf {
        let safe: String = username.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
        PathBuf::from(&self.data_dir).join("push").join(format!("{}.json", safe))
    }
    fn prefs_path(&self, username: &str) -> PathBuf {
        let safe: String = username.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
        PathBuf::from(&self.data_dir).join("notif_prefs").join(format!("{}.json", safe))
    }

    fn pm_guard_path(&self, username: &str) -> PathBuf {
        self.prefs_path(username).with_extension("pmguard.json")
    }

    /// PM Protection as the account's synced preferences hold it right now (read or written
    /// while the vault is open, see `pm_prefs_from_synced`): kept in memory, and which networks
    /// it is on for is written to disk when that changes.
    pub(crate) async fn note_synced_pm(&self, username: &str, pm: NotifPrefs) {
        let flags = PmGuardFlags::of(&pm);
        let changed = self.synced_pm.get(username).is_none_or(|old| PmGuardFlags::of(&old) != flags);
        self.synced_pm.insert(username.to_owned(), pm);
        if !changed { return; }
        let lock = self.user_lock(username);
        let _guard = lock.lock().await;
        if let Err(e) = Self::write_json_atomic(&self.pm_guard_path(username), &flags).await {
            warn!("Could not save the PM protection state for {}: {}", username, e);
        }
    }

    /// The account's highlight words as its synced preferences hold them right now (read or
    /// written while the vault is open). Kept in memory only: a restart, or a lock of the vault,
    /// forgets them until the next unlock reads them again.
    /// Taken before reading the preferences whose words `note_highlight_words` keeps.
    pub(crate) fn highlight_session(&self, username: &str) -> u64 {
        self.highlight_gen.get(username).map_or(0, |g| g.0)
    }
    /// The unlock session and the revision of the preferences the words were taken from: a
    /// highlight-only push is sent only while both are still the same.
    fn highlight_mark(&self, username: &str) -> (u64, u64) {
        // (The words themselves, not the revision of every saved setting: a favourite or an
        // unread mark saved meanwhile leaves the push alone.)
        self.highlight_gen.get(username).map_or((0, 0), |g| (g.0, g.2))
    }

    pub(crate) fn note_highlight_words(&self, username: &str, session: u64, fields: &serde_json::Map<String, serde_json::Value>) {
        let revision = crate::preferences::revision(fields);
        let words = highlight_words_from_synced(fields);
        {
            // Under this account's entry: a lock's forget_highlight_words waits for it.
            let mut g = self.highlight_gen.entry(username.to_owned()).or_insert((0, 0, 0));
            if g.0 != session || revision < g.1 { return; }   // a lock came, or a newer save
            g.1 = revision;
            g.2 = words_digest(&words);
            if words.is_empty() { self.highlight_words.remove(username); }
            else { self.highlight_words.insert(username.to_owned(), Arc::new(words)); }
        }
        // Read before a lock that came meanwhile: not kept. Checked after the insert, so a
        // lock either sees them here or its own forget_highlight_words removes them.
        if vault_locked(username) { self.highlight_words.remove(username); }
    }

    /// Tests: whether highlight words are held for `username`.
    #[cfg(test)]
    pub(crate) fn holds_highlight_words(&self, username: &str) -> bool { self.highlight_words.contains_key(username) }

    /// The vault was locked: the highlight words go until an unlock reads them again.
    pub(crate) fn forget_highlight_words(&self, username: &str) {
        let mut g = self.highlight_gen.entry(username.to_owned()).or_insert((0, 0, 0));
        g.0 += 1;
        g.1 = 0;   // the next unlock starts afresh
        g.2 = 0;
        self.highlight_words.remove(username);
    }

    /// Whether `text` holds one of the account's highlight words, matched as the app matches
    /// them (anywhere in the line, any case, IRC formatting ignored). Never while the vault is
    /// locked: the words are dropped then.
    fn highlight_hit(&self, username: &str, text: &str) -> bool {
        if vault_locked(username) { self.highlight_words.remove(username); return false; }
        let Some(words) = self.highlight_words.get(username).map(|w| w.clone()) else { return false };
        let line = irc_plain(text).to_lowercase();
        words.iter().any(|w| line.contains(w.as_str()))
    }

    /// While the synced preferences can't be read (vault locked): PM Protection as they last
    /// showed it, or after a restart which networks it was on for (no allow list then, so only
    /// the push copy's list and the other contact evidence let anyone through).
    pub(crate) async fn synced_pm_fallback(&self, username: &str) -> Option<NotifPrefs> {
        if let Some(p) = self.synced_pm.get(username) { return Some(p.clone()); }
        let json = tokio::fs::read_to_string(self.pm_guard_path(username)).await.ok()?;
        let p = serde_json::from_str::<PmGuardFlags>(&json).ok()?.prefs();
        self.synced_pm.entry(username.to_owned()).or_insert_with(|| p.clone());
        Some(p)
    }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Most highlight words (and characters per word) a push decision looks at.
const MAX_HIGHLIGHT_WORDS: usize = 200;
const MAX_HIGHLIGHT_WORD_CHARS: usize = 200;

/// `highlightWords` from the synced preferences (app.js addHighlightWord): lower-cased,
/// trimmed, no empty or repeated words.
fn highlight_words_from_synced(fields: &serde_json::Map<String, serde_json::Value>) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    for w in fields.get("highlightWords").and_then(serde_json::Value::as_array).into_iter().flatten() {
        let Some(w) = w.as_str() else { continue };
        let w = w.trim().to_lowercase();
        if w.is_empty() || w.chars().count() > MAX_HIGHLIGHT_WORD_CHARS || words.contains(&w) { continue; }
        words.push(w);
        if words.len() >= MAX_HIGHLIGHT_WORDS { break; }
    }
    words
}

/// A line without its IRC formatting codes, as app.js `_msgsPlain` shows it: a colour code
/// takes up to two digits, and a comma only when background digits follow it.
fn irc_plain(text: &str) -> String {
    let b: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let digits = |i: usize, max: usize, hex: bool| {
        let mut n = 0;
        while n < max && b.get(i + n).is_some_and(|c| if hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }) { n += 1; }
        n
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '\x03' => {
                i += 1;
                let fg = digits(i, 2, false);
                if fg > 0 {
                    i += fg;
                    if b.get(i) == Some(&',') { let bg = digits(i + 1, 2, false); if bg > 0 { i += 1 + bg; } }
                }
            }
            '\x04' => {
                i += 1;
                if digits(i, 6, true) == 6 {
                    i += 6;
                    if b.get(i) == Some(&',') && digits(i + 1, 6, true) == 6 { i += 7; }
                }
            }
            '\x02' | '\x1d' | '\x1e' | '\x1f' | '\x16' | '\x0f' | '\x11' | '\x12' | '\x13' => i += 1,
            c => { out.push(c); i += 1; }
        }
    }
    out
}

fn text_mentions_nick(text: &str, nick: &str) -> bool {
    if nick.is_empty() { return false; }
    // (IRC formatting removed first, as the app matches the line it shows: a colour code right
    // before the nick is not part of the word around it.)
    let t = irc_plain(text).to_lowercase();
    let n = nick.to_lowercase();
    // Whole-word matching: nick must be bounded by non-alphanumeric chars or string edges
    let is_boundary = |c: char| !c.is_alphanumeric() && c != '_';
    for (i, _) in t.match_indices(&n) {
        let before_ok = i == 0 || t[..i].chars().last().map_or(true, is_boundary);
        let after_pos = i + n.len();
        let after_ok = after_pos >= t.len() || t[after_pos..].chars().next().map_or(true, is_boundary);
        if before_ok && after_ok { return true; }
    }
    false
}

/// Parse an "HH:MM" 24-hour time into minutes-of-day (0..1440). Returns None for
/// empty/malformed input so a missing or bad schedule simply means "no window".
fn parse_hhmm(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() { return None; }
    let (h, m) = s.split_once(':')?;
    let h: i64 = h.trim().parse().ok()?;
    let m: i64 = m.trim().parse().ok()?;
    if !(0..24).contains(&h) || !(0..60).contains(&m) { return None; }
    Some(h * 60 + m)
}

/// True if the user's Do Not Disturb is active right now. Mirrors the client's
/// `isDndActive()`: manual DND (`prefs.dnd`) suppresses unconditionally; otherwise a
/// [start,end) schedule suppresses when the current wall-clock time in the user's
/// timezone falls in the window, with midnight wraparound (start>end) handled the
/// same way. The user's local time is derived from the client-supplied
/// `dnd_tz_offset` (JS `getTimezoneOffset()`, minutes to ADD to local to reach UTC,
/// so local = UTC − offset). A bad/zero offset degrades to UTC evaluation, never a
/// panic; the `% 1440` bounds any absurd client-supplied offset.
/// One Monitor push per account, nick and status a minute (each open page asks for it).
fn monitor_push_due(username: &str, nick: &str, status: &str, now: Instant) -> bool {
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<std::collections::HashMap<String, Instant>>> = OnceLock::new();
    let key = format!("{username}\n{}\n{status}", nick.to_lowercase());
    let mut seen = SEEN.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    if seen.len() > 4096 { seen.retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(60)); }
    if seen.get(&key).is_some_and(|t| now.saturating_duration_since(*t) < Duration::from_secs(60)) { return false; }
    seen.insert(key, now);
    true
}

fn dnd_active_now(prefs: &NotifPrefs) -> bool {
    if prefs.dnd { return true; }
    let (Some(sv), Some(ev)) = (parse_hhmm(&prefs.dnd_start), parse_hhmm(&prefs.dnd_end)) else {
        return false;
    };
    let secs = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => return false,
    };
    let utc_min = (secs / 60) % 1440;
    // local = UTC − offset; normalize into [0,1440).
    let local_min = (((utc_min - (prefs.dnd_tz_offset % 1440)) % 1440) + 1440) % 1440;
    if sv < ev {
        local_min >= sv && local_min < ev
    } else {
        // Wraparound window (e.g. 22:00–07:00): active if past start OR before end.
        local_min >= sv || local_min < ev
    }
}

/// Body shown for an end-to-end encrypted message. The server cannot read it.
const ENCRYPTED_PUSH_BODY: &str = "🔒 Encrypted message";
/// The body for a line that only starts like an encryption line.
const AMBIGUOUS_PUSH_BODY: &str = "New message";

/// Text in the E2E wire namespace (Signal DMs, X3DH setup, shared-key channels),
/// or any other `[e2e…]` frame. A broad match is the safe direction here: it only
/// replaces a notification preview.
fn e2e_wire_like(text: &str) -> bool {
    crate::e2e_wire_text(text) || text.starts_with("[e2e")
}

/// The encryption wire forms exactly as the browser recognises them (e2e.js / app.js): a plain
/// line that only starts like one ("[e2edm-notes] …") is ordinary text for highlight words.
/// Any numbered version of the DM form counts too ("[e2edm3]…" from a newer client).
fn e2e_wire_exact(text: &str) -> bool {
    if ["sd8~", "[e2ex3dh]"].iter().any(|p| text.starts_with(p)) { return true; }
    text.strip_prefix("[e2edm").and_then(|rest| {
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        (digits > 0).then(|| rest[digits..].starts_with(']'))
    }).unwrap_or(false)
}

/// Whether an account's vault is locked (set once at start-up from the vault manager).
type VaultProbe = Arc<dyn Fn(&str) -> bool + Send + Sync>;
static VAULT_LOCKED: std::sync::OnceLock<VaultProbe> = std::sync::OnceLock::new();
pub fn set_vault_probe(probe: VaultProbe) { let _ = VAULT_LOCKED.set(probe); }
fn vault_locked(username: &str) -> bool {
    VAULT_LOCKED.get().map(|f| f(username)).unwrap_or(false)
}
/// Tests: mark `username`'s vault locked or open for the push engine (other accounts stay open).
#[cfg(test)]
pub(crate) fn test_vault_locked(username: &str, locked: bool) {
    static LOCKED: std::sync::OnceLock<DashMap<String, ()>> = std::sync::OnceLock::new();
    let set = LOCKED.get_or_init(DashMap::new);
    let _ = VAULT_LOCKED.set(Arc::new(|u: &str| LOCKED.get().is_some_and(|s| s.contains_key(u))));
    if locked { set.insert(username.to_owned(), ()); } else { set.remove(username); }
}
/// Whether a conversation is one this account encrypts (e2e protected names; set once at
/// start-up). Unknown counts as encrypted.
type ProtectedProbe = Arc<dyn Fn(String, String, String) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> + Send + Sync>;
static PROTECTED_CHAT: std::sync::OnceLock<ProtectedProbe> = std::sync::OnceLock::new();
pub fn set_protected_probe(probe: ProtectedProbe) { let _ = PROTECTED_CHAT.set(probe); }
async fn chat_is_encrypted(username: &str, conn_id: &str, target: &str) -> bool {
    match PROTECTED_CHAT.get() {
        Some(f) => f(username.to_owned(), conn_id.to_owned(), target.to_owned()).await,
        None => false,
    }
}
/// Tests: `username`'s conversation `target` counts as encrypted (others do not).
#[cfg(test)]
pub(crate) fn test_encrypted_chat(username: &str, target: &str) {
    static ENCRYPTED: std::sync::OnceLock<DashMap<(String, String), ()>> = std::sync::OnceLock::new();
    let set = ENCRYPTED.get_or_init(DashMap::new);
    let _ = PROTECTED_CHAT.set(Arc::new(|u: String, _c: String, t: String| {
        let hit = ENCRYPTED.get().is_some_and(|s| s.contains_key(&(u, t.to_lowercase())));
        Box::pin(async move { hit })
    }));
    set.insert((username.to_owned(), target.to_lowercase()), ());
}
/// The body of a push while the vault is locked (the same words the app uses).
const LOCKED_PUSH_BODY: &str = "🔒 Unlock CryptIRC to read this message";
/// A chat push decided before the vault was locked: its text goes (Monitor and test
/// pushes, which carry no chat, keep theirs).
/// The internal mark of a push that only a highlight word made (see `payload_for_now`).
const HIGHLIGHT_ONLY: &str = "_highlight_only";
/// The line a highlight-only push was decided on (server-side only, like the mark).
const HIGHLIGHT_TEXT: &str = "_highlight_text";
/// The mark and the line of a highlight-only push.
fn highlight_decided(payload: &str) -> Option<((u64, u64), String)> {
    let v = serde_json::from_str::<serde_json::Value>(payload).ok()?;
    let a = v.get(HIGHLIGHT_ONLY)?.as_array()?;
    Some(((a.first()?.as_u64()?, a.get(1)?.as_u64()?), v.get(HIGHLIGHT_TEXT)?.as_str()?.to_owned()))
}
/// The payload as it may go out right now: without the internal highlight mark; with no
/// message text while the vault is locked; None for a highlight-only push while it is locked,
/// or once the unlock session it was decided in has ended (a lock since, even if unlocked
/// again: `session` is the account's highlight session now).
fn payload_for_now<'a>(username: &str, payload: &'a str, mark: (u64, u64)) -> Option<std::borrow::Cow<'a, str>> {
    // (Only the payload's own field marks it: the same words inside a message's text do not.)
    let mut v = match serde_json::from_str::<serde_json::Value>(payload) {
        Ok(v) if v.get(HIGHLIGHT_ONLY).is_some() => v,
        _ => return Some(redact_if_vault_locked(username, payload)),
    };
    if vault_locked(username) { return None; }
    let Some(o) = v.as_object_mut() else { return None };
    o.remove(HIGHLIGHT_TEXT);
    let decided = o.remove(HIGHLIGHT_ONLY).and_then(|m| {
        let a = m.as_array()?;
        Some((a.first()?.as_u64()?, a.get(1)?.as_u64()?))
    });
    if decided != Some(mark) { return None; }
    Some(std::borrow::Cow::Owned(v.to_string()))
}
/// A digest of the highlight words (in memory only; compared within this process).
fn words_digest(words: &[String]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    words.hash(&mut h);
    h.finish() | 1   // (never 0: 0 is "no words read")
}
/// The chat and sender of a highlight-only push (None for any other push).
fn highlight_only_chat(payload: &str) -> Option<(String, String, String)> {
    if !payload.contains(HIGHLIGHT_ONLY) { return None; }
    let v = serde_json::from_str::<serde_json::Value>(payload).ok()?;
    v.get(HIGHLIGHT_ONLY)?;
    Some((v.get("conn_id")?.as_str()?.to_owned(), v.get("target")?.as_str()?.to_owned(),
          v.get("from").and_then(|f| f.as_str()).unwrap_or("").to_owned()))
}
fn redact_if_vault_locked<'a>(username: &str, payload: &'a str) -> std::borrow::Cow<'a, str> {
    if !vault_locked(username) { return std::borrow::Cow::Borrowed(payload); }
    redact_chat_payload(payload)
}
fn redact_chat_payload(payload: &str) -> std::borrow::Cow<'_, str> {
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(payload) else { return std::borrow::Cow::Borrowed(payload); };
    let chat = v.get("conn_id").and_then(|c| c.as_str()).is_some_and(|c| !c.is_empty())
        || v.get("target").and_then(|t| t.as_str()).is_some_and(|t| !t.is_empty());
    if !chat || v.get("locked").and_then(|l| l.as_bool()) == Some(true) { return std::borrow::Cow::Borrowed(payload); }
    v["body"] = serde_json::Value::String(LOCKED_PUSH_BODY.to_string());
    v["locked"] = serde_json::Value::Bool(true);
    std::borrow::Cow::Owned(v.to_string())
}

/// Build the push payload. DSE-6-4/7-3: for E2E wire the body is a fixed
/// placeholder, so no ciphertext (or its length) is handed to the push service
/// and the lock screen shows no base64 gibberish. The routing fields stay: the
/// service worker needs them to open the right chat, and they sit inside the
/// RFC 8291 envelope the provider cannot open.
fn push_payload(conn_id: &str, net_label: &str, target: &str, from: &str, text: &str, ts: i64, is_dm: bool, locked: bool) -> serde_json::Value {
    let title = if is_dm {
        format!("CryptIRC — DM from {}", from)
    } else {
        format!("CryptIRC — {} ({})", target, net_label)
    };
    // (No message text in the body: an encryption line, or one that only starts like one.)
    let encrypted = e2e_wire_like(text);
    let body = if locked {
        LOCKED_PUSH_BODY.to_string()
    } else if e2e_wire_exact(text) {
        format!("<{}> {}", from, ENCRYPTED_PUSH_BODY)
    } else if e2e_wire_like(text) {
        // Starts like an encryption line but isn't one: no text (it may still be one a newer
        // client sends), and not called encrypted either.
        format!("<{}> {}", from, AMBIGUOUS_PUSH_BODY)
    } else {
        format!("<{}> {}", from, truncate(text, 120))
    };
    serde_json::json!({
        "title":    title,
        "body":     body,
        "conn_id":  conn_id,
        "target":   target,
        "from":     from,
        "ts":       ts,
        "is_dm":    is_dm,
        // (The service worker marks whether the notification shows message text from this, not
        // from the wording: a plain message can end in the same words.)
        "encrypted": encrypted,
        "locked":   locked,
        "tag":      format!("{}/{}", conn_id, target),
    })
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max { return s; }
    match s.char_indices().nth(max) {
        Some((i, _)) => &s[..i],
        None         => s,
    }
}

/// Best-effort chmod 0600 on a secret file written via the sync std::fs API
/// (audit #7). No-op on non-unix targets. Warns (does not silently ignore, #101)
/// on permission failure: a secret file left world-readable is a real leak.
fn set_secret_mode_sync(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            warn!("Failed to chmod 0600 secret file {}: {}", path.display(), e);
        }
    }
    #[cfg(not(unix))]
    { let _ = path; }
}

/// Write `data` to `path` as an owner-only (0600) secret file, creating it
/// atomically with the restrictive mode (#101). On unix, `OpenOptions::mode`
/// sets the creation mode so the file is NEVER world-readable for any window
/// (no create-then-chmod race); on non-unix it falls back to a plain write.
/// Truncates if the file already exists (we always rewrite the full content).
fn write_secret_file_sync(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        // Re-tighten in case the file pre-existed with looser perms (mode on
        // OpenOptions only applies to newly created files). Warn on failure.
        set_secret_mode_sync(path);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut f = std::fs::File::create(path)?;
        f.write_all(data)?;
        Ok(())
    }
}

/// Async sibling of `write_secret_file_sync` (#101): create `path` 0600
/// atomically via tokio's OpenOptions and write `data`. Used for the push
/// subscription / prefs files (privacy-sensitive, #7).
async fn write_secret_file_async(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    #[cfg(unix)]
    {
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .await?;
        f.write_all(data).await?;
        f.flush().await?;
        // Re-tighten if the file pre-existed with looser perms; warn on failure.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) =
                tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await
            {
                warn!("Failed to chmod 0600 secret file {}: {}", path.display(), e);
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut f = tokio::fs::File::create(path).await?;
        f.write_all(data).await?;
        f.flush().await?;
        Ok(())
    }
}

/// A push endpoint that has passed SSRF validation, along with the exact set of
/// public addresses to pin the outbound connection to (#83). `is_ip_literal` is
/// true when the host was a bare IP (no DNS, so nothing to rebind / pin).
struct PinnedEndpoint {
    /// The host as it appears in the URL (DNS name, or IP literal incl. brackets
    /// for IPv6). Used as the `resolve_to_addrs` key for DNS-name hosts.
    host:          String,
    /// Validated public addresses to pin the connection to (DNS-name hosts).
    addrs:         Vec<std::net::SocketAddr>,
    is_ip_literal: bool,
}

/// Validate a client-supplied web-push endpoint before storing it (#83).
/// Require https and reject hosts that resolve to a private/internal address
/// literal (loopback, RFC1918, link-local incl. cloud metadata, CGNAT, ...)
/// or obvious internal names, so the endpoint cannot be used as an SSRF probe.
async fn validate_push_endpoint(owner: &str, endpoint: &str) -> Result<()> {
    resolve_and_validate_push_endpoint(owner, endpoint).await.map(|_| ())
}

/// r9 (astra P1 notifications.rs:1013): a push endpoint as it may appear in a log or an
/// error: its origin plus a short hash (to tell subscriptions apart). The rest of the URL is
/// the subscription's token — whoever has the full URL can address that device — so it is
/// never logged.
fn endpoint_label(endpoint: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash: String = Sha256::digest(endpoint.as_bytes()).iter().take(4).map(|b| format!("{:02x}", b)).collect();
    let origin = reqwest::Url::parse(endpoint).ok()
        .map(|u| u.origin().ascii_serialization())
        .filter(|o| o != "null")
        .unwrap_or_else(|| "(invalid endpoint)".into());
    format!("{} #{}", origin, hash)
}

/// Resolve + validate a web-push endpoint and return the public addresses to pin
/// the outbound connection to (#83). Same checks as the registration-time guard,
/// but additionally hands back the validated `SocketAddr`s so the SEND path can
/// pin reqwest's connection to exactly these IPs — closing the DNS-rebinding /
/// TOCTOU window where a name validated as public is re-pointed at an internal
/// address before the POST connects. Mirrors preview::resolve_and_validate_host
/// and reuses preview::is_private_ip so both SSRF paths share audited logic.
async fn resolve_and_validate_push_endpoint(owner: &str, endpoint: &str) -> Result<PinnedEndpoint> {
    let parsed = reqwest::Url::parse(endpoint)
        .map_err(|_| anyhow::anyhow!("Invalid push endpoint URL"))?;
    if parsed.scheme() != "https" {
        bail!("Push endpoint must use https");
    }
    // #118: reject userinfo/credentials in the authority. A URL like
    // https://evil.com@fcm.googleapis.com/... has host_str()=fcm.googleapis.com
    // but the leading userinfo is a classic SSRF/parser-confusion vector and
    // serves no purpose for a push endpoint. Refuse outright so the host we
    // validate and pin is unambiguous.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("Push endpoint must not contain credentials");
    }
    // Real push services listen on 443; any other port would let a user aim blind POSTs
    // at arbitrary public ports. Checked here, so subscribe AND every send enforce it.
    if parsed.port_or_known_default() != Some(443) {
        bail!("Push endpoint must use port 443");
    }
    let host = parsed.host_str().ok_or_else(|| anyhow::anyhow!("Push endpoint has no host"))?;

    // Reject obvious internal names outright. Argon P1 notifications.rs:1182: compare the
    // name without its trailing root dot(s) — "localhost." / "svc.internal." are the same
    // names in fully-qualified form and used to slip past this check.
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".internal") || lower.ends_with(".local") {
        bail!("Push endpoint host is not allowed");
    }

    // If the host is an IP literal, reject private/internal ranges.
    // host_str() serializes IPv6 with surrounding brackets; strip them so the
    // literal parses (e.g. "[::1]" -> "::1").
    let host_ip = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = host_ip.parse::<IpAddr>() {
        if crate::preview::is_private_ip(ip) {
            bail!("Push endpoint host is not allowed");
        }
        // Pure IP literal — no DNS to resolve, decision is final. reqwest connects
        // straight to the literal (no resolver step to rebind), so no pinning set
        // is needed.
        return Ok(PinnedEndpoint { host: host.to_string(), addrs: vec![], is_ip_literal: true });
    }

    // DNS-name host: resolve it and reject if ANY resolved address is private
    // /internal. Without this an authenticated user could register an internal
    // name that the push client later connects to (blind SSRF to metadata/
    // intranet). Legit push services (FCM/Mozilla/Apple) resolve to public IPs,
    // so this is transparent for real endpoints. (#83, mirrors
    // preview::resolve_and_validate_host.)
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs = resolve_push_host(owner, host, port, system_resolve).await?;
    if addrs.is_empty() {
        bail!("Push endpoint host is not allowed");
    }
    for addr in &addrs {
        if crate::preview::is_private_ip(addr.ip()) {
            bail!("Push endpoint host is not allowed");
        }
    }
    Ok(PinnedEndpoint { host: host.to_string(), addrs, is_ip_literal: false })
}

// ── r5 (codex P1 notifications.rs:1246): bounded push-endpoint DNS ───────────────────────
// Hostname resolution runs on the shared blocking pool (getaddrinfo), and an attacker's name
// server can stall it for the resolver's full retry cycle. It used to run before any
// admission and without a deadline, so one account could park hundreds of blocking threads.
// Now: at most PUSH_DNS_MAX_CONCURRENT lookups process-wide (a lookup that times out keeps its
// slot until the blocking call really returns, so the bound holds), each awaited for at most
// PUSH_DNS_TIMEOUT, and at most SUBSCRIBE_INFLIGHT_PER_USER subscribe validations per account.
const PUSH_DNS_MAX_CONCURRENT: usize = 8;
const PUSH_DNS_TIMEOUT: Duration = if cfg!(test) { Duration::from_millis(400) } else { Duration::from_secs(5) };
const SUBSCRIBE_INFLIGHT_PER_USER: usize = 2;
/// Refusal while an account already has SUBSCRIBE_INFLIGHT_PER_USER validations running.
pub const SUBSCRIBE_BUSY: &str = "Another push subscription is still being checked — try again in a moment";

fn push_dns_slots() -> &'static Arc<tokio::sync::Semaphore> {
    static S: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    S.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(PUSH_DNS_MAX_CONCURRENT)))
}

struct SubscribeInFlight(String);
impl SubscribeInFlight {
    fn counts() -> &'static DashMap<String, usize> {
        static M: OnceLock<DashMap<String, usize>> = OnceLock::new();
        M.get_or_init(DashMap::new)
    }
    fn acquire(user: &str) -> Option<Self> {
        let mut c = Self::counts().entry(user.to_string()).or_insert(0);
        if *c >= SUBSCRIBE_INFLIGHT_PER_USER { return None; }
        *c += 1;
        Some(SubscribeInFlight(user.to_string()))
    }
}
impl Drop for SubscribeInFlight {
    fn drop(&mut self) {
        if let Some(mut c) = Self::counts().get_mut(&self.0) { *c = c.saturating_sub(1); }
        Self::counts().remove_if(&self.0, |_, v| *v == 0);
    }
}

fn system_resolve(host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    Ok((host, port).to_socket_addrs()?.collect())
}

// P2-FILE-PUSH1: one account's endpoints (up to MAX_SUBSCRIPTIONS_PER_USER, sent to at once)
// on a slow name server could take every process-wide slot and starve everyone's pushes. Now
// an account has at most PUSH_DNS_PER_USER lookups running (held, like the global slot, until
// the blocking call returns), and a successful lookup is reused for PUSH_DNS_CACHE_TTL — the
// callers still validate the addresses every time and pin the connection to them, so the
// cache never weakens the SSRF checks; common push services are then rarely looked up at all.
const PUSH_DNS_PER_USER: usize = 2;
const PUSH_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const PUSH_DNS_CACHE_MAX: usize = 1024;

fn push_dns_user_slots() -> &'static DashMap<String, Arc<tokio::sync::Semaphore>> {
    static M: OnceLock<DashMap<String, Arc<tokio::sync::Semaphore>>> = OnceLock::new();
    M.get_or_init(DashMap::new)
}

fn push_dns_cache() -> &'static DashMap<(String, u16), (Vec<std::net::SocketAddr>, Instant)> {
    static M: OnceLock<DashMap<(String, u16), (Vec<std::net::SocketAddr>, Instant)>> = OnceLock::new();
    M.get_or_init(DashMap::new)
}

fn push_dns_cached(host: &str, port: u16) -> Option<Vec<std::net::SocketAddr>> {
    let key = (host.to_ascii_lowercase(), port);
    let hit = push_dns_cache().get(&key).filter(|e| e.1.elapsed() < PUSH_DNS_CACHE_TTL).map(|e| e.0.clone());
    if hit.is_none() { push_dns_cache().remove_if(&key, |_, e| e.1.elapsed() >= PUSH_DNS_CACHE_TTL); }
    hit
}

fn push_dns_remember(host: &str, port: u16, addrs: &[std::net::SocketAddr]) {
    if addrs.is_empty() { return; }
    let cache = push_dns_cache();
    if cache.len() >= PUSH_DNS_CACHE_MAX { cache.retain(|_, e| e.1.elapsed() < PUSH_DNS_CACHE_TTL); }
    if cache.len() < PUSH_DNS_CACHE_MAX { cache.insert((host.to_ascii_lowercase(), port), (addrs.to_vec(), Instant::now())); }
}

/// Resolve `host:port` for `owner` with `resolver` on the blocking pool, bounded as described
/// above (per account, process-wide, deadline; recent answers reused).
async fn resolve_push_host(owner: &str, host: &str, port: u16, resolver: fn(&str, u16) -> std::io::Result<Vec<std::net::SocketAddr>>)
    -> Result<Vec<std::net::SocketAddr>>
{
    if let Some(addrs) = push_dns_cached(host, port) { return Ok(addrs); }
    let busy = || anyhow::anyhow!("Push endpoint host resolution is busy — try again in a moment");
    let users = push_dns_user_slots();
    if users.len() > 1024 { users.retain(|_, s| Arc::strong_count(s) > 1); }
    let user_slots = users.entry(owner.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(PUSH_DNS_PER_USER))).clone();
    let user_permit = tokio::time::timeout(PUSH_DNS_TIMEOUT, user_slots.acquire_owned()).await
        .map_err(|_| busy())?
        .map_err(|_| anyhow::anyhow!("Push endpoint host resolution failed"))?;
    // Answered while this one waited (an account's devices mostly share one push service)?
    if let Some(addrs) = push_dns_cached(host, port) { return Ok(addrs); }
    let permit = tokio::time::timeout(PUSH_DNS_TIMEOUT, push_dns_slots().clone().acquire_owned()).await
        .map_err(|_| busy())?
        .map_err(|_| anyhow::anyhow!("Push endpoint host resolution failed"))?;
    let h = host.to_string();
    // The answer is cached before the slots are released, so a lookup that was waiting for
    // this account's slot finds it.
    let task = tokio::task::spawn_blocking(move || {
        let (_slot, _user) = (permit, user_permit);
        let answer = resolver(&h, port);
        if let Ok(addrs) = &answer { push_dns_remember(&h, port, addrs); }
        answer
    });
    let out = match tokio::time::timeout(PUSH_DNS_TIMEOUT, task).await {
        Ok(Ok(Ok(addrs))) => Ok(addrs),
        Ok(_) => Err(anyhow::anyhow!("Push endpoint host resolution failed")),
        Err(_) => Err(anyhow::anyhow!("Push endpoint host resolution timed out")),
    };
    // Only the map holds it (no lookup running or waiting): drop the account's entry.
    users.remove_if(owner, |_, s| Arc::strong_count(s) == 1);
    out
}

/// Convert raw 32-byte P-256 private key to PEM format for web-push crate.
fn pem_from_raw_key(raw: &[u8]) -> Result<Vec<u8>> {
    // web-push expects an SEC1 PEM private key
    // We use openssl to build it
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::bn::BigNum;

    if raw.len() != 32 { bail!("Invalid raw private key length"); }

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let bn    = BigNum::from_slice(raw)?;
    // Derive public key point from private key scalar
    let mut ctx = openssl::bn::BigNumContext::new()?;
    let mut pub_point = openssl::ec::EcPoint::new(&group)?;
    pub_point.mul_generator2(&group, &bn, &mut ctx)?;
    let key   = EcKey::from_private_components(&group, &bn, &pub_point)?;
    Ok(key.private_key_to_pem()?)
}

#[cfg(test)]
mod push_filter_tests {
    use super::*;

    #[test]
    fn vapid_pem_preserves_the_p256_public_key() {
        use openssl::ec::{EcKey, PointConversionForm};
        use p256::elliptic_curve::sec1::ToEncodedPoint;

        let mut raw = [0u8; 32];
        raw[31] = 2;
        let expected = p256::SecretKey::from_slice(&raw).unwrap().public_key().to_encoded_point(false);
        let key = EcKey::private_key_from_pem(&pem_from_raw_key(&raw).unwrap()).unwrap();
        let mut ctx = openssl::bn::BigNumContext::new().unwrap();
        let point = key.public_key().to_bytes(key.group(), PointConversionForm::UNCOMPRESSED, &mut ctx).unwrap();
        assert_eq!(point, expected.as_bytes());
    }

    #[test]
    fn encrypted_wire_push_carries_no_ciphertext() {
        // DSE-6-4/7-3: Signal DM, X3DH header (whole and fragmented), shared-key channel.
        for wire in ["[e2edm2]eyJoIjp7ImQiOiJBQUFBIn0sImMiOiJCQkJCIn0=", "[e2ex3dh]AAAA~BBBB",
                     "[e2ex3dh]~abcd~1~2~AAAA", "sd8~eyJ2IjoxLCJjIjoiQUFBQSJ9", "[e2edm3]future"] {
            let p = push_payload("c1", "Libera", "alice", "alice", wire, 7, true, false);
            assert_eq!(p["body"], "<alice> 🔒 Encrypted message", "{wire}");
            assert_eq!(p["encrypted"], true, "{wire}");
            assert!(!p.to_string().contains(&wire[4..]), "{wire}");
        }
        // A plain line that only starts like one: no text, and not called encrypted.
        let p = push_payload("c1", "Libera", "#dev", "bob", "[e2edm-notes] deploy", 7, false, false);
        assert_eq!(p["body"], "<bob> New message");
        assert!(e2e_wire_exact("[e2edm12]x") && !e2e_wire_exact("[e2edm]x") && !e2e_wire_exact("[e2edm-notes] x"));
        let p = push_payload("c1", "Libera", "#sec", "bob", "sd8~eyJ2IjoxfQ==", 7, false, false);
        assert_eq!(p["body"], "<bob> 🔒 Encrypted message");
        assert_eq!(p["tag"], "c1/#sec");
        // Ordinary text keeps its preview.
        let p = push_payload("c1", "Libera", "alice", "alice", "hello there", 7, true, false);
        assert_eq!(p["body"], "<alice> hello there");
        assert_eq!(p["encrypted"], false);
        // A plain message that only ends in the same words is still a readable preview.
        let p = push_payload("c1", "Libera", "alice", "alice", "look: 🔒 Encrypted message", 7, true, false);
        assert_eq!(p["encrypted"], false);
        // The vault locked: no message text, also for a phone whose app is asleep.
        let p = push_payload("c1", "Libera", "alice", "alice", "a secret", 7, true, true);
        assert_eq!(p["body"], "🔒 Unlock CryptIRC to read this message");
        assert_eq!(p["locked"], true);
        assert!(!p.to_string().contains("a secret"));
        // A push decided before the lock loses its text when it is sent; Monitor keeps its own.
        let early = push_payload("c1", "Libera", "alice", "alice", "a secret", 7, true, false).to_string();
        let sent = redact_chat_payload(&early);
        assert!(!sent.contains("a secret"));
        let sent: serde_json::Value = serde_json::from_str(&sent).unwrap();
        assert_eq!(sent["locked"], true);
        assert_eq!(sent["target"], "alice");
        let monitor = serde_json::json!({"title": "CryptIRC — Monitor", "body": "🟢 bob is online"}).to_string();
        assert_eq!(redact_chat_payload(&monitor), monitor);
        assert_eq!(p["title"], "CryptIRC — DM from alice");
    }

    fn prefs() -> NotifPrefs {
        NotifPrefs { enabled: true, trigger: "mentions_and_dms".into(), ..Default::default() }
    }

    #[test]
    fn old_prefs_file_without_new_fields_has_no_filter() {
        // A notif_prefs/<user>.json written by 0.5.7 (no ignore / pm_protect keys).
        let old = r#"{"enabled":true,"trigger":"mentions_and_dms","muted_networks":[],"muted_channels":["c/#x"],"dnd":false,"dnd_start":"","dnd_end":"","dnd_tz_offset":0}"#;
        let p: NotifPrefs = serde_json::from_str(old).unwrap();
        assert!(p.ignore.is_empty());
        assert_eq!(p.pm_protect, PmProtect::default());
        assert!(p.pm_protect_net.is_empty());
        assert_eq!(push_filter_reason(&p, "c", "anyone", Some("anyone!x@y"), true, None, Instant::now()), None);
        // and the oldest form (pre-DND) still parses
        let older = r#"{"enabled":false,"trigger":"dms_only","muted_networks":[],"muted_channels":[]}"#;
        assert!(serde_json::from_str::<NotifPrefs>(older).is_ok());
    }

    /// A push only a highlight word made goes out without its internal mark, and not at all
    /// once the vault is locked; other pushes keep today's behaviour (text hidden when locked).
    #[test]
    fn highlight_only_push_is_dropped_once_locked() {
        let user = "hl-only-send";
        let mut p = serde_json::json!({"title": "t", "body": "<a> deploy", "conn_id": "c", "target": "#dev"});
        p[HIGHLIGHT_ONLY] = serde_json::json!([0u64, 7u64]);
        let p = p.to_string();
        let sent = payload_for_now(user, &p, (3, 7)).unwrap_or_default();
        assert!(sent.is_empty(), "decided in session 0, sent in session 3 (a lock and unlock since): dropped");
        assert!(payload_for_now(user, &p, (0, 8)).is_none(), "the words were saved again since: dropped");
        let sent = payload_for_now(user, &p, (0, 7)).unwrap();
        assert!(!sent.contains(HIGHLIGHT_ONLY) && sent.contains("deploy"));
        // The line kept for the second check never leaves the server.
        let mut q: serde_json::Value = serde_json::from_str(&p).unwrap();
        q[HIGHLIGHT_TEXT] = serde_json::json!("<a> deploy now");
        let q = q.to_string();
        assert_eq!(highlight_decided(&q), Some(((0, 7), "<a> deploy now".to_owned())));
        assert!(!payload_for_now(user, &q, (0, 7)).unwrap().contains(HIGHLIGHT_TEXT));
        assert_eq!(highlight_only_chat(&p), Some(("c".to_owned(), "#dev".to_owned(), String::new())));
        // A dropped highlight push releases its sender's window: a mention right after it pushes.
        let t0 = Instant::now();
        assert!(claim_burst(user, "c", "#dev", "a", t0, COALESCE_PLAIN));
        assert!(!claim_burst(user, "c", "#dev", "a", t0 + Duration::from_secs(1), COALESCE_PLAIN));
        release_burst(user, "c", "#dev", "a");
        assert!(claim_burst(user, "c", "#dev", "a", t0 + Duration::from_secs(1), COALESCE_PLAIN));
        super::test_vault_locked(user, true);
        assert!(payload_for_now(user, &p, (0, 7)).is_none());
        let plain = serde_json::json!({"title": "t", "body": "<a> me: hi", "conn_id": "c", "target": "#dev"}).to_string();
        assert!(payload_for_now(user, &plain, (0, 7)).unwrap().contains(LOCKED_PUSH_BODY));
        super::test_vault_locked(user, false);
        // The same words in a message's text are not the flag: an ordinary push still goes out.
        let words = serde_json::json!({"title": "t", "body": "<a> me: see _highlight_only here", "conn_id": "c", "target": "#dev"}).to_string();
        assert!(payload_for_now(user, &words, (0, 7)).is_some_and(|p| p.contains("see _highlight_only here")));
        assert_eq!(highlight_only_chat(&words), None);
        super::test_vault_locked(user, false);
    }

    /// A read of the preferences that a vault lock or a newer save overtook is not kept.
    #[test]
    fn highlight_words_from_an_overtaken_read_are_not_kept() {
        let m = NotificationManager::new(std::env::temp_dir().join(format!("cryptirc-hl-gen-{}", std::process::id())).to_str().unwrap(),
            VapidKeys { public_key: String::new(), private_key: String::new() });
        let words = |w: &str, rev: u64| {
            let mut f = serde_json::Map::new();
            f.insert("highlightWords".into(), serde_json::json!([w]));
            f.insert("_prefsFieldVersions".into(), serde_json::json!({}));
            f.insert("_prefsRevision".into(), serde_json::json!(rev));
            f
        };
        let u = "hl-gen";
        let before = m.highlight_session(u);
        m.forget_highlight_words(u);                       // a lock while the read was under way
        m.note_highlight_words(u, before, &words("old", 1));
        assert!(!m.holds_highlight_words(u));
        let s = m.highlight_session(u);
        m.note_highlight_words(u, s, &words("new", 5));     // a save
        m.note_highlight_words(u, s, &words("older", 4));   // a read that started before it
        assert!(m.highlight_hit(u, "brand new") && !m.highlight_hit(u, "older"));
        // A push's mark: the same after an unrelated save (same words, newer revision), not after
        // the words change.
        let mark = m.highlight_mark(u);
        m.note_highlight_words(u, s, &words("new", 6));
        assert_eq!(m.highlight_mark(u), mark, "a save of other settings leaves the words' mark alone");
        m.note_highlight_words(u, s, &words("other", 7));
        assert_ne!(m.highlight_mark(u), mark, "changed words: a push decided before is dropped");
    }

    /// Highlight matching sees the line as app.js `_msgsPlain` shows it, and the word list as
    /// app.js keeps it.
    #[test]
    fn highlight_text_and_words_match_app_js() {
        assert_eq!(irc_plain("\x0304,01red\x03 \x02bold\x02 \x1ditalic\x0f"), "red bold italic");
        // A coloured nick is still a mention (the app strips the code too).
        assert!(text_mentions_nick("hi \x0304ghost\x03!", "ghost") && !text_mentions_nick("hi ghostly", "ghost"));
        assert_eq!(irc_plain("\x034,x"), ",x");              // a comma stays when no digits follow it
        assert_eq!(irc_plain("\x03123"), "3");               // at most two digits
        assert_eq!(irc_plain("\x04ff0000,00ff00hex\x04zz"), "hexzz");
        assert_eq!(irc_plain("\u{1F642} ünïcode"), "\u{1F642} ünïcode");
        let mut f = serde_json::Map::new();
        f.insert("highlightWords".into(), serde_json::json!([" Deploy ", "", 7, "deploy", "Ünï"]));
        assert_eq!(highlight_words_from_synced(&f), vec!["deploy".to_string(), "ünï".to_string()]);
        assert!(highlight_words_from_synced(&serde_json::Map::new()).is_empty());
    }

    #[test]
    fn ignore_matches_like_app_js() {
        let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // exact nick, case-insensitive
        assert!(is_ignored(&m(&["evil"]), "EviL", Some("EviL!u@h")));
        assert!(is_ignored(&m(&["evil"]), "evil", None));
        assert!(!is_ignored(&m(&["evil"]), "evil2", Some("evil2!u@h")));
        // host mask against the full prefix
        assert!(is_ignored(&m(&["*!*@bad.host"]), "x", Some("x!ident@BAD.host")));
        assert!(!is_ignored(&m(&["*!*@bad.host"]), "x", Some("x!ident@good.host")));
        assert!(is_ignored(&m(&["*!*@*.isp.com"]), "x", Some("x!i@a.b.isp.com")));
        assert!(is_ignored(&m(&["ev?l!*@*"]), "eval", Some("eval!u@h")));
        // nick!*@* without a prefix matches on the nick part
        assert!(is_ignored(&m(&["evil!*@*"]), "evil", None));
        assert!(!is_ignored(&m(&["evil!*@*"]), "good", None));
        // a host mask cannot be decided from the nick alone
        assert!(!is_ignored(&m(&["*!*@bad.host"]), "x", None));
        // empty list / empty nick
        assert!(!is_ignored(&[], "evil", None));
        assert!(!is_ignored(&m(&["evil"]), "", None));
    }

    /// Argon P1 notifications.rs:409: a bare `?` mask is a wildcard (in-app isIgnored too).
    #[test]
    fn r3_question_mark_masks_are_wildcards() {
        let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_ignored(&m(&["guest?"]), "guest1", None));
        assert!(is_ignored(&m(&["guest?"]), "Guest7", Some("Guest7!u@h")));
        assert!(!is_ignored(&m(&["guest?"]), "guest12", None));
        assert!(!is_ignored(&m(&["guest?"]), "guest", None));
    }

    /// Argon P1 notifications.rs:1182: internal names in fully-qualified form (trailing dot)
    /// are refused BEFORE any DNS lookup, like their dot-less spelling.
    #[tokio::test]
    async fn r3_push_endpoint_trailing_dot_internal_names_refused() {
        for ep in ["https://localhost./p", "https://localhost../p", "https://svc.internal./p",
                   "https://printer.local./p", "https://a.localhost./p", "https://LOCALHOST./p"] {
            let e = validate_push_endpoint("tester", ep).await.unwrap_err().to_string();
            assert!(e.contains("not allowed") || e.contains("Invalid push endpoint URL"), "{ep}: {e}");
        }
    }

    /// Audit U4: a push endpoint on any port but 443 is refused at subscribe time and
    /// again on the send path (both go through resolve_and_validate_push_endpoint).
    #[tokio::test]
    async fn u4_push_endpoint_must_use_port_443() {
        for ep in ["https://8.8.8.8:8443/p", "https://8.8.8.8:22/p", "https://[2001:4860:4860::8888]:80/p",
                   "https://fcm.googleapis.com:8080/fcm/send/x"] {
            let e = validate_push_endpoint("tester", ep).await.unwrap_err().to_string();
            assert!(e.contains("port 443"), "{ep}: {e}");
            let e = resolve_and_validate_push_endpoint("tester", ep).await.err().expect(ep).to_string();
            assert!(e.contains("port 443"), "{ep}: {e}");
        }
        for ep in ["https://8.8.8.8/p", "https://8.8.8.8:443/p", "https://[2001:4860:4860::8888]:443/p"] {
            assert!(validate_push_endpoint("tester", ep).await.is_ok(), "{ep}");
        }
    }

    #[test]
    fn glob_basics() {
        assert!(glob_match("*", ""));
        assert!(glob_match("a*b?d", "axxxbcd"));
        assert!(!glob_match("a*b?d", "axxxbd"));
        assert!(glob_match("**a**", "zzazz"));
        assert!(!glob_match("abc", "abcd"));
        // pathological input stays fast (bounded by the caps)
        let p = "*a".repeat(128);
        let t = "a".repeat(255) + "b";
        assert!(!glob_match(&p, &t));
    }

    #[test]
    fn ignore_filter_blocks_dm_and_channel_push() {
        let mut p = prefs();
        p.ignore = vec!["evil".into(), "*!*@spam.net".into()];
        let now = Instant::now();
        assert_eq!(push_filter_reason(&p, "c1", "evil", Some("evil!a@b"), true, None, now), Some("sender is on the ignore list"));
        assert_eq!(push_filter_reason(&p, "c1", "evil", Some("evil!a@b"), false, None, now), Some("sender is on the ignore list"));
        assert_eq!(push_filter_reason(&p, "c1", "bob", Some("bob!a@spam.net"), true, None, now), Some("sender is on the ignore list"));
        assert_eq!(push_filter_reason(&p, "c1", "bob", Some("bob!a@ok.net"), true, None, now), None);
    }

    /// One incoming line through the PM Protection state as irc.rs feeds it (every private
    /// line is noted), then the push filter.
    fn pm_line(p: &NotifPrefs, u: &str, c: &str, from: &str, is_dm: bool, now: Instant) -> Option<&'static str> {
        let prev = if is_dm { note_private_line(u, c, from, now) } else { None };
        push_filter_reason(p, c, from, None, is_dm, prev, now)
    }

    #[test]
    fn pm_protection_deliver_first_then_cooldown() {
        let mut p = prefs();
        p.pm_protect = PmProtect { enabled: true, cooldown_hours: 24, deliver_first: true, allow: vec!["friend".into()], off: false };
        let t0 = Instant::now();
        let u = "u-pm-first";
        // first DM from a stranger passes (client delivers it too) …
        assert_eq!(pm_line(&p, u, "c1", "Stranger", true, t0), None);
        // … every further DM inside the cooldown is dropped
        for i in 1..30 {
            assert_eq!(pm_line(&p, u, "c1", "stranger", true, t0 + Duration::from_secs(i * 60)), Some("PM Protection"));
        }
        // R3-S: only after a whole cooldown without any private line from the stranger is the
        // next one certainly a "first" in every browser (one that opened at minute 29 started
        // its window then) — 24 h after the FIRST line is not enough any more.
        let last = t0 + Duration::from_secs(29 * 60);
        assert_eq!(pm_line(&p, u, "c1", "stranger", true, t0 + Duration::from_secs(24 * 3600 + 5)), Some("PM Protection"));
        let later = t0 + Duration::from_secs(24 * 3600 + 5) + Duration::from_secs(24 * 3600) + PM_PROTECT_GRACE + Duration::from_secs(1);
        assert!(later > last);
        assert_eq!(pm_line(&p, u, "c1", "stranger", true, later), None);
        assert_eq!(pm_line(&p, u, "c1", "stranger", true, later + Duration::from_secs(1)), Some("PM Protection"));
        // allow-listed sender always passes
        for _ in 0..5 { assert_eq!(pm_line(&p, u, "c1", "FRIEND", true, t0), None); }
        // channel messages are not affected by PM Protection
        assert_eq!(pm_line(&p, u, "c1", "stranger", false, t0 + Duration::from_secs(5)), None);
        // the window is per network
        assert_eq!(pm_line(&p, u, "c2", "stranger", true, t0 + Duration::from_secs(5)), None);
    }

    /// R3-S: lines noted out of order (a replayed copy after a newer live line) never move the
    /// state back, and a browser's late processing is covered by the grace period.
    /// "Turn off private messages": read from the synced preferences (globally and per network),
    /// the allow list still gets through, nothing from a stranger is pushed, and the automatic
    /// reply goes out once an hour per sender and at most 20 an hour per account.
    #[test]
    fn pm_off_blocks_strangers_and_replies_sparingly() {
        let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(
            r#"{"pmOff":true,"pmAllow":["Friend"],"pmNet":{"c2":{"override":true,"off":false}}}"#).unwrap();
        let p = pm_prefs_from_synced(&fields);
        assert!(p.pm_protect.off && !p.pm_protect.enabled, "off on its own, without the other protection");
        assert!(pm_off_for(&p, "c1", "stranger"));
        assert!(!pm_off_for(&p, "c1", "friend"), "the allow list still gets through");
        assert!(!pm_off_for(&p, "c2", "stranger"), "a network that overrides it");
        assert!(pm_protect_stranger(&p, "c1", "stranger"), "a stranger's key request is not answered either");
        let now = Instant::now();
        assert!(pm_protect_blocks(&p, "c1", "stranger", None, now), "not pushed, not even the first message");
        assert!(!pm_protect_blocks(&p, "c1", "friend", None, now));
        assert!(!pm_off_reply_allowed("NickServ", "me") && !pm_off_reply_allowed("irc.example.net", "me")
            && !pm_off_reply_allowed("*status", "me") && !pm_off_reply_allowed("Me", "me") && pm_off_reply_allowed("bob", "me"));
        let u = "pm-off-test-account";
        assert!(pm_off_reply_due(u, "c1", "bob", now));
        assert!(!pm_off_reply_due(u, "c1", "BOB", now + Duration::from_secs(60)), "once an hour per sender");
        assert!(pm_off_reply_due(u, "c1", "bob", now + Duration::from_secs(3601)));
        for i in 0..19 { assert!(pm_off_reply_due(u, "c1", &format!("s{i}"), now + Duration::from_secs(3602))); }   // 20 within the hour
        assert!(!pm_off_reply_due(u, "c1", "one-too-many", now + Duration::from_secs(3603)), "20 an hour per account");
        assert!(pm_off_reply_text("gh0st").contains("gh0st has private messages turned off"));
        // A reply that did not go out gives its slot back.
        let v = "pm-off-release-account";
        let at = now + Duration::from_secs(10);
        assert!(pm_off_reply_due(v, "c1", "carol", at));
        pm_off_reply_release(v, "c1", "carol", at);
        assert!(pm_off_reply_due(v, "c1", "carol", at + Duration::from_secs(1)), "released: due again");
    }

    #[test]
    fn pm_protection_state_only_moves_forward() {
        let mut p = prefs();
        p.pm_protect = PmProtect { enabled: true, cooldown_hours: 1, deliver_first: true, allow: vec![], off: false };
        let u = "u-pm-forward";
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(3000);
        assert_eq!(note_private_line(u, "c", "x", t1), None);
        assert_eq!(note_private_line(u, "c", "x", t0), Some(t1));
        assert_eq!(note_private_line(u, "c", "x", t1 + Duration::from_secs(1)), Some(t1));
        // 1 h + 1 min after the last line: still inside the grace → not pushed …
        assert_eq!(pm_line(&p, u, "c", "x", true, t1 + Duration::from_secs(1 + 3600 + 60)), Some("PM Protection"));
        // … a quiet hour + grace after that: a first message again.
        let quiet = t1 + Duration::from_secs(1 + 3600 + 60) + Duration::from_secs(3600) + PM_PROTECT_GRACE + Duration::from_secs(1);
        assert_eq!(pm_line(&p, u, "c", "x", true, quiet), None);
    }

    #[test]
    fn pm_protection_without_deliver_first_and_net_override() {
        let mut p = prefs();
        p.pm_protect = PmProtect { enabled: true, cooldown_hours: 1, deliver_first: false, allow: vec![], off: false };
        let t0 = Instant::now();
        let u = "u-pm-none";
        assert_eq!(pm_line(&p, u, "c1", "x", true, t0), Some("PM Protection"));
        // a network override turns protection off for that network only
        p.pm_protect_net.insert("c9".into(), PmProtect { enabled: false, ..PmProtect::default() });
        assert_eq!(pm_line(&p, u, "c9", "x", true, t0), None);
        assert_eq!(pm_line(&p, u, "c1", "x", true, t0), Some("PM Protection"));
        // override allow list replaces the global one (app.js isPmAllowedFor)
        p.pm_protect.allow = vec!["pal".into()];
        p.pm_protect_net.insert("c8".into(), PmProtect { enabled: true, cooldown_hours: 1, deliver_first: false, allow: vec!["other".into()], off: false });
        assert_eq!(pm_line(&p, u, "c8", "pal", true, t0), Some("PM Protection"));
        assert_eq!(pm_line(&p, u, "c8", "other", true, t0), None);
        assert_eq!(pm_line(&p, u, "c1", "pal", true, t0), None);
        // disabled globally → no filter
        p.pm_protect.enabled = false;
        assert_eq!(pm_line(&p, u, "c1", "x", true, t0), None);
    }

    /// R3-S: what of an encrypted line the server can read in the clear: the v3 piece
    /// descriptor (Signal `{h,s,c}` and shared-key `{v:3,…,s}`), nothing for v2; X3DH setup
    /// and sealed reactions are recognised as such.
    #[test]
    fn r3s_line_wire_reads_the_clear_piece_descriptor() {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let signal = |s: Option<serde_json::Value>| {
            let mut env = serde_json::json!({ "h": { "d": "B".repeat(44), "p": 0, "n": 3 }, "c": b64(&[1u8; 60]) });
            if let Some(s) = s { env["s"] = s; }
            format!("[e2edm2]{}", b64(env.to_string().as_bytes()))
        };
        let psk = |v: u64, s: Option<serde_json::Value>| {
            let mut env = serde_json::json!({ "v": v, "t": 1_700_000_000u64, "n": b64(&[7u8; 12]), "c": b64(&[2u8; 48]) });
            if let Some(s) = s { env["s"] = s; }
            format!("sd8~{}", b64(env.to_string().as_bytes()))
        };
        let piece = |id: &str| LineWire::Encrypted { piece: Some(id.to_string()) };
        assert_eq!(line_wire(&signal(Some(serde_json::json!(["Zm9vYmFyYmF6", 1, 4])))), piece("Zm9vYmFyYmF6/4"));
        assert_eq!(line_wire(&psk(3, Some(serde_json::json!(["cXV1eHF1dXhx", 0, 2])))), piece("cXV1eHF1dXhx/2"));
        assert_eq!(line_wire(&signal(None)), LineWire::Encrypted { piece: None });
        assert_eq!(line_wire(&psk(2, None)), LineWire::Encrypted { piece: None });
        // A malformed descriptor (bad id, index past the count) is not a piece; still encrypted.
        assert_eq!(line_wire(&signal(Some(serde_json::json!(["short", 0, 2])))), LineWire::Encrypted { piece: None });
        assert_eq!(line_wire(&signal(Some(serde_json::json!(["Zm9vYmFyYmF6", 2, 2])))), LineWire::Encrypted { piece: None });
        assert_eq!(line_wire("[e2ex3dh]~abcd~1~2~AAAA"), LineWire::Setup);
        assert_eq!(line_wire("[e2ex3dh]eyJ4IjoxfQ=="), LineWire::Setup);
        assert_eq!(line_wire(&format!("e2r1:{}.0.1.{}", "A".repeat(87), "B".repeat(40))), LineWire::SealedReaction);
        assert_eq!(line_wire(&format!("e2r1p:{}.{}.1700000000.1", "A".repeat(16), "B".repeat(40))), LineWire::SealedReaction);
        assert_eq!(line_wire("e2r1: just text"), LineWire::Plain);
        // R4: an f1 message — joined, incomplete or a lone fragment — is one message (its id).
        let group = crate::e2e_frag::test_group("[e2edm2]", "AbCdEf01", 3, 700);
        let first = group.split(' ').next().unwrap();
        assert_eq!(line_wire(&group), piece("f1:AbCdEf01/3"));
        assert_eq!(line_wire(first), piece("f1:AbCdEf01/3"));
        assert_eq!(line_wire(&crate::e2e_frag::test_group("sd8~", "ZZZZzzzz", 2, 300)), piece("f1:ZZZZzzzz/2"));
        assert_eq!(line_wire("[e2ex3dh]~f1.AbCdEf01.0.3.QUJD"), LineWire::Setup, "an f1 offer never pushes");
        assert_eq!(line_wire("hello"), LineWire::Plain);
    }

    /// R3-S: the first piece of a split message seen (whatever its index) may push, the
    /// others not; per sender and conversation.
    #[test]
    fn r3s_one_piece_per_message() {
        let (u, t) = ("u-r3s-piece", Instant::now());
        assert!(first_piece(u, "c", "bob", "bob", "id1/3", t));
        assert!(!first_piece(u, "c", "bob", "Bob", "id1/3", t + Duration::from_secs(2)));
        assert!(!first_piece(u, "c", "BOB", "bob", "id1/3", t + Duration::from_secs(4)));
        assert!(first_piece(u, "c", "bob", "bob", "id2/3", t + Duration::from_secs(4)));
        assert!(first_piece(u, "c", "#x", "bob", "id1/3", t), "another conversation");
        assert!(first_piece(u, "c", "bob", "eve", "id1/3", t), "another sender");
    }

    /// R3-S: one push per burst, measured from the push, so a later message is never lost:
    /// the first line of a burst pushes at once; another from the same sender in the same
    /// conversation inside the window does not; after the window it does, even in a steady
    /// stream; tasks that run out of arrival order still coalesce.
    #[test]
    fn r3s_burst_window() {
        let (u, t) = ("u-r3s-burst", Instant::now());
        let w = COALESCE_ENCRYPTED;
        assert!(claim_burst(u, "c", "bob", "bob", t, w));
        assert!(!claim_burst(u, "c", "Bob", "BOB", t + Duration::from_secs(9), w));
        assert!(claim_burst(u, "c", "bob", "dave", t + Duration::from_secs(1), w), "another sender");
        assert!(claim_burst(u, "c", "#x", "bob", t + Duration::from_secs(1), w), "another conversation");
        // A message every 3 s: one push per window, never more than a window late.
        let mut pushed = vec![];
        for i in 1..=10u64 { if claim_burst(u, "c", "bob", "bob", t + Duration::from_secs(i * 3), w) { pushed.push(i * 3); } }
        assert_eq!(pushed, vec![12, 24]);
        assert!(claim_burst(u, "c", "bob", "bob", t + Duration::from_secs(24) + w, w));
        // Out of order: the later line was handled first; the earlier one is still in the burst.
        let t2 = t + Duration::from_secs(1000);
        assert!(claim_burst(u, "c", "eve", "eve", t2 + Duration::from_millis(400), COALESCE_PLAIN));
        assert!(!claim_burst(u, "c", "eve", "eve", t2, COALESCE_PLAIN));
    }

    #[test]
    fn patch_keeps_absent_fields_and_old_full_payload_still_works() {
        let mut p = prefs();
        p.muted_channels = vec!["c/#a".into()];
        p.ignore = vec!["evil".into()];
        p.trigger = "dms_only".into();
        // a mute-only patch (new client) does not touch trigger/enabled/ignore
        let patch: NotifPrefsPatch = serde_json::from_str(r#"{"muted_channels":["c/#b"],"muted_networks":[]}"#).unwrap();
        p.apply_patch(patch).unwrap();
        assert_eq!(p.muted_channels, vec!["c/#b".to_string()]);
        assert_eq!(p.trigger, "dms_only");
        assert!(p.enabled);
        assert_eq!(p.ignore, vec!["evil".to_string()]);
        // a full 0.5.7-style payload (stale cached app.js) replaces those fields as before
        // and, lacking the new keys, keeps the stored ignore list
        let old: NotifPrefsPatch = serde_json::from_str(r#"{"enabled":false,"trigger":"all_messages","muted_networks":["n"],"muted_channels":[],"dnd":true,"dnd_start":"22:00","dnd_end":"07:00","dnd_tz_offset":-60}"#).unwrap();
        p.apply_patch(old).unwrap();
        assert!(!p.enabled);
        assert_eq!(p.trigger, "all_messages");
        assert_eq!(p.muted_networks, vec!["n".to_string()]);
        assert!(p.dnd);
        assert_eq!(p.dnd_tz_offset, -60);
        assert_eq!(p.ignore, vec!["evil".to_string()]);
        // filters are normalised
        let f: NotifPrefsPatch = serde_json::from_str(r#"{"ignore":[" Evil ","evil","","*!*@X"],"pm_protect":{"enabled":true,"cooldown_hours":0,"allow":["Bob"]}}"#).unwrap();
        p.apply_patch(f).unwrap();
        assert_eq!(p.ignore, vec!["evil".to_string(), "*!*@x".to_string()]);
        assert!(p.pm_protect.enabled && p.pm_protect.deliver_first);
        assert_eq!(p.pm_protect.cooldown_hours, 1);
        assert_eq!(p.pm_protect.allow, vec!["bob".to_string()]);
    }

    #[test]
    fn patch_over_caps_is_rejected_without_partial_apply() {
        let mut p = prefs();
        p.muted_channels = vec!["keep".into()];
        let many: Vec<String> = (0..(MAX_MUTED_CHANNELS + 1)).map(|i| format!("c/#{}", i)).collect();
        let patch = NotifPrefsPatch { muted_channels: Some(many), trigger: Some("all_messages".into()), ..Default::default() };
        match p.apply_patch(patch) {
            Err(PrefsUpdateError::TooLarge(m)) => assert!(m.contains("muted channels")),
            other => panic!("expected TooLarge, got {:?}", other),
        }
        assert_eq!(p.muted_channels, vec!["keep".to_string()]);
        assert_eq!(p.trigger, "mentions_and_dms");
        let long_mask = NotifPrefsPatch { ignore: Some(vec!["x".repeat(MAX_MASK_LEN + 1)]), ..Default::default() };
        assert!(matches!(p.apply_patch(long_mask), Err(PrefsUpdateError::TooLarge(_))));
        // 90 mutes (the 4 KB-body failure point in the audit) is now fine
        let ninety: Vec<String> = (0..90).map(|i| format!("{}/#chan{}", "0f8e7d6c-1111-2222-3333-444455556666", i)).collect();
        assert!(p.apply_patch(NotifPrefsPatch { muted_channels: Some(ninety), ..Default::default() }).is_ok());
        assert_eq!(p.muted_channels.len(), 90);
    }

    #[test]
    fn get_view_hides_client_owned_filters() {
        let mut p = prefs();
        p.ignore = vec!["evil".into()];
        p.pm_protect.enabled = true;
        let v = p.client_view();
        assert!(v.get("ignore").is_none() && v.get("pm_protect").is_none() && v.get("pm_protect_net").is_none());
        assert_eq!(v["enabled"], serde_json::json!(true));
        assert_eq!(v["trigger"], serde_json::json!("mentions_and_dms"));
        assert!(v.get("muted_channels").is_some() && v.get("dnd_tz_offset").is_some());
        // what a stale client PUTs back from that view keeps the stored filters
        let back: NotifPrefsPatch = serde_json::from_value(v).unwrap();
        p.apply_patch(back).unwrap();
        assert_eq!(p.ignore, vec!["evil".to_string()]);
        assert!(p.pm_protect.enabled);
    }

    #[tokio::test]
    async fn update_prefs_merges_on_disk() {
        let dir = std::env::temp_dir().join(format!("cryptirc-notif-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mgr = NotificationManager::new(dir.to_str().unwrap(), VapidKeys { public_key: String::new(), private_key: String::new() });
        // no file yet → defaults + patch
        mgr.update_prefs("alice", serde_json::from_str(r#"{"ignore":["evil"]}"#).unwrap(), || true).await.unwrap();
        let p = mgr.load_prefs("alice").await;
        assert!(!p.enabled);
        assert_eq!(p.trigger, "mentions_and_dms");
        assert_eq!(p.ignore, vec!["evil".to_string()]);
        // device A enables push; device B later syncs only its mutes → A's change survives
        mgr.update_prefs("alice", serde_json::from_str(r#"{"enabled":true,"trigger":"dms_only"}"#).unwrap(), || true).await.unwrap();
        mgr.update_prefs("alice", serde_json::from_str(r#"{"muted_channels":["c/#x"],"muted_networks":[]}"#).unwrap(), || true).await.unwrap();
        let p = mgr.load_prefs("alice").await;
        assert!(p.enabled);
        assert_eq!(p.trigger, "dms_only");
        assert_eq!(p.muted_channels, vec!["c/#x".to_string()]);
        assert_eq!(p.ignore, vec!["evil".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod r4_push_purge_tests {
    //! r4 C1-5 (codex P1 notifications.rs:543): a subscription admitted before a recovery
    //! purge can't write itself back afterwards.
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn mgr() -> (NotificationManager, PathBuf) {
        let dir = std::env::temp_dir().join(format!("cryptirc-r4push-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (NotificationManager::new(dir.to_str().unwrap(), VapidKeys { public_key: String::new(), private_key: String::new() }), dir)
    }
    fn sub(ep: &str) -> PushSubscription {
        PushSubscription { endpoint: ep.into(), keys: PushKeys { p256dh: "x".into(), auth: "y".into() }, label: None }
    }

    /// The race from the finding, with the endpoint check already done and the write waiting
    /// for the per-user lock: the reset revokes the session and purges meanwhile — the late
    /// write is refused and nothing is re-created. (A public IP literal: no DNS needed.)
    #[tokio::test]
    async fn a_subscribe_admitted_before_a_reset_cannot_outlive_its_purge() {
        let (m, dir) = mgr();
        let m = std::sync::Arc::new(m);
        let path = dir.join("push").join("victim.json");
        m.save_subscription("victim", sub("https://93.184.216.34/own"), || true).await.unwrap();
        assert!(path.exists());
        let revoked = std::sync::Arc::new(AtomicBool::new(false));
        let lock = m.user_lock("victim");
        let g = lock.lock().await;                      // something else holds the lock …
        let (m2, r2) = (m.clone(), revoked.clone());
        let late = tokio::spawn(async move {
            m2.save_subscription("victim", sub("https://93.184.216.34/attacker"), move || !r2.load(Ordering::SeqCst)).await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        revoked.store(true, Ordering::SeqCst);          // … the reset revokes the sessions …
        let m3 = m.clone();
        let purge = tokio::spawn(async move { m3.purge_user("victim").await });
        drop(g);
        let late = late.await.unwrap();
        purge.await.unwrap();
        let left = m.load_subscriptions("victim").await;
        println!("R4 C1-5: late subscribe = {:?}; subscriptions after the purge = {}", late.as_ref().map_err(|e| e.to_string()), left.len());
        assert_eq!(late.unwrap_err().to_string(), SUBSCRIBE_SESSION_GONE);
        assert!(left.is_empty() && !path.exists(), "nothing re-created");
        // A dead-endpoint prune after the purge doesn't re-create an empty file either.
        m.remove_subscription("victim", "https://93.184.216.34/own").await.unwrap();
        assert!(!path.exists());
        // Prefs: same rule.
        let r = m.update_prefs("victim", serde_json::from_str(r#"{"enabled":true}"#).unwrap(), || false).await;
        assert!(matches!(r, Err(PrefsUpdateError::SessionGone)));
        assert!(!dir.join("notif_prefs").join("victim.json").exists());
        // A live session still subscribes normally.
        m.save_subscription("victim", sub("https://93.184.216.34/new"), || true).await.unwrap();
        assert_eq!(m.load_subscriptions("victim").await.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod r5_push_dns_tests {
    //! r5 (codex P1 notifications.rs:1246): bounded push-endpoint resolution.
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUNNING: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);
    fn stalled(_h: &str, _p: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        let n = RUNNING.fetch_add(1, Ordering::SeqCst) + 1;
        PEAK.fetch_max(n, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1500));   // a name server that never answers in time
        RUNNING.fetch_sub(1, Ordering::SeqCst);
        Ok(vec![])
    }

    /// The tests below share the process-wide lookup slots: one at a time, each starting with
    /// every slot free again (a stalled lookup keeps its slot until its blocking call returns).
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    async fn all_slots_free() {
        for _ in 0..100 {
            if push_dns_slots().available_permits() == PUSH_DNS_MAX_CONCURRENT { return; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("lookup slots still held");
    }

    /// 40 lookups (by 40 accounts) against a stalled resolver: every caller gets an answer
    /// within the deadline (timed out / busy), and at most PUSH_DNS_MAX_CONCURRENT blocking
    /// resolutions ever run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_dns_is_bounded_and_times_out() {
        let _serial = SERIAL.lock().await;
        all_slots_free().await;
        let t0 = Instant::now();
        let hs: Vec<_> = (0..40).map(|i| tokio::spawn(async move { resolve_push_host(&format!("acct{i}"), "slow.example", 443, stalled).await })).collect();
        let mut errs = Vec::new();
        for h in hs { errs.push(h.await.unwrap().unwrap_err().to_string()); }
        let took = t0.elapsed();
        println!("R5 push DNS: 40 stalled lookups answered in {:?}; peak concurrent resolutions = {}", took, PEAK.load(Ordering::SeqCst));
        assert!(took < Duration::from_millis(1400), "{took:?}");
        assert!(errs.iter().all(|e| e.contains("timed out") || e.contains("busy")), "{errs:?}");
        assert!(PEAK.load(Ordering::SeqCst) <= PUSH_DNS_MAX_CONCURRENT);
        all_slots_free().await;
    }

    static ONE_RUNNING: AtomicUsize = AtomicUsize::new(0);
    static ONE_PEAK: AtomicUsize = AtomicUsize::new(0);
    fn one_account_stalled(_h: &str, _p: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        let n = ONE_RUNNING.fetch_add(1, Ordering::SeqCst) + 1;
        ONE_PEAK.fetch_max(n, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1000));
        ONE_RUNNING.fetch_sub(1, Ordering::SeqCst);
        Ok(vec![])
    }
    static QUICK_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn quick(_h: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        QUICK_CALLS.fetch_add(1, Ordering::SeqCst);
        Ok(vec![std::net::SocketAddr::from(([93, 184, 216, 34], port))])
    }

    /// P2-FILE-PUSH1: one account's stalled endpoints hold at most PUSH_DNS_PER_USER of the
    /// process-wide slots, so another account's push still resolves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_account_cannot_take_every_lookup_slot() {
        let _serial = SERIAL.lock().await;
        all_slots_free().await;
        let hs: Vec<_> = (0..20).map(|i| tokio::spawn(async move {
            resolve_push_host("greedy", &format!("slow{i}.example"), 443, one_account_stalled).await
        })).collect();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let other = resolve_push_host("someone-else", "push-other-account.example", 443, quick).await;
        assert!(other.is_ok_and(|a| a.len() == 1), "another account is not starved");
        for h in hs { assert!(h.await.unwrap().is_err()); }
        assert!(ONE_PEAK.load(Ordering::SeqCst) <= PUSH_DNS_PER_USER, "peak {}", ONE_PEAK.load(Ordering::SeqCst));
        all_slots_free().await;
    }

    static SAME_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn same_service(_h: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        SAME_CALLS.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(150));
        Ok(vec![std::net::SocketAddr::from(([93, 184, 216, 34], port))])
    }

    /// P2-FILE-PUSH1: an account's devices on one push service (sent to at once) all resolve:
    /// the lookups waiting for the account's slots take the first answer from the cache.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_accounts_devices_on_one_push_service_share_the_lookup() {
        let _serial = SERIAL.lock().await;
        all_slots_free().await;
        let host = format!("push-{}.example", uuid::Uuid::new_v4().simple());
        let hs: Vec<_> = (0..MAX_SUBSCRIPTIONS_PER_USER).map(|_| {
            let host = host.clone();
            tokio::spawn(async move { resolve_push_host("many-devices", &host, 443, same_service).await })
        }).collect();
        for h in hs { assert!(h.await.unwrap().is_ok_and(|a| a.len() == 1)); }
        assert!(SAME_CALLS.load(Ordering::SeqCst) <= PUSH_DNS_PER_USER, "{}", SAME_CALLS.load(Ordering::SeqCst));
        all_slots_free().await;
    }

    /// P2-FILE-PUSH1: a successful lookup is reused for PUSH_DNS_CACHE_TTL (the addresses are
    /// still validated and pinned by the callers); empty answers are never kept.
    #[tokio::test]
    async fn successful_lookups_are_reused_briefly() {
        let _serial = SERIAL.lock().await;
        all_slots_free().await;
        let host = format!("cached-{}.example", uuid::Uuid::new_v4().simple());
        let before = QUICK_CALLS.load(Ordering::SeqCst);
        let a = resolve_push_host("u1", &host, 443, quick).await.unwrap();
        let b = resolve_push_host("u2", &host.to_uppercase(), 443, quick).await.unwrap();
        assert_eq!(a, b);
        assert_eq!(QUICK_CALLS.load(Ordering::SeqCst) - before, 1, "answered from the cache");
        push_dns_cache().get_mut(&(host.clone(), 443)).unwrap().1 = Instant::now().checked_sub(PUSH_DNS_CACHE_TTL).unwrap();
        resolve_push_host("u1", &host, 443, quick).await.unwrap();
        assert_eq!(QUICK_CALLS.load(Ordering::SeqCst) - before, 2, "looked up again once expired");
        push_dns_remember("empty.example", 443, &[]);
        assert!(push_dns_cached("empty.example", 443).is_none());
        // A resolved private address from the cache is still refused by the validation.
        push_dns_remember("internal-cached.example", 443, &[std::net::SocketAddr::from(([10, 0, 0, 5], 443))]);
        let e = resolve_and_validate_push_endpoint("u1", "https://internal-cached.example/p").await.err().unwrap().to_string();
        assert!(e.contains("not allowed"), "{e}");
    }

    /// Per-account admission before any lookup.
    #[test]
    fn subscribe_validations_are_capped_per_account() {
        let u = format!("pushdns-{}", uuid::Uuid::new_v4().simple());
        let a = SubscribeInFlight::acquire(&u).expect("1st");
        let b = SubscribeInFlight::acquire(&u).expect("2nd");
        assert!(SubscribeInFlight::acquire(&u).is_none(), "3rd refused");
        assert!(SubscribeInFlight::acquire("someone-else-pushdns").is_some(), "other accounts unaffected");
        drop(a);
        assert!(SubscribeInFlight::acquire(&u).is_some(), "slot freed");
        drop(b);
    }
}

#[cfg(test)]
mod srv_b_r9_push_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn mgr() -> (Arc<NotificationManager>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("cryptirc-r9push-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (Arc::new(NotificationManager::new(dir.to_str().unwrap(), VapidKeys { public_key: String::new(), private_key: String::new() })), dir)
    }
    fn sub(ep: &str) -> PushSubscription {
        PushSubscription { endpoint: ep.into(), keys: PushKeys { p256dh: "x".into(), auth: "y".into() }, label: None }
    }

    /// r9 (astra P4 resetpass.sh:717): resetpass.sh holds the account lock exclusively while it
    /// revokes the sessions (sessions_valid_after) and deletes push/ + notif_prefs/. A subscribe or
    /// a settings save that arrives meanwhile must be decided AFTER the script (its session check
    /// then sees the revocation) — it used to check and write at once, beside the script.
    #[tokio::test]
    async fn notification_writes_wait_for_an_admin_script_and_recheck_after_it() {
        let (m, dir) = mgr();
        let revoked = Arc::new(AtomicBool::new(false));
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (r2, d2) = (revoked.clone(), dir.clone());
        let script = std::thread::spawn(move || {
            use std::os::unix::io::AsRawFd;
            let f = std::fs::OpenOptions::new().read(true).write(true).create(true).open(d2.join(crate::auth::ADMIN_LOCK_FILE)).unwrap();
            assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) }, 0);
            held_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(400));
            r2.store(true, Ordering::SeqCst);           // the reset revokes the sessions …
            drop(f);                                    // … and the script exits
        });
        held_rx.recv().unwrap();
        let (r3, r4) = (revoked.clone(), revoked.clone());
        let s = m.save_subscription("victim", sub("https://93.184.216.34/attacker"), move || !r3.load(Ordering::SeqCst)).await;
        let p = m.update_prefs("victim", NotifPrefsPatch { enabled: Some(true), ..Default::default() }, move || !r4.load(Ordering::SeqCst)).await;
        script.join().unwrap();
        assert!(!dir.join("push/victim.json").exists(), "a subscribe made while resetpass.sh ran was written ({:?})", s.as_ref().err());
        assert!(!dir.join("notif_prefs/victim.json").exists(), "a settings save made while resetpass.sh ran was written");
        assert_eq!(s.unwrap_err().to_string(), SUBSCRIBE_SESSION_GONE);
        assert!(matches!(p, Err(PrefsUpdateError::SessionGone)));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// r9 (astra P1 notifications.rs:1013): a push failure names the endpoint by origin and a
    /// short hash only; the token (the URL's path) is never in the message.
    #[tokio::test]
    async fn push_errors_never_carry_the_endpoint_token() {
        let token = "SECRETr9tokenAbCdEf0123456789";
        let label = endpoint_label(&format!("https://fcm.googleapis.com/fcm/send/{token}"));
        assert!(label.starts_with("https://fcm.googleapis.com #") && label.len() == "https://fcm.googleapis.com #".len() + 8, "{label}");
        assert!(!label.contains(token) && !label.contains("/fcm/send"));
        assert_ne!(label, endpoint_label("https://fcm.googleapis.com/fcm/send/other"));
        assert!(endpoint_label("not a url").starts_with("(invalid endpoint) #"));
        // what reqwest's own error says about the request: the full URL — unless stripped
        let e = reqwest::Client::new().post(format!("http://127.0.0.1:9/fcm/send/{token}")).send().await.unwrap_err();
        assert!(format!("{:?}", e).contains(token), "reqwest no longer puts the URL in its error: {:?}", e);
        assert!(!format!("{:?}", e.without_url()).contains(token));
    }
}
