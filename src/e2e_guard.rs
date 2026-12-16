//! FBL-7-1 / FBL-7-2 / FBL-7-3: what a sender that cannot encrypt must not write to in clear.
//!
//! The terminal client, MCP, bots, the AI and perform commands have no end-to-end
//! encryption of their own: for them this server's check is all that stands between a typed
//! line and a chat the browser shows as encrypted. Browsers are held to `protected_names`
//! (shared-key slots, and the saved sessions the policy file says are encrypted) and decide
//! the rest themselves from their sealed settings, which the server cannot read. These
//! senders are held to `guard_names`, the union of everything the server knows:
//!
//! - `protected_names`;
//! - every chat the policy file lists as encrypted on purpose, with or without a saved
//!   session (FBL-7-2);
//! - the names an unlocked browser reported: the chats and shared-key channels its own
//!   settings treat as encrypted, and (per device) the nicks it links to or holds for an
//!   encrypted chat (FBL-7-1, FBL-7-3);
//! - until a browser has reported: every saved session, whatever the policy file says
//!   (FBL-7-3: the file is not authenticated, and "off" in it does not release a chat in
//!   the browser either unless the owner confirmed it there);
//! - the new nick of a protected contact after a nick change this server saw (FBL-7-1).
//!
//! Every source can only add names. The policy file removes nothing here: only a browser's
//! own report, by leaving a saved session out, says "this chat is not encrypted".
//! The record is plain account metadata like the session file names (no key material).

use super::*;

const GUARD_FILE: &str = "guard.json";
/// A nick change the server saw keeps the new nick protected this long (the browser's own
/// nick link lasts as long).
pub(crate) const GUARD_FOLLOW_TTL_SECS: u64 = 7 * 24 * 3600;
/// A device's own names (linked and held nicks) count this long after its last report; an
/// open browser reports again well within it.
const GUARD_DEVICE_TTL_SECS: u64 = 7 * 24 * 3600;
/// A stored report is written again (its time refreshed) when it is older than this.
const GUARD_REFRESH_SECS: u64 = 3600;
pub(crate) const GUARD_MAX_NAMES: usize = 2048;
pub(crate) const GUARD_MAX_LOCAL: usize = 512;
const GUARD_MAX_DEVICES: usize = 8;
const GUARD_MAX_FOLLOWS: usize = 256;
/// FB2-7-2: the nicks followed for one chat (its newest renames). One contact who changes
/// nick again and again keeps at most this many nicks closed, and cannot fill the list.
const GUARD_MAX_FOLLOWS_PER_CHAT: usize = 8;

/// What a browser's own (sealed, synced) settings treat as encrypted. The newest report of
/// any unlocked browser replaces the one before: all of the account's devices read the same
/// settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct GuardReport {
    #[serde(default)]
    at: u64,
    #[serde(default)]
    peers: Vec<String>,
    #[serde(default)]
    channels: Vec<String>,
}

/// Names only one device knows (its nick links and holds live in that browser).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct GuardDevice {
    #[serde(default)]
    at: u64,
    #[serde(default)]
    peers: Vec<String>,
}

/// `nick` on network `conn` is what the protected contact `of` was renamed to at `at`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct GuardFollow {
    conn: String,
    nick: String,
    of: String,
    #[serde(default)]
    at: u64,
    /// FB2-7-2: the server saw someone rename away from this nick since (nobody it knows of
    /// holds it now).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    left: bool,
    /// FB2-7-2: the rename that led here came from a nick someone had left before (or from
    /// the chat's own nick while the chat's first-hand nick was still held elsewhere): a
    /// nick taken over, maybe by someone else. Such entries never push out a first-hand one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    taken: bool,
}

impl GuardFollow {
    /// Which entries of a full chat (or list) go first: nicks nobody holds, then nicks
    /// reached from a taken-over nick, then the chat's first-hand nick.
    fn rank(&self) -> u8 { if self.left { 0 } else if self.taken { 1 } else { 2 } }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct GuardRecord {
    /// None until a browser has reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reported: Option<GuardReport>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    devices: std::collections::BTreeMap<String, GuardDevice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    follows: Vec<GuardFollow>,
}

fn fresh(at: u64, now: u64, ttl: u64) -> bool {
    // A time in the future (a clock that jumped) counts from now.
    now.saturating_sub(at.min(now)) < ttl
}

/// A private-chat name as the target check reads it: "@<network id>:nick" for one network,
/// else the nick alone, which protects that nick on every network (so a scope that is not a
/// network id can never make a name protect nothing).
fn guard_peer_name(name: &str) -> Option<String> {
    let name = DmPolicy::clean_name(name)?;
    if name.starts_with(PSK_OFF_PREFIX) { return None; }
    if !name.starts_with('@') || crate::scoped_psk_name(&name).is_some() { return Some(name); }
    name.split_once(':').map(|(_, nick)| nick.to_string()).filter(|nick| !nick.is_empty() && !nick.starts_with('@'))
}

/// A shared-key slot name ("#chan" or "@<network id>:#chan"). Never an opt-out marker: a
/// report must not be able to switch a key's protection off.
fn guard_channel_name(name: &str) -> Option<String> {
    let name = DmPolicy::clean_name(name)?;
    if name.starts_with(PSK_OFF_PREFIX) { return None; }
    if name.starts_with('@') && crate::scoped_psk_name(&name).is_none() {
        return name.split_once(':').map(|(_, chan)| chan.to_string()).filter(|chan| !chan.is_empty() && !chan.starts_with('@'));
    }
    Some(name)
}

fn clean_list(list: Vec<String>, cap: usize, clean: fn(&str) -> Option<String>) -> Vec<String> {
    let mut out: Vec<String> = list.iter().take(cap * 2).filter_map(|n| clean(n)).collect();
    out.sort();
    out.dedup();
    out.truncate(cap);
    out
}

/// Private-chat names folded for comparing (network scope if any, widest IRC fold of the nick).
fn folded_peers(peers: &[String]) -> Vec<(Option<String>, String)> {
    peers.iter().filter(|p| !p.starts_with("__")).map(|p| match crate::scoped_psk_name(p) {
        Some((scope, nick)) => (Some(scope.to_ascii_lowercase()), crate::e2e_fold_all(nick)),
        None => (None, crate::e2e_fold_all(p)),
    }).collect()
}

fn covers(folded: &[(Option<String>, String)], conn: &str, nick: &str) -> bool {
    let want = crate::e2e_fold_all(nick);
    folded.iter().any(|(scope, name)| name == &want && scope.as_deref().is_none_or(|s| s.eq_ignore_ascii_case(conn)))
}

/// A recent copy of an account's guard names, for the nick-change check only (it runs for
/// every NICK line of every network). Sends always read the names fresh, under the slot lock.
/// (when, (names protected by themselves, nicks only a followed nick change adds)).
type FoldedNames = Vec<(Option<String>, String)>;
type CachedNames = (Instant, Arc<(FoldedNames, FoldedNames)>);
fn recent_names() -> &'static DashMap<(String, String), CachedNames> {
    static CACHE: std::sync::OnceLock<DashMap<(String, String), CachedNames>> = std::sync::OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}
const RECENT_NAMES_TTL: Duration = Duration::from_secs(2);

impl E2EStore {
    fn guard_path(&self, username: &str) -> PathBuf {
        self.user_dir(username).join(GUARD_FILE)
    }

    /// The stored record. Missing: empty. Damaged: empty too, which is the careful reading
    /// (no report: every saved session stays protected) until a browser reports again.
    async fn read_guard(&self, username: &str) -> Result<GuardRecord> {
        match tokio::fs::read(self.guard_path(username)).await {
            Ok(bytes) => Ok(serde_json::from_slice::<GuardRecord>(&bytes).unwrap_or_else(|_| {
                warn!("[E2E] unreadable guard record: keeping every saved encrypted chat protected");
                GuardRecord::default()
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(GuardRecord::default()),
            Err(e) => Err(e.into()),
        }
    }

    async fn write_guard(&self, username: &str, record: &GuardRecord) -> Result<()> {
        let dir = self.user_dir(username);
        create_dir_secure(&dir).await?;
        write_secret(&self.guard_path(username), serde_json::to_vec(record)?).await?;
        recent_names().remove(&(self.data_dir.clone(), username.to_string()));
        Ok(())
    }

    /// The shared-key channels and private chats a sender that cannot encrypt must not
    /// write to in clear (slot-name form, like `protected_names`; see the module text).
    /// An error when the account's encryption state can't be read: callers refuse then.
    pub(crate) async fn guard_names(&self, username: &str) -> Result<(Vec<String>, Vec<String>)> {
        let (mut channels, mut peers, followed) = self.guard_names_parts(username).await?;
        peers.extend(followed);
        for list in [&mut channels, &mut peers] { list.sort(); list.dedup(); }
        Ok((channels, peers))
    }

    /// guard_names in two parts: the names every source protects by themselves, and the
    /// nicks only a followed nick change adds.
    async fn guard_names_parts(&self, username: &str) -> Result<(Vec<String>, Vec<String>, Vec<String>)> {
        let (mut channels, mut peers) = self.protected_names(username).await?;
        let record = self.read_guard(username).await?;
        let now = unix_now_secs();
        // FBL-7-2: encrypted on purpose, session or not. (An unreadable policy: every saved
        // session is already in `peers`.)
        if let Ok(policy) = self.dm_policy_checked(username).await {
            peers.extend(policy.explicit.iter().filter_map(|name| guard_peer_name(name)));
        }
        match &record.reported {
            Some(report) => {
                peers.extend(report.peers.iter().filter_map(|name| guard_peer_name(name)));
                channels.extend(report.channels.iter().filter_map(|name| guard_channel_name(name)));
            }
            // FBL-7-3: no browser has said which saved chats it treats as plain.
            None => peers.extend(self.session_peers(username).await?),
        }
        for device in record.devices.values().filter(|d| fresh(d.at, now, GUARD_DEVICE_TTL_SECS)) {
            peers.extend(device.peers.iter().filter_map(|name| guard_peer_name(name)));
        }
        // FBL-7-1: a protected contact's new nick, while the chat it came from is protected.
        let live: Vec<&GuardFollow> = record.follows.iter().filter(|f| fresh(f.at, now, GUARD_FOLLOW_TTL_SECS)).collect();
        let mut followed = Vec::new();
        if !live.is_empty() {
            let folded = folded_peers(&peers);
            followed = live.into_iter().filter(|f| covers(&folded, &f.conn, &f.of))
                .filter_map(|f| guard_peer_name(&format!("@{}:{}", f.conn, f.nick))).collect();
        }
        for list in [&mut channels, &mut peers] { list.sort(); list.dedup(); }
        Ok((channels, peers, followed))
    }

    /// guard_names, read under the slot lock that every protection change holds; the caller
    /// keeps the guard through the send it allows (like `protected_names_permit`).
    pub(crate) async fn guard_names_permit(&self, username: &str)
        -> Result<(tokio::sync::OwnedMutexGuard<()>, Vec<String>, Vec<String>)> {
        let guard = self.slot_update_lock(username).await;
        let (channels, peers) = self.guard_names(username).await?;
        Ok((guard, channels, peers))
    }

    /// An unlocked browser's list of what it protects. `peers` / `channels`: from the
    /// account's own settings (replaces the last report of any device); `local`: nicks only
    /// this device links to or holds for an encrypted chat (replaces this device's list).
    /// Returns whether the stored record changed.
    pub(crate) async fn set_guard_report(&self, username: &str, device: &str, peers: Vec<String>, channels: Vec<String>,
                                         local: Vec<String>) -> Result<bool> {
        let device: String = device.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(64).collect();
        anyhow::ensure!(device.len() >= 8, "invalid device");
        let peers = clean_list(peers, GUARD_MAX_NAMES, guard_peer_name);
        let channels = clean_list(channels, GUARD_MAX_NAMES, guard_channel_name);
        let local = clean_list(local, GUARD_MAX_LOCAL, guard_peer_name);
        let _guard = self.slot_update_lock(username).await;
        let mut record = self.read_guard(username).await?;
        let before = record.clone();
        let now = unix_now_secs();
        let kept = |at: u64| if fresh(at, now, GUARD_REFRESH_SECS) { at } else { now };
        let report_at = match &record.reported {
            Some(old) if old.peers == peers && old.channels == channels => kept(old.at),
            _ => now,
        };
        record.reported = Some(GuardReport { at: report_at, peers, channels });
        if local.is_empty() { record.devices.remove(&device); } else {
            let at = match record.devices.get(&device) { Some(old) if old.peers == local => kept(old.at), _ => now };
            record.devices.insert(device, GuardDevice { at, peers: local });
        }
        record.devices.retain(|_, d| fresh(d.at, now, GUARD_DEVICE_TTL_SECS));
        while record.devices.len() > GUARD_MAX_DEVICES {
            let Some(oldest) = record.devices.iter().min_by_key(|(_, d)| d.at).map(|(id, _)| id.clone()) else { break };
            record.devices.remove(&oldest);
        }
        record.follows.retain(|f| fresh(f.at, now, GUARD_FOLLOW_TTL_SECS));
        if record == before { return Ok(false); }
        self.write_guard(username, &record).await?;
        Ok(true)
    }

    /// The IRC server announced that `old` is now `new` on `conn_id` (someone else's nick
    /// change, seen at `at`, Unix seconds). When `old` is a name these senders are kept from,
    /// `new` is too from now on: whoever the server says renamed is at least as likely the
    /// contact as a stranger, and refusing more is the safe direction here (the browser makes
    /// its own, stricter decision about who the new nick is). Returns whether it was noted.
    ///
    /// FB2-7-2: the server cannot tell people apart, but one person holds one nick at a time.
    /// A rename from a followed nick continues that nick's chain and marks the nick it left;
    /// a rename from a nick protected by itself files under that nick's own chat. Which
    /// entries go when a chat (GUARD_MAX_FOLLOWS_PER_CHAT) or the list (GUARD_MAX_FOLLOWS) is
    /// full: first nicks somebody left, then nicks reached from a taken-over nick, never the
    /// chat's first-hand nick for those. So renames of whoever takes a contact's free nick,
    /// or of another contact, cannot push out where the contact went first.
    pub(crate) async fn note_nick_follow(&self, username: &str, conn_id: &str, old: &str, new: &str, at: u64) -> Result<bool> {
        let conn = conn_id.to_ascii_lowercase();
        if crate::validate_uuid(&conn).is_none() || !crate::e2e_bridge::valid_nick(old) || !crate::e2e_bridge::valid_nick(new)
            || crate::e2e_fold_all(old) == crate::e2e_fold_all(new) { return Ok(false); }
        let key = (self.data_dir.clone(), username.to_string());
        let cached = recent_names().get(&key).filter(|entry| entry.0.elapsed() < RECENT_NAMES_TTL).map(|entry| entry.1.clone());
        let names = match cached {
            Some(names) => names,
            None => {
                // No encryption state at all: nothing to read or follow.
                if tokio::fs::metadata(self.user_dir(username)).await.is_err() { return Ok(false); }
                let (_, peers, followed) = self.guard_names_parts(username).await?;
                let names = Arc::new((folded_peers(&peers), folded_peers(&followed)));
                if recent_names().len() > 4096 { recent_names().retain(|_, entry| entry.0.elapsed() < RECENT_NAMES_TTL); }
                recent_names().insert(key, (Instant::now(), names.clone()));
                names
            }
        };
        // FB2-7-2 (review O-1b): a nick protected by itself is its own chat, whoever passed
        // through it before.
        let own_chat = covers(&names.0, &conn, old);
        if !own_chat && !covers(&names.1, &conn, old) { return Ok(false); }
        let _guard = self.slot_update_lock(username).await;
        let mut record = self.read_guard(username).await?;
        let now = unix_now_secs();
        let (old_fold, new_fold) = (crate::e2e_fold_all(old), crate::e2e_fold_all(new));
        let same = |f: &GuardFollow, fold: &str| f.conn == conn && crate::e2e_fold_all(&f.nick) == fold;
        record.follows.retain(|f| fresh(f.at, now, GUARD_FOLLOW_TTL_SECS));
        let chat = |f: &GuardFollow| (f.conn.clone(), crate::e2e_fold_all(&f.of));
        // Whoever renames leaves `old`.
        let held = record.follows.iter().position(|f| same(f, &old_fold));
        let came_from = held.map(|i| (record.follows[i].of.clone(), record.follows[i].left, record.follows[i].taken));
        if let Some(i) = held { record.follows[i].left = true; }
        let (of, taken) = match came_from {
            // The chat's own nick: taken over when the chat's first-hand nick is still held
            // (its holder did not come back here), or when another chat's chain held it last.
            _ if own_chat => {
                let this_chat = (conn.clone(), old_fold.clone());
                let first_hand = record.follows.iter().any(|f| chat(f) == this_chat && f.rank() == 2);
                let others = came_from.as_ref().is_some_and(|(of, left, _)| !left && crate::e2e_fold_all(of) != old_fold);
                (old.to_lowercase(), first_hand || others)
            }
            // A link never points at another link: the chat `old` itself was renamed from.
            // A nick somebody had left is held by someone who took it over.
            Some((of, left, taken)) => (of, taken || left),
            None => (old.to_lowercase(), false),
        };
        record.follows.retain(|f| !same(f, &new_fold));
        // Back to the chat's own nick: that name is protected by itself.
        if crate::e2e_fold_all(&of) == new_fold { self.write_guard(username, &record).await?; return Ok(false); }
        // FB2-7-2: one chat keeps only its newest few nicks, and a chat's renames never push
        // out another chat's: when the whole list is full, the chat with the most followed
        // nicks gives one up. Within a chat, left nicks go first, then taken-over ones.
        let this_chat = (conn.clone(), crate::e2e_fold_all(&of));
        while record.follows.iter().filter(|f| chat(f) == this_chat).count() >= GUARD_MAX_FOLLOWS_PER_CHAT {
            let Some(drop) = record.follows.iter().enumerate().filter(|(_, f)| chat(f) == this_chat)
                .min_by_key(|(i, f)| (f.rank(), *i)).map(|(i, _)| i) else { break };
            record.follows.remove(drop);
        }
        while record.follows.len() >= GUARD_MAX_FOLLOWS {
            let mut counts: std::collections::HashMap<(String, String), usize> = std::collections::HashMap::new();
            for f in &record.follows { *counts.entry(chat(f)).or_default() += 1; }
            let Some(drop) = record.follows.iter().enumerate()
                .min_by_key(|(i, f)| (std::cmp::Reverse(counts.get(&chat(f)).copied().unwrap_or(0)), f.rank(), *i)).map(|(i, _)| i) else { break };
            record.follows.remove(drop);
        }
        record.follows.push(GuardFollow { conn, nick: new.to_lowercase(), of, at: at.min(now), left: false, taken });
        self.write_guard(username, &record).await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: &str = "0f7e3c1a-1111-4222-8333-944455556666";
    const OTHER: &str = "0f7e3c1a-1111-4222-8333-000000000000";
    const DEVICE: &str = "0123456789abcdef";

    fn tmpdir() -> String {
        let d = std::env::temp_dir().join(format!("cryptirc-guard-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }
    fn key(nick: &str) -> String { format!("@{NET}:{nick}") }
    async fn refused(store: &E2EStore, user: &str, conn: &str, target: &str) -> bool {
        let (channels, peers) = store.guard_names(user).await.unwrap();
        crate::match_e2e_target(target, conn, channels, peers).is_some()
    }

    /// FBL-7-2: a chat encrypted on purpose is protected before its session exists and after
    /// its session was closed; removing it from the list releases it.
    #[tokio::test]
    async fn a_chat_encrypted_on_purpose_is_protected_without_a_session() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        assert!(!refused(&store, "alice", NET, "erin").await);
        store.update_dm_policy("alice", DmPolicyChange { explicit_add: vec![key("erin"), "frank".into(), "@bad:gina".into()], ..Default::default() }).await.unwrap();
        assert!(store.protected_names("alice").await.unwrap().1.is_empty(), "browsers decide this one themselves");
        assert!(refused(&store, "alice", NET, "erin").await && refused(&store, "alice", NET, "ERIN").await);
        assert!(!refused(&store, "alice", OTHER, "erin").await, "the same nick on another network is someone else");
        assert!(refused(&store, "alice", OTHER, "frank").await, "a name without a network protects everywhere");
        assert!(refused(&store, "alice", OTHER, "gina").await, "a scope that is no network id protects everywhere too");
        store.update_dm_policy("alice", DmPolicyChange { explicit_remove: vec![key("erin")], ..Default::default() }).await.unwrap();
        assert!(!refused(&store, "alice", NET, "erin").await);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// FBL-7-3: the policy file alone never unprotects a saved chat for these senders; only
    /// a browser's report that leaves the chat out does, and no report can drop a name the
    /// server's own files protect.
    #[tokio::test]
    async fn only_a_browser_report_releases_a_saved_chat_never_the_policy_file() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.store_session("alice", &key("bob"), "e2e3.a").await.unwrap();
        store.store_session("alice", &key("carol"), "e2e3.b").await.unwrap();
        store.store_channel_key("alice", &format!("@{NET}:#sec"), "e2e3.c").await.unwrap();
        // No policy record (an account from before the setting existed), then "off", then a plain mark.
        assert!(refused(&store, "alice", NET, "bob").await);
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), asked: Some(true), ..Default::default() }).await.unwrap();
        assert_eq!(store.protected_names("alice").await.unwrap().1.len(), 2, "saved sessions stay protected with auto-encrypt off");
        assert!(refused(&store, "alice", NET, "bob").await && refused(&store, "alice", NET, "carol").await);
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), plain_add: vec![key("bob")], ..Default::default() }).await.unwrap();
        assert!(refused(&store, "alice", NET, "bob").await, "a plain mark does not release it either");
        // The browser reports what its own settings treat as encrypted: bob, not carol.
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), plain_remove: vec![key("bob")], ..Default::default() }).await.unwrap();
        assert!(store.set_guard_report("alice", DEVICE, vec![key("Bob")], vec![], vec![]).await.unwrap());
        assert!(refused(&store, "alice", NET, "bob").await, "reported: the policy file cannot release it");
        assert!(refused(&store, "alice", NET, "carol").await, "left out by the browser: still a saved session, still protected");
        store.update_dm_policy("alice", DmPolicyChange { off_add: vec![key("carol")], ..Default::default() }).await.unwrap();
        assert!(!refused(&store, "alice", NET, "carol").await, "the owner turned encryption off for carol (/encrypt off)");
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), plain_add: vec![key("bob")], ..Default::default() }).await.unwrap();
        assert!(refused(&store, "alice", NET, "bob").await);
        // An empty report (or a forged one) never drops what the server's own files protect.
        store.update_dm_policy("alice", DmPolicyChange { plain_remove: vec![key("bob")], ..Default::default() }).await.unwrap();
        assert!(store.set_guard_report("alice", DEVICE, vec![], vec![format!("~off:@{NET}:#sec"), "__state__".into()], vec![]).await.unwrap());
        assert!(refused(&store, "alice", NET, "bob").await, "the saved session protects bob");
        assert!(!refused(&store, "alice", NET, "carol").await, "the owner turned carol off: that wins over auto-encrypt");
        assert!(refused(&store, "alice", NET, "#sec").await, "a report cannot carry an opt-out marker");
        // A reported shared-key channel whose slot the server lost stays protected.
        assert!(store.set_guard_report("alice", DEVICE, vec![], vec![format!("@{NET}:#gone")], vec![]).await.unwrap());
        assert!(refused(&store, "alice", NET, "#gone").await && !refused(&store, "alice", OTHER, "#gone").await);
        // The same report again changes nothing on disk.
        assert!(!store.set_guard_report("alice", DEVICE, vec![], vec![format!("@{NET}:#gone")], vec![]).await.unwrap());
        // A damaged record reads as "no report": every saved chat is protected again.
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(false), ..Default::default() }).await.unwrap();
        assert!(!refused(&store, "alice", NET, "carol").await);
        std::fs::write(store.guard_path("alice"), b"{nope").unwrap();
        assert!(refused(&store, "alice", NET, "carol").await);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// FBL-7-1: names only one device knows (linked and held nicks) are kept per device and
    /// expire; another device's report does not drop them.
    #[tokio::test]
    async fn linked_nicks_are_kept_per_device() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        store.set_guard_report("alice", DEVICE, vec![key("bob")], vec![], vec![key("bob|away")]).await.unwrap();
        assert!(refused(&store, "alice", NET, "bob|away").await && refused(&store, "alice", NET, "bob\\AWAY").await);
        store.set_guard_report("alice", "fedcba9876543210", vec![key("bob")], vec![], vec![]).await.unwrap();
        assert!(refused(&store, "alice", NET, "bob|away").await, "the second device has no link, the first still does");
        store.set_guard_report("alice", DEVICE, vec![key("bob")], vec![], vec![]).await.unwrap();
        assert!(!refused(&store, "alice", NET, "bob|away").await, "the device itself dropped the link");
        // A device that stopped reporting: its names end with GUARD_DEVICE_TTL_SECS.
        store.set_guard_report("alice", DEVICE, vec![], vec![], vec![key("dave")]).await.unwrap();
        let mut record = store.read_guard("alice").await.unwrap();
        record.devices.get_mut(DEVICE).unwrap().at = unix_now_secs() - GUARD_DEVICE_TTL_SECS - 1;
        store.write_guard("alice", &record).await.unwrap();
        assert!(!refused(&store, "alice", NET, "dave").await);
        assert!(store.set_guard_report("alice", "short", vec![], vec![], vec![]).await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// FBL-7-1: the server's own view of a nick change.
    #[tokio::test]
    async fn a_protected_contacts_new_nick_is_protected() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let now = unix_now_secs();
        store.store_session("alice", &key("bob"), "e2e3.a").await.unwrap();
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), ..Default::default() }).await.unwrap();
        assert!(!store.note_nick_follow("alice", NET, "stranger", "stranger2", now).await.unwrap(), "not a protected chat");
        assert!(!store.note_nick_follow("alice", OTHER, "bob", "bob2", now).await.unwrap(), "bob on another network is someone else");
        assert!(!refused(&store, "alice", NET, "bob|away").await);
        assert!(store.note_nick_follow("alice", NET, "Bob", "Bob|Away", now).await.unwrap());
        assert!(refused(&store, "alice", NET, "bob|away").await && refused(&store, "alice", NET, "bob").await);
        assert!(!refused(&store, "alice", OTHER, "bob|away").await);
        // Renamed again: the newest nick too, pointing at the chat itself.
        assert!(store.note_nick_follow("alice", NET, "bob|away", "bob_zz", now).await.unwrap());
        assert!(refused(&store, "alice", NET, "bob_zz").await);
        assert_eq!(store.read_guard("alice").await.unwrap().follows.iter().find(|f| f.nick == "bob_zz").unwrap().of, "bob");
        // Back to the own nick: no entry for it.
        assert!(!store.note_nick_follow("alice", NET, "bob_zz", "bob", now).await.unwrap());
        // The chat is turned off for good (session closed, browser reports nothing): its nicks follow.
        store.delete_session("alice", &format!("__legacy__{}", key("bob"))).await.unwrap();
        std::fs::remove_file(store.user_dir("alice").join("sessions").join(format!("{}.enc", slot_name(&key("bob"), partner_is_safe).stem))).unwrap();
        store.set_guard_report("alice", DEVICE, vec![], vec![], vec![]).await.unwrap();
        assert!(!refused(&store, "alice", NET, "bob").await && !refused(&store, "alice", NET, "bob|away").await);
        // An old entry expires.
        store.store_session("alice", &key("bob"), "e2e3.a").await.unwrap();
        recent_names().clear();
        assert!(store.note_nick_follow("alice", NET, "bob", "bob3", now - GUARD_FOLLOW_TTL_SECS - 5).await.unwrap());
        assert!(!refused(&store, "alice", NET, "bob3").await);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// FB2-7-2: one chat keeps its newest GUARD_MAX_FOLLOWS_PER_CHAT nicks; when the whole
    /// list is full, the chat with the most entries gives one up, so every chat keeps its
    /// newest nick and none can take another's place.
    #[tokio::test]
    async fn followed_nicks_are_capped_per_chat_and_a_full_list_is_shared_fairly() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let now = unix_now_secs();
        let chats = GUARD_MAX_FOLLOWS / GUARD_MAX_FOLLOWS_PER_CHAT + 2;
        for i in 0..chats { store.store_session("alice", &key(&format!("p{i}")), "e2e3.a").await.unwrap(); }
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), ..Default::default() }).await.unwrap();
        // One chat: the chain p0 → p0x1 → … keeps its newest eight, oldest out first.
        for step in 1..=GUARD_MAX_FOLLOWS_PER_CHAT + 3 {
            let old = if step == 1 { "p0".to_string() } else { format!("p0x{}", step - 1) };
            assert!(store.note_nick_follow("alice", NET, &old, &format!("p0x{step}"), now).await.unwrap());
        }
        let record = store.read_guard("alice").await.unwrap();
        assert_eq!(record.follows.len(), GUARD_MAX_FOLLOWS_PER_CHAT);
        assert!(record.follows.iter().all(|f| f.of == "p0"));
        assert!(!refused(&store, "alice", NET, "p0x3").await && refused(&store, "alice", NET, "p0x4").await);
        assert!(refused(&store, "alice", NET, &format!("p0x{}", GUARD_MAX_FOLLOWS_PER_CHAT + 3)).await);
        // Every other chat renames as often: more than the whole list holds.
        for i in 1..chats {
            for step in 1..=GUARD_MAX_FOLLOWS_PER_CHAT {
                let old = if step == 1 { format!("p{i}") } else { format!("p{i}x{}", step - 1) };
                assert!(store.note_nick_follow("alice", NET, &old, &format!("p{i}x{step}"), now).await.unwrap());
            }
        }
        let record = store.read_guard("alice").await.unwrap();
        assert!(record.follows.len() <= GUARD_MAX_FOLLOWS);
        for i in 1..chats {
            assert!(refused(&store, "alice", NET, &format!("p{i}x{GUARD_MAX_FOLLOWS_PER_CHAT}")).await, "chat p{i} keeps its newest nick");
            let kept = record.follows.iter().filter(|f| f.of == format!("p{i}")).count();
            assert!(kept >= GUARD_MAX_FOLLOWS_PER_CHAT - 2, "chat p{i} kept {kept}");
        }
        assert!(refused(&store, "alice", NET, &format!("p0x{}", GUARD_MAX_FOLLOWS_PER_CHAT + 3)).await, "p0's newest nick too");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Review O-1 (round 2): anyone who takes carol's free base nick while carol is at her
    /// followed nick carol|away, and renames again and again, cannot push carol|away out.
    /// Nor can it be done by taking the free nick over and over (a new connection each time).
    #[tokio::test]
    async fn renames_from_a_contacts_free_nick_do_not_push_out_where_the_contact_went() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let now = unix_now_secs();
        store.store_session("alice", &key("carol"), "e2e3.a").await.unwrap();
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), ..Default::default() }).await.unwrap();
        // The real carol goes away under a new nick: followed.
        assert!(store.note_nick_follow("alice", NET, "carol", "carol|away", now).await.unwrap());
        // Someone (no contact at all) takes the free nick "carol" and renames 3 × 8 times.
        let mut old = "carol".to_string();
        for i in 1..=3 * GUARD_MAX_FOLLOWS_PER_CHAT {
            let new = format!("m{i}");
            assert!(store.note_nick_follow("alice", NET, &old, &new, now).await.unwrap());
            old = new;
        }
        assert!(refused(&store, "alice", NET, "carol|away").await, "carol|away (the real carol) was pushed out by someone else's renames");
        assert!(refused(&store, "alice", NET, &old).await, "the newest nick of that chain is followed too");
        // Taken over again and again: a new connection as "carol" each time.
        for i in 1..=3 * GUARD_MAX_FOLLOWS_PER_CHAT {
            assert!(store.note_nick_follow("alice", NET, "carol", &format!("q{i}"), now).await.unwrap());
        }
        assert!(refused(&store, "alice", NET, "carol|away").await, "carol|away was pushed out by takeovers of her free nick");
        assert!(refused(&store, "alice", NET, &format!("q{}", 3 * GUARD_MAX_FOLLOWS_PER_CHAT)).await);
        let record = store.read_guard("alice").await.unwrap();
        assert!(record.follows.len() <= GUARD_MAX_FOLLOWS_PER_CHAT, "the chat keeps {} nicks closed", record.follows.len());
        // carol comes back to her own nick and goes away again: her new nick is first-hand again.
        assert!(!store.note_nick_follow("alice", NET, "carol|away", "carol", now).await.unwrap());
        assert!(store.note_nick_follow("alice", NET, "carol", "carol|lunch", now).await.unwrap());
        for i in 1..=2 * GUARD_MAX_FOLLOWS_PER_CHAT {
            assert!(store.note_nick_follow("alice", NET, "carol", &format!("r{i}"), now).await.unwrap());
        }
        assert!(refused(&store, "alice", NET, "carol|lunch").await);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Review O-1b (round 2): protected contact bob passes through "carol" while carol is
    /// offline and moves on; the real carol's later rename is filed under her own chat, and
    /// bob's further renames do not push it out.
    #[tokio::test]
    async fn a_contacts_rename_from_its_own_nick_is_filed_under_its_own_chat() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let now = unix_now_secs();
        store.store_session("alice", &key("bob"), "e2e3.a").await.unwrap();
        store.store_session("alice", &key("carol"), "e2e3.a").await.unwrap();
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), ..Default::default() }).await.unwrap();
        assert!(store.note_nick_follow("alice", NET, "bob", "x1", now).await.unwrap());
        assert!(store.note_nick_follow("alice", NET, "x1", "carol", now).await.unwrap());
        assert!(store.note_nick_follow("alice", NET, "carol", "y0", now).await.unwrap());
        // The real carol connects as "carol" and goes away.
        assert!(store.note_nick_follow("alice", NET, "carol", "carol|away", now).await.unwrap());
        let record = store.read_guard("alice").await.unwrap();
        let entry = record.follows.iter().find(|f| f.nick == "carol|away").unwrap();
        assert_eq!(entry.of, "carol", "carol|away was filed under chat {:?}", entry.of);
        assert_eq!(entry.rank(), 2, "carol's own first-hand nick");
        let mut old = "y0".to_string();
        for i in 1..=3 * GUARD_MAX_FOLLOWS_PER_CHAT {
            let new = format!("y{i}");
            assert!(store.note_nick_follow("alice", NET, &old, &new, now).await.unwrap());
            old = new;
        }
        assert!(refused(&store, "alice", NET, "carol|away").await, "carol|away pushed out by bob's renames");
        assert!(refused(&store, "alice", NET, &old).await, "bob's newest nick is followed");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// FB2-7-2 with the round-2 rule: one contact who renames again and again, through a
    /// chain or by taking its own free nick over and over, or through other contacts' free
    /// nicks, never pushes out another contact's followed nick, and keeps at most
    /// GUARD_MAX_FOLLOWS_PER_CHAT nicks closed per chat.
    #[tokio::test]
    async fn one_contacts_renames_never_push_out_another_contacts_followed_nick() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let now = unix_now_secs();
        for nick in ["bob", "carol", "dave"] { store.store_session("alice", &key(nick), "e2e3.a").await.unwrap(); }
        store.update_dm_policy("alice", DmPolicyChange { enabled: Some(true), ..Default::default() }).await.unwrap();
        assert!(store.note_nick_follow("alice", NET, "carol", "carol|away", now).await.unwrap());
        // A chain of 300 renames.
        let mut old = "bob".to_string();
        for i in 1..=300 {
            let new = format!("b{i}");
            assert!(store.note_nick_follow("alice", NET, &old, &new, now).await.unwrap());
            old = new;
        }
        // bob's own free nick, taken over and over.
        for i in 1..=300 { assert!(store.note_nick_follow("alice", NET, "bob", &format!("c{i}"), now).await.unwrap()); }
        // dave's free nick, passed through by bob and renamed from again and again.
        let mut cur = "c300".to_string();
        for i in 1..=40 {
            store.note_nick_follow("alice", NET, &cur, "dave", now).await.unwrap();
            assert!(store.note_nick_follow("alice", NET, "dave", &format!("d{i}"), now).await.unwrap());
            cur = format!("d{i}");
        }
        assert!(refused(&store, "alice", NET, "carol|away").await, "carol's followed nick was pushed out by bob's renames");
        assert!(refused(&store, "alice", NET, "c299").await && refused(&store, "alice", NET, "d40").await);
        let record = store.read_guard("alice").await.unwrap();
        let per_chat = |of: &str| record.follows.iter().filter(|f| f.of == of).count();
        assert!(per_chat("bob") <= GUARD_MAX_FOLLOWS_PER_CHAT && per_chat("dave") <= GUARD_MAX_FOLLOWS_PER_CHAT, "{record:?}");
        assert_eq!(per_chat("carol"), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Records written before round 2 have no left/taken marks: they read as first-hand
    /// nicks, and a record written now is read by the release candidate (unknown fields).
    #[test]
    fn follow_records_without_the_new_marks_still_read() {
        let old: GuardRecord = serde_json::from_str(&format!(r#"{{"follows":[{{"conn":"{NET}","nick":"bob|away","of":"bob","at":5}}]}}"#)).unwrap();
        assert_eq!(old.follows[0].rank(), 2);
        let plain = serde_json::to_string(&old).unwrap();
        assert!(!plain.contains("left") && !plain.contains("taken"), "{plain}");
        let marked = GuardFollow { left: true, taken: true, ..old.follows[0].clone() };
        let text = serde_json::to_string(&marked).unwrap();
        assert!(text.contains("\"left\":true") && text.contains("\"taken\":true"));
        assert_eq!(serde_json::from_str::<GuardFollow>(&text).unwrap(), marked);
    }
}
