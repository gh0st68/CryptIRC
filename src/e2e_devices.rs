//! e2e_devices.rs — browsers that remember the E2E key (DSE-3-2).
//!
//! "Remember encryption on this browser" keeps a copy of the E2E master key in that
//! browser's IndexedDB, so it reopens encrypted chats without the recovery code. Each such
//! browser registers a random id here. The owner lists and revokes them from any device
//! (/encrypt devices, /encrypt forget-device, or the Encryption panel).
//!
//! r2 (server-enforced revocation): the saved copy is encrypted under a key the browser
//! derives from a local non-extractable key AND a per-browser secret kept here. The server
//! releases the secret only to a session of the same account, with the vault unlocked, for
//! a registered id. Revoking a browser (or "all others", the vault-lock forget, account
//! deletion) deletes its secret, so a saved copy whose page had not fetched the secret yet
//! can no longer open, even with developer tools. (Every automatic open hands the secret to
//! that page: whoever controlled the page before the revocation can have kept it.) The
//! server alone does not open a copy. The browser's storage holds the session token as well,
//! so a copy of it opens the saved key while that session is alive and the vault unlocked,
//! unless the browser's own lock is on (FB2-3-3: `locked`). Secrets are never logged and
//! never part of the device list.
//!
//! The record lives in e2e/<user>/remembered_devices.json (0600), deleted with the
//! account's E2E data.

use anyhow::Result;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

const FILE: &str = "remembered_devices.json";
const MAX_DEVICES: usize = 32;
const MAX_REVOKED: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RememberedDevice {
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub last_seen: i64,
    /// K2: in the device list only (`list`): this browser's lock is on, so its secret is
    /// held back until the vault passphrase is entered on it. Never true in the saved file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub locked: bool,
}

// No Debug: the record holds the per-browser secrets.
#[derive(Default, Serialize, Deserialize)]
struct Record {
    #[serde(default)]
    devices: Vec<RememberedDevice>,
    #[serde(default)]
    revoked: Vec<String>,
    /// Set by "forget every browser": browsers that saved a key before the registry
    /// existed (no id) can no longer register themselves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revoked_all_at: Option<i64>,
    /// r2: device id -> base64 of 32 random bytes, only for ids in `devices`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    secrets: BTreeMap<String, String>,
    /// FB2-3-3: listed browsers whose own lock (the auto-lock "device lock") is on. Their
    /// secret is given to nobody, and a registration of the id does not hand it out either,
    /// until the vault passphrase is proven in an unlock that names the id. Older builds
    /// ignore the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    locked: Vec<String>,
}

impl Record {
    /// A secret exists only for a listed browser: everything else (revoked, evicted) goes.
    fn prune_secrets(&mut self) {
        let devices = &self.devices;
        self.secrets.retain(|id, v| {
            let keep = devices.iter().any(|d| &d.id == id);
            if !keep { v.zeroize(); }
            keep
        });
        self.locked.retain(|id| devices.iter().any(|d| &d.id == id));
    }
}

impl Drop for Record {
    fn drop(&mut self) { for v in self.secrets.values_mut() { v.zeroize(); } }
}

fn new_secret() -> String {
    let mut b = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut b[..]);
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &b[..])
}

/// Answer to a browser asking for its secret.
pub enum Release {
    Secret(Zeroizing<String>),
    /// Revoked (in the account's revoked list) or an id that can never be valid: its saved
    /// copy can never open again, and the browser deletes it.
    NotListed,
    /// Not listed but not revoked either (a missing or restored-from-backup registry file,
    /// a registry written by an older build without secrets, another account's id): the
    /// browser keeps its copy and uses the recovery code this time.
    Unknown,
    /// Vault locked, rate limited, or storage error: try again later.
    Unavailable,
    /// FB2-3-3 / K2: listed, but that browser's own lock is on: its copy is kept, and the
    /// vault passphrase entered on it (an unlock that names the id) opens it again. Its own
    /// answer, so the browser can say so and ask for the passphrase instead of "try again".
    Locked,
}

/// What the registry says about one id (`lookup`).
enum Lookup {
    Secret(Zeroizing<String>),
    Revoked,
    Unknown,
    /// FB2-3-3: listed, but that browser's own lock is on.
    Locked,
}

/// FB2-3-3: a registration of an id whose browser is locked (no secret is handed out).
#[derive(Debug)]
pub struct DeviceLocked;
impl std::fmt::Display for DeviceLocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("this browser is locked") }
}
impl std::error::Error for DeviceLocked {}

/// Answer to an older client's e2e_device_check.
#[derive(Debug, PartialEq)]
pub enum CheckAnswer {
    Listed,
    Refused,
    /// It would register itself, but the vault is locked or the budget is spent.
    Unavailable,
}

/// Cheap to construct per request: the per-file locks are process-wide.
pub struct DeviceRegistry {
    data_dir: String,
}

fn file_locks() -> &'static dashmap::DashMap<PathBuf, Arc<Mutex<()>>> {
    static L: std::sync::OnceLock<dashmap::DashMap<PathBuf, Arc<Mutex<()>>>> = std::sync::OnceLock::new();
    L.get_or_init(dashmap::DashMap::new)
}

/// Random ids from the browser: base64url, 22..=64 characters.
pub fn valid_device_id(id: &str) -> bool {
    (22..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn clean_label(label: &str) -> String {
    label.chars().filter(|c| !c.is_control()).take(64).collect::<String>().trim().to_string()
}

fn now() -> i64 { chrono::Utc::now().timestamp() }

/// Make a rename (or delete) inside `dir` durable. Counted in tests.
async fn sync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    tokio::fs::File::open(dir).await?.sync_all().await?;
    #[cfg(not(unix))]
    let _ = dir;
    #[cfg(test)]
    DIR_SYNCS.with(|n| n.set(n.get() + 1));
    Ok(())
}
#[cfg(test)]
thread_local! { static DIR_SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

/// Add `id` to the list, or touch it (relabel). At the cap the longest unused browser goes
/// (revoked: it must enter the recovery code again), with its secret.
fn list_device(rec: &mut Record, id: &str, label: &str) {
    let t = now();
    if let Some(d) = rec.devices.iter_mut().find(|d| d.id == id) {
        d.last_seen = t;
        if !label.is_empty() { d.label = clean_label(label); }
    } else {
        if rec.devices.len() >= MAX_DEVICES {
            if let Some(i) = rec.devices.iter().enumerate().min_by_key(|(_, d)| d.last_seen).map(|(i, _)| i) {
                let old = rec.devices.remove(i);
                rec.revoked.push(old.id);
            }
        }
        rec.devices.push(RememberedDevice { id: id.to_string(), label: clean_label(label), created: t, last_seen: t, locked: false });
    }
    let excess = rec.revoked.len().saturating_sub(MAX_REVOKED);
    rec.revoked.drain(..excess);
    rec.prune_secrets();
}

impl DeviceRegistry {
    pub fn new(data_dir: &str) -> Self {
        Self { data_dir: data_dir.to_string() }
    }

    fn path(&self, username: &str) -> PathBuf {
        let safe: String = username.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(64).collect();
        PathBuf::from(&self.data_dir).join("e2e").join(safe).join(FILE)
    }

    fn lock(&self, username: &str) -> Arc<Mutex<()>> {
        file_locks().entry(self.path(username)).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
    }

    async fn load(&self, username: &str) -> Result<Record> {
        match tokio::fs::read_to_string(self.path(username)).await {
            Ok(s) => { let s = Zeroizing::new(s); Ok(serde_json::from_str(&s)?) }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Record::default()),
            Err(e) => Err(e.into()),
        }
    }

    async fn save(&self, username: &str, rec: &Record) -> Result<()> {
        let path = self.path(username);
        let dir = path.parent().map(PathBuf::from).unwrap_or_default();
        tokio::fs::create_dir_all(&dir).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await;
        }
        let tmp = dir.join(format!("{FILE}.tmp.{}", uuid::Uuid::new_v4()));
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let res = async {
            use tokio::io::AsyncWriteExt;
            let mut f = opts.open(&tmp).await?;
            let json = Zeroizing::new(serde_json::to_string(rec)?);
            f.write_all(json.as_bytes()).await?;
            f.sync_all().await?;
            drop(f);
            tokio::fs::rename(&tmp, &path).await?;
            Ok::<(), anyhow::Error>(())
        }.await;
        if res.is_err() { let _ = tokio::fs::remove_file(&tmp).await; return res; }
        // FBL-3-8: the rename itself has to reach the disk. Without this a power loss right
        // after a revocation could bring back the previous file, with the revoked browser
        // listed and its secret in it. A failure is a failed save: the caller (a revoke, a
        // registration) reports it instead of promising something that may not hold.
        sync_dir(&dir).await?;
        Ok(())
    }

    /// A browser chose to remember the key. false = this id was revoked. (FB2-3-5: an id stays
    /// refused while it is among the last MAX_REVOKED revoked ones; a registration after that
    /// gets a new secret, which the id's old saved copy does not open.)
    #[cfg(test)]
    pub async fn register(&self, username: &str, id: &str, label: &str) -> Result<bool> {
        Ok(self.register_secret(username, id, label, false).await?.is_some())
    }

    /// Register (or re-register) a browser and return its secret: the existing one for a
    /// listed id (two tabs saving at once get the same), else a new one. None = refused.
    pub async fn register_secret(&self, username: &str, id: &str, label: &str, legacy: bool) -> Result<Option<Zeroizing<String>>> {
        if !valid_device_id(id) { return Ok(None); }
        let lock = self.lock(username);
        let _g = lock.lock().await;
        let mut rec = self.load(username).await?;
        if rec.revoked.iter().any(|r| r == id) { return Ok(None); }
        if rec.locked.iter().any(|l| l == id) { return Err(anyhow::Error::new(DeviceLocked)); }
        // A browser re-saving a key from before the list existed: refused once the owner
        // made every other browser forget (it chose "remember" before that).
        if legacy && rec.revoked_all_at.is_some() && !rec.devices.iter().any(|d| d.id == id) { return Ok(None); }
        list_device(&mut rec, id, label);
        let secret = Zeroizing::new(rec.secrets.entry(id.to_string()).or_insert_with(new_secret).clone());
        self.save(username, &rec).await?;
        Ok(Some(secret))
    }

    /// The secret of a listed browser (it opens its saved key with it). None = no secret
    /// for this id (see `lookup` for why). The caller checks the session, the vault and
    /// the rate limit. (Tests; main.rs uses `release`.)
    #[cfg(test)]
    pub async fn secret(&self, username: &str, id: &str) -> Result<Option<Zeroizing<String>>> {
        Ok(match self.lookup(username, id).await? { Lookup::Secret(s) => Some(s), _ => None })
    }

    /// Only an id in the account's revoked list (or one that can never be valid) is
    /// `Revoked`: storage that is briefly missing, or a registry from an older build or a
    /// backup, must not make every remembered browser delete its copy (L-3).
    async fn lookup(&self, username: &str, id: &str) -> Result<Lookup> {
        if !valid_device_id(id) { return Ok(Lookup::Revoked); }
        let lock = self.lock(username);
        let _g = lock.lock().await;
        let mut rec = self.load(username).await?;
        if rec.revoked.iter().any(|r| r == id) { return Ok(Lookup::Revoked); }
        let t = now();
        let Some(d) = rec.devices.iter_mut().find(|d| d.id == id) else { return Ok(Lookup::Unknown) };
        if rec.locked.iter().any(|l| l == id) { return Ok(Lookup::Locked); }
        let stale = t - d.last_seen >= 3600;   // touch at most hourly (every page load asks)
        if stale { d.last_seen = t; }
        let Some(secret) = rec.secrets.get(id).map(|s| Zeroizing::new(s.clone())) else { return Ok(Lookup::Unknown) };
        if stale { self.save(username, &rec).await?; }
        Ok(Lookup::Secret(secret))
    }

    /// The release rules for e2e_device_secret in one place (main.rs passes what it
    /// checked): only with the vault unlocked and within the rate limit, else "can't tell
    /// now" (the browser keeps its saved copy and asks for the recovery code meanwhile).
    pub async fn release(&self, username: &str, id: &str, vault_unlocked: bool, within_rate: bool) -> Release {
        if !vault_unlocked || !within_rate { return Release::Unavailable; }
        match self.lookup(username, id).await {
            Ok(Lookup::Secret(s)) => Release::Secret(s),
            Ok(Lookup::Revoked) => Release::NotListed,
            Ok(Lookup::Unknown) => Release::Unknown,
            // FB2-3-3: "can't open now": the browser keeps its copy, and its own unlock (the
            // vault passphrase) lifts the lock. K2: told as such (the page asks for it).
            Ok(Lookup::Locked) => Release::Locked,
            Err(e) => { tracing::warn!("[E2E] remembered-browser registry for {}: {}", username, e); Release::Unavailable }
        }
    }

    /// e2e_device_check, kept for older cached clients (before r2): may the browser with
    /// this id use its saved key? Check only, except that a key saved before the registry
    /// existed (`legacy`) registers itself unless every browser was revoked since. That
    /// registration follows the same rules as e2e_device_register (L-2): `may_register` (the
    /// vault is open and the account's budget allows it) is asked only then, and it gets no
    /// secret (the old client has no copy sealed with one; r2 clients register for theirs).
    pub async fn check(&self, username: &str, id: &str, legacy: bool, label: &str,
                       may_register: impl FnOnce() -> bool) -> Result<CheckAnswer> {
        if !valid_device_id(id) { return Ok(CheckAnswer::Refused); }
        let lock = self.lock(username);
        let _g = lock.lock().await;
        let mut rec = self.load(username).await?;
        let t = now();
        if let Some(d) = rec.devices.iter_mut().find(|d| d.id == id) {
            // Touch at most hourly (an auto-open happens on every page load).
            if t - d.last_seen < 3600 { return Ok(CheckAnswer::Listed); }
            d.last_seen = t;
            self.save(username, &rec).await?;
            return Ok(CheckAnswer::Listed);
        }
        if !legacy || rec.revoked_all_at.is_some() || rec.revoked.iter().any(|r| r == id) { return Ok(CheckAnswer::Refused); }
        if !may_register() { return Ok(CheckAnswer::Unavailable); }
        list_device(&mut rec, id, label);
        rec.prune_secrets();
        self.save(username, &rec).await?;
        Ok(CheckAnswer::Listed)
    }

    /// FB2-3-3: that browser's own lock is on (`on`), or the vault passphrase was proven in an
    /// unlock that names it (`!on`). Only a listed id is locked; anything else is ignored
    /// (it has no secret to hold back). Saved before it returns.
    pub async fn set_device_lock(&self, username: &str, id: &str, on: bool) -> Result<()> {
        if !valid_device_id(id) { return Ok(()); }
        let lock = self.lock(username);
        let _g = lock.lock().await;
        let mut rec = self.load(username).await?;
        let listed = rec.devices.iter().any(|d| d.id == id);
        let is_locked = rec.locked.iter().any(|l| l == id);
        if on && listed && !is_locked { rec.locked.push(id.to_string()); }
        else if !on && is_locked { rec.locked.retain(|l| l != id); }
        else { return Ok(()); }
        self.save(username, &rec).await
    }

    /// K2: a locked browser shows as such (any session of the account can lock one; the
    /// owner sees which, and the browser itself asks for the vault passphrase).
    pub async fn list(&self, username: &str) -> Result<Vec<RememberedDevice>> {
        let mut rec = self.load(username).await?;
        let mut devices = std::mem::take(&mut rec.devices);
        for d in &mut devices { d.locked = rec.locked.contains(&d.id); }
        Ok(devices)
    }

    /// Revoke one browser (`id`), or every one except `keep` (None). Returns how many.
    pub async fn revoke(&self, username: &str, id: Option<&str>, keep: Option<&str>) -> Result<usize> {
        let lock = self.lock(username);
        let _g = lock.lock().await;
        let mut rec = self.load(username).await?;
        let before = rec.devices.len();
        let mut gone = Vec::new();
        rec.devices.retain(|d| {
            let drop = match id { Some(one) => d.id == one, None => Some(d.id.as_str()) != keep };
            if drop { gone.push(d.id.clone()); }
            !drop
        });
        // FB2-3-5: only a browser that was listed enters the revoked list. An id the list did
        // not hold has no secret to delete, and any session of the account (no vault needed)
        // could otherwise push the earlier revoked ids out of the last MAX_REVOKED with made-up
        // ones: such an id then read as "unknown" again and could register anew.
        if id.is_some() && gone.is_empty() { return Ok(0); }   // nothing listed: nothing to change
        if id.is_none() { rec.revoked_all_at = Some(now()); }
        for g in gone { if !rec.revoked.contains(&g) { rec.revoked.push(g); } }
        let excess = rec.revoked.len().saturating_sub(MAX_REVOKED);
        rec.revoked.drain(..excess);
        // r2: the secrets of every removed browser go with them (server-enforced).
        rec.prune_secrets();
        self.save(username, &rec).await?;
        Ok(before - rec.devices.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(tag: &str) -> (DeviceRegistry, PathBuf) {
        let d = std::env::temp_dir().join(format!("cryptirc-devreg-{}-{}", tag, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        (DeviceRegistry::new(&d.to_string_lossy()), d)
    }
    // An older client's check, with the vault open and budget left.
    async fn chk(r: &DeviceRegistry, user: &str, id: &str, legacy: bool, label: &str) -> bool {
        r.check(user, id, legacy, label, || true).await.unwrap() == CheckAnswer::Listed
    }
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccc";

    #[tokio::test]
    async fn a_revoked_browser_can_no_longer_use_or_re_register_its_key() {
        let (r, d) = reg("one");
        assert!(r.register("alice", A, "Firefox on Linux").await.unwrap());
        assert!(r.register("alice", B, "Phone").await.unwrap());
        assert!(chk(&r, "alice", A, false, "").await);
        assert_eq!(r.list("alice").await.unwrap().len(), 2);
        assert_eq!(r.revoke("alice", Some(A), None).await.unwrap(), 1);
        assert!(!chk(&r, "alice", A, false, "").await, "revoked");
        assert!(!chk(&r, "alice", A, true, "").await, "not even as a pre-registry browser");
        assert!(!r.register("alice", A, "").await.unwrap(), "a revoked id is never reused");
        assert!(chk(&r, "alice", B, false, "").await, "the other browser is unaffected");
        assert!(!chk(&r, "bob", B, false, "").await, "per account");
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test]
    async fn forgetting_all_browsers_keeps_this_one_and_closes_the_pre_registry_path() {
        let (r, d) = reg("all");
        // A browser that saved its key before the registry registers on its next use.
        assert!(chk(&r, "alice", A, true, "old browser").await);
        assert!(r.register("alice", B, "this one").await.unwrap());
        assert_eq!(r.revoke("alice", None, Some(B)).await.unwrap(), 1);
        assert!(!chk(&r, "alice", A, false, "").await);
        assert!(chk(&r, "alice", B, false, "").await, "the revoking browser kept its key");
        // Another pre-registry browser can no longer register itself.
        assert!(!chk(&r, "alice", C, true, "").await);
        // A browser that chooses "remember" afterwards (it holds the key) still can.
        assert!(r.register("alice", C, "").await.unwrap());
        assert!(chk(&r, "alice", C, false, "").await);
        assert!(!r.register("alice", "short", "").await.unwrap(), "ids are validated");
        let _ = std::fs::remove_dir_all(d);
    }

    // ── r2: server-enforced revocation (the per-browser secret) ──────────────────
    fn file_text(d: &PathBuf, user: &str) -> String {
        std::fs::read_to_string(d.join("e2e").join(user).join(FILE)).unwrap_or_default()
    }

    #[tokio::test]
    async fn the_secret_is_released_only_for_a_listed_browser_of_the_same_account() {
        let (r, d) = reg("secret");
        let a = r.register_secret("alice", A, "Firefox on Linux", false).await.unwrap().expect("registered");
        let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, a.as_str()).unwrap();
        assert_eq!(raw.len(), 32, "256-bit secret");
        let b = r.register_secret("alice", B, "Phone", false).await.unwrap().unwrap();
        assert_ne!(*a, *b, "one secret per browser");
        assert_eq!(*r.register_secret("alice", A, "", false).await.unwrap().unwrap(), *a,
                   "re-registering (two tabs, migration) keeps the same secret");
        assert_eq!(*r.secret("alice", A).await.unwrap().unwrap(), *a);
        assert!(r.secret("bob", A).await.unwrap().is_none(), "never to another account");
        assert!(r.secret("alice", C).await.unwrap().is_none(), "never for an unknown id");
        assert!(r.secret("alice", "short").await.unwrap().is_none());
        // The device list never carries a secret.
        let listed = serde_json::to_string(&r.list("alice").await.unwrap()).unwrap();
        assert!(!listed.contains(a.as_str()) && !listed.contains(b.as_str()));
        // Revoking one browser deletes its secret (on disk as well); the other keeps its own.
        assert_eq!(r.revoke("alice", Some(A), None).await.unwrap(), 1);
        assert!(r.secret("alice", A).await.unwrap().is_none(), "revoked: no secret");
        assert!(!file_text(&d, "alice").contains(a.as_str()), "deleted from the file");
        assert!(r.register_secret("alice", A, "", false).await.unwrap().is_none(), "a revoked id never gets one again");
        assert_eq!(*r.secret("alice", B).await.unwrap().unwrap(), *b);
        // Forgetting this browser ("Forget saved encryption key") is a revoke of its own id.
        r.revoke("alice", Some(B), None).await.unwrap();
        assert!(r.secret("alice", B).await.unwrap().is_none());
        assert!(!file_text(&d, "alice").contains(b.as_str()));
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test]
    async fn forgetting_all_others_and_eviction_delete_their_secrets() {
        let (r, d) = reg("secret-all");
        let a = r.register_secret("alice", A, "", false).await.unwrap().unwrap();
        let b = r.register_secret("alice", B, "", false).await.unwrap().unwrap();
        // An id listed before r2 (no secret yet) gets none from `secret`: it must register.
        assert!(chk(&r, "alice", C, true, "old").await);
        assert!(r.secret("alice", C).await.unwrap().is_none(), "an older client's self-registration gets no secret (L-2)");
        assert_eq!(r.revoke("alice", None, Some(B)).await.unwrap(), 2);
        assert!(r.secret("alice", A).await.unwrap().is_none());
        assert!(r.secret("alice", C).await.unwrap().is_none());
        assert_eq!(*r.secret("alice", B).await.unwrap().unwrap(), *b, "the asking browser keeps its own");
        let text = file_text(&d, "alice");
        assert!(!text.contains(a.as_str()));
        // After "forget all others", a pre-list key can no longer re-register (migration).
        let fresh = "eeeeeeeeeeeeeeeeeeeeee";
        assert!(r.register_secret("alice", fresh, "", true).await.unwrap().is_none());
        assert!(r.register_secret("alice", fresh, "", false).await.unwrap().is_some(), "a new explicit choice can");
        // The longest unused browser is evicted at the cap, with its secret.
        let (r2, d2) = reg("secret-cap");
        let first = r2.register_secret("bob", A, "", false).await.unwrap().unwrap();
        for i in 1..MAX_DEVICES {
            let id = format!("{:0>22}", i);
            r2.register_secret("bob", &id, "", false).await.unwrap().unwrap();
        }
        // Make A the oldest, then add one more.
        let mut rec = r2.load("bob").await.unwrap();
        rec.devices.iter_mut().find(|x| x.id == A).unwrap().last_seen = 1;
        r2.save("bob", &rec).await.unwrap();
        drop(rec);
        r2.register_secret("bob", "zzzzzzzzzzzzzzzzzzzzzz", "", false).await.unwrap().unwrap();
        assert!(r2.secret("bob", A).await.unwrap().is_none(), "evicted: no secret");
        assert!(!file_text(&d2, "bob").contains(first.as_str()));
        let _ = std::fs::remove_dir_all(d);
        let _ = std::fs::remove_dir_all(d2);
    }

    #[tokio::test]
    async fn deleting_the_account_deletes_the_secrets() {
        let (r, d) = reg("secret-del");
        let a = r.register_secret("alice", A, "", false).await.unwrap().unwrap();
        assert!(file_text(&d, "alice").contains(a.as_str()));
        let auth = crate::auth::AuthManager::new(&d.to_string_lossy()).unwrap();
        auth.delete_account("alice").await;
        assert!(!d.join("e2e").join("alice").join(FILE).exists());
        assert!(r.secret("alice", A).await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(d);
    }

    #[tokio::test]
    async fn release_needs_the_open_vault_and_the_rate_budget() {
        let (r, d) = reg("release");
        let a = r.register_secret("alice", A, "", false).await.unwrap().unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Secret(s) if *s == *a));
        assert!(matches!(r.release("alice", A, false, true).await, Release::Unavailable), "vault locked");
        assert!(matches!(r.release("alice", A, true, false).await, Release::Unavailable), "rate limited");
        assert!(matches!(r.release("mallory", A, true, true).await, Release::Unknown), "foreign account: nothing released");
        r.revoke("alice", Some(A), None).await.unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::NotListed), "revoked");
        // The account's budget: 30 a minute, then refused.
        let auth = crate::auth::AuthManager::new(&d.to_string_lossy()).unwrap();
        for _ in 0..30 { assert!(auth.check_remember_secret_rate_limit("alice").is_ok()); }
        assert!(auth.check_remember_secret_rate_limit("alice").is_err());
        assert!(auth.check_remember_secret_rate_limit("bob").is_ok(), "per account");
        let _ = std::fs::remove_dir_all(d);
    }

    // L-2: the older clients' check never registers or mints a secret behind the vault and
    // the budget; a listed id is answered without spending the budget.
    #[tokio::test]
    async fn an_older_clients_check_registers_only_with_the_vault_open_and_budget_left() {
        let (r, d) = reg("check-gate");
        let mut asked = 0;
        assert_eq!(r.check("alice", A, true, "old", || { asked += 1; false }).await.unwrap(), CheckAnswer::Unavailable);
        assert_eq!(asked, 1);
        assert!(r.list("alice").await.unwrap().is_empty(), "vault locked / no budget: nothing registered");
        assert!(r.secret("alice", A).await.unwrap().is_none());
        assert_eq!(r.check("alice", A, false, "", || panic!("not asked")).await.unwrap(), CheckAnswer::Refused,
                   "an unknown id is never registered without `legacy`");
        assert_eq!(r.check("alice", A, true, "old", || true).await.unwrap(), CheckAnswer::Listed);
        assert_eq!(r.list("alice").await.unwrap().len(), 1);
        assert!(r.secret("alice", A).await.unwrap().is_none(), "no secret is minted by a check");
        assert!(!file_text(&d, "alice").contains("secrets"));
        assert_eq!(r.check("alice", A, true, "", || panic!("listed: budget not spent")).await.unwrap(), CheckAnswer::Listed);
        // Revoked ids and "forget all others" stay refused without asking.
        r.revoke("alice", Some(A), None).await.unwrap();
        assert_eq!(r.check("alice", A, true, "", || panic!("not asked")).await.unwrap(), CheckAnswer::Refused);
        r.revoke("alice", None, None).await.unwrap();
        assert_eq!(r.check("alice", B, true, "", || panic!("not asked")).await.unwrap(), CheckAnswer::Refused);
        let _ = std::fs::remove_dir_all(d);
    }

    // L-3: only an id in the revoked list makes a browser delete its copy. A missing file,
    // a registry without the secrets map (written by an older build) or an unknown id is
    // "can't open now": the browser keeps its copy.
    #[tokio::test]
    async fn only_an_explicitly_revoked_id_reads_as_revoked() {
        let (r, d) = reg("lookup");
        assert!(matches!(r.release("alice", A, true, true).await, Release::Unknown), "no registry file yet");
        let a = r.register_secret("alice", A, "", false).await.unwrap().unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Secret(s) if *s == *a));
        assert!(matches!(r.release("alice", B, true, true).await, Release::Unknown), "never registered");
        // A rollback to a build without secrets drops the map on its next save.
        let path = d.join("e2e").join("alice").join(FILE);
        let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        v.as_object_mut().unwrap().remove("secrets");
        std::fs::write(&path, v.to_string()).unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Unknown), "listed, but no secret");
        // The file briefly missing (storage not mounted yet).
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Unknown), "file missing");
        std::fs::write(&path, text).unwrap();
        r.revoke("alice", Some(A), None).await.unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::NotListed), "revoked");
        assert!(matches!(r.release("alice", "short", true, true).await, Release::NotListed), "an id that can never be valid");
        let _ = std::fs::remove_dir_all(d);
    }

    /// FBL-3-8: every change of the registry is made durable (the directory is synced after
    /// the rename) before the caller answers: a power loss right after "this browser was
    /// forgotten" cannot bring back the file that still lists it with its secret.
    #[tokio::test]
    async fn a_revocation_is_synced_to_disk_before_it_is_reported() {
        let (r, dir) = reg("durable");
        let id = "A".repeat(22);
        let syncs = || DIR_SYNCS.with(|n| n.get());
        let before = syncs();
        assert!(r.register_secret("alice", &id, "Firefox on Linux", false).await.unwrap().is_some());
        assert!(syncs() > before, "a registration is synced");
        let before = syncs();
        assert_eq!(r.revoke("alice", Some(&id), None).await.unwrap(), 1);
        assert!(syncs() > before, "a revocation is synced");
        let stored = std::fs::read_to_string(dir.join("e2e/alice").join(FILE)).unwrap();
        assert!(!stored.contains("\"secrets\""), "the revoked browser's secret is gone from the file: {stored}");
        assert!(matches!(r.lookup("alice", &id).await.unwrap(), Lookup::Revoked));
        // The sync is part of the save: when it cannot be done, the save fails.
        assert!(sync_dir(&dir.join("missing")).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// FB2-3-3: this browser's own lock (auto-lock) used to be invisible to the server, which
    /// kept releasing the browser's secret to any session of the account, so someone at the
    /// locked browser with developer tools could open its remembered key. While the lock is
    /// on, the secret is released to nobody and a re-registration of the id does not hand it
    /// out either; the passphrase-proven unlock that names the id lifts it, and the saved copy
    /// opens again with the same secret.
    #[tokio::test]
    async fn fb2_3_3_a_locked_browser_gets_its_secret_only_after_the_passphrase() {
        let (r, d) = reg("fb2-lock");
        let a = r.register_secret("alice", A, "Laptop", false).await.unwrap().unwrap();
        let b = r.register_secret("alice", B, "Phone", false).await.unwrap().unwrap();
        r.set_device_lock("alice", A, true).await.unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Locked), "locked: no secret, copy kept");
        let again = r.register_secret("alice", A, "", false).await;
        assert!(again.as_ref().is_err_and(|e| e.is::<DeviceLocked>()), "a registration of the id hands nothing out");
        assert!(matches!(r.release("alice", B, true, true).await, Release::Secret(s) if *s == *b), "the other browser is not affected");
        assert!(matches!(r.release("alice", A, true, true).await, Release::Locked), "still locked (nothing lifted it)");
        // Another account, and an id that is not listed, cannot be used to lock or unlock.
        r.set_device_lock("bob", A, false).await.unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Locked), "per account");
        r.set_device_lock("alice", C, true).await.unwrap();
        assert!(!file_text(&d, "alice").contains(C), "an id that is not listed is not recorded");
        assert!(matches!(r.release("alice", C, true, true).await, Release::Unknown));
        // The passphrase-proven unlock names the id: the same secret again.
        r.set_device_lock("alice", A, false).await.unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Secret(s) if *s == *a));
        assert_eq!(*r.register_secret("alice", A, "", false).await.unwrap().unwrap(), *a);
        assert!(!file_text(&d, "alice").contains("locked"), "nothing locked: the field is not written");
        // A revoked (or evicted) browser leaves the lock list with its secret.
        r.set_device_lock("alice", A, true).await.unwrap();
        assert!(file_text(&d, "alice").contains("locked"));
        r.revoke("alice", Some(A), None).await.unwrap();
        assert!(!file_text(&d, "alice").contains("locked"));
        assert!(matches!(r.release("alice", A, true, true).await, Release::NotListed));
        // A file written by an older build (no such field) still reads; one written with it
        // keeps every other field for an older build.
        let path = d.join("e2e").join("alice").join(FILE);
        r.set_device_lock("alice", B, true).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["locked"], serde_json::json!([B]));
        assert!(v["secrets"][B].is_string() && v["devices"].as_array().unwrap().len() == 1);
        let _ = std::fs::remove_dir_all(d);
    }

    /// K2 (review of FB2-3-3, K-R1): a locked browser got the same "can't tell now" answer as a
    /// locked vault or a storage error, so a browser whose own lock flag was gone (an unlock that
    /// did not name it, another tab re-locking it, another session locking it) was told to
    /// reload, which never helped, and nothing showed the lock. Now the answer says "locked"
    /// (the page asks for the vault passphrase), and the device list shows it. The secret
    /// still goes to nobody until the passphrase-proven unlock lifts the lock.
    #[tokio::test]
    async fn k2_a_locked_browser_is_told_so_and_shows_as_locked_in_the_list() {
        let (r, d) = reg("k2-locked");
        let a = r.register_secret("alice", A, "Laptop", false).await.unwrap().unwrap();
        r.register_secret("alice", B, "Phone", false).await.unwrap().unwrap();
        r.set_device_lock("alice", A, true).await.unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Locked), "its own answer, no secret");
        // Vault locked or no budget left: still "can't tell now" (nothing about the lock leaks).
        assert!(matches!(r.release("alice", A, false, true).await, Release::Unavailable));
        assert!(matches!(r.release("alice", A, true, false).await, Release::Unavailable));
        let list = r.list("alice").await.unwrap();
        assert_eq!(list.iter().map(|d| (d.id.as_str(), d.locked)).collect::<Vec<_>>(), vec![(A, true), (B, false)]);
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(json.matches("\"locked\":true").count(), 1, "shown for the locked one only: {json}");
        assert!(!json.contains("\"locked\":false"), "an older page sees the same list as before for the others");
        // The saved file keeps the lock in its own list, never in the device entries.
        let path = d.join("e2e").join("alice").join(FILE);
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(v["devices"].as_array().unwrap().iter().all(|d| d.get("locked").is_none()));
        assert_eq!(v["locked"], serde_json::json!([A]));
        // The passphrase-proven unlock lifts it: the same secret, and the list says so.
        r.set_device_lock("alice", A, false).await.unwrap();
        assert!(matches!(r.release("alice", A, true, true).await, Release::Secret(s) if *s == *a));
        assert!(r.list("alice").await.unwrap().iter().all(|d| !d.locked));
        let _ = std::fs::remove_dir_all(d);
    }

    /// FB2-3-5: any session of the account (no vault needed) could revoke 256 made-up ids and
    /// push an earlier revoked browser out of the list of revoked ids: it then read as
    /// "unknown" again (its dead copy was kept) and its id could register anew. Only listed
    /// browsers enter the list now.
    #[tokio::test]
    async fn fb2_3_5_made_up_revocations_do_not_push_a_revoked_browser_out() {
        let (r, d) = reg("fb2-fifo");
        r.register_secret("alice", A, "", false).await.unwrap().unwrap();
        assert_eq!(r.revoke("alice", Some(A), None).await.unwrap(), 1);
        assert!(matches!(r.release("alice", A, true, true).await, Release::NotListed));
        for i in 0..(MAX_REVOKED + 44) {
            assert_eq!(r.revoke("alice", Some(&format!("{:0>22}", i)), None).await.unwrap(), 0);
        }
        assert!(matches!(r.release("alice", A, true, true).await, Release::NotListed), "still revoked");
        assert!(r.register_secret("alice", A, "", false).await.unwrap().is_none(), "and not registered again");
        assert!(!file_text(&d, "alice").contains(&format!("{:0>22}", 7)), "made-up ids are not stored");
        // Listed browsers still enter it, and "forget all others" too.
        r.register_secret("alice", B, "", false).await.unwrap().unwrap();
        r.register_secret("alice", C, "", false).await.unwrap().unwrap();
        assert_eq!(r.revoke("alice", None, Some(C)).await.unwrap(), 1);
        assert!(matches!(r.release("alice", B, true, true).await, Release::NotListed));
        assert!(r.register_secret("alice", B, "", false).await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(d);
    }
}

