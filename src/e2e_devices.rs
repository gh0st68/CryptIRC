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
//! deletion) deletes its secret, so a revoked browser can no longer open its saved copy,
//! even with developer tools. Neither the secret alone (server) nor the browser's storage
//! alone opens it. Secrets are never logged and never part of the device list.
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
}

/// What the registry says about one id (`lookup`).
enum Lookup {
    Secret(Zeroizing<String>),
    Revoked,
    Unknown,
}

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
        rec.devices.push(RememberedDevice { id: id.to_string(), label: clean_label(label), created: t, last_seen: t });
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
        if res.is_err() { let _ = tokio::fs::remove_file(&tmp).await; }
        res
    }

    /// A browser chose to remember the key. false = this id was revoked (never reused).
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

    pub async fn list(&self, username: &str) -> Result<Vec<RememberedDevice>> {
        Ok(std::mem::take(&mut self.load(username).await?.devices))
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
        if let Some(one) = id { if valid_device_id(one) && !gone.iter().any(|g| g == one) { gone.push(one.to_string()); } }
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
}
