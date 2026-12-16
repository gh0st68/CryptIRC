/// crypto.rs — Per-user vault key management
///
/// Each user has their own vault with their own passphrase, salt, and canary.
/// Unlocking one user's vault does not affect any other user's vault.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{bail, Result};
use argon2::{Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use rand::RngCore;
use rand::rngs::OsRng;
use subtle::ConstantTimeEq;
use std::path::{Path, PathBuf};
use dashmap::DashMap;
use zeroize::{Zeroize, Zeroizing};

const NONCE_LEN: usize = 12;
const KEY_LEN:   usize = 32;
const SALT_LEN:  usize = 16;
const CANARY_PT: &[u8] = b"cryptirc-vault-canary-v1";

// ':' is not in the legacy standard-base64 alphabet. Reserve the whole
// namespace so unknown versions never fall through to the legacy decoder.
const VAULT_ENVELOPE: &str = "vault:";
const VAULT_V1: &str = "vault:v1:";

#[derive(Clone, Copy)]
pub(crate) enum UserSecretSlot {
    Preferences,
    Notepad,
    Passwords,
    Stats,
    AiKeys,
}

impl UserSecretSlot {
    pub(crate) fn filename(self) -> &'static str {
        match self {
            Self::Preferences => "preferences.enc",
            Self::Notepad => "notepad.enc",
            Self::Passwords => "passwords.enc",
            Self::Stats => "stats.enc",
            Self::AiKeys => "ai_keys.enc",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Preferences => "preferences",
            Self::Notepad => "notepad",
            Self::Passwords => "password safe",
            Self::Stats => "channel stats",
            Self::AiKeys => "AI provider keys",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum VaultDomain<'a> {
    UserFile(UserSecretSlot),
    // Use the canonical directory component, not the requested ID or full path.
    CertificateKey(&'a str),
}

impl VaultDomain<'_> {
    fn v1_aad(self) -> Vec<u8> {
        // Stable on-disk protocol: fixed version namespace, distinct type and
        // a single terminal component. Do not rename these v1 labels.
        let (kind, slot) = match self {
            Self::UserFile(slot) => ("user-file:", slot.filename()),
            Self::CertificateKey(id) => ("certificate-key:", id),
        };
        [b"cryptirc:".as_slice(), VAULT_V1.as_bytes(), kind.as_bytes(), slot.as_bytes()].concat()
    }
}

pub(crate) fn is_versioned_vault_blob(encoded: &str) -> bool {
    encoded.starts_with(VAULT_ENVELOPE)
}

/// DSE-3-6 (R2-J): v1 is the default. Every release since 0.5.31 reads v1 records (the
/// dual-reader bridge), so a rollback to 0.5.31 or later stays safe; `preserve` is the
/// explicit opt-out for an install that must keep a legacy-only build as its fallback.
#[derive(Clone, Copy, Default)]
pub(crate) enum VaultWriteFormat {
    Preserve,
    #[default]
    V1,
}

impl VaultWriteFormat {
    pub(crate) fn from_env() -> Result<Self> {
        match std::env::var("CRYPTIRC_VAULT_WRITE_FORMAT") {
            Err(std::env::VarError::NotPresent) => Ok(Self::V1),
            Ok(value) if value == "preserve" => Ok(Self::Preserve),
            Ok(value) if value == "v1" => Ok(Self::V1),
            _ => bail!("CRYPTIRC_VAULT_WRITE_FORMAT must be preserve or v1 (or unset)"),
        }
    }
}

fn open_typed_vault_blob(key: &[u8; KEY_LEN], domain: VaultDomain<'_>, encoded: &str) -> Result<Vec<u8>> {
    let body = encoded.strip_prefix(VAULT_V1)
        .ok_or_else(|| anyhow::anyhow!("Unsupported vault blob version"))?;
    decrypt_with_key_aad(key, body, &domain.v1_aad())
}

// Argon2id KDF parameters used to derive the passphrase wrapping key. They are
// persisted inside each vault.mkey bundle (audit #106) so the cost can be raised
// in a future release without bricking existing vaults: unwrap reads the stored
// params, while new/re-wrapped bundles always use the current defaults below.
const ARGON2_M: u32 = 65536; // 64 MiB
const ARGON2_T: u32 = 3;
const ARGON2_P: u32 = 1;

/// Write a secret file with 0600 (owner-only) permissions so the data dir
/// being world-traversable (audit #7) cannot leak salts/canary/master-key
/// material to other local users. On non-unix the mode is a no-op.
async fn write_secret(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let path = path.as_ref();
    // Created owner-only (never readable with the umask's mode, even briefly); an existing
    // file keeps its mode, so it is tightened as before.
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(path).await?;
    f.write_all(bytes).await?;
    f.flush().await?;
    drop(f);
    set_secret_mode(path).await;
    Ok(())
}

/// Best-effort chmod 0600 on an existing secret file (audit #7).
async fn set_secret_mode(path: impl AsRef<Path>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(path.as_ref(), std::fs::Permissions::from_mode(0o600)).await;
    }
    #[cfg(not(unix))]
    { let _ = path; }
}

/// Best-effort chmod 0700 on a per-user vault directory (audit #45): create_dir_all
/// honors the umask (~0755) and does not re-chmod a pre-existing dir on upgrade, so
/// tighten it explicitly. No-op on non-unix. Mirrors certs.rs::set_dir_mode.
async fn set_dir_mode(path: impl AsRef<Path>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(path.as_ref(), std::fs::Permissions::from_mode(0o700)).await;
    }
    #[cfg(not(unix))]
    { let _ = path.as_ref(); }
}

pub struct CryptoManager {
    data_dir: String,
    vault_write_format: VaultWriteFormat,
    /// Per-user derived keys. Only populated while user's vault is unlocked.
    keys: DashMap<String, [u8; KEY_LEN]>,
    /// Per-user lock serializing vault writers (unlock-legacy-migration and
    /// change_passphrase both write vault.mkey). Without it, two concurrent sockets
    /// for the same user could interleave their read-master → derive → write_master_bundle
    /// → rename sequences and commit the wrong wrapped-master bundle.
    vault_locks: DashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>,
    /// r4 C1-4: per-user count of vault locks (LockVault, account purge). An unlock or
    /// passphrase change snapshots it when it is REQUESTED and installs the master key only
    /// if no lock happened since: lock() never took vault_lock, so a lock that landed while
    /// an unlock / change_passphrase was deriving (seconds of Argon2) was silently undone
    /// when that operation inserted the key afterwards. The check-and-insert (unlock /
    /// change) and the bump-and-remove (lock) run under this one std mutex, so they are
    /// atomic with respect to each other. No await is ever held under it.
    lock_epochs: std::sync::Mutex<std::collections::HashMap<String, u64>>,
    /// DSE-3-1: per-user gate between locked-vault network config saves and the re-key.
    network_gates: DashMap<String, std::sync::Arc<tokio::sync::RwLock<()>>>,
}

/// r4 C1-4: the vault was locked (LockVault from another tab/device, or account deletion)
/// after this unlock / passphrase change was requested, so the master key was NOT
/// installed: the lock stands. `committed` = the new passphrase had already been written
/// (change_passphrase only): it is the valid one now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockedMeanwhile {
    pub committed: bool,
}

impl std::fmt::Display for LockedMeanwhile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.committed {
            f.write_str("Your vault passphrase WAS changed, but the vault was locked while the change was finishing, \
so it stays locked: unlock it with the NEW passphrase.")
        } else {
            f.write_str("The vault was locked (from another tab or device) while this was in progress, so it stays locked \
and nothing was changed. Try again.")
        }
    }
}
impl std::error::Error for LockedMeanwhile {}

/// DS-7-3: a legacy vault's salt file is missing, so the vault cannot be opened whatever the
/// passphrase. Typed so the unlock prompt can show it instead of "Incorrect passphrase".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingVaultSalt;

impl std::fmt::Display for MissingVaultSalt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("This vault's salt file (vault.salt) is missing on the server, so the vault cannot be opened. \
Restore vault.salt from a backup; your passphrase is not the problem.")
    }
}

impl std::error::Error for MissingVaultSalt {}

// ─── FBL-3-7: a minimum for new vault passphrases ─────────────────────────────
// Any non-empty string used to create a vault or become its new passphrase. Argon2id only
// slows each guess; it does not rescue a short or common passphrase against someone who
// holds the data directory. A NEW vault and a passphrase CHANGE now need a passphrase that
// passes `vault_passphrase_problem`. An existing vault always opens with the passphrase it
// has (nobody is locked out); the browser only advises to change a weak one.

/// The fewest characters a new vault passphrase may have.
pub const VAULT_PASSPHRASE_MIN_CHARS: usize = 10;
/// Long enough to pass the length rule, and among the first guesses of any attacker.
/// (The browser has the same list: static/app.js _VAULT_COMMON_PASSPHRASES.)
const COMMON_VAULT_PASSPHRASES: &[&str] = &[
    "1234567890", "0123456789", "12345678910", "1234567891", "0987654321", "9876543210", "123456789a",
    "1q2w3e4r5t", "1qaz2wsx3edc", "qwertyuiop", "qwerty12345", "qwerty123456", "qwertyuiop123",
    "password123", "password1234", "password12345", "passwordpassword", "iloveyou123", "letmein123",
    "abcdefghij", "abcdefghijk", "abc1234567", "administrator", "changeme123", "welcome123",
    "trustno1trustno1", "correcthorsebatterystaple", "correct horse battery staple",
];

/// Why `passphrase` may not become a vault passphrase (None = it may): shorter than
/// VAULT_PASSPHRASE_MIN_CHARS, fewer than five different characters, a well-known password,
/// or the account name itself.
pub fn vault_passphrase_problem(passphrase: &str, username: &str) -> Option<WeakPassphrase> {
    if passphrase.chars().count() < VAULT_PASSPHRASE_MIN_CHARS { return Some(WeakPassphrase::TooShort); }
    let lower = passphrase.to_lowercase();
    let distinct = passphrase.chars().collect::<std::collections::HashSet<char>>().len();
    if distinct < 5 || COMMON_VAULT_PASSPHRASES.contains(&lower.as_str())
        || (!username.is_empty() && lower == username.to_lowercase()) {
        return Some(WeakPassphrase::Guessable);
    }
    None
}

/// The passphrase offered for a new vault, or as the new one in a change, was refused
/// (nothing was written). Typed so the unlock screen shows the reason instead of
/// "Incorrect passphrase".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WeakPassphrase { TooShort, Guessable }

impl std::fmt::Display for WeakPassphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WeakPassphrase::TooShort => write!(f, "Use at least {} characters for the vault passphrase. A few words work well.", VAULT_PASSPHRASE_MIN_CHARS),
            WeakPassphrase::Guessable => write!(f, "That vault passphrase is too easy to guess. Use at least {} characters that are not a common password, \
a repeated pattern or your user name.", VAULT_PASSPHRASE_MIN_CHARS),
        }
    }
}

impl std::error::Error for WeakPassphrase {}

impl CryptoManager {
    pub fn new(data_dir: &str) -> Result<Self> {
        Ok(Self {
            data_dir: data_dir.to_string(),
            vault_write_format: VaultWriteFormat::default(),
            keys: DashMap::new(),
            vault_locks: DashMap::new(),
            lock_epochs: std::sync::Mutex::new(std::collections::HashMap::new()),
            network_gates: DashMap::new(),
        })
    }

    pub(crate) fn with_vault_write_format(mut self, format: VaultWriteFormat) -> Self {
        self.vault_write_format = format;
        self
    }

    fn epochs(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, u64>> {
        self.lock_epochs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// r4 C1-4: the user's current lock epoch. Take it when an unlock / passphrase change
    /// is REQUESTED (before queueing for the KDF) and pass it to unlock_since /
    /// change_passphrase_since.
    pub fn lock_epoch(&self, username: &str) -> u64 {
        self.epochs().get(username).copied().unwrap_or(0)
    }

    /// r4 C1-4: Err(LockedMeanwhile) if the vault was locked after `since` was taken.
    fn ensure_not_locked_since(&self, username: &str, since: u64, committed: bool) -> Result<()> {
        if self.lock_epoch(username) != since {
            return Err(anyhow::Error::new(LockedMeanwhile { committed }));
        }
        Ok(())
    }

    /// r4 C1-4: install the master key unless the vault was locked after `since` was taken
    /// — atomically with respect to lock().
    fn install_key_since(&self, username: &str, master: [u8; KEY_LEN], since: u64, committed: bool) -> Result<()> {
        let mut master = master;
        let ep = self.epochs();
        if ep.get(username).copied().unwrap_or(0) != since {
            drop(ep);
            master.zeroize();
            return Err(anyhow::Error::new(LockedMeanwhile { committed }));
        }
        self.keys.insert(username.to_string(), master);
        drop(ep);
        master.zeroize();
        Ok(())
    }

    /// r4 C1-4: bump the lock epoch and wipe the key, atomically w.r.t. install_key_since.
    fn lock_now(&self, username: &str) {
        let mut ep = self.epochs();
        let e = ep.entry(username.to_string()).or_insert(0);
        *e = e.wrapping_add(1);
        if let Some(mut entry) = self.keys.get_mut(username) {
            for b in entry.value_mut().iter_mut() { *b = 0; }
        }
        self.keys.remove(username);
        drop(ep);
    }

    fn vault_lock(&self, username: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        self.vault_locks.entry(username.to_string())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    // ─── Per-user vault paths ─────────────────────────────────────────────────

    fn vault_dir(&self, username: &str) -> PathBuf {
        PathBuf::from(&self.data_dir).join("vaults").join(sanitize_username(username))
    }
    fn salt_path(&self, username: &str) -> PathBuf {
        self.vault_dir(username).join("vault.salt")
    }
    fn canary_path(&self, username: &str) -> PathBuf {
        self.vault_dir(username).join("vault.canary")
    }
    /// Wrapped random per-user master key (audit #8). The master key is what
    /// actually encrypts at-rest blobs and seeds derive_e2e_enc_key; it is
    /// wrapped by the passphrase-derived KDF key. Decoupling the at-rest key
    /// from the passphrase means a passphrase change only re-wraps THIS file,
    /// leaving every cert/log/.enc/e2e blob valid and the e2e enc key stable.
    fn mkey_path(&self, username: &str) -> PathBuf {
        self.vault_dir(username).join("vault.mkey")
    }

    /// Marks a vault that has (had) a vault.mkey. Without vault.mkey such a vault can't be
    /// opened: the legacy path would take the passphrase key as the master key, which is
    /// the wrong key once the master was re-wrapped, and existing data would stop opening.
    fn mkey_required_path(&self, username: &str) -> PathBuf {
        self.vault_dir(username).join("vault.mkey.required")
    }

    /// The account has no vault yet: its first unlock creates one with the passphrase it is
    /// given, so the browser asks the user to choose (and confirm) one instead of "unlock".
    /// False whenever that is not certain (a vault file exists, or one could not be looked at).
    pub async fn vault_is_new(&self, username: &str) -> bool {
        for path in [self.mkey_path(username), self.canary_path(username), self.mkey_required_path(username)] {
            match tokio::fs::metadata(&path).await {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return false,
            }
        }
        true
    }

    async fn note_mkey_required(&self, username: &str) {
        let marker = self.mkey_required_path(username);
        if tokio::fs::metadata(&marker).await.is_err() { let _ = write_secret(&marker, b"1").await; }
    }

    async fn refuse_if_mkey_required(&self, username: &str) -> Result<()> {
        if tokio::fs::metadata(self.mkey_required_path(username)).await.is_ok() {
            bail!("The vault key file (vault.mkey) is missing. Restore it from a backup; nothing was changed.");
        }
        Ok(())
    }

    // ─── Vault operations ─────────────────────────────────────────────────────

    /// Unlock without the FBL-3-7 minimum for a NEW vault: for fixtures and tools that set
    /// up a vault themselves. Everything a client can reach goes through `unlock_since`.
    pub async fn unlock(&self, username: &str, passphrase: &str) -> Result<()> {
        let since = self.lock_epoch(username);
        self.unlock_inner(username, passphrase, since, false).await
    }

    /// unlock(), refusing (Err(LockedMeanwhile), nothing installed) when the vault was
    /// locked after `since` (= lock_epoch() taken when the unlock was requested) — r4 C1-4.
    /// FBL-3-7: a vault that does not exist yet is created only with a passphrase that
    /// passes `vault_passphrase_problem` (Err(WeakPassphrase), nothing written). An existing
    /// vault opens with whatever passphrase it has.
    pub async fn unlock_since(&self, username: &str, passphrase: &str, since: u64) -> Result<()> {
        self.unlock_inner(username, passphrase, since, true).await
    }

    async fn unlock_inner(&self, username: &str, passphrase: &str, since: u64, new_vault_minimum: bool) -> Result<()> {
        // Serialize with change_passphrase (and concurrent unlocks) for this user, so the
        // legacy-migration write_master_bundle below can't interleave with a concurrent
        // passphrase change and commit a stale wrapped-master bundle. Bind the Arc to a
        // local first so it outlives the guard (E0716).
        let _vault_lock = self.vault_lock(username);
        let _vault_guard = _vault_lock.lock().await;
        // r4 C1-4: a lock (or account purge) that landed while this waited: stop before
        // touching the disk (a purged account's vault must not be re-created below).
        self.ensure_not_locked_since(username, since, false)?;
        // ── Master-key vault (audit #8) ──────────────────────────────────────
        // Once vault.mkey exists it is the single authoritative, crash-atomic
        // record: it embeds the salt under which it was wrapped, so unlocking
        // never depends on the legacy vault.salt/vault.canary being in sync.
        let mkey_path = self.mkey_path(username);
        match tokio::fs::read_to_string(&mkey_path).await {
            Ok(bundle) => {
                let master = Zeroizing::new(unwrap_master_bundle(&bundle, passphrase)
                    .map_err(|_| anyhow::anyhow!("Incorrect passphrase"))?);
                self.note_mkey_required(username).await;
                // DSE-3-1: finish or start the one-time re-key to a random master (only
                // while no key is installed, so nothing else writes vault data meanwhile).
                let master = self.rekey_at_unlock(username, passphrase, master,
                    bundle_master_is_random(&bundle), since).await?;
                // r4 C1-4: not if the vault was locked meanwhile.
                return self.install_key_since(username, *master, since, false);
            }
            // Only a genuinely-missing mkey (NotFound) means "legacy vault". Any
            // other read error (transient I/O, EPERM) must ABORT: falling through
            // to the legacy branch would re-derive master==kdf(salt) and have
            // write_master_bundle OVERWRITE the authoritative bundle with the
            // wrong master — irreversible loss of all at-rest blobs + a silent
            // E2E identity change (audit #F17).
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(anyhow::anyhow!("Reading vault.mkey: {}", e));
            }
            Err(_) => {} // NotFound → fall through to the legacy path below.
        }

        // ── Legacy vault (no mkey yet) ───────────────────────────────────────
        self.refuse_if_mkey_required(username).await?;
        // FBL-3-7: no key file and no canary = this unlock would CREATE the vault. Checked
        // before anything is written or derived.
        if new_vault_minimum && tokio::fs::metadata(self.canary_path(username)).await.is_err() {
            if let Some(weak) = vault_passphrase_problem(passphrase, username) { return Err(weak.into()); }
        }
        // Verify the passphrase against the existing canary, then adopt the
        // passphrase-derived KDF key as the master key so every blob existing
        // users already wrapped under it stays decryptable. Materialize the
        // wrapped master bundle so the NEXT passphrase change is a one-file swap.
        let salt = self.get_or_create_salt(username).await?;
        let kdf_key = Zeroizing::new(derive_key(passphrase, &salt)?);

        let canary = self.canary_path(username);
        let new_vault = tokio::fs::metadata(&canary).await.is_err();
        if !new_vault {
            let enc = tokio::fs::read_to_string(&canary).await?;
            let plaintext = Zeroizing::new(decrypt_with_key(&kdf_key, &enc)
                .map_err(|_| anyhow::anyhow!("Incorrect passphrase"))?);
            // Constant-time compare (audit #87) — GCM auth already gates this, but
            // keep secret-equality checks constant-time as a matter of hygiene.
            if plaintext.ct_eq(CANARY_PT).unwrap_u8() == 0 {
                bail!("Incorrect passphrase");
            }
        } else {
            // First unlock — write canary
            let dir = self.vault_dir(username);
            tokio::fs::create_dir_all(&dir).await?;
            set_dir_mode(&dir).await;
            let enc = encrypt_with_key(&kdf_key, CANARY_PT)?;
            write_secret(&canary, enc.as_bytes()).await?;
        }

        // master == kdf_key for the legacy cohort (keeps existing blobs valid); the
        // re-key below replaces it. DSE-3-1: a brand-new vault has no data yet, so it
        // gets a random master straight away (never derived from the passphrase).
        let master = if new_vault {
            let mut m = Zeroizing::new([0u8; KEY_LEN]);
            OsRng.fill_bytes(&mut m[..]);
            m
        } else { kdf_key.clone() };
        // Finding #40: legacy migration copied ONE shared vault.salt into every
        // user's vault dir, so the KDF wrapping key derived above is identical for
        // identical passphrases and a single Argon2 dictionary attacks all migrated
        // users at once (and master == kdf_key self-wraps, removing key separation).
        // Now that we hold the passphrase, re-wrap the SAME master (kept == old
        // kdf_key so every existing cert/.enc/e2e/log blob and the E2E key stay
        // valid) under a FRESH per-user random salt: the authoritative vault.mkey
        // then embeds a unique salt and master != wrapping key.
        let mut new_salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut new_salt); // OS CSPRNG (audit #21)
        let new_kdf = Zeroizing::new(derive_key(passphrase, &new_salt)?);
        self.write_master_bundle(username, &new_salt, &new_kdf, &master, new_vault).await?;

        // Refresh the legacy salt/canary mirrors to the fresh salt so the shared
        // salt no longer sits on disk (best-effort; vault.mkey is already the
        // authoritative record and is all unlock reads once it exists).
        let _ = write_secret(self.salt_path(username), &new_salt).await;
        if let Ok(new_canary) = encrypt_with_key(&new_kdf, CANARY_PT) {
            let _ = write_secret(self.canary_path(username), new_canary.as_bytes()).await;
        }

        // DSE-3-1: a migrated legacy vault still has master == KDF(passphrase, shared salt):
        // re-key it now (the bundle just written is the fallback if that cannot finish).
        let master = self.rekey_at_unlock(username, passphrase, master, new_vault, since).await?;

        // r4 C1-4: not if the vault was locked meanwhile (the migrated bundle re-wraps the
        // same master under the same passphrase, so writing it was harmless either way).
        self.install_key_since(username, *master, since, false)
    }

    /// Atomically write the wrapped-master bundle (salt + master wrapped by the
    /// passphrase KDF key) via tmp+rename so a crash can never leave a bundle
    /// that the passphrase cannot unwrap (audit #8, #29).
    /// DSE-3-1: `random` marks a master that is random (not derived from a passphrase);
    /// it must be carried over on every re-wrap. The temp file and the directory are
    /// fsynced: the bundle is the commit point of the re-key.
    async fn write_master_bundle(
        &self,
        username: &str,
        salt: &[u8; SALT_LEN],
        kdf_key: &[u8; KEY_LEN],
        master: &[u8; KEY_LEN],
        random: bool,
    ) -> Result<()> {
        let dir = self.vault_dir(username);
        tokio::fs::create_dir_all(&dir).await?;
        set_dir_mode(&dir).await;
        let wrapped = encrypt_with_key(kdf_key, master)?;
        // Persist the Argon2 params used (audit #106) so cost can be raised later
        // without invalidating existing vaults. v:2 carries m/t/p; v:1 readers
        // (none remain) assumed the legacy defaults.
        let mut bundle = serde_json::json!({
            "v": 2,
            "salt": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, salt),
            "wrapped": wrapped,
            "m": ARGON2_M, "t": ARGON2_T, "p": ARGON2_P,
        });
        // Older readers ignore the extra field (they only read salt/wrapped/m/t/p).
        if random { bundle["master"] = serde_json::json!(MASTER_RANDOM); }
        let mkey_path = self.mkey_path(username);
        // Unique temp (not a fixed vault.mkey.tmp) + cleanup on rename failure, mirroring
        // auth.rs write_user_atomic: even under the per-user vault lock this avoids a
        // shared-tmp clobber and leaves no stale temp behind if the rename fails.
        let tmp = dir.join(format!("vault.mkey.tmp.{}", uuid::Uuid::new_v4()));
        if let Err(e) = write_secret_durable(&tmp, serde_json::to_string(&bundle)?.as_bytes()).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
        if let Err(e) = tokio::fs::rename(&tmp, &mkey_path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e.into());
        }
        fsync_dir(&dir).await;
        self.note_mkey_required(username).await;
        Ok(())
    }

    pub async fn lock(&self, username: &str) {
        // r4 C1-4: also bumps the lock epoch, so an unlock / passphrase change requested
        // before this lock can no longer re-install the key when it finishes.
        self.lock_now(username);
    }

    /// Atomically tear down a user's vault on account deletion: zeroize+drop the
    /// in-memory master key AND remove the on-disk vault dir (salt/canary/mkey) while
    /// holding the SAME per-user vault_lock that unlock()/change_passphrase() take.
    /// Doing the two steps without the lock (as a bare lock()+remove_dir_all pair) lets a
    /// concurrent unlock()/change_passphrase() interleave its keys.insert /
    /// write_master_bundle AFTER the teardown, resurrecting the deleted account's master
    /// key and vault — a cross-owner E2E key disclosure to a re-registered same-name user.
    pub async fn purge_vault(&self, username: &str) {
        // r4 C1-4: bump the epoch BEFORE waiting for vault_lock, so an unlock /
        // change_passphrase that is still queued (or deriving) refuses instead of
        // installing the key or re-creating the vault after the teardown below.
        self.lock_now(username);
        let _vault_lock = self.vault_lock(username);
        let _vault_guard = _vault_lock.lock().await;
        self.lock_now(username);
        let _ = tokio::fs::remove_dir_all(self.vault_dir(username)).await;
    }

    pub async fn is_unlocked(&self, username: &str) -> bool {
        self.keys.contains_key(username)
    }

    /// The vault is locked: by Lock vault (from any device), or not unlocked yet since this
    /// process started (a restart or an update). Pushes then carry no message text, also to a
    /// phone whose app is asleep, like the app itself shows none while the vault is locked.
    pub fn vault_locked(&self, username: &str) -> bool {
        !self.keys.contains_key(username)
    }

    /// Change without the FBL-3-7 minimum for the new passphrase (fixtures and tools; see
    /// `unlock`). Everything a client can reach goes through `change_passphrase_since`.
    pub async fn change_passphrase(&self, username: &str, old: &str, new: &str) -> Result<()> {
        let since = self.lock_epoch(username);
        self.change_passphrase_inner(username, old, new, since).await
    }

    /// change_passphrase(), honouring a vault lock that happened after `since` (= lock_epoch()
    /// taken when the change was requested) — r4 C1-4: before the new bundle is written the
    /// change is abandoned (Err(LockedMeanwhile{committed:false}), nothing changed); after it,
    /// the new passphrase stands but the master key is not re-installed
    /// (Err(LockedMeanwhile{committed:true})) — the vault stays locked.
    /// FBL-3-7: the NEW passphrase has to pass `vault_passphrase_problem`
    /// (Err(WeakPassphrase), nothing changed; checked before any key is derived).
    pub async fn change_passphrase_since(&self, username: &str, old: &str, new: &str, since: u64) -> Result<()> {
        if let Some(weak) = vault_passphrase_problem(new, username) { return Err(weak.into()); }
        self.change_passphrase_inner(username, old, new, since).await
    }

    async fn change_passphrase_inner(&self, username: &str, old: &str, new: &str, since: u64) -> Result<()> {
        // Serialize with unlock (and concurrent passphrase changes) for this user — both
        // write vault.mkey; interleaving could commit a bundle wrapped under the wrong KDF.
        // Bind the Arc to a local first so it outlives the guard (E0716).
        let _vault_lock = self.vault_lock(username);
        let _vault_guard = _vault_lock.lock().await;
        self.ensure_not_locked_since(username, since, false)?;
        // Authorization is the OLD-passphrase proof below (it must unwrap the
        // master bundle / verify the canary), so this works whether or not the
        // vault is already unlocked — preserving the existing UI flow while the
        // wrong old passphrase is always rejected (audit #70 gating concern).
        //
        // Resolve the existing master key under the OLD passphrase. Because the
        // master key never changes on a passphrase change, every at-rest blob
        // (client certs / *.enc preferences / e2e blobs / logs / network
        // configs) stays valid and derive_e2e_enc_key stays stable — fixing the
        // silent E2E identity loss + partial-migration data loss (audit #8, #29).
        let mkey_path = self.mkey_path(username);
        // DSE-3-1: an unfinished re-key (crash, or a failed commit) is completed by the
        // next unlock; re-wrapping the old master meanwhile could install the wrong key.
        if tokio::fs::metadata(self.rekey_journal_path(username)).await.is_ok() {
            bail!("A one-time vault key upgrade is still pending. Lock and unlock the vault, then change the passphrase.");
        }
        let mut random = false;
        let master = match tokio::fs::read_to_string(&mkey_path).await {
            Ok(bundle) => {
                random = bundle_master_is_random(&bundle);
                Zeroizing::new(unwrap_master_bundle(&bundle, old)
                    .map_err(|_| anyhow::anyhow!("Old passphrase incorrect"))?)
            }
            // Only a genuinely-missing mkey (NotFound) is a legacy vault. On any
            // other read error (transient I/O, EPERM) ABORT rather than falling
            // into the legacy branch, which would adopt master==kdf(canary salt)
            // and have write_master_bundle OVERWRITE the authoritative bundle
            // with the wrong master — irreversible at-rest data loss (audit #F17).
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(anyhow::anyhow!("Reading vault.mkey: {}", e));
            }
            Err(_) => {
            self.refuse_if_mkey_required(username).await?;
            // Legacy vault with no bundle yet: verify the old passphrase against
            // the canary and adopt the old KDF key as the master.
            //
            // If there is NO canary (and no mkey above), the vault was never
            // initialized — there is nothing to authenticate the old passphrase
            // against, so accepting any value here would silently adopt it as the
            // master and hand over an uninitialized vault. Refuse: vault setup
            // must go through unlock/init, not change_passphrase.
            let canary  = self.canary_path(username);
            if tokio::fs::metadata(&canary).await.is_err() {
                bail!("Vault not initialized");
            }
            let salt    = self.get_or_create_salt(username).await?;
            let old_key = Zeroizing::new(derive_key(old, &salt)?);
            let enc = tokio::fs::read_to_string(&canary).await?;
            let pt  = Zeroizing::new(decrypt_with_key(&old_key, &enc)
                .map_err(|_| anyhow::anyhow!("Old passphrase incorrect"))?);
            if pt.ct_eq(CANARY_PT).unwrap_u8() == 0 { bail!("Old passphrase incorrect"); } // #87
            old_key
            }
        };

        // Derive a fresh KDF key from a new random salt and re-wrap the SAME
        // master under it. The atomic rename of vault.mkey (which embeds the new
        // salt) is the single commit point — no blob re-encryption needed.
        let mut new_salt = [0u8; SALT_LEN];
        // Explicit OS CSPRNG for nonce/salt material (audit #21).
        OsRng.fill_bytes(&mut new_salt);
        let new_kdf = Zeroizing::new(derive_key(new, &new_salt)?);
        // r4 C1-4: a lock during the two derivations above abandons the change cleanly.
        self.ensure_not_locked_since(username, since, false)?;
        // DSE-3-1: a random master stays marked random (it never needs a re-key again).
        self.write_master_bundle(username, &new_salt, &new_kdf, &master, random).await?;

        // Keep the legacy vault.salt/vault.canary mirrors in sync (best-effort;
        // the mkey bundle is already authoritative, so failure here is harmless).
        let dir = self.vault_dir(username);
        let _ = tokio::fs::create_dir_all(&dir).await;
        set_dir_mode(&dir).await;
        let _ = write_secret(self.salt_path(username), &new_salt).await;
        if let Ok(new_canary) = encrypt_with_key(&new_kdf, CANARY_PT) {
            let _ = write_secret(self.canary_path(username), new_canary.as_bytes()).await;
        }

        // In-memory master key is unchanged; keep it so the session stays usable — unless
        // the vault was locked after this change was requested (r4 C1-4): the lock stands.
        self.install_key_since(username, *master, since, true)
    }

    pub async fn encrypt(&self, username: &str, plaintext: &[u8]) -> Result<String> {
        let entry = self.keys.get(username)
            .ok_or_else(|| anyhow::anyhow!("Vault locked"))?;
        encrypt_with_key(entry.value(), plaintext)
    }

    pub async fn decrypt(&self, username: &str, encoded: &str) -> Result<Vec<u8>> {
        let entry = self.keys.get(username)
            .ok_or_else(|| anyhow::anyhow!("Vault locked"))?;
        decrypt_with_key(entry.value(), encoded)
    }

    /// Callers must read `existing` and install the replacement under the same
    /// record lock. A new or legacy slot stays legacy in the Preserve opt-out; a typed
    /// slot must authenticate in its own domain before it can be replaced as v1.
    pub(crate) fn seal_vault_blob(&self, username: &str, domain: VaultDomain<'_>, plaintext: &[u8],
                                  existing: Option<&str>) -> Result<String> {
        let entry = self.keys.get(username).ok_or_else(|| anyhow::anyhow!("Vault locked"))?;
        if let Some(encoded) = existing.map(str::trim).filter(|value| is_versioned_vault_blob(value)) {
            let mut previous = open_typed_vault_blob(entry.value(), domain, encoded)
                .map_err(|e| anyhow::anyhow!("Existing vault record was left unchanged: {e}"))?;
            previous.zeroize();
        } else if matches!(self.vault_write_format, VaultWriteFormat::Preserve) {
            return encrypt_with_key(entry.value(), plaintext);
        }
        let body = encrypt_with_key_aad(entry.value(), plaintext, &domain.v1_aad())?;
        Ok(format!("{VAULT_V1}{body}"))
    }

    pub(crate) fn open_vault_blob(&self, username: &str, domain: VaultDomain<'_>, encoded: &str) -> Result<Vec<u8>> {
        let entry = self.keys.get(username).ok_or_else(|| anyhow::anyhow!("Vault locked"))?;
        if is_versioned_vault_blob(encoded) {
            return open_typed_vault_blob(entry.value(), domain, encoded);
        }
        // Historical untagged base64. Authentication proves the key only, not
        // which slot created this record. Reads never re-seal legacy data.
        decrypt_with_key(entry.value(), encoded)
    }

    pub async fn encrypt_aad(&self, username: &str, plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let entry = self.keys.get(username)
            .ok_or_else(|| anyhow::anyhow!("Vault locked"))?;
        encrypt_with_key_aad(entry.value(), plaintext, aad)
    }

    pub async fn decrypt_aad(&self, username: &str, encoded: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let entry = self.keys.get(username)
            .ok_or_else(|| anyhow::anyhow!("Vault locked"))?;
        decrypt_with_key_aad(entry.value(), encoded, aad)
    }

    /// LEGACY E2E blob-wrapping key (pre-2026-11-01). The server can derive it, so it
    /// only exists to let the browser read + re-wrap blobs written by older app
    /// versions (C1 migration). New blobs are wrapped under a client-held key.
    pub async fn derive_e2e_enc_key(&self, username: &str) -> Result<[u8; KEY_LEN]> {
        let (enc, mut pepper) = self.e2e_legacy_keys(username).await?;
        pepper.zeroize();
        Ok(enc)
    }

    /// DSE-3-1: the legacy E2E enc key and pepper were derived from the master key. A
    /// re-keyed vault keeps the values derived from its OLD master (sealed under the new
    /// one) until the account's E2E data no longer needs them, so old keyrings and
    /// pre-upgrade E2E blobs stay readable for the browser's one-time migration.
    async fn e2e_legacy_keys(&self, username: &str) -> Result<([u8; KEY_LEN], [u8; KEY_LEN])> {
        let master = Zeroizing::new(*self.keys.get(username)
            .ok_or_else(|| anyhow::anyhow!("Vault locked"))?.value());
        match tokio::fs::read_to_string(self.e2e_legacy_path(username)).await {
            Ok(sealed) => {
                let raw = Zeroizing::new(decrypt_with_key_aad(&master, sealed.trim(), &e2e_legacy_aad(username))
                    .map_err(|_| anyhow::anyhow!("The saved legacy E2E keys could not be opened"))?);
                if raw.len() != 2 * KEY_LEN { bail!("The saved legacy E2E keys are damaged"); }
                let (mut enc, mut pepper) = ([0u8; KEY_LEN], [0u8; KEY_LEN]);
                enc.copy_from_slice(&raw[..KEY_LEN]);
                pepper.copy_from_slice(&raw[KEY_LEN..]);
                Ok((enc, pepper))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((
                derive_subkey(&master, b"cryptirc-e2e-enc-v1")?,
                derive_subkey(&master, b"cryptirc-e2e-kek-pepper-v2")?,
            )),
            Err(e) => Err(e.into()),
        }
    }

    /// DSE-3-1: drop the saved legacy E2E keys once the account no longer needs them
    /// (recovery-code keyring and no pre-upgrade blob left). Best effort.
    pub async fn has_saved_e2e_legacy_keys(&self, username: &str) -> bool {
        tokio::fs::metadata(self.e2e_legacy_path(username)).await.is_ok()
    }

    pub async fn forget_e2e_legacy_keys(&self, username: &str) {
        let _ = tokio::fs::remove_file(self.e2e_legacy_path(username)).await;
    }

    /// C1: per-user "pepper" mixed (client-side, with HKDF) into the key the browser
    /// derives from the vault passphrase to wrap its E2E master key. Alone it unwraps
    /// nothing — the browser also needs PBKDF2(passphrase) — but it ties the client
    /// keyring to the Argon2-protected vault master, so a stolen data dir can't be
    /// brute-forced through the cheaper browser KDF. Stable across passphrase changes
    /// (the master key never changes). Sent only to a socket that just proved the
    /// passphrase (unlock / re-verify / change-passphrase).
    pub async fn derive_e2e_kek_pepper(&self, username: &str) -> Result<[u8; KEY_LEN]> {
        let (mut enc, pepper) = self.e2e_legacy_keys(username).await?;
        enc.zeroize();
        Ok(pepper)
    }

    async fn get_or_create_salt(&self, username: &str) -> Result<[u8; SALT_LEN]> {
        let path = self.salt_path(username);
        let parse = |bytes: Vec<u8>| -> Result<[u8; SALT_LEN]> {
            if bytes.len() != SALT_LEN { bail!("Corrupt salt file"); }
            let mut arr = [0u8; SALT_LEN];
            arr.copy_from_slice(&bytes);
            Ok(arr)
        };
        // DS-7-3: only a salt that is really absent is created. Any other failure to read
        // it is reported: `exists()` used to turn every stat error into "absent", and the
        // fresh salt was then written over the real one.
        match tokio::fs::read(&path).await {
            Ok(bytes) => return parse(bytes),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(anyhow::anyhow!("Reading vault.salt: {}", e));
            }
            Err(_) => {}
        }
        // A vault that already has its canary was set up with a salt; a new one can never
        // open it, and the user used to be told the passphrase was wrong. Say what is wrong.
        if tokio::fs::metadata(self.canary_path(username)).await.is_ok() {
            return Err(anyhow::Error::new(MissingVaultSalt));
        }
        let dir = self.vault_dir(username);
        tokio::fs::create_dir_all(&dir).await?;
        set_dir_mode(&dir).await;
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        // Salt is sensitive (enables offline KDF attacks) — created 0600 (#7), and never
        // over an existing file: if another unlock created it meanwhile, that one is used.
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&path).await {
            Ok(mut f) => {
                use tokio::io::AsyncWriteExt;
                f.write_all(&salt).await?;
                f.flush().await?;
                f.sync_all().await?;
                Ok(salt)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => parse(tokio::fs::read(&path).await?),
            Err(e) => Err(e.into()),
        }
    }

    /// Migrate legacy shared vault to per-user vaults.
    /// Copies old vault.salt and vault.canary to each user's vault directory.
    pub async fn migrate_legacy_vault(&self) -> Result<()> {
        let old_salt = PathBuf::from(&self.data_dir).join("vault.salt");
        let old_canary = PathBuf::from(&self.data_dir).join("vault.canary");
        // DSE-3-1: the shared salt left behind by an earlier migration (and its canary) is
        // owner-only too; the rename below kept the legacy mode.
        for f in ["vault.salt.migrated", "vault.canary.migrated"] {
            let p = PathBuf::from(&self.data_dir).join(f);
            if p.exists() { set_secret_mode(&p).await; }
        }
        if !old_salt.exists() { return Ok(()); } // No legacy vault

        tracing::info!("Migrating legacy shared vault to per-user vaults...");

        let users_dir = PathBuf::from(&self.data_dir).join("users");
        if let Ok(mut rd) = tokio::fs::read_dir(&users_dir).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                let path = entry.path();
                if path.extension().map(|e| e == "json").unwrap_or(false) {
                    if let Some(uname) = path.file_stem().and_then(|s| s.to_str()) {
                        let user_vault = self.vault_dir(uname);
                        let user_salt = self.salt_path(uname);
                        let user_canary = self.canary_path(uname);
                        if !user_salt.exists() {
                            tokio::fs::create_dir_all(&user_vault).await?;
                            set_dir_mode(&user_vault).await;
                            tokio::fs::copy(&old_salt, &user_salt).await?;
                            // Tighten perms on copied secrets — copy preserves the
                            // legacy (possibly world-readable) mode otherwise (#7).
                            set_secret_mode(&user_salt).await;
                            if old_canary.exists() {
                                tokio::fs::copy(&old_canary, &user_canary).await?;
                                set_secret_mode(&user_canary).await;
                            }
                            tracing::info!("  Migrated vault for user: {}", uname);
                        }
                    }
                }
            }
        }

        // Rename old files so migration doesn't run again
        let _ = tokio::fs::rename(&old_salt, PathBuf::from(&self.data_dir).join("vault.salt.migrated")).await;
        let _ = tokio::fs::rename(&old_canary, PathBuf::from(&self.data_dir).join("vault.canary.migrated")).await;
        for f in ["vault.salt.migrated", "vault.canary.migrated"] {
            set_secret_mode(PathBuf::from(&self.data_dir).join(f)).await;
        }
        tracing::info!("Legacy vault migration complete.");
        Ok(())
    }
}

// ─── DSE-3-1: one-time re-key of vaults whose master is KDF(passphrase) ─────────
//
// Vaults migrated from the shared legacy vault have master == Argon2id(passphrase, one salt
// shared by the whole cohort), so one offline dictionary run cracks every such account. At
// the next successful unlock (while no key is installed, so nothing else writes vault data)
// the vault gets a fresh random master and every file encrypted under the old one is
// re-encrypted:
//   users/<u>/{preferences,notepad,passwords,stats,ai_keys}.enc, certs/<id>/key.enc,
//   the "enc:" fields of networks/<u>/*.json, and every line of logs/<conn>/<target>/
//   (*.log day files, reaction-anchors.idx, reactions.idx) for the user's networks (and
//   orphaned conn dirs that decrypt under the old key).
// The legacy E2E enc key / pepper (derived from the old master) are kept sealed under the
// new one until the browser's E2E data no longer needs them.
//
// Crash safety: (1) a journal (new key sealed under the old one, the file list) is written
// and fsynced; (2) every original is hard-linked into a backup dir; (3) every replacement
// is written + fsynced next to its file; (4) the journal moves to "renaming" and the
// replacements are renamed into place; (5) vault.mkey is replaced by the new master (the
// commit); (6) backup and journal are deleted. A crash before (4) restarts from scratch at
// the next unlock; after it, the next unlock finishes the job with the journal's key.
// Every transform is per record and idempotent (a record that does not open under the old
// key is kept as it is), so re-running over a half-converted file is safe.

const MASTER_RANDOM: &str = "random";
const REKEY_JOURNAL: &str = "vault.rekey.json";
const REKEY_BACKUP: &str = "vault.rekey-backup";
const REKEY_TMP: &str = ".rekey-tmp";
const E2E_LEGACY_FILE: &str = "vault.e2e-legacy.enc";
const ALL_USER_SLOTS: [UserSecretSlot; 5] = [UserSecretSlot::Preferences, UserSecretSlot::Notepad,
    UserSecretSlot::Passwords, UserSecretSlot::Stats, UserSecretSlot::AiKeys];

fn rekey_aad(what: &str, username: &str) -> Vec<u8> {
    format!("cryptirc:vault-rekey:v1:{what}:{}", sanitize_username(username)).into_bytes()
}

fn e2e_legacy_aad(username: &str) -> Vec<u8> {
    format!("cryptirc:vault:v1:e2e-legacy-keys:{}", sanitize_username(username)).into_bytes()
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RekeyJournal {
    v: u32,
    /// The new master, sealed under the old one.
    next: String,
    /// A constant sealed under the new master: opens once the commit happened.
    check: String,
    /// "prepared" (nothing replaced yet) or "renaming".
    phase: String,
    files: Vec<RekeyEntry>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
struct RekeyEntry {
    /// Path relative to the data dir.
    p: String,
    /// "user:<slot file>", "cert", "net" or "log".
    k: String,
}

enum Rekeyed {
    No,
    Yes(Zeroizing<[u8; KEY_LEN]>),
}

/// Write + fsync an owner-only file.
async fn write_secret_durable(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let path = path.as_ref();
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(path).await?;
    f.write_all(bytes).await?;
    f.sync_all().await?;
    drop(f);
    set_secret_mode(path).await;
    Ok(())
}

/// Best-effort fsync of a directory, so renames / links in it survive a crash.
async fn fsync_dir(dir: impl AsRef<Path>) {
    #[cfg(unix)]
    if let Ok(f) = tokio::fs::File::open(dir.as_ref()).await { let _ = f.sync_all().await; }
    #[cfg(not(unix))]
    { let _ = dir.as_ref(); }
}

fn rekey_tmp(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(REKEY_TMP);
    path.with_file_name(name)
}

/// Same filter as CertStore::cert_slot (the directory name and the v1 AAD component).
fn cert_slot_name(cert_id: &str) -> String {
    let safe: String = cert_id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(64).collect();
    if safe.is_empty() { "_invalid".to_string() } else { safe }
}

/// Re-seal one whole-file vault record (user file / certificate key) from `old` to `new`,
/// keeping its envelope (or upgrading a legacy record to v1 when `to_v1`). None = leave the
/// file as it is (it does not open under `old`: already converted, damaged or unknown).
fn reseal_record(content: &str, old: &[u8; KEY_LEN], new: &[u8; KEY_LEN], domain: VaultDomain<'_>,
                 to_v1: bool, only_legacy: bool) -> Result<Option<String>> {
    let t = content.trim();
    if t.is_empty() { return Ok(None); }
    let aad = domain.v1_aad();
    if let Some(body) = t.strip_prefix(VAULT_V1) {
        if only_legacy { return Ok(None); }
        let Ok(pt) = decrypt_with_key_aad(old, body, &aad) else { return Ok(None) };
        let pt = Zeroizing::new(pt);
        return Ok(Some(format!("{VAULT_V1}{}", encrypt_with_key_aad(new, &pt, &aad)?)));
    }
    if is_versioned_vault_blob(t) { return Ok(None); }
    let Ok(pt) = decrypt_with_key(old, t) else { return Ok(None) };
    let pt = Zeroizing::new(pt);
    if to_v1 { return Ok(Some(format!("{VAULT_V1}{}", encrypt_with_key_aad(new, &pt, &aad)?))); }
    if only_legacy { return Ok(None); }
    Ok(Some(encrypt_with_key(new, &pt)?))
}

/// Re-encrypt every "enc:" value of a saved network config (credentials, channel keys,
/// perform commands). Plaintext values (saved while the vault was locked) stay as they are.
fn rekey_network_json(content: &str, old: &[u8; KEY_LEN], new: &[u8; KEY_LEN]) -> Result<Option<String>> {
    fn walk(v: &mut serde_json::Value, old: &[u8; KEY_LEN], new: &[u8; KEY_LEN], changed: &mut bool) -> Result<()> {
        match v {
            serde_json::Value::String(s) => {
                if let Some(blob) = s.strip_prefix("enc:") {
                    if let Ok(pt) = decrypt_with_key(old, blob) {
                        let pt = Zeroizing::new(pt);
                        *s = format!("enc:{}", encrypt_with_key(new, &pt)?);
                        *changed = true;
                    }
                }
            }
            serde_json::Value::Array(a) => for x in a { walk(x, old, new, changed)?; },
            serde_json::Value::Object(o) => for (_, x) in o.iter_mut() { walk(x, old, new, changed)?; },
            _ => {}
        }
        Ok(())
    }
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(content) else { return Ok(None) };
    let mut changed = false;
    walk(&mut v, old, new, &mut changed)?;
    Ok(if changed { Some(serde_json::to_string_pretty(&v)?) } else { None })
}

/// Re-encrypt every line of a log-style file (one base64 AEAD record per line, AAD-bound to
/// the file's location, or historical lines without AAD). Lines that do not open under the
/// old key are kept verbatim.
/// Works on bytes: a damaged tail (e.g. not UTF-8 after an unclean shutdown) is kept as is.
fn rekey_log_lines(path: &Path, content: &[u8], old: &[u8; KEY_LEN], new: &[u8; KEY_LEN]) -> Result<Option<Vec<u8>>> {
    let aad = crate::logs::file_aad(path);
    let mut out = Vec::with_capacity(content.len());
    let mut changed = false;
    for line in content.split_inclusive(|b| *b == b'\n') {
        let (body, nl): (&[u8], &[u8]) = match line.strip_suffix(b"\n") { Some(b) => (b, b"\n"), None => (line, b"") };
        let rec = std::str::from_utf8(body).map(|r| r.trim_end_matches('\r')).unwrap_or("");
        let replaced = if rec.is_empty() { None }
            else if let Ok(pt) = decrypt_with_key_aad(old, rec, &aad) {
                let pt = Zeroizing::new(pt);
                Some(encrypt_with_key_aad(new, &pt, &aad)?)
            } else if let Ok(pt) = decrypt_with_key(old, rec) {
                let pt = Zeroizing::new(pt);
                Some(encrypt_with_key(new, &pt)?)
            } else { None };
        match replaced {
            Some(r) => { out.extend_from_slice(r.as_bytes()); out.extend_from_slice(nl); changed = true; }
            None => out.extend_from_slice(line),
        }
    }
    Ok(if changed { Some(out) } else { None })
}

fn rekey_transform(entry: &RekeyEntry, path: &Path, content: &[u8], old: &[u8; KEY_LEN], new: &[u8; KEY_LEN],
                   to_v1: bool) -> Result<Option<Vec<u8>>> {
    if entry.k == "log" { return rekey_log_lines(path, content, old, new); }
    // Whole-file records are text; one that is not cannot be opened today either: kept.
    let Ok(content) = std::str::from_utf8(content) else { return Ok(None) };
    Ok(rekey_transform_text(entry, path, content, old, new, to_v1)?.map(String::into_bytes))
}

fn rekey_transform_text(entry: &RekeyEntry, path: &Path, content: &str, old: &[u8; KEY_LEN], new: &[u8; KEY_LEN],
                        to_v1: bool) -> Result<Option<String>> {
    if let Some(file) = entry.k.strip_prefix("user:") {
        let Some(slot) = ALL_USER_SLOTS.iter().copied().find(|s| s.filename() == file) else { return Ok(None) };
        return reseal_record(content, old, new, VaultDomain::UserFile(slot), to_v1, false);
    }
    match entry.k.as_str() {
        "cert" => {
            let id = path.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()).unwrap_or("");
            reseal_record(content, old, new, VaultDomain::CertificateKey(id), to_v1, false)
        }
        "net" => rekey_network_json(content, old, new),
        _ => Ok(None),
    }
}

impl CryptoManager {
    fn rekey_journal_path(&self, username: &str) -> PathBuf { self.vault_dir(username).join(REKEY_JOURNAL) }
    fn rekey_backup_dir(&self, username: &str) -> PathBuf { self.vault_dir(username).join(REKEY_BACKUP) }
    fn e2e_legacy_path(&self, username: &str) -> PathBuf { self.vault_dir(username).join(E2E_LEGACY_FILE) }

    /// Serializes a locked-vault network config save (which copies "enc:" values verbatim)
    /// with the re-key of those files. Saves take it shared; the re-key exclusively.
    pub async fn network_config_guard(&self, username: &str) -> tokio::sync::OwnedRwLockReadGuard<()> {
        let gate = self.network_gates.entry(username.to_string())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::RwLock::new(()))).clone();
        gate.read_owned().await
    }

    async fn network_config_exclusive(&self, username: &str) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        let gate = self.network_gates.entry(username.to_string())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::RwLock::new(()))).clone();
        gate.write_owned().await
    }

    /// The shared legacy vault salt is still on this install, so its migrated cohort may
    /// still have passphrase-derived masters.
    async fn legacy_cohort_install(&self) -> bool {
        let root = PathBuf::from(&self.data_dir);
        for f in ["vault.salt.migrated", "vault.salt"] {
            if tokio::fs::metadata(root.join(f)).await.is_ok() { return true; }
        }
        false
    }

    fn rekey_abs(&self, entry: &RekeyEntry) -> Result<PathBuf> {
        let rel = Path::new(&entry.p);
        if entry.p.is_empty() || !rel.components().all(|c| matches!(c, std::path::Component::Normal(_))) {
            bail!("invalid path in the vault re-key journal");
        }
        Ok(PathBuf::from(&self.data_dir).join(rel))
    }

    /// Called by unlock with the verified master (vault lock held). Returns the master to
    /// install. Err = the vault must stay locked (a half-finished re-key that could not
    /// complete; the next unlock retries).
    async fn rekey_at_unlock(&self, username: &str, passphrase: &str, master: Zeroizing<[u8; KEY_LEN]>,
                             random: bool, since: u64) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        // Already unlocked (another device re-verifying): live writers use the current key,
        // so never re-key underneath them. A lock that landed meanwhile: leave it alone too.
        if self.keys.contains_key(username) || self.lock_epoch(username) != since { return Ok(master); }
        let master = match self.rekey_inner(username, passphrase, &master, random).await? {
            Rekeyed::Yes(next) => next,
            Rekeyed::No => master,
        };
        // DSE-3-6: with the v1 write format, legacy (slot-unbound) records are re-sealed into
        // the slot-bound envelope once, here, while nothing else can write them.
        if matches!(self.vault_write_format, VaultWriteFormat::V1) {
            if let Err(e) = self.convert_legacy_records(username, &master).await {
                tracing::warn!("{}: legacy vault records not converted to v1 yet: {}", username, e);
            }
        }
        Ok(master)
    }

    async fn rekey_inner(&self, username: &str, passphrase: &str, master: &[u8; KEY_LEN], random: bool) -> Result<Rekeyed> {
        let jpath = self.rekey_journal_path(username);
        let journal = match tokio::fs::read_to_string(&jpath).await {
            Ok(s) => Some(serde_json::from_str::<RekeyJournal>(&s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(anyhow::anyhow!("Reading the vault re-key journal: {e}")),
        };
        let (next, files, resume) = match journal {
            Some(Ok(j)) => {
                if decrypt_with_key_aad(master, &j.check, &rekey_aad("check", username)).is_ok() {
                    // Committed: only the clean-up was left.
                    self.rekey_cleanup(username).await;
                    return Ok(Rekeyed::No);
                }
                let raw = match decrypt_with_key_aad(master, &j.next, &rekey_aad("next", username)) {
                    Ok(raw) if raw.len() == KEY_LEN => Zeroizing::new(raw),
                    _ => {
                        tracing::warn!("{}: the vault re-key journal does not match this vault's key; left in place", username);
                        return Ok(Rekeyed::No);
                    }
                };
                if j.phase == "renaming" {
                    let mut next = Zeroizing::new([0u8; KEY_LEN]);
                    next.copy_from_slice(&raw);
                    (next, j.files, true)
                } else {
                    // Nothing was replaced yet: start over.
                    self.rekey_discard(username, &j.files).await;
                    if random { return Ok(Rekeyed::No); }
                    let mut next = Zeroizing::new([0u8; KEY_LEN]);
                    OsRng.fill_bytes(&mut next[..]);
                    (next, self.gather_rekey_files(username, master).await?, false)
                }
            }
            Some(Err(_)) => {
                tracing::warn!("{}: unreadable vault re-key journal; left in place", username);
                return Ok(Rekeyed::No);
            }
            None => {
                if random || !self.legacy_cohort_install().await { return Ok(Rekeyed::No); }
                let mut next = Zeroizing::new([0u8; KEY_LEN]);
                OsRng.fill_bytes(&mut next[..]);
                (next, self.gather_rekey_files(username, master).await?, false)
            }
        };
        tracing::info!("{}: {} the vault's one-time re-key to a random master ({} files)", username,
            if resume { "finishing" } else { "starting" }, files.len());
        let mut journal = RekeyJournal {
            v: 1,
            next: encrypt_with_key_aad(master, &next[..], &rekey_aad("next", username))?,
            check: encrypt_with_key_aad(&next, b"cryptirc-vault-rekey-check", &rekey_aad("check", username))?,
            phase: if resume { "renaming".into() } else { "prepared".into() },
            files,
        };
        if !resume {
            if let Err(e) = self.rekey_prepare(username, &journal).await {
                self.rekey_discard(username, &journal.files).await;
                tracing::warn!("{}: vault re-key postponed to the next unlock: {}", username, e);
                return Ok(Rekeyed::No);
            }
        }
        let to_v1 = matches!(self.vault_write_format, VaultWriteFormat::V1);
        let _net = self.network_config_exclusive(username).await;
        // (3) Every replacement next to its file; nothing replaced yet.
        let mut staged: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
        let stage = async {
            for (i, entry) in journal.files.iter().enumerate() {
                let path = self.rekey_abs(entry)?;
                let _ = tokio::fs::remove_file(rekey_tmp(&path)).await;   // left by a crash
                let content = match tokio::fs::read(&path).await {
                    Ok(c) => c,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(anyhow::anyhow!("reading {}: {e}", entry.p)),
                };
                let Some(out) = rekey_transform(entry, &path, &content, master, &next, to_v1)? else { continue };
                let tmp = rekey_tmp(&path);
                write_secret_durable(&tmp, &out).await
                    .map_err(|e| anyhow::anyhow!("writing {}: {e}", entry.p))?;
                staged.push((i, path, tmp));
            }
            Ok::<(), anyhow::Error>(())
        }.await;
        if let Err(e) = stage {
            for (_, _, tmp) in &staged { let _ = tokio::fs::remove_file(tmp).await; }
            if resume {
                // Never skipped: a file left under the old key would be lost after the commit.
                // Name it, so the operator can fix that file (permissions, damage) or free space.
                tracing::error!("{}: vault re-key blocked by {}; the vault stays locked until it can finish", username, e);
                return Err(anyhow::anyhow!("The vault's one-time security upgrade could not finish: {e}. Ask the server operator to check that file and the free disk space, then unlock again."));
            }
            self.rekey_discard(username, &journal.files).await;
            tracing::warn!("{}: vault re-key postponed to the next unlock: {}", username, e);
            return Ok(Rekeyed::No);
        }
        // (4) Replace.
        if !resume {
            journal.phase = "renaming".into();
            if let Err(e) = self.write_rekey_journal(username, &journal).await {
                for (_, _, tmp) in &staged { let _ = tokio::fs::remove_file(tmp).await; }
                self.rekey_discard(username, &journal.files).await;
                tracing::warn!("{}: vault re-key postponed to the next unlock: {}", username, e);
                return Ok(Rekeyed::No);
            }
        }
        let mut renamed: Vec<(usize, PathBuf)> = Vec::new();
        let mut failure = None;
        for (i, path, tmp) in &staged {
            match tokio::fs::rename(tmp, path).await {
                Ok(()) => renamed.push((*i, path.clone())),
                Err(e) => { failure = Some(anyhow::anyhow!("replacing {}: {e}", path.display())); break; }
            }
        }
        let mut dirs: Vec<PathBuf> = staged.iter().filter_map(|(_, p, _)| p.parent().map(Path::to_path_buf)).collect();
        dirs.sort();
        dirs.dedup();
        for d in &dirs { fsync_dir(d).await; }
        if let Some(e) = failure {
            for (_, _, tmp) in &staged { let _ = tokio::fs::remove_file(tmp).await; }
            if !resume && self.rekey_rollback(username, &renamed).await {
                self.rekey_discard(username, &journal.files).await;
                tracing::warn!("{}: vault re-key rolled back, retried at the next unlock: {}", username, e);
                return Ok(Rekeyed::No);
            }
            return Err(anyhow::anyhow!("The vault's one-time key upgrade could not finish ({e}). Unlock again to retry."));
        }
        // The legacy E2E keys of the OLD master, kept for the browser's migration.
        let (mut enc, mut pepper) = self.e2e_legacy_keys_under(username, master).await?;
        let legacy = Zeroizing::new([enc.as_slice(), pepper.as_slice()].concat());
        enc.zeroize();
        pepper.zeroize();
        let sealed = encrypt_with_key_aad(&next, &legacy, &e2e_legacy_aad(username))?;
        let lpath = self.e2e_legacy_path(username);
        let ltmp = rekey_tmp(&lpath);
        let commit = async {
            write_secret_durable(&ltmp, sealed.as_bytes()).await?;
            tokio::fs::rename(&ltmp, &lpath).await?;
            // (5) Commit: vault.mkey now wraps the random master.
            let mut new_salt = [0u8; SALT_LEN];
            OsRng.fill_bytes(&mut new_salt);
            let new_kdf = Zeroizing::new(derive_key(passphrase, &new_salt)?);
            self.write_master_bundle(username, &new_salt, &new_kdf, &next, true).await?;
            let _ = write_secret(self.salt_path(username), &new_salt).await;
            if let Ok(c) = encrypt_with_key(&new_kdf, CANARY_PT) { let _ = write_secret(self.canary_path(username), c.as_bytes()).await; }
            Ok::<(), anyhow::Error>(())
        }.await;
        if let Err(e) = commit {
            let _ = tokio::fs::remove_file(&ltmp).await;
            return Err(anyhow::anyhow!("The vault's one-time key upgrade could not finish ({e}). Unlock again to retry."));
        }
        // (6) Done: drop the old files.
        self.rekey_cleanup(username).await;
        tracing::info!("{}: vault re-keyed to a random master", username);
        Ok(Rekeyed::Yes(next))
    }

    /// The legacy E2E keys as the vault under `master` serves them now.
    async fn e2e_legacy_keys_under(&self, username: &str, master: &[u8; KEY_LEN]) -> Result<([u8; KEY_LEN], [u8; KEY_LEN])> {
        if let Ok(sealed) = tokio::fs::read_to_string(self.e2e_legacy_path(username)).await {
            if let Ok(raw) = decrypt_with_key_aad(master, sealed.trim(), &e2e_legacy_aad(username)) {
                let raw = Zeroizing::new(raw);
                if raw.len() == 2 * KEY_LEN {
                    let (mut enc, mut pepper) = ([0u8; KEY_LEN], [0u8; KEY_LEN]);
                    enc.copy_from_slice(&raw[..KEY_LEN]);
                    pepper.copy_from_slice(&raw[KEY_LEN..]);
                    return Ok((enc, pepper));
                }
            }
        }
        Ok((derive_subkey(master, b"cryptirc-e2e-enc-v1")?, derive_subkey(master, b"cryptirc-e2e-kek-pepper-v2")?))
    }

    async fn write_rekey_journal(&self, username: &str, journal: &RekeyJournal) -> Result<()> {
        let path = self.rekey_journal_path(username);
        let tmp = rekey_tmp(&path);
        write_secret_durable(&tmp, serde_json::to_string(journal)?.as_bytes()).await?;
        tokio::fs::rename(&tmp, &path).await?;
        fsync_dir(self.vault_dir(username)).await;
        Ok(())
    }

    /// (1) + (2): durable journal, then a hard link (or copy) of every original.
    async fn rekey_prepare(&self, username: &str, journal: &RekeyJournal) -> Result<()> {
        self.write_rekey_journal(username, journal).await?;
        let backup = self.rekey_backup_dir(username);
        let _ = tokio::fs::remove_dir_all(&backup).await;
        tokio::fs::create_dir_all(&backup).await?;
        set_dir_mode(&backup).await;
        for (i, entry) in journal.files.iter().enumerate() {
            let src = self.rekey_abs(entry)?;
            let dst = backup.join(i.to_string());
            if tokio::fs::metadata(&src).await.is_err() { continue; }
            if tokio::fs::hard_link(&src, &dst).await.is_err() {
                let bytes = tokio::fs::read(&src).await?;
                write_secret_durable(&dst, &bytes).await?;
            }
        }
        fsync_dir(&backup).await;
        Ok(())
    }

    /// Put back the originals of the files already replaced (a fresh run that failed while
    /// renaming). true = every one is back.
    async fn rekey_rollback(&self, username: &str, renamed: &[(usize, PathBuf)]) -> bool {
        let backup = self.rekey_backup_dir(username);
        let mut ok = true;
        for (i, path) in renamed {
            let tmp = rekey_tmp(path);
            let _ = tokio::fs::remove_file(&tmp).await;
            let restored = match tokio::fs::hard_link(backup.join(i.to_string()), &tmp).await {
                Ok(()) => true,
                Err(_) => match tokio::fs::read(backup.join(i.to_string())).await {
                    Ok(bytes) => write_secret_durable(&tmp, &bytes).await.is_ok(),
                    Err(_) => false,
                },
            };
            if !restored || tokio::fs::rename(&tmp, path).await.is_err() {
                let _ = tokio::fs::remove_file(&tmp).await;
                ok = false;
            }
        }
        ok
    }

    /// Abandon an unfinished re-key whose originals were never replaced.
    async fn rekey_discard(&self, username: &str, files: &[RekeyEntry]) {
        for entry in files {
            if let Ok(path) = self.rekey_abs(entry) { let _ = tokio::fs::remove_file(rekey_tmp(&path)).await; }
        }
        let _ = tokio::fs::remove_dir_all(self.rekey_backup_dir(username)).await;
        let _ = tokio::fs::remove_file(self.rekey_journal_path(username)).await;
        fsync_dir(self.vault_dir(username)).await;
    }

    async fn rekey_cleanup(&self, username: &str) {
        let _ = tokio::fs::remove_dir_all(self.rekey_backup_dir(username)).await;
        let _ = tokio::fs::remove_file(self.rekey_journal_path(username)).await;
        fsync_dir(self.vault_dir(username)).await;
    }

    /// Every file of `username` encrypted under the vault master (see the section comment).
    async fn gather_rekey_files(&self, username: &str, master: &[u8; KEY_LEN]) -> Result<Vec<RekeyEntry>> {
        let root = PathBuf::from(&self.data_dir);
        let rel = |p: &Path| -> Option<String> { p.strip_prefix(&root).ok()?.to_str().map(str::to_string) };
        let mut out = Vec::new();
        let udir = root.join("users").join(sanitize_username(username));
        for slot in ALL_USER_SLOTS {
            let p = udir.join(slot.filename());
            if tokio::fs::metadata(&p).await.is_ok() {
                if let Some(r) = rel(&p) { out.push(RekeyEntry { p: r, k: format!("user:{}", slot.filename()) }); }
            }
        }
        // Saved networks (same directory name as main.rs uses), their certificates and logs.
        let mut conn_ids = std::collections::HashSet::new();
        let mut cert_ids = std::collections::BTreeSet::new();
        if let Ok(mut rd) = tokio::fs::read_dir(root.join("networks").join(sanitize_username(username))).await {
            while let Some(e) = rd.next_entry().await? {
                let p = e.path();
                if p.extension().map_or(true, |x| x != "json") { continue; }
                let Some(stem) = p.file_stem().and_then(|s| s.to_str()).map(str::to_string) else { continue };
                if let Some(r) = rel(&p) { out.push(RekeyEntry { p: r, k: "net".into() }); }
                if let Ok(v) = tokio::fs::read_to_string(&p).await.map_err(anyhow::Error::from)
                    .and_then(|s| Ok(serde_json::from_str::<serde_json::Value>(&s)?)) {
                    if let Some(id) = v.get("client_cert_id").and_then(|x| x.as_str()) { cert_ids.insert(cert_slot_name(id)); }
                }
                cert_ids.insert(cert_slot_name(&stem));
                conn_ids.insert(stem.to_ascii_lowercase());
            }
        }
        for id in cert_ids {
            let p = root.join("certs").join(&id).join("key.enc");
            if tokio::fs::metadata(&p).await.is_ok() {
                if let Some(r) = rel(&p) { out.push(RekeyEntry { p: r, k: "cert".into() }); }
            }
        }
        // Every network id of every account: a conn dir of none of them is an orphan,
        // re-keyed only if its history opens under this vault's old key.
        let mut all_ids = std::collections::HashSet::new();
        if let Ok(mut users) = tokio::fs::read_dir(root.join("networks")).await {
            while let Some(u) = users.next_entry().await? {
                let Ok(mut rd) = tokio::fs::read_dir(u.path()).await else { continue };
                while let Some(e) = rd.next_entry().await? {
                    if let Some(stem) = e.path().file_stem().and_then(|s| s.to_str()) { all_ids.insert(stem.to_ascii_lowercase()); }
                }
            }
        }
        if let Ok(mut rd) = tokio::fs::read_dir(root.join("logs")).await {
            while let Some(e) = rd.next_entry().await? {
                let Some(name) = e.file_name().to_str().map(str::to_string) else { continue };
                if name.starts_with('.') || !e.file_type().await?.is_dir() { continue; }
                let lower = name.to_ascii_lowercase();
                let owned = conn_ids.contains(&lower)
                    || (!all_ids.contains(&lower) && log_dir_opens_under(&e.path(), master).await);
                if !owned { continue; }
                let mut targets = tokio::fs::read_dir(e.path()).await?;
                while let Some(t) = targets.next_entry().await? {
                    if !t.file_type().await?.is_dir() { continue; }
                    let mut files = tokio::fs::read_dir(t.path()).await?;
                    while let Some(f) = files.next_entry().await? {
                        let p = f.path();
                        // (`.rx`: the conversation's hidden rows, encrypted reactions — logs.rs.)
                        if !p.extension().map_or(false, |x| x == "log" || x == "idx" || x == "rx") { continue; }
                        if let Some(r) = rel(&p) { out.push(RekeyEntry { p: r, k: "log".into() }); }
                    }
                }
            }
        }
        Ok(out)
    }

    /// DSE-3-6 (v1 write format): re-seal legacy user files and certificate keys into the
    /// slot-bound v1 envelope. Per file atomic and idempotent.
    async fn convert_legacy_records(&self, username: &str, key: &[u8; KEY_LEN]) -> Result<()> {
        for entry in self.gather_rekey_files_records(username).await? {
            let path = self.rekey_abs(&entry)?;
            let Ok(content) = tokio::fs::read_to_string(&path).await else { continue };
            let t = content.trim();
            if t.is_empty() || is_versioned_vault_blob(t) { continue; }
            let domain = match entry.k.strip_prefix("user:") {
                Some(file) => match ALL_USER_SLOTS.iter().copied().find(|s| s.filename() == file) {
                    Some(slot) => VaultDomain::UserFile(slot),
                    None => continue,
                },
                None => VaultDomain::CertificateKey(path.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()).unwrap_or("")),
            };
            let Some(out) = reseal_record(&content, key, key, domain, true, true)? else { continue };
            let tmp = rekey_tmp(&path);
            write_secret_durable(&tmp, out.as_bytes()).await?;
            if let Err(e) = tokio::fs::rename(&tmp, &path).await {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(e.into());
            }
            if let Some(d) = path.parent() { fsync_dir(d).await; }
        }
        Ok(())
    }

    /// The whole-file records of gather_rekey_files (user files and certificate keys).
    async fn gather_rekey_files_records(&self, username: &str) -> Result<Vec<RekeyEntry>> {
        let root = PathBuf::from(&self.data_dir);
        let mut out = Vec::new();
        for slot in ALL_USER_SLOTS {
            let rel = Path::new("users").join(sanitize_username(username)).join(slot.filename());
            if tokio::fs::metadata(root.join(&rel)).await.is_ok() {
                out.push(RekeyEntry { p: rel.to_string_lossy().into_owned(), k: format!("user:{}", slot.filename()) });
            }
        }
        let mut cert_ids = std::collections::BTreeSet::new();
        if let Ok(mut rd) = tokio::fs::read_dir(root.join("networks").join(sanitize_username(username))).await {
            while let Some(e) = rd.next_entry().await? {
                let p = e.path();
                if p.extension().map_or(true, |x| x != "json") { continue; }
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) { cert_ids.insert(cert_slot_name(stem)); }
                if let Ok(s) = tokio::fs::read_to_string(&p).await {
                    if let Some(id) = serde_json::from_str::<serde_json::Value>(&s).ok()
                        .and_then(|v| v.get("client_cert_id").and_then(|x| x.as_str()).map(str::to_string)) {
                        cert_ids.insert(cert_slot_name(&id));
                    }
                }
            }
        }
        for id in cert_ids {
            let rel = Path::new("certs").join(&id).join("key.enc");
            if tokio::fs::metadata(root.join(&rel)).await.is_ok() {
                out.push(RekeyEntry { p: rel.to_string_lossy().into_owned(), k: "cert".into() });
            }
        }
        Ok(out)
    }
}

/// Does some line of this conn dir open under `key`? Probes up to 3 lines of 2 day files in
/// 8 targets, like EncryptedLogger::conn_dir_owned_by.
async fn log_dir_opens_under(dir: &Path, key: &[u8; KEY_LEN]) -> bool {
    let Ok(mut targets) = tokio::fs::read_dir(dir).await else { return false };
    let mut tdirs = 0usize;
    while let Ok(Some(t)) = targets.next_entry().await {
        if tdirs >= 8 { break; }
        if !t.file_type().await.map(|ft| ft.is_dir()).unwrap_or(false) { continue; }
        tdirs += 1;
        let Ok(mut days) = tokio::fs::read_dir(t.path()).await else { continue };
        let mut files = 0usize;
        while let Ok(Some(d)) = days.next_entry().await {
            let p = d.path();
            if !p.extension().map_or(false, |x| x == "log") { continue; }
            if files >= 2 { break; }
            files += 1;
            let aad = crate::logs::file_aad(&p);
            let Ok(content) = tokio::fs::read_to_string(&p).await else { continue };
            for line in content.lines().filter(|l| !l.is_empty()).take(3) {
                if decrypt_with_key_aad(key, line, &aad).is_ok() || decrypt_with_key(key, line).is_ok() { return true; }
            }
        }
    }
    false
}

// ─── Pure crypto helpers ──────────────────────────────────────────────────────

pub fn encrypt_with_key(key_bytes: &[u8; KEY_LEN], plaintext: &[u8]) -> Result<String> {
    // No AAD — byte-for-byte the historical behavior for canary/master-bundle/
    // legacy vault blobs and network credentials. New typed blobs and log lines
    // use AAD.
    encrypt_with_key_aad(key_bytes, plaintext, &[])
}

/// Like `encrypt_with_key`, but authenticates `aad` (AES-GCM additional data).
/// The AAD is tag-covered but NOT stored in the output, so decryption must
/// supply the identical AAD. Used to bind each encrypted log line to its
/// conn/target/date so a ciphertext can't be relocated between files (#11).
pub fn encrypt_with_key_aad(key_bytes: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
    // Random 96-bit nonce from the OS CSPRNG (audit #21). AES-GCM with random
    // nonces has a 2^32-message birthday bound per key; the per-user master key
    // is far below that in practice. A future hardening step is to migrate
    // long-lived blob encryption to a nonce-misuse-resistant AEAD (AES-GCM-SIV /
    // XChaCha20-Poly1305) — deferred here because it would require re-encrypting
    // every existing at-rest blob.
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce      = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher.encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| anyhow::anyhow!("Encryption failed"))?;
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, out))
}

pub fn decrypt_with_key(key_bytes: &[u8; KEY_LEN], encoded: &str) -> Result<Vec<u8>> {
    decrypt_with_key_aad(key_bytes, encoded, &[])
}

/// Like `decrypt_with_key`, but requires `aad` to match the AAD supplied at
/// encryption time (#11); decryption fails if it differs.
pub fn decrypt_with_key_aad(key_bytes: &[u8; KEY_LEN], encoded: &str, aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
    let data   = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded)?;
    if data.len() < NONCE_LEN + 16 { bail!("Ciphertext too short"); }
    let nonce = Nonce::from_slice(&data[..NONCE_LEN]);
    let pt    = cipher.decrypt(nonce, Payload { msg: &data[NONCE_LEN..], aad })
        .map_err(|_| anyhow::anyhow!("Decryption failed"))?;
    Ok(pt)
}

/// Parse a vault.mkey bundle (`{v,salt,wrapped}`), derive the KDF key from the
/// embedded salt + supplied passphrase, and unwrap the random master key.
/// The wrapped value is AES-256-GCM authenticated, so an incorrect passphrase
/// fails decryption — no separate canary is needed inside the bundle (#8).
fn unwrap_master_bundle(bundle: &str, passphrase: &str) -> Result<[u8; KEY_LEN]> {
    let val: serde_json::Value = serde_json::from_str(bundle.trim())?;
    let salt_b64 = val.get("salt").and_then(|s| s.as_str())
        .ok_or_else(|| anyhow::anyhow!("Corrupt master key bundle"))?;
    let wrapped  = val.get("wrapped").and_then(|s| s.as_str())
        .ok_or_else(|| anyhow::anyhow!("Corrupt master key bundle"))?;
    let salt = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, salt_b64)?;
    if salt.len() != SALT_LEN { bail!("Corrupt master key bundle"); }

    // Use the params stored in the bundle (audit #106); fall back to the
    // historical defaults for older v:1 bundles that omitted them.
    // r3 (agy-P1 LOW crypto.rs:510): bounded. Every UnlockVault / ChangePassphrase runs
    // this KDF, so a vault.mkey restored from a bad backup or edited on disk with an
    // extreme cost (m up to 4 GiB, t/p in the billions) pinned a blocking thread and
    // allocated gigabytes on every unlock attempt. The app has only ever written
    // m=65536, t=3, p=1; the bounds leave room for raising the cost later (m ≤ 256 MiB,
    // t ≤ 10, p ≤ 4) and refuse anything beyond — before any memory is allocated.
    let m = val.get("m").and_then(|v| v.as_u64()).unwrap_or(ARGON2_M as u64);
    let t = val.get("t").and_then(|v| v.as_u64()).unwrap_or(ARGON2_T as u64);
    let p = val.get("p").and_then(|v| v.as_u64()).unwrap_or(ARGON2_P as u64);
    let (m, t, p) = check_kdf_params(m, t, p)?;
    // DSE-3-5: the KDF output and the unwrapped bytes are wiped when dropped.
    let kdf_key = Zeroizing::new(derive_key_params(passphrase, &salt, m, t, p)?);
    let raw = Zeroizing::new(decrypt_with_key(&kdf_key, wrapped)?);
    if raw.len() != KEY_LEN { bail!("Corrupt master key bundle"); }
    let mut master = [0u8; KEY_LEN];
    master.copy_from_slice(&raw);
    Ok(master)
}

/// DSE-3-1: does this vault.mkey bundle wrap a random master (not one derived from a
/// passphrase)? Bundles written before the re-key carry no mark.
fn bundle_master_is_random(bundle: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(bundle.trim()).ok()
        .and_then(|v| v.get("master").and_then(|m| m.as_str()).map(|m| m == MASTER_RANDOM))
        .unwrap_or(false)
}

/// Upper bounds for the Argon2 parameters read back from a vault.mkey bundle.
const ARGON2_M_MAX: u64 = 262_144; // 256 MiB (KiB units) — 4x the current default
const ARGON2_T_MAX: u64 = 10;
const ARGON2_P_MAX: u64 = 4;

/// Validate stored Argon2 parameters (see unwrap_master_bundle).
fn check_kdf_params(m: u64, t: u64, p: u64) -> Result<(u32, u32, u32)> {
    if !(1..=ARGON2_P_MAX).contains(&p) || !(1..=ARGON2_T_MAX).contains(&t)
        || m < 8 * p || m > ARGON2_M_MAX {
        bail!("Corrupt master key bundle (Argon2 parameters out of range)");
    }
    Ok((m as u32, t as u32, p as u32))
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    derive_key_params(passphrase, salt, ARGON2_M, ARGON2_T, ARGON2_P)
}

fn derive_key_params(passphrase: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<[u8; KEY_LEN]> {
    let params  = Params::new(m, t, p, Some(KEY_LEN))
        .map_err(|e| anyhow::anyhow!("Argon2 params: {:?}", e))?;
    let argon2  = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2.hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("Argon2 hash: {:?}", e))?;
    Ok(key)
}

pub fn derive_subkey(master: &[u8; KEY_LEN], info: &[u8]) -> Result<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut out = [0u8; KEY_LEN];
    // Propagate instead of panicking (audit #86) — safe today (fixed 32-byte
    // output) but a future variable-length call must not crash the crypto core.
    hk.expand(info, &mut out)
        .map_err(|e| anyhow::anyhow!("HKDF expand: {:?}", e))?;
    Ok(out)
}

/// Canonical username→path sanitizer. ASCII-alphanumeric plus `_`/`-` only
/// (audit #22): registration enforces an ASCII charset, so this never silently
/// drops bytes for a valid account; Unicode chars are rejected here too, making
/// homograph/NFC path collisions impossible on case-insensitive filesystems.
fn sanitize_username(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect()
}

#[cfg(test)]
mod vault_domain_tests {
    use super::*;

    #[test]
    fn vault_domain_user_files_round_trip_with_stable_v1_aad() {
        let crypto = CryptoManager::new("").unwrap().with_vault_write_format(VaultWriteFormat::V1);
        let mut key = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut key);
        crypto.keys.insert("fixture".into(), key);
        for (slot, aad) in [
            (UserSecretSlot::Preferences, "cryptirc:vault:v1:user-file:preferences.enc"),
            (UserSecretSlot::Notepad, "cryptirc:vault:v1:user-file:notepad.enc"),
            (UserSecretSlot::Passwords, "cryptirc:vault:v1:user-file:passwords.enc"),
            (UserSecretSlot::Stats, "cryptirc:vault:v1:user-file:stats.enc"),
            (UserSecretSlot::AiKeys, "cryptirc:vault:v1:user-file:ai_keys.enc"),
        ] {
            let domain = VaultDomain::UserFile(slot);
            let data = b"disposable test data";
            let encoded = crypto.seal_vault_blob("fixture", domain, data, None).unwrap();
            let body = encoded.strip_prefix("vault:v1:").unwrap();
            assert_eq!(decrypt_with_key_aad(&key, body, aad.as_bytes()).unwrap(), data);
            assert_eq!(crypto.open_vault_blob("fixture", domain, &encoded).unwrap(), data);
        }
    }
}

#[cfg(test)]
mod kdf_param_tests {
    use super::*;

    #[test]
    fn stored_argon2_params_are_bounded() {
        // every value the app has ever written
        assert_eq!(check_kdf_params(65536, 3, 1).unwrap(), (65536, 3, 1));
        // headroom for a future cost increase
        assert!(check_kdf_params(262_144, 10, 4).is_ok());
        // extreme / nonsensical values are refused (no allocation happens)
        assert!(check_kdf_params(u32::MAX as u64, 3, 1).is_err());
        assert!(check_kdf_params((1u64 << 32) + 65536, 3, 1).is_err()); // was truncated to 65536 by `as u32`
        assert!(check_kdf_params(65536, 1_000_000, 1).is_err());
        assert!(check_kdf_params(65536, 3, 1000).is_err());
        assert!(check_kdf_params(65536, 0, 1).is_err());
        assert!(check_kdf_params(4, 3, 1).is_err());
    }

    #[tokio::test]
    async fn a_vault_is_new_only_until_its_first_unlock() {
        let d = std::env::temp_dir().join(format!("cryptirc-vault-new-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let cm = CryptoManager::new(&d.to_string_lossy()).unwrap();
        assert!(cm.vault_is_new("alice").await, "no vault before the first unlock");
        cm.unlock("alice", "correct horse battery").await.unwrap();
        cm.lock("alice").await;
        assert!(!cm.vault_is_new("alice").await, "the first unlock created it");
        assert!(cm.vault_is_new("bob").await, "per account");
        // A vault that lost its key file is not new (it must not be offered to be created again).
        std::fs::remove_file(cm.mkey_path("alice")).unwrap();
        assert!(!cm.vault_is_new("alice").await);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn tampered_vault_mkey_cost_is_refused_quickly() {
        let d = std::env::temp_dir().join(format!("cryptirc-kdf-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let dir = d.to_string_lossy().into_owned();
        let cm = CryptoManager::new(&dir).unwrap();
        cm.unlock("alice", "correct horse").await.unwrap();
        cm.lock("alice").await;
        let p = cm.mkey_path("alice");
        let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!((v["m"].as_u64(), v["t"].as_u64(), v["p"].as_u64()), (Some(65536), Some(3), Some(1)));
        let good = v.clone();
        v["m"] = serde_json::json!(4_194_304u64); // 4 GiB
        std::fs::write(&p, v.to_string()).unwrap();
        let t0 = std::time::Instant::now();
        assert!(cm.unlock("alice", "correct horse").await.is_err());
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
        // the untouched bundle still unlocks
        std::fs::write(&p, good.to_string()).unwrap();
        cm.unlock("alice", "correct horse").await.unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn lost_vault_mkey_is_refused_not_replaced() {
        let d = std::env::temp_dir().join(format!("cryptirc-mkey-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let dir = d.to_string_lossy().into_owned();
        let cm = CryptoManager::new(&dir).unwrap();
        cm.unlock("alice", "correct horse").await.unwrap();
        cm.lock("alice").await;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(cm.mkey_path("alice")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "vault.mkey is owner-only");
        }
        assert!(std::fs::metadata(cm.mkey_required_path("alice")).is_ok());
        std::fs::remove_file(cm.mkey_path("alice")).unwrap();
        // The legacy path would adopt the wrong master key: refused, and nothing is rewritten.
        assert!(cm.unlock("alice", "correct horse").await.is_err());
        assert!(cm.change_passphrase("alice", "correct horse", "new pass").await.is_err());
        assert!(std::fs::metadata(cm.mkey_path("alice")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// DS-7-3: a legacy vault (salt + canary, no vault.mkey) whose salt file is missing is
    /// refused with a message naming the missing file, and no new salt is written; once the
    /// salt is restored it opens. A brand-new vault still gets its salt created.
    #[tokio::test]
    async fn missing_legacy_salt_is_named_not_replaced() {
        let d = std::env::temp_dir().join(format!("cryptirc-salt-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let dir = d.to_string_lossy().into_owned();
        let cm = CryptoManager::new(&dir).unwrap();
        std::fs::create_dir_all(cm.vault_dir("alice")).unwrap();
        let orig_salt = [7u8; SALT_LEN];
        std::fs::write(cm.salt_path("alice"), orig_salt).unwrap();
        let legacy_key = derive_key("correct horse", &orig_salt).unwrap();
        std::fs::write(cm.canary_path("alice"), encrypt_with_key(&legacy_key, CANARY_PT).unwrap()).unwrap();
        std::fs::remove_file(cm.salt_path("alice")).unwrap();

        let e = cm.unlock("alice", "correct horse").await.unwrap_err().to_string();
        assert!(e.contains("vault.salt") && !e.contains("Incorrect passphrase"), "{e}");
        let e = cm.change_passphrase("alice", "correct horse", "new pass").await.unwrap_err().to_string();
        assert!(e.contains("vault.salt"), "{e}");
        assert!(std::fs::metadata(cm.salt_path("alice")).is_err(), "no stray salt is written");
        assert!(std::fs::metadata(cm.mkey_path("alice")).is_err());

        std::fs::write(cm.salt_path("alice"), orig_salt).unwrap();
        assert!(cm.unlock("alice", "correct horse").await.is_ok(), "the restored salt opens the vault");

        // A brand-new vault (no canary) still gets a fresh salt.
        cm.unlock("bob", "another passphrase").await.unwrap();
        assert_eq!(std::fs::read(cm.salt_path("bob")).unwrap().len(), SALT_LEN);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod r4_lock_race_tests {
    //! r4 C1-4: a vault lock requested after an unlock / passphrase change was requested
    //! wins — the operation finishing afterwards must not re-install the key.
    use super::*;
    use std::sync::Arc;

    fn mgr(tag: &str) -> (Arc<CryptoManager>, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("cryptirc-r4lock-{}-{}", tag, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        (Arc::new(CryptoManager::new(&d.to_string_lossy()).unwrap()), d)
    }

    /// The unlock is queued behind the vault lock (as behind another unlock / a KDF slot)
    /// when the Lock arrives. Only existing APIs are used, so the same test shows the
    /// 3b92eaf behaviour (key re-installed after the lock → unlocked).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lock_while_an_unlock_is_queued_wins() {
        let (cm, d) = mgr("q");
        cm.unlock("alice", "correct horse").await.unwrap();   // create the vault
        cm.lock("alice").await;
        let vl = cm.vault_lock("alice");
        let held = vl.lock().await;
        let c = cm.clone();
        let t = tokio::spawn(async move { c.unlock("alice", "correct horse").await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;   // unlock requested + waiting
        cm.lock("alice").await;                                             // the user locks
        drop(held);
        let r = t.await.unwrap();
        assert!(!cm.is_unlocked("alice").await, "the lock must stand");
        let e = r.expect_err("the unlock reports the lock");
        assert_eq!(e.downcast_ref::<LockedMeanwhile>(), Some(&LockedMeanwhile { committed: false }));
        // An unlock requested after the lock works normally.
        cm.unlock("alice", "correct horse").await.unwrap();
        assert!(cm.is_unlocked("alice").await);
        let _ = std::fs::remove_dir_all(d);
    }

    /// Lock landing while the unlock derives (epoch taken at request time, like the WS
    /// handler does): refused whatever the timing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lock_during_the_derivation_wins() {
        let (cm, d) = mgr("derive");
        cm.unlock("alice", "correct horse").await.unwrap();
        cm.lock("alice").await;
        let since = cm.lock_epoch("alice");
        let c = cm.clone();
        let t = tokio::spawn(async move { c.unlock_since("alice", "correct horse", since).await });
        // Right away: before (first check) or during (install check) the 64 MiB Argon2 run.
        cm.lock("alice").await;
        let r = t.await.unwrap();
        assert!(r.is_err() && !cm.is_unlocked("alice").await);
        // A wrong passphrase is still "Incorrect passphrase", not LockedMeanwhile.
        let e = cm.unlock("alice", "wrong").await.unwrap_err();
        assert!(e.downcast_ref::<LockedMeanwhile>().is_none());
        let _ = std::fs::remove_dir_all(d);
    }

    /// change_passphrase queued when the Lock arrives: abandoned cleanly — nothing written,
    /// the OLD passphrase still unlocks, the vault stays locked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lock_while_a_passphrase_change_is_queued_wins() {
        let (cm, d) = mgr("chg");
        cm.unlock("alice", "correct horse").await.unwrap();
        let vl = cm.vault_lock("alice");
        let held = vl.lock().await;
        let c = cm.clone();
        let t = tokio::spawn(async move { c.change_passphrase("alice", "correct horse", "battery staple").await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        cm.lock("alice").await;
        drop(held);
        let r = t.await.unwrap();
        assert!(!cm.is_unlocked("alice").await, "the lock must stand");
        assert_eq!(r.unwrap_err().downcast_ref::<LockedMeanwhile>(), Some(&LockedMeanwhile { committed: false }));
        assert!(cm.unlock("alice", "battery staple").await.is_err(), "nothing was changed");
        cm.unlock("alice", "correct horse").await.unwrap();
        let _ = std::fs::remove_dir_all(d);
    }

    /// A lock that lands after the new bundle was written: the new passphrase stands, the
    /// key is NOT re-installed, and the error says so (committed).
    #[tokio::test]
    async fn lock_after_the_commit_keeps_the_new_passphrase_and_the_lock() {
        let (cm, d) = mgr("commit");
        cm.unlock("alice", "correct horse").await.unwrap();
        let since = cm.lock_epoch("alice");
        // Simulate the lock landing between write_master_bundle and the key install.
        let mut master = *cm.keys.get("alice").unwrap();
        cm.lock("alice").await;
        let e = cm.install_key_since("alice", master, since, true).unwrap_err();
        master.zeroize();
        assert_eq!(e.downcast_ref::<LockedMeanwhile>(), Some(&LockedMeanwhile { committed: true }));
        assert!(e.to_string().contains("NEW passphrase"));
        assert!(!cm.is_unlocked("alice").await);
        let _ = std::fs::remove_dir_all(d);
    }

    /// Account purge bumps the epoch: an unlock queued behind it can neither re-install
    /// the key nor re-create the deleted vault (3b92eaf: the legacy branch re-created
    /// vault.salt/canary under the deleted account's name and unlocked it).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn purge_beats_a_queued_unlock() {
        let (cm, d) = mgr("purge");
        cm.unlock("alice", "correct horse").await.unwrap();
        let vl = cm.vault_lock("alice");
        let held = vl.lock().await;
        let c2 = cm.clone();
        let p = tokio::spawn(async move { c2.purge_vault("alice").await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;   // purge queued first
        let c = cm.clone();
        let t = tokio::spawn(async move { c.unlock("alice", "correct horse").await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;   // then the unlock
        drop(held);
        p.await.unwrap();
        let _ = t.await.unwrap();
        assert!(!cm.is_unlocked("alice").await);
        assert!(!cm.vault_dir("alice").exists(), "the purged vault stays gone");
        let _ = std::fs::remove_dir_all(d);
    }
}

#[cfg(test)]
mod dse_d_rekey_tests {
    //! DSE-3-1 / DSE-3-6: the migrated legacy cohort (master == Argon2id(passphrase, ONE
    //! shared salt)) gets a random per-user master at its next unlock, every file under
    //! the old master is re-encrypted, and the change is crash-safe and idempotent.
    use super::*;

    const PASS: &str = "correct horse";
    const NET: &str = "11111111-2222-3333-4444-555555555555";
    const ORPHAN: &str = "99999999-2222-3333-4444-555555555555";
    const FOREIGN: &str = "88888888-2222-3333-4444-555555555555";

    struct Fixture { dir: PathBuf, old: [u8; KEY_LEN] }

    fn put(path: &Path, body: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    /// A data dir as an old install left it: the shared salt at the root (renamed by the
    /// migration), alice's vault dir with that salt + canary (never unlocked since), and
    /// her data encrypted under master = Argon2id(passphrase, shared salt).
    fn cohort(tag: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("cryptirc-dse-d-{}-{}", tag, uuid::Uuid::new_v4()));
        let shared = [5u8; SALT_LEN];
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("vault.salt.migrated"), shared).unwrap();
        let old = derive_key(PASS, &shared).unwrap();
        let vault = dir.join("vaults").join("alice");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::write(vault.join("vault.salt"), shared).unwrap();
        std::fs::write(vault.join("vault.canary"), encrypt_with_key(&old, CANARY_PT).unwrap()).unwrap();
        // whole-file records: one legacy, one typed v1
        put(&dir.join("users/alice/notepad.enc"), &encrypt_with_key(&old, b"my notes").unwrap());
        let aad = VaultDomain::UserFile(UserSecretSlot::Passwords).v1_aad();
        put(&dir.join("users/alice/passwords.enc"), &format!("vault:v1:{}", encrypt_with_key_aad(&old, b"pw list", &aad).unwrap()));
        put(&dir.join(format!("certs/{NET}/key.enc")), &encrypt_with_key(&old, b"-----KEY-----").unwrap());
        put(&dir.join(format!("certs/{NET}/cert.pem")), "-----CERT-----");
        let cfg = serde_json::json!({ "id": NET, "nick": "alice", "password": format!("enc:{}", encrypt_with_key(&old, b"srvpass").unwrap()),
            "channel_keys": { "#a": format!("enc:{}", encrypt_with_key(&old, b"chankey").unwrap()), "#b": "plain-while-locked" },
            "perform_commands": [format!("enc:{}", encrypt_with_key(&old, b"/msg NickServ IDENTIFY x").unwrap())] });
        put(&dir.join(format!("networks/alice/{NET}.json")), &serde_json::to_string_pretty(&cfg).unwrap());
        // logs: AAD-bound and historical lines, a damaged line, the sidecars
        let day = dir.join(format!("logs/{NET}/bob/2026-01-05.log"));
        let a = crate::logs::file_aad(&day);
        put(&day, &format!("{}\n{}\nnot-a-record\n", encrypt_with_key_aad(&old, b"{\"id\":1}", &a).unwrap(),
            encrypt_with_key(&old, b"{\"id\":2}").unwrap()));
        // a damaged, non-UTF-8 tail (unclean shutdown) is kept byte for byte
        let mut raw = std::fs::read(&day).unwrap();
        raw.extend_from_slice(&[0xff, 0xfe, 0x00, b'\n']);
        std::fs::write(&day, raw).unwrap();
        let side = dir.join(format!("logs/{NET}/bob/reactions.idx"));
        put(&side, &format!("{}\n", encrypt_with_key_aad(&old, b"{\"r\":1}", &crate::logs::file_aad(&side)).unwrap()));
        // codex-rx8: the conversation's hidden rows (encrypted reactions) move with it.
        let rx = dir.join(format!("logs/{NET}/bob/2026-01-05.rx"));
        put(&rx, &format!("{}\n", encrypt_with_key_aad(&old, b"{\"id\":5}", &crate::logs::file_aad(&rx)).unwrap()));
        // an orphaned conn dir of alice (network deleted) and another user's conn dir
        let orphan = dir.join(format!("logs/{ORPHAN}/x/2026-01-01.log"));
        put(&orphan, &format!("{}\n", encrypt_with_key_aad(&old, b"{\"id\":3}", &crate::logs::file_aad(&orphan)).unwrap()));
        let other_key = [9u8; KEY_LEN];
        let foreign = dir.join(format!("logs/{FOREIGN}/y/2026-01-01.log"));
        put(&foreign, &format!("{}\n", encrypt_with_key_aad(&other_key, b"{\"id\":4}", &crate::logs::file_aad(&foreign)).unwrap()));
        put(&dir.join(format!("networks/carol/{FOREIGN}.json")), "{}");
        Fixture { dir, old }
    }

    fn mgr(f: &Fixture) -> CryptoManager { CryptoManager::new(&f.dir.to_string_lossy()).unwrap() }

    fn key_of(cm: &CryptoManager) -> [u8; KEY_LEN] { *cm.keys.get("alice").unwrap() }

    /// Everything of alice opens under `key` (and the foreign dir is untouched).
    fn assert_all_open(f: &Fixture, key: &[u8; KEY_LEN]) {
        let d = &f.dir;
        let read = |p: &str| std::fs::read_to_string(d.join(p)).unwrap();
        // Legacy records stay legacy in the preserve opt-out and become v1 by default.
        let record = |domain: VaultDomain<'_>, t: &str| match t.strip_prefix(VAULT_V1) {
            Some(body) => decrypt_with_key_aad(key, body, &domain.v1_aad()).unwrap(),
            None => decrypt_with_key(key, t).unwrap(),
        };
        assert_eq!(record(VaultDomain::UserFile(UserSecretSlot::Notepad), read("users/alice/notepad.enc").trim()), b"my notes");
        let pw = read("users/alice/passwords.enc");
        let aad = VaultDomain::UserFile(UserSecretSlot::Passwords).v1_aad();
        assert_eq!(decrypt_with_key_aad(key, pw.strip_prefix("vault:v1:").expect("stays typed"), &aad).unwrap(), b"pw list");
        assert_eq!(record(VaultDomain::CertificateKey(NET), read(&format!("certs/{NET}/key.enc")).trim()), b"-----KEY-----");
        assert_eq!(read(&format!("certs/{NET}/cert.pem")), "-----CERT-----");
        let cfg: serde_json::Value = serde_json::from_str(&read(&format!("networks/alice/{NET}.json"))).unwrap();
        let open = |v: &serde_json::Value| decrypt_with_key(key, v.as_str().unwrap().strip_prefix("enc:").unwrap()).unwrap();
        assert_eq!(open(&cfg["password"]), b"srvpass");
        assert_eq!(open(&cfg["channel_keys"]["#a"]), b"chankey");
        assert_eq!(cfg["channel_keys"]["#b"], "plain-while-locked");
        assert_eq!(open(&cfg["perform_commands"][0]), b"/msg NickServ IDENTIFY x");
        let day = d.join(format!("logs/{NET}/bob/2026-01-05.log"));
        let raw = std::fs::read(d.join(format!("logs/{NET}/bob/2026-01-05.log"))).unwrap();
        assert!(raw.ends_with(&[0xff, 0xfe, 0x00, b'\n']), "the damaged tail is kept byte for byte");
        let lines: Vec<String> = String::from_utf8_lossy(&raw).lines().map(str::to_string).collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(decrypt_with_key_aad(key, &lines[0], &crate::logs::file_aad(&day)).unwrap(), b"{\"id\":1}");
        assert_eq!(decrypt_with_key(key, &lines[1]).unwrap(), b"{\"id\":2}", "a historical line keeps its format");
        assert_eq!(lines[2], "not-a-record", "a damaged line is kept verbatim");
        let side = d.join(format!("logs/{NET}/bob/reactions.idx"));
        assert_eq!(decrypt_with_key_aad(key, read(&format!("logs/{NET}/bob/reactions.idx")).trim(), &crate::logs::file_aad(&side)).unwrap(), b"{\"r\":1}");
        let rx = d.join(format!("logs/{NET}/bob/2026-01-05.rx"));
        assert_eq!(decrypt_with_key_aad(key, read(&format!("logs/{NET}/bob/2026-01-05.rx")).trim(), &crate::logs::file_aad(&rx)).unwrap(), b"{\"id\":5}");
        let orphan = d.join(format!("logs/{ORPHAN}/x/2026-01-01.log"));
        assert_eq!(decrypt_with_key_aad(key, read(&format!("logs/{ORPHAN}/x/2026-01-01.log")).trim(), &crate::logs::file_aad(&orphan)).unwrap(), b"{\"id\":3}");
        let foreign = d.join(format!("logs/{FOREIGN}/y/2026-01-01.log"));
        assert!(decrypt_with_key_aad(&[9u8; KEY_LEN], read(&format!("logs/{FOREIGN}/y/2026-01-01.log")).trim(), &crate::logs::file_aad(&foreign)).is_ok(),
            "another account's history is never touched");
    }

    fn no_leftovers(f: &Fixture) {
        let v = f.dir.join("vaults/alice");
        assert!(!v.join(REKEY_JOURNAL).exists() && !v.join(REKEY_BACKUP).exists(), "journal and backup removed");
        let mut stack = vec![f.dir.clone()];
        while let Some(p) = stack.pop() {
            for e in std::fs::read_dir(&p).unwrap() {
                let e = e.unwrap();
                if e.file_type().unwrap().is_dir() { stack.push(e.path()); }
                else { assert!(!e.file_name().to_string_lossy().ends_with(REKEY_TMP), "stray temp {:?}", e.path()); }
            }
        }
    }

    fn bundle_random(f: &Fixture) -> bool {
        bundle_master_is_random(&std::fs::read_to_string(f.dir.join("vaults/alice/vault.mkey")).unwrap())
    }

    #[tokio::test]
    async fn cohort_vault_gets_a_random_master_and_all_data_still_opens() {
        let f = cohort("fresh");
        let cm = mgr(&f);
        let pepper_before = derive_subkey(&f.old, b"cryptirc-e2e-kek-pepper-v2").unwrap();
        let enc_before = derive_subkey(&f.old, b"cryptirc-e2e-enc-v1").unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        let k = key_of(&cm);
        assert_ne!(k, f.old, "the master is no longer Argon2id(passphrase, shared salt)");
        assert!(bundle_random(&f));
        assert_all_open(&f, &k);
        // (By default the re-key also re-seals the legacy notepad as v1.)
        let notes = std::fs::read_to_string(f.dir.join("users/alice/notepad.enc")).unwrap();
        assert!(notes.starts_with(VAULT_V1));
        let notepad = VaultDomain::UserFile(UserSecretSlot::Notepad);
        assert!(open_typed_vault_blob(&f.old, notepad, notes.trim()).is_err(), "nothing is left under the cohort key");
        no_leftovers(&f);
        // The server-side API sees the same data, and the legacy E2E keys did not change.
        assert_eq!(cm.open_vault_blob("alice", notepad, notes.trim()).unwrap(), b"my notes");
        assert_eq!(cm.derive_e2e_kek_pepper("alice").await.unwrap(), pepper_before);
        assert_eq!(cm.derive_e2e_enc_key("alice").await.unwrap(), enc_before);
        // Done once: the next unlock installs the same key and rewrites nothing.
        cm.lock("alice").await;
        let before = std::fs::read_to_string(f.dir.join("users/alice/notepad.enc")).unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        assert_eq!(key_of(&cm), k);
        assert_eq!(std::fs::read_to_string(f.dir.join("users/alice/notepad.enc")).unwrap(), before);
        // A passphrase change keeps working and keeps the random master.
        cm.change_passphrase("alice", PASS, "battery staple").await.unwrap();
        assert!(bundle_random(&f));
        cm.lock("alice").await;
        assert!(cm.unlock("alice", PASS).await.is_err());
        cm.unlock("alice", "battery staple").await.unwrap();
        assert_eq!(key_of(&cm), k);
        assert_eq!(cm.derive_e2e_kek_pepper("alice").await.unwrap(), pepper_before);
        // Once the browser no longer needs them, the legacy E2E keys can be dropped.
        assert!(cm.has_saved_e2e_legacy_keys("alice").await);
        cm.forget_e2e_legacy_keys("alice").await;
        assert_ne!(cm.derive_e2e_kek_pepper("alice").await.unwrap(), pepper_before);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[tokio::test]
    async fn an_already_migrated_cohort_vault_is_rekeyed_too() {
        // Unlocked once by the previous release: vault.mkey wraps the cohort master.
        let f = cohort("mkey");
        let shared = std::fs::read(f.dir.join("vault.salt.migrated")).unwrap();
        std::fs::rename(f.dir.join("vault.salt.migrated"), f.dir.join("hold")).unwrap();
        let cm = mgr(&f);
        cm.unlock("alice", PASS).await.unwrap();
        assert_eq!(key_of(&cm), f.old, "without the shared salt on the install nothing changes (old behaviour)");
        assert!(!bundle_random(&f));
        cm.lock("alice").await;
        std::fs::write(f.dir.join("vault.salt.migrated"), shared).unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        let k = key_of(&cm);
        assert_ne!(k, f.old);
        assert!(bundle_random(&f));
        assert_all_open(&f, &k);
        no_leftovers(&f);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[tokio::test]
    async fn a_new_vault_gets_a_random_master() {
        let d = std::env::temp_dir().join(format!("cryptirc-dse-d-new-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let cm = CryptoManager::new(&d.to_string_lossy()).unwrap();
        cm.unlock("carol", PASS).await.unwrap();
        assert!(bundle_master_is_random(&std::fs::read_to_string(cm.mkey_path("carol")).unwrap()));
        let k = *cm.keys.get("carol").unwrap();
        cm.lock("carol").await;
        cm.unlock("carol", PASS).await.unwrap();
        assert_eq!(*cm.keys.get("carol").unwrap(), k);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A crash after some files were replaced (journal "renaming"): the next unlock finishes
    /// with the journal's key — files already converted are kept, the rest converted.
    #[tokio::test]
    async fn an_interrupted_rekey_is_finished_by_the_next_unlock() {
        let f = cohort("resume");
        let cm = mgr(&f);
        // Reach the vault.mkey state without re-keying, then stage a half-done re-key.
        let hold = f.dir.join("hold");
        std::fs::rename(f.dir.join("vault.salt.migrated"), &hold).unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        cm.lock("alice").await;
        std::fs::rename(&hold, f.dir.join("vault.salt.migrated")).unwrap();
        let next = [7u8; KEY_LEN];
        let files = cm.gather_rekey_files("alice", &f.old).await.unwrap();
        assert!(files.len() >= 7, "{files:?}");
        let mut journal = RekeyJournal {
            v: 1, next: encrypt_with_key_aad(&f.old, &next, &rekey_aad("next", "alice")).unwrap(),
            check: encrypt_with_key_aad(&next, b"cryptirc-vault-rekey-check", &rekey_aad("check", "alice")).unwrap(),
            phase: "prepared".into(), files: files.clone(),
        };
        cm.rekey_prepare("alice", &journal).await.unwrap();
        journal.phase = "renaming".into();
        cm.write_rekey_journal("alice", &journal).await.unwrap();
        // the first two files were replaced before the "crash"; a temp of the third is left
        for e in &files[..2] {
            let p = cm.rekey_abs(e).unwrap();
            let out = rekey_transform(e, &p, &std::fs::read(&p).unwrap(), &f.old, &next, false).unwrap().unwrap();
            std::fs::write(&p, out).unwrap();
        }
        std::fs::write(rekey_tmp(&cm.rekey_abs(&files[2]).unwrap()), "partial").unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        assert_eq!(key_of(&cm), next, "the journal's key is the new master");
        assert!(bundle_random(&f));
        assert_all_open(&f, &next);
        no_leftovers(&f);
        // A crash after the commit, before the clean-up: the next unlock only cleans up.
        cm.lock("alice").await;
        cm.write_rekey_journal("alice", &journal).await.unwrap();
        std::fs::create_dir_all(cm.rekey_backup_dir("alice")).unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        assert_eq!(key_of(&cm), next);
        no_leftovers(&f);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// A crash before anything was replaced (journal "prepared"): the next unlock starts
    /// over with a fresh key.
    #[tokio::test]
    async fn a_rekey_interrupted_before_replacing_starts_over() {
        let f = cohort("prepared");
        let cm = mgr(&f);
        let hold = f.dir.join("hold");
        std::fs::rename(f.dir.join("vault.salt.migrated"), &hold).unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        cm.lock("alice").await;
        std::fs::rename(&hold, f.dir.join("vault.salt.migrated")).unwrap();
        let next = [7u8; KEY_LEN];
        let files = cm.gather_rekey_files("alice", &f.old).await.unwrap();
        let journal = RekeyJournal {
            v: 1, next: encrypt_with_key_aad(&f.old, &next, &rekey_aad("next", "alice")).unwrap(),
            check: encrypt_with_key_aad(&next, b"cryptirc-vault-rekey-check", &rekey_aad("check", "alice")).unwrap(),
            phase: "prepared".into(), files: files.clone(),
        };
        cm.rekey_prepare("alice", &journal).await.unwrap();
        std::fs::write(rekey_tmp(&cm.rekey_abs(&files[0]).unwrap()), "partial").unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        let k = key_of(&cm);
        assert!(k != next && k != f.old);
        assert_all_open(&f, &k);
        no_leftovers(&f);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// A failure while writing the replacements (e.g. a full disk) changes nothing: the
    /// vault opens with its old key, and the re-key runs at a later unlock.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_rekey_leaves_the_vault_working_and_retries_later() {
        use std::os::unix::fs::PermissionsExt;
        let f = cohort("fail");
        let blocked = f.dir.join(format!("logs/{NET}/bob"));
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(blocked.join("probe"), "x").is_ok() {
            // running as root: permissions do not stop writes, nothing to test here
            let _ = std::fs::remove_dir_all(&f.dir);
            return;
        }
        let cm = mgr(&f);
        cm.unlock("alice", PASS).await.unwrap();
        assert_eq!(key_of(&cm), f.old, "the old key still opens everything");
        assert!(!bundle_random(&f));
        assert_all_open(&f, &f.old);
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o700)).unwrap();
        no_leftovers(&f);
        cm.lock("alice").await;
        cm.unlock("alice", PASS).await.unwrap();
        let k = key_of(&cm);
        assert_ne!(k, f.old);
        assert_all_open(&f, &k);
        no_leftovers(&f);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// An unlock on an already-unlocked vault (another device re-verifying) never re-keys
    /// under the live key.
    #[tokio::test]
    async fn no_rekey_while_the_vault_is_already_unlocked() {
        let f = cohort("live");
        let cm = mgr(&f);
        let hold = f.dir.join("hold");
        std::fs::rename(f.dir.join("vault.salt.migrated"), &hold).unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        std::fs::rename(&hold, f.dir.join("vault.salt.migrated")).unwrap();
        cm.unlock("alice", PASS).await.unwrap();
        assert_eq!(key_of(&cm), f.old);
        assert!(!bundle_random(&f));
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// DSE-3-6: with the v1 write format, legacy records are re-sealed into the slot-bound
    /// envelope at unlock, so two swapped files no longer open in each other's place.
    #[tokio::test]
    async fn v1_format_converts_legacy_records_so_a_slot_swap_is_detected() {
        let f = cohort("v1");
        std::fs::remove_file(f.dir.join("vault.salt.migrated")).unwrap();
        let cm = mgr(&f).with_vault_write_format(VaultWriteFormat::V1);
        cm.unlock("alice", PASS).await.unwrap();
        let notes = std::fs::read_to_string(f.dir.join("users/alice/notepad.enc")).unwrap();
        assert!(notes.starts_with("vault:v1:"), "legacy notepad re-sealed: {notes}");
        assert!(std::fs::read_to_string(f.dir.join(format!("certs/{NET}/key.enc"))).unwrap().starts_with("vault:v1:"));
        assert_eq!(cm.open_vault_blob("alice", VaultDomain::UserFile(UserSecretSlot::Notepad), &notes).unwrap(), b"my notes");
        assert!(cm.open_vault_blob("alice", VaultDomain::UserFile(UserSecretSlot::Passwords), &notes).is_err(),
            "the notepad record does not open as the password safe");
        // the preserve opt-out leaves legacy records as they are
        let g = cohort("preserve");
        std::fs::remove_file(g.dir.join("vault.salt.migrated")).unwrap();
        let cm = mgr(&g).with_vault_write_format(VaultWriteFormat::Preserve);
        cm.unlock("alice", PASS).await.unwrap();
        assert!(!std::fs::read_to_string(g.dir.join("users/alice/notepad.enc")).unwrap().starts_with("vault:"));
        let _ = std::fs::remove_dir_all(&f.dir);
        let _ = std::fs::remove_dir_all(&g.dir);
    }

    /// The v0.5.31 – v0.5.46 vault record reader (`open_vault_blob` / `open_typed_vault_blob`
    /// of f3440f3), with its v1 AAD labels spelled out: the rollback floor for v1 records.
    fn reader_0_5_46(key: &[u8; KEY_LEN], kind: &str, slot: &str, encoded: &str) -> Result<Vec<u8>> {
        if encoded.starts_with("vault:") {
            let body = encoded.strip_prefix("vault:v1:").ok_or_else(|| anyhow::anyhow!("Unsupported vault blob version"))?;
            return decrypt_with_key_aad(key, body, format!("cryptirc:vault:v1:{kind}:{slot}").as_bytes());
        }
        decrypt_with_key(key, encoded)
    }

    /// R2-J (DSE-3-6): with no setting, the next unlock re-seals every legacy user file and
    /// certificate key as v1, and each converted record opens with the 0.5.46 reader (the last
    /// release before this change, so a rollback to it stays safe) in its own slot only.
    #[tokio::test]
    async fn default_format_converts_legacy_records_readable_by_the_0_5_46_reader() {
        assert!(matches!(VaultWriteFormat::default(), VaultWriteFormat::V1));
        let f = cohort("default-v1");
        std::fs::remove_file(f.dir.join("vault.salt.migrated")).unwrap();
        let legacy: Vec<(&str, Vec<u8>)> = ALL_USER_SLOTS.iter().map(|s| (s.filename(), format!("{} data", s.filename()).into_bytes())).collect();
        for (file, pt) in &legacy {
            if *file == "passwords.enc" { continue; }   // already v1 in the fixture
            put(&f.dir.join(format!("users/alice/{file}")), &encrypt_with_key(&f.old, pt).unwrap());
        }
        let cm = mgr(&f);
        cm.unlock("alice", PASS).await.unwrap();
        let key = key_of(&cm);
        for (file, pt) in &legacy {
            let stored = std::fs::read_to_string(f.dir.join(format!("users/alice/{file}"))).unwrap();
            assert!(stored.starts_with("vault:v1:"), "{file} converted");
            let want: &[u8] = if *file == "passwords.enc" { b"pw list" } else { pt };
            assert_eq!(reader_0_5_46(&key, "user-file", file, stored.trim()).unwrap(), want, "{file} opens with 0.5.46");
            for (other, _) in legacy.iter().filter(|(o, _)| o != file) {
                assert!(reader_0_5_46(&key, "user-file", other, stored.trim()).is_err(), "{file} does not open as {other}");
            }
        }
        let cert = std::fs::read_to_string(f.dir.join(format!("certs/{NET}/key.enc"))).unwrap();
        assert!(cert.starts_with("vault:v1:"), "certificate key converted");
        assert_eq!(reader_0_5_46(&key, "certificate-key", NET, cert.trim()).unwrap(), b"-----KEY-----");
        assert!(reader_0_5_46(&key, "certificate-key", ORPHAN, cert.trim()).is_err());
        // Network credentials and logs keep their formats (0.5.46 reads them as before).
        let cfg = std::fs::read_to_string(f.dir.join(format!("networks/alice/{NET}.json"))).unwrap();
        assert!(!cfg.contains("vault:"));
        // Idempotent: the next unlock changes nothing.
        let before = std::fs::read_to_string(f.dir.join("users/alice/notepad.enc")).unwrap();
        cm.lock("alice").await;
        cm.unlock("alice", PASS).await.unwrap();
        assert_eq!(std::fs::read_to_string(f.dir.join("users/alice/notepad.enc")).unwrap(), before);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[tokio::test]
    async fn the_shared_legacy_salt_file_is_owner_only() {
        let f = cohort("mode");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(f.dir.join("vault.salt.migrated"), std::fs::Permissions::from_mode(0o644)).unwrap();
            mgr(&f).migrate_legacy_vault().await.unwrap();
            let mode = std::fs::metadata(f.dir.join("vault.salt.migrated")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&f.dir);
    }
}

#[cfg(test)]
mod fbl_d_passphrase_tests {
    //! FBL-3-7: a new vault and a passphrase change need a passphrase that passes the
    //! minimum; an existing vault with a weak passphrase keeps opening.
    use super::*;

    fn mgr(tag: &str) -> (CryptoManager, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("cryptirc-fbl-d-pass-{}-{}", tag, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        (CryptoManager::new(&d.to_string_lossy()).unwrap(), d)
    }

    #[test]
    fn the_minimum_for_new_vault_passphrases() {
        for weak in ["", "a", "secret", "hunter2", "123456789", "ninechars"] {
            assert_eq!(vault_passphrase_problem(weak, "alice"), Some(WeakPassphrase::TooShort), "{weak}");
        }
        for weak in ["aaaaaaaaaaaa", "abababababab", "1234567890", "Password123", "qwertyuiop", "correct horse battery staple", "AliceInChains", "aliceinchains"] {
            assert_eq!(vault_passphrase_problem(weak, "aliceinchains"), Some(WeakPassphrase::Guessable), "{weak}");
        }
        for fine in ["correct horse", "vault pass for alice", "TestOnly-Vault-92!", "blau-Tisch-47", "ünïcödé pässwörd"] {
            assert_eq!(vault_passphrase_problem(fine, "alice"), None, "{fine}");
        }
        // Characters are counted, not bytes: nine letters are too short whatever their encoding.
        assert_eq!(vault_passphrase_problem("äöüäöüßäö", "alice"), Some(WeakPassphrase::TooShort));
        assert!(WeakPassphrase::TooShort.to_string().contains("at least 10 characters"));
    }

    /// The audit's case: any non-empty string created a vault. On the base tree this test
    /// fails at the first assert (the vault is created with "a").
    #[tokio::test]
    async fn a_new_vault_is_not_created_with_a_weak_passphrase() {
        let (cm, d) = mgr("new");
        for weak in ["a", "secret", "1234567890", "alice"] {
            let since = cm.lock_epoch("alice");
            let e = cm.unlock_since("alice", weak, since).await.expect_err("a weak passphrase must not create a vault");
            assert!(e.downcast_ref::<WeakPassphrase>().is_some(), "{weak}: {e}");
            assert!(!cm.is_unlocked("alice").await);
        }
        assert!(!cm.vault_dir("alice").exists() || std::fs::read_dir(cm.vault_dir("alice")).unwrap().next().is_none(),
            "a refused passphrase writes nothing (no salt, no canary, no key file)");
        let since = cm.lock_epoch("alice");
        cm.unlock_since("alice", "correct horse", since).await.unwrap();
        assert!(cm.is_unlocked("alice").await);
        let _ = std::fs::remove_dir_all(d);
    }

    /// Nobody is locked out: a vault that already has a weak passphrase opens with it, and
    /// only a CHANGE has to meet the minimum.
    #[tokio::test]
    async fn an_existing_vault_with_a_weak_passphrase_still_opens_and_can_be_changed_to_a_strong_one() {
        let (cm, d) = mgr("old");
        cm.unlock("alice", "pw").await.unwrap();   // as created before the minimum existed
        let sealed = cm.encrypt("alice", b"kept").await.unwrap();
        cm.lock("alice").await;
        let since = cm.lock_epoch("alice");
        cm.unlock_since("alice", "pw", since).await.unwrap();
        assert_eq!(cm.decrypt("alice", &sealed).await.unwrap(), b"kept");
        for weak in ["x", "secret", "aaaaaaaaaaaa", "alice"] {
            let since = cm.lock_epoch("alice");
            let e = cm.change_passphrase_since("alice", "pw", weak, since).await.expect_err("weak new passphrase");
            assert!(e.downcast_ref::<WeakPassphrase>().is_some(), "{weak}: {e}");
        }
        // Still the old passphrase, and the data is readable.
        cm.lock("alice").await;
        let since = cm.lock_epoch("alice");
        cm.unlock_since("alice", "pw", since).await.unwrap();
        let since = cm.lock_epoch("alice");
        cm.change_passphrase_since("alice", "pw", "a much better passphrase", since).await.unwrap();
        cm.lock("alice").await;
        let since = cm.lock_epoch("alice");
        assert!(cm.unlock_since("alice", "pw", since).await.is_err());
        cm.unlock_since("alice", "a much better passphrase", since).await.unwrap();
        assert_eq!(cm.decrypt("alice", &sealed).await.unwrap(), b"kept");
        let _ = std::fs::remove_dir_all(d);
    }

    /// An account from before the key file existed (salt + canary only) is an existing
    /// vault too: its weak passphrase keeps working.
    #[tokio::test]
    async fn a_legacy_vault_without_key_file_is_not_treated_as_new() {
        let (cm, d) = mgr("legacy");
        cm.unlock("alice", "pw").await.unwrap();
        cm.lock("alice").await;
        std::fs::remove_file(cm.mkey_path("alice")).unwrap();
        let _ = std::fs::remove_file(cm.mkey_required_path("alice"));
        let since = cm.lock_epoch("alice");
        let r = cm.unlock_since("alice", "pw", since).await;
        assert!(r.as_ref().err().and_then(|e| e.downcast_ref::<WeakPassphrase>()).is_none(), "not refused as too weak: {r:?}");
        let _ = std::fs::remove_dir_all(d);
    }
}

