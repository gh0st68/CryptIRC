//! e2e_rekey.rs — changing an account's E2E master key and recovery code (FBL-3-4 / FBL-8-2).
//!
//! The browser makes a new master key and a new recovery code and seals every stored
//! record again (identity, sessions and prekey halves, channel keys, the close floor). The
//! server never sees a key; its part is to make the change all-or-nothing:
//!
//!   1. `rekey_begin` lists every sealed file of the account with the SHA-256 of what it
//!      holds now, and opens a staging directory `e2e/<user>/rekey/`.
//!   2. `rekey_put` stores the re-sealed copy of a file in the staging directory, with the
//!      revision of the live file it was made from. The live files are not touched, so
//!      until the commit the account works exactly as before, on every device, with the
//!      old recovery code. Abandoning the change (a closed page, a crash, a restart)
//!      loses nothing.
//!   3. `rekey_commit` runs under the account's write lock. It checks that every live file
//!      has a staged copy made from exactly its current content (anything another device
//!      wrote meanwhile is reported back and staged again), writes a journal, then moves
//!      every staged file over its live file and the new keyring over the old one. A crash
//!      after the journal is finished by `rekey_recover_all` at the next start (each move is
//!      a rename, done or not done), so the account is never left half and half.
//!
//! After a key change the keyring record counts it (`rot`). From then on a browser must
//! name the keyring it uses in every write of sealed data (`kr`): a page that still holds the
//! old key, or an older CryptIRC page that knows nothing of key changes (it sends no `kr`),
//! is refused. The check is made twice: when the frame arrives (main.rs,
//! `e2e_key_change_answer`, which also words the refusal) and again under the account's
//! write lock (`write_permit` → `frame_names_keyring`), so a write that was waiting for
//! that lock while the key changed is refused as well.

use super::*;
use std::collections::HashMap;
use std::path::Path;

const REKEY_DIR: &str = "rekey";
const REKEY_JOURNAL: &str = "COMMIT";
const REKEY_KEYRING: &str = "keyring.json";
/// A key change must be committed within this long. After it its token is refused, and its
/// staging area is dropped (`rekey_sweep_expired`, run on a timer; also by any new
/// `rekey_begin` of the account and at server start).
const REKEY_LEASE: Duration = Duration::from_secs(30 * 60);
/// One re-sealed record. Live records arrive through 64 KiB frames, so this is generous.
pub const REKEY_MAX_BLOB: usize = 512 * 1024;
/// FB2-11-4: a staged copy may be as large as a live write (64 KiB, the frame limit of
/// `e2e_store_session` and the other sealed writes), or as its live file plus a little
/// (a re-sealed record has the length of the record it was made from). So a staging area
/// holds at most what live writes could store in the same files (64 KiB each), which the
/// account already may, instead of 8 times that; and it goes when its lease runs out.
const REKEY_STAGED_LIVE_LIKE: usize = 64 * 1024;
const REKEY_STAGED_SLACK: usize = 1024;
const REKEY_MAX_ENTRIES: usize = MAX_SESSION_FILES + MAX_CHANNEL_SLOT_FILES + 16;

/// One sealed file of the account. `id` names the file ("identity", "floor", "s:<stem>",
/// "c:<stem>"), `name` is the slot name the browser sealed it under, `rev` the SHA-256 of
/// its current content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyEntry {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub rev: String,
    pub len: usize,
}

/// A staged copy: `blob` re-sealed from the live content with revision `expect`. Without
/// `blob` the live file is kept as it is (a marker, or a record the browser could not open).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RekeyPut {
    pub id: String,
    pub expect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RekeyCommit {
    /// Done: the SHA-256 of the identity file now stored (None without an identity).
    Done { identity_revision: Option<String> },
    /// The change is decided (its journal is written) but a move failed: it is finished
    /// at the next write or the next start. The browser must not be told "nothing changed".
    Unfinished,
    /// Nothing was changed: these files have no staged copy of their current content.
    Stale(Vec<RekeyEntry>),
    /// Nothing was changed: the keyring is not the one this change started from.
    KeyringChanged,
}

tokio::task_local! {
    /// The keyring a browser frame names (`kr`), set by the socket loop around the handler
    /// of every write of sealed data. Not set for anything else (tests, internal callers).
    pub static FRAME_KEYRING: Option<String>;
}

struct Lease {
    /// The account (for `rekey_sweep_expired`, which takes its lock).
    user: String,
    token: String,
    keyring: String,
    /// file id -> the live revision its staged copy was made from.
    staged: HashMap<String, String>,
    started: Instant,
}

fn leases() -> &'static DashMap<PathBuf, Lease> {
    static LEASES: std::sync::OnceLock<DashMap<PathBuf, Lease>> = std::sync::OnceLock::new();
    LEASES.get_or_init(DashMap::new)
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn stem_ok(stem: &str) -> bool {
    !stem.is_empty() && stem.len() <= 255
        && stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'#' | b'&' | b'%' | b'~'))
}

/// The path of file `id` below the account directory (the same below the staging directory).
fn rekey_rel_path(id: &str) -> Option<PathBuf> {
    match id {
        "identity" => Some(PathBuf::from("identity.enc")),
        "floor" => Some(PathBuf::from("session-close-floor.enc")),
        _ => {
            let (dir, stem) = if let Some(stem) = id.strip_prefix("s:") { ("sessions", stem) }
                else if let Some(stem) = id.strip_prefix("c:") { ("channels", stem) }
                else { return None };
            stem_ok(stem).then(|| PathBuf::from(dir).join(format!("{stem}.enc")))
        }
    }
}

fn staged_blob_ok(id: &str, blob: &str) -> bool {
    blob.len() <= REKEY_MAX_BLOB && blob.len() > "e2e3.".len() && blob.starts_with("e2e3.")
        && blob.bytes().all(|b| b.is_ascii_graphic())
        && (id != "floor" || valid_close_floor(blob))
}

async fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    { tokio::fs::File::open(dir).await?.sync_all().await?; }
    #[cfg(not(unix))]
    { let _ = dir; }
    Ok(())
}

async fn exists(path: &Path) -> std::io::Result<bool> {
    tokio::fs::try_exists(path).await
}

impl E2EStore {
    /// Every sealed file of the account, with its current content.
    async fn rekey_live(&self, username: &str) -> Result<Vec<(RekeyEntry, String)>> {
        let dir = self.user_dir(username);
        let mut out = Vec::new();
        let made = |id: String, kind: &str, name: String, blob: String|
            (RekeyEntry { id, kind: kind.to_string(), name, rev: sha256_hex(&blob), len: blob.len() }, blob);
        for (id, file, kind) in [("identity", "identity.enc", "identity"), ("floor", "session-close-floor.enc", "floor")] {
            match tokio::fs::read_to_string(dir.join(file)).await {
                Ok(blob) => out.push(made(id.to_string(), kind, String::new(), blob)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let subs: [(&str, &str, &str, fn(u8) -> bool); 2] =
            [("sessions", "s:", "session", partner_is_safe), ("channels", "c:", "channel", channel_is_safe)];
        for (sub, prefix, kind, is_safe) in subs {
            let sub_dir = dir.join(sub);
            let mut rd = match tokio::fs::read_dir(&sub_dir).await {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            while let Some(entry) = rd.next_entry().await? {
                let path = entry.path();
                if path.extension().and_then(|x| x.to_str()) != Some("enc") { continue; }
                let stem = path.file_stem().and_then(|s| s.to_str()).filter(|s| stem_ok(s))
                    .ok_or_else(|| anyhow::anyhow!("unreadable E2E slot name"))?.to_string();
                // A long name is stored under a hashed stem with its real name beside it.
                // Without that name the browser cannot open the record; it is then kept as is.
                let name = if stem.contains('~') {
                    match tokio::fs::read_to_string(sub_dir.join(format!("{stem}.name"))).await {
                        Ok(name) if { let sn = slot_name(&name, is_safe); sn.hashed && sn.stem == stem } => name,
                        _ => String::new(),
                    }
                } else { fs_decode(&stem) };
                let blob = tokio::fs::read_to_string(&path).await?;
                out.push(made(format!("{prefix}{stem}"), kind, name, blob));
                if out.len() > REKEY_MAX_ENTRIES { anyhow::bail!("too many E2E slots"); }
            }
        }
        Ok(out)
    }

    /// The token must be the one `rekey_begin` handed out, and not too old.
    fn rekey_lease_ok(&self, username: &str, token: &str) -> bool {
        leases().get(&self.user_dir(username))
            .is_some_and(|lease| lease.token == token && !token.is_empty() && lease.started.elapsed() < REKEY_LEASE)
    }

    /// How many key changes the stored keyring record counts.
    async fn keyring_rot(&self, username: &str) -> Result<u64> {
        let json = match tokio::fs::read_to_string(self.keyring_path(username)).await {
            Ok(json) => json,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let record: serde_json::Value = serde_json::from_str(&json)?;
        Ok(record["rot"].as_u64().unwrap_or(0))
    }

    /// For an account that changed its master key at least once: the SHA-256 of the keyring
    /// now stored, which every write of sealed data has to name. None for every other
    /// account (nothing is asked of its browsers), and when the record cannot be read (the
    /// write itself then fails on that).
    pub async fn key_change_revision(&self, username: &str) -> Option<String> {
        if self.keyring_rot(username).await.ok()? == 0 { return None; }
        let (blob, _) = self.read_keyring(username).await.ok()??;
        Some(sha256_hex(&blob))
    }

    /// Called with the account's write lock held, after an interrupted key change was
    /// finished: false when the frame being handled names another keyring than the one now
    /// stored, on an account that changed its key. (Outside a browser frame: true.)
    pub(super) async fn frame_names_keyring(&self, username: &str) -> bool {
        let Ok(named) = FRAME_KEYRING.try_with(|kr| kr.clone()) else { return true };
        match self.key_change_revision(username).await {
            None => true,
            Some(current) => named.as_deref() == Some(current.as_str()),
        }
    }

    /// The keyring for a browser that asks for it: never the old one while a decided key
    /// change still has files to move (the browser would take "old keyring" for "nothing
    /// was changed"). The change is finished first; if that is not possible now, an error.
    pub async fn read_keyring_settled(&self, username: &str) -> Result<Option<(String, bool)>> {
        let _guard = self.slot_update_lock(username).await;
        anyhow::ensure!(!self.rekey_blocked(username).await, "a change of the encryption key is being finished");
        self.read_keyring(username).await
    }

    /// Keeps the count of key changes when the keyring record is written again.
    pub(super) async fn keyring_record(&self, username: &str, blob: &str, migrated: bool) -> Result<String> {
        let rot = self.keyring_rot(username).await?;
        let mut body = serde_json::json!({ "v": 1, "blob": blob, "migrated": migrated });
        if rot > 0 { body["rot"] = rot.into(); }
        Ok(serde_json::to_string(&body)?)
    }

    /// A commit whose moves did not all happen (the journal is still there) is finished
    /// first. True while that is not possible: sealed data must not be written meanwhile.
    pub(super) async fn rekey_blocked(&self, username: &str) -> bool {
        let dir = self.user_dir(username);
        match exists(&dir.join(REKEY_DIR).join(REKEY_JOURNAL)).await {
            Ok(false) => false,
            Ok(true) => rekey_finish(&self.data_dir, &dir).await.is_err(),
            Err(_) => true,
        }
    }

    /// Start a key change from keyring `expect`. Returns the token for the following calls
    /// and the list of every sealed file.
    pub async fn rekey_begin(&self, username: &str, expect: &str) -> Result<(String, Vec<RekeyEntry>)> {
        let _guard = self.slot_update_lock(username).await;
        let dir = self.user_dir(username);
        if exists(&dir.join(REKEY_DIR).join(REKEY_JOURNAL)).await? { rekey_finish(&self.data_dir, &dir).await?; }
        let Some((blob, migrated)) = self.read_keyring(username).await? else { anyhow::bail!("no encryption keyring") };
        anyhow::ensure!(blob == expect, "the encryption keyring changed");
        anyhow::ensure!(blob.starts_with("e2k3.") && migrated && !Self::recovery_keyring_has_previous(&blob)?,
            "the encryption upgrade of this account is not finished");
        let live = self.rekey_live(username).await?;
        // Only data in the current format can be sealed again; an unfinished upgrade comes first.
        anyhow::ensure!(live.iter().all(|(_, blob)| blob.starts_with("e2e3.")),
            "the encryption upgrade of this account is not finished");
        let stage = dir.join(REKEY_DIR);
        match tokio::fs::remove_dir_all(&stage).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        for sub in ["sessions", "channels"] { create_dir_secure(&stage.join(sub)).await?; }
        set_dir_mode(&stage).await;
        let mut raw = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
        let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        leases().insert(dir, Lease { user: username.to_string(), token: token.clone(), keyring: blob, staged: HashMap::new(), started: Instant::now() });
        Ok((token, live.into_iter().map(|(entry, _)| entry).collect()))
    }

    /// The current content of the named files (as many as fit into `budget` bytes, at
    /// least one). A file that is gone is left out.
    pub async fn rekey_get(&self, username: &str, token: &str, ids: &[String], budget: usize) -> Result<Vec<(String, String)>> {
        anyhow::ensure!(self.rekey_lease_ok(username, token), "no key change in progress");
        let dir = self.user_dir(username);
        let mut out = Vec::new();
        let mut used = 0usize;
        for id in ids {
            let Some(rel) = rekey_rel_path(id) else { anyhow::bail!("unknown E2E slot") };
            let blob = match tokio::fs::read_to_string(dir.join(rel)).await {
                Ok(blob) => blob,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !out.is_empty() && used + blob.len() > budget { break; }
            used += blob.len();
            out.push((id.clone(), blob));
        }
        Ok(out)
    }

    /// Stage re-sealed copies. Nothing live changes.
    pub async fn rekey_put(&self, username: &str, token: &str, items: &[RekeyPut]) -> Result<usize> {
        // Under the account's lock, like begin and commit: a put that was still on its way
        // when another page began a change of its own must not land in that page's staging area.
        let _guard = self.slot_update_lock(username).await;
        anyhow::ensure!(self.rekey_lease_ok(username, token), "no key change in progress");
        let dir = self.user_dir(username);
        let stage = dir.join(REKEY_DIR);
        anyhow::ensure!(!exists(&stage.join(REKEY_JOURNAL)).await?, "the key change is being finished");
        let staged_so_far = leases().get(&dir).map_or(0, |lease| lease.staged.len());
        anyhow::ensure!(staged_so_far + items.len() <= 2 * REKEY_MAX_ENTRIES, "too many E2E slots");
        for item in items {
            let Some(rel) = rekey_rel_path(&item.id) else { anyhow::bail!("unknown E2E slot") };
            // Only a file that exists gets a staged copy (one deleted meanwhile is skipped).
            let live_len = match tokio::fs::metadata(dir.join(&rel)).await {
                Ok(meta) => usize::try_from(meta.len()).unwrap_or(usize::MAX),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            anyhow::ensure!(valid_session_revision(&item.expect) && !item.expect.is_empty(), "invalid revision");
            match &item.blob {
                Some(blob) => {
                    anyhow::ensure!(staged_blob_ok(&item.id, blob), "invalid re-sealed record");
                    // FB2-11-4: no larger than a live write could make it.
                    anyhow::ensure!(blob.len() <= REKEY_STAGED_LIVE_LIKE.max(live_len.saturating_add(REKEY_STAGED_SLACK)),
                        "re-sealed record too large");
                    write_secret(&stage.join(&rel), blob).await?;
                }
                None => { remove_secret_checked(&stage.join(&rel)).await?; }
            }
        }
        let Some(mut lease) = leases().get_mut(&dir) else { anyhow::bail!("no key change in progress") };
        anyhow::ensure!(lease.token == token, "no key change in progress");
        for item in items { lease.staged.insert(item.id.clone(), item.expect.clone()); }
        Ok(items.len())
    }

    /// Make the staged copies and the new keyring current, all or nothing.
    pub async fn rekey_commit(&self, username: &str, token: &str, keyring: &str, expect: &str) -> Result<RekeyCommit> {
        anyhow::ensure!(keyring.starts_with("e2k3.") && keyring.len() <= 4096 && keyring.bytes().all(|b| b.is_ascii_graphic())
            && !Self::recovery_keyring_has_previous(keyring)? && keyring != expect, "invalid keyring");
        let _guard = self.slot_update_lock(username).await;
        // New slots and evictions of unused prekey halves wait as well.
        let cap = self.cap_lock(username);
        let _cap = cap.lock().await;
        let dir = self.user_dir(username);
        let stage = dir.join(REKEY_DIR);
        anyhow::ensure!(self.rekey_lease_ok(username, token), "no key change in progress");
        if exists(&stage.join(REKEY_JOURNAL)).await? { anyhow::bail!("the key change is being finished"); }
        let Some((current, migrated)) = self.read_keyring(username).await? else { anyhow::bail!("no encryption keyring") };
        let started_from = leases().get(&dir).map(|lease| lease.keyring.clone()).unwrap_or_default();
        if current != expect || current != started_from { return Ok(RekeyCommit::KeyringChanged); }
        let live = self.rekey_live(username).await?;
        let mut moves: Vec<String> = Vec::new();
        let mut stale = Vec::new();
        // (A copy: the map's own lock is not held while files are read.)
        let Some(staged_from) = leases().get(&dir).map(|lease| lease.staged.clone()) else { anyhow::bail!("no key change in progress") };
        for (entry, _) in &live {
            let rel = rekey_rel_path(&entry.id).ok_or_else(|| anyhow::anyhow!("unknown E2E slot"))?;
            if staged_from.get(&entry.id) != Some(&entry.rev) { stale.push(entry.clone()); continue; }
            match tokio::fs::read_to_string(stage.join(&rel)).await {
                Ok(staged) if staged_blob_ok(&entry.id, &staged) => moves.push(rel.to_string_lossy().into_owned()),
                Ok(_) => stale.push(entry.clone()),
                // No staged copy: the browser said to keep this file as it is (a record
                // that is not sealed data, or one it could not open and the user agreed to).
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        if !stale.is_empty() { return Ok(RekeyCommit::Stale(stale)); }
        let rot = self.keyring_rot(username).await? + 1;
        let record = serde_json::json!({ "v": 1, "blob": keyring, "migrated": migrated, "rot": rot });
        write_secret(&stage.join(REKEY_KEYRING), serde_json::to_string(&record)?).await?;
        sync_dir(&dir).await?;   // the staging directory itself survives a power loss
        // The journal is the point of no return: once it is written (to disk, see
        // write_secret) the change is decided. It names every move, and what is not done
        // when the process stops, or fails now, is done at the next write or start. An
        // error before this line changed nothing; after it the answer is never "failed".
        let journal = stage.join(REKEY_JOURNAL);
        write_secret(&journal, serde_json::to_string(&serde_json::json!({ "v": 1, "user": username, "moves": moves }))?).await?;
        // Not known to be on disk: take the journal back while nothing has moved. Only if
        // that fails too is the change left decided (and finished later).
        if let Err(e) = sync_dir(&stage).await {
            if remove_secret_checked(&journal).await.is_ok() { return Err(e.into()); }
            leases().remove(&dir);
            return Ok(RekeyCommit::Unfinished);
        }
        leases().remove(&dir);
        if let Err(e) = rekey_finish(&self.data_dir, &dir).await {
            warn!("[E2E] a committed change of the encryption key could not be finished yet: {}", e);
            return Ok(RekeyCommit::Unfinished);
        }
        let identity_revision = match tokio::fs::read_to_string(dir.join("identity.enc")).await {
            Ok(blob) if !blob.is_empty() => Some(sha256_hex(&blob)),
            _ => None,
        };
        Ok(RekeyCommit::Done { identity_revision })
    }

    /// Give a key change up before its commit: the staged copies go, nothing else changes.
    pub async fn rekey_abort(&self, username: &str, token: &str) -> Result<()> {
        let _guard = self.slot_update_lock(username).await;
        let dir = self.user_dir(username);
        if !self.rekey_lease_ok(username, token) { return Ok(()); }
        leases().remove(&dir);
        let stage = dir.join(REKEY_DIR);
        if exists(&stage.join(REKEY_JOURNAL)).await? { return Ok(()); }
        match tokio::fs::remove_dir_all(&stage).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// FB2-11-4: drop the staging area of every key change whose lease ran out (its token is
    /// refused from then on anyway, so no change that can still be committed is touched).
    /// Under the account's lock, like begin, put and commit; a change whose journal is
    /// written is left to `rekey_finish`. Returns how many were dropped.
    pub async fn rekey_sweep_expired(&self) -> usize {
        let expired: Vec<(PathBuf, String, String)> = leases().iter()
            .filter(|lease| lease.started.elapsed() >= REKEY_LEASE)
            .map(|lease| (lease.key().clone(), lease.user.clone(), lease.token.clone()))
            .collect();
        let mut dropped = 0;
        for (dir, user, token) in expired {
            if self.user_dir(&user) != dir { continue; }
            let _guard = self.slot_update_lock(&user).await;
            // Still the same, expired change (a new begin may have replaced it meanwhile).
            let same = leases().get(&dir).is_some_and(|lease| lease.token == token && lease.started.elapsed() >= REKEY_LEASE);
            if !same { continue; }
            leases().remove(&dir);
            let stage = dir.join(REKEY_DIR);
            if exists(&stage.join(REKEY_JOURNAL)).await.unwrap_or(true) { continue; }
            match tokio::fs::remove_dir_all(&stage).await {
                Ok(()) => dropped += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => warn!("[E2E] could not drop an abandoned key change staging area: {}", e),
            }
        }
        dropped
    }

    /// At start: finish every key change whose journal was written, and drop staging
    /// areas that never got that far (their accounts are unchanged).
    pub async fn rekey_recover_all(&self) -> std::io::Result<()> {
        let mut users = match tokio::fs::read_dir(PathBuf::from(&self.data_dir).join("e2e")).await {
            Ok(users) => users,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        while let Some(user) = users.next_entry().await? {
            let dir = user.path();
            let stage = dir.join(REKEY_DIR);
            if !tokio::fs::metadata(&stage).await.is_ok_and(|m| m.is_dir()) { continue; }
            if exists(&stage.join(REKEY_JOURNAL)).await? {
                match rekey_finish(&self.data_dir, &dir).await {
                    Ok(()) => warn!("[E2E] finished an interrupted change of the encryption key for one account"),
                    Err(e) => warn!("[E2E] an interrupted change of the encryption key could not be finished yet: {}", e),
                }
            } else {
                let _ = tokio::fs::remove_dir_all(&stage).await;
            }
        }
        Ok(())
    }
}

/// Do (or finish) the moves the journal names, then the keyring, then remove the staging
/// directory. Every step is a rename or a delete that may already have happened; one at a
/// time per account, and nothing to do when another caller finished it meanwhile.
async fn rekey_finish(data_dir: &str, dir: &Path) -> Result<()> {
    static FINISHING: std::sync::OnceLock<DashMap<PathBuf, Arc<Mutex<()>>>> = std::sync::OnceLock::new();
    let lock = FINISHING.get_or_init(DashMap::new).entry(dir.to_path_buf()).or_insert_with(|| Arc::new(Mutex::new(()))).clone();
    let _one = lock.lock().await;
    let stage = dir.join(REKEY_DIR);
    let text = match tokio::fs::read_to_string(stage.join(REKEY_JOURNAL)).await {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let journal: serde_json::Value = serde_json::from_str(&text)?;
    let moves = journal["moves"].as_array().ok_or_else(|| anyhow::anyhow!("unreadable key change journal"))?;
    for rel in moves {
        let rel = rel.as_str().filter(|rel| !rel.contains("..") && !rel.starts_with('/'))
            .ok_or_else(|| anyhow::anyhow!("unreadable key change journal"))?;
        let live = dir.join(rel);
        let lock = slot_lock(&live);
        let _g = lock.lock().await;
        match tokio::fs::rename(stage.join(rel), &live).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}   // moved before the interruption
            Err(e) => return Err(e.into()),
        }
    }
    for sub in ["sessions", "channels"] {
        match sync_dir(&dir.join(sub)).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    // The identity file changed: a page that does not say which identity file its ratchets
    // belong to is refused from now on (check_session_identity).
    write_secret(&dir.join("identity-rotated"), b"1").await?;
    let keyring = dir.join("keyring.json");
    {
        let lock = slot_lock(&keyring);
        let _g = lock.lock().await;
        match tokio::fs::rename(stage.join(REKEY_KEYRING), &keyring).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    sync_dir(dir).await?;
    // The old key is retired: every copy of it a browser saved loses the server's half
    // (the remembered browsers ask for the new code). Before the journal goes, so that an
    // interruption here repeats it; forgetting twice changes nothing.
    if let Some(user) = journal["user"].as_str() {
        crate::e2e_devices::DeviceRegistry::new(data_dir).revoke(user, None, None).await?;
    }
    remove_secret_checked(&stage.join(REKEY_JOURNAL)).await?;
    let _ = sync_dir(&stage).await;
    let _ = tokio::fs::remove_dir_all(&stage).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> String {
        let d = std::env::temp_dir().join(format!("cryptirc-rekey-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }
    /// A final recovery keyring (shape only; the server never opens one).
    fn keyring(tag: u8) -> String {
        let body = serde_json::json!({
            "v": 3, "s": STANDARD.encode([tag; 16]), "w": STANDARD.encode(vec![tag; 60]), "c": STANDARD.encode([tag; 52]),
        });
        format!("e2k3.{}", STANDARD.encode(body.to_string()))
    }
    fn floor(tag: u8) -> String { format!("e2e3.{}", STANDARD.encode([tag; 30])) }

    /// An upgraded account with an identity, a chat, settings, a prekey half, a channel key,
    /// a channel that was turned off on one network (a marker, not sealed data) and a floor.
    async fn account(store: &E2EStore) -> String {
        let old = keyring(1);
        store.store_keyring("alice", &old, true, Some("")).await.unwrap();
        store.store_identity_enc("alice", "e2e3.identity-old").await.unwrap();
        for (name, blob) in [("bob", "e2e3.bob-old"), ("__state__", "e2e3.state-old"), ("__spk__", "e2e3.spk-old"), ("[carol]", "e2e3.carol-old")] {
            store.store_session("alice", name, blob).await.unwrap();
        }
        store.store_channel_key("alice", "#chat", "e2e3.chat-old").await.unwrap();
        std::fs::write(store.user_dir("alice").join("channels").join("marker.enc"), "e2e3.").unwrap();
        std::fs::write(store.user_dir("alice").join("session-close-floor.enc"), floor(1)).unwrap();
        old
    }
    fn read(store: &E2EStore, rel: &str) -> String {
        std::fs::read_to_string(store.user_dir("alice").join(rel)).unwrap()
    }
    /// What an honest browser stages: every record sealed again, the marker kept.
    fn resealed(entries: &[RekeyEntry]) -> Vec<RekeyPut> {
        entries.iter().map(|e| RekeyPut { id: e.id.clone(), expect: e.rev.clone(),
            blob: match e.id.as_str() {
                "c:marker" => None,
                "floor" => Some(floor(2)),
                id => Some(format!("e2e3.new-{}", id.replace(':', "-").replace('%', "-"))),
            } }).collect()
    }

    #[tokio::test]
    async fn a_key_change_replaces_every_sealed_record_and_the_keyring_in_one_step() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let old = account(&store).await;
        assert_eq!(store.key_change_revision("alice").await, None, "an account that never changed its key names no keyring");
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        let mut ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        ids.sort();
        assert_eq!(ids, ["c:#chat", "c:marker", "floor", "identity", "s:%5Bcarol%5D", "s:__spk__", "s:__state__", "s:bob"]);
        let carol = entries.iter().find(|e| e.id == "s:%5Bcarol%5D").unwrap();
        assert_eq!((carol.kind.as_str(), carol.name.as_str()), ("session", "[carol]"), "the slot name the browser sealed it under");
        assert_eq!(entries.iter().find(|e| e.id == "identity").unwrap().rev, sha256_hex("e2e3.identity-old"));
        let got = store.rekey_get("alice", &token, &["s:bob".into(), "identity".into()], 1 << 20).await.unwrap();
        assert_eq!(got, [("s:bob".to_string(), "e2e3.bob-old".to_string()), ("identity".to_string(), "e2e3.identity-old".to_string())]);
        assert_eq!(store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap(), entries.len());
        // Until the commit nothing the account uses has changed.
        assert_eq!(read(&store, "identity.enc"), "e2e3.identity-old");
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.bob-old"));
        assert_eq!(store.read_keyring("alice").await.unwrap(), Some((old.clone(), true)));

        let new = keyring(2);
        let done = store.rekey_commit("alice", &token, &new, &old).await.unwrap();
        assert_eq!(done, RekeyCommit::Done { identity_revision: Some(sha256_hex("e2e3.new-identity")) });
        assert_eq!(read(&store, "identity.enc"), "e2e3.new-identity");
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.new-s-bob"));
        assert_eq!(store.load_session("alice", "[carol]").await.as_deref(), Some("e2e3.new-s--5Bcarol-5D"));
        assert_eq!(store.load_session("alice", "__state__").await.as_deref(), Some("e2e3.new-s-__state__"));
        assert_eq!(store.load_session("alice", "__spk__").await.as_deref(), Some("e2e3.new-s-__spk__"));
        assert_eq!(store.load_channel_key("alice", "#chat").await.as_deref(), Some("e2e3.new-c-#chat"));
        assert_eq!(read(&store, "channels/marker.enc"), "e2e3.", "a record that is not sealed data stays as it is");
        assert_eq!(read(&store, "session-close-floor.enc"), floor(2));
        assert_eq!(store.read_keyring("alice").await.unwrap(), Some((new.clone(), true)));
        assert!(!store.user_dir("alice").join(REKEY_DIR).exists(), "the staging directory is gone");
        assert!(store.user_dir("alice").join("identity-rotated").exists());
        // From now on every write of sealed data has to name this keyring.
        assert_eq!(store.key_change_revision("alice").await, Some(sha256_hex(&new)));
        // The old token is spent, the old keyring cannot come back, and the count survives
        // a later write of the keyring record.
        assert!(store.rekey_put("alice", &token, &[]).await.is_err());
        assert!(store.store_keyring("alice", &old, true, Some(&new)).await.is_err());
        assert_eq!(store.store_keyring("alice", &new, true, Some(&new)).await.unwrap(), (true, None));
        assert_eq!(store.key_change_revision("alice").await, Some(sha256_hex(&new)));
        // A second change counts on.
        let (token, entries) = store.rekey_begin("alice", &new).await.unwrap();
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        let third = keyring(3);
        assert!(matches!(store.rekey_commit("alice", &token, &third, &new).await.unwrap(), RekeyCommit::Done { .. }));
        assert_eq!(store.keyring_rot("alice").await.unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_abandoned_key_change_leaves_the_account_as_it_was() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let old = account(&store).await;
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        store.rekey_put("alice", &token, &resealed(&entries)[..3]).await.unwrap();
        // A commit with records missing changes nothing and says which.
        let new = keyring(2);
        let RekeyCommit::Stale(missing) = store.rekey_commit("alice", &token, &new, &old).await.unwrap() else { panic!("expected stale") };
        assert_eq!(missing.len(), entries.len() - 3);
        assert_eq!(read(&store, "identity.enc"), "e2e3.identity-old");
        // The server stops here (as after a crash or a closed page): the next start drops
        // the staging area, and the account still works with the old keyring.
        assert!(store.user_dir("alice").join(REKEY_DIR).exists());
        store.rekey_recover_all().await.unwrap();
        assert!(!store.user_dir("alice").join(REKEY_DIR).exists());
        assert_eq!(store.read_keyring("alice").await.unwrap(), Some((old.clone(), true)));
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.bob-old"));
        assert_eq!(store.key_change_revision("alice").await, None);
        assert!(store.write_permit("alice", 3).await.is_some());
        // An explicit abort does the same; a wrong token aborts nothing.
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        store.rekey_abort("alice", "not-the-token").await.unwrap();
        assert!(store.user_dir("alice").join(REKEY_DIR).exists());
        store.rekey_abort("alice", &token).await.unwrap();
        assert!(!store.user_dir("alice").join(REKEY_DIR).exists());
        assert!(store.rekey_commit("alice", &token, &new, &old).await.is_err());
        assert_eq!(read(&store, "identity.enc"), "e2e3.identity-old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn what_another_device_wrote_meanwhile_is_never_overwritten_or_left_behind() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let old = account(&store).await;
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        // Another device moves a ratchet on, starts a chat and drops a used prekey half.
        store.store_session("alice", "bob", "e2e3.bob-newer").await.unwrap();
        store.store_session("alice", "dave", "e2e3.dave-old").await.unwrap();
        store.delete_session("alice", "__spk__").await.unwrap();
        let new = keyring(2);
        let RekeyCommit::Stale(stale) = store.rekey_commit("alice", &token, &new, &old).await.unwrap() else { panic!("expected stale") };
        let mut ids: Vec<&str> = stale.iter().map(|e| e.id.as_str()).collect();
        ids.sort();
        assert_eq!(ids, ["s:bob", "s:dave"], "the changed and the new record are named");
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.bob-newer"), "nothing was moved");
        assert_eq!(store.read_keyring("alice").await.unwrap(), Some((old.clone(), true)));
        // A staged copy made from an older revision does not count either.
        let again: Vec<RekeyPut> = stale.iter().map(|e| RekeyPut { id: e.id.clone(), expect: e.rev.clone(),
            blob: Some(format!("e2e3.new2-{}", e.name)) }).collect();
        store.rekey_put("alice", &token, &again).await.unwrap();
        assert!(matches!(store.rekey_commit("alice", &token, &new, &old).await.unwrap(), RekeyCommit::Done { .. }));
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.new2-bob"));
        assert_eq!(store.load_session("alice", "dave").await.as_deref(), Some("e2e3.new2-dave"));
        assert_eq!(store.load_session("alice", "__spk__").await, None, "a record deleted meanwhile does not come back");
        // A keyring that changed under the change stops it.
        let (token, entries) = store.rekey_begin("alice", &new).await.unwrap();
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        assert_eq!(store.rekey_commit("alice", &token, &keyring(3), &old).await.unwrap(), RekeyCommit::KeyringChanged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With prekey rotation (FBL-1-4) an account stores more than one private half: the
    /// published pair, the previous one (an offer made against it must still open), and the
    /// record of what is kept. A key change carries all of them, upkeep goes on against the
    /// re-sealed record, and a half that upkeep deleted while the change was being staged
    /// does not come back with it.
    #[tokio::test]
    async fn a_key_change_carries_rotated_prekeys_and_prekey_upkeep_goes_on_after_it() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let old = account(&store).await;
        let prekey = |id: u32, bytes: usize| SignedPrekey { key_id: id, public_key: STANDARD.encode(vec![7u8; bytes]), signature: "AAAA".into() };
        for (name, blob) in [("__spk__1", "e2e3.spk1-old"), ("__pqspk__77", "e2e3.pq77-old"), ("__pqspk__", "e2e3.pqcur-old")] {
            store.store_session("alice", name, blob).await.unwrap();
        }
        store.store_bundle("alice", &KeyBundle { identity_sign_key: "U0lH".into(), identity_dh_key: "REg=".into(),
            signed_prekey: prekey(1, 3), one_time_prekeys: vec![], pq_prekey: Some(prekey(77, MLKEM768_PUBLIC_KEY_BYTES)) }).await.unwrap();
        let id = store.identity_blob_hash("alice").await.unwrap();
        // Rotated once: pair 500 is published, the halves of 1 and 77 are kept for late offers.
        let rotation = PrekeyRotation { signed_prekey: prekey(500, 3), spk_blob: "e2e3.spk500-old".into(),
            pq_prekey: Some(prekey(500, MLKEM768_PUBLIC_KEY_BYTES)), pq_blob: Some("e2e3.pq500-old".into()), pq_alias: Some("e2e3.pqcur500-old".into()) };
        assert!(store.update_prekeys("alice", &id, &sha256_hex("e2e3.spk-old"), "e2e3.rec500-old", Some(&rotation), &PrekeyRetire::default(), None).await.unwrap());

        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        for slot in ["s:__spk__", "s:__spk__1", "s:__spk__500", "s:__pqspk__", "s:__pqspk__77", "s:__pqspk__500"] {
            assert!(entries.iter().any(|e| e.id == slot), "{slot} is part of the change");
        }
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        // Before the commit the account works as before: another device's upkeep deletes the
        // previous signed prekey's half (its time is over) and replaces the record.
        let retire = PrekeyRetire { spk: vec![1], pq: vec![] };
        assert!(store.update_prekeys("alice", &id, &sha256_hex("e2e3.rec500-old"), "e2e3.rec500b-old", None, &retire, None).await.unwrap());
        let new = keyring(2);
        let RekeyCommit::Stale(stale) = store.rekey_commit("alice", &token, &new, &old).await.unwrap() else { panic!("expected stale") };
        assert_eq!(stale.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["s:__spk__"], "only the replaced record is sealed again");
        let again: Vec<RekeyPut> = stale.iter().map(|e| RekeyPut { id: e.id.clone(), expect: e.rev.clone(), blob: Some("e2e3.rec500b-new".into()) }).collect();
        store.rekey_put("alice", &token, &again).await.unwrap();
        assert!(matches!(store.rekey_commit("alice", &token, &new, &old).await.unwrap(), RekeyCommit::Done { .. }));

        // Every private half that was stored is stored still, sealed again; the published
        // pair is the same; the deleted half is gone, also from the staging area.
        for (slot, blob) in [("__spk__", "e2e3.rec500b-new"), ("__spk__500", "e2e3.new-s-__spk__500"), ("__pqspk__", "e2e3.new-s-__pqspk__"),
                             ("__pqspk__77", "e2e3.new-s-__pqspk__77"), ("__pqspk__500", "e2e3.new-s-__pqspk__500")] {
            assert_eq!(store.load_session("alice", slot).await.as_deref(), Some(blob), "{slot}");
        }
        assert_eq!(store.load_session("alice", "__spk__1").await, None, "a private half deleted during the change does not come back");
        assert!(!store.user_dir("alice").join(REKEY_DIR).exists(), "and no staged copy of it is left");
        let status = store.prekey_status("alice").await.unwrap();
        assert_eq!((status.alias.as_str(), status.spk_id, status.pq_id), ("e2e3.rec500b-new", Some(500), Some(500)));
        assert_eq!((status.spk_slots, status.pq_slots), (vec![500], vec![77, 500]));
        let fetched = store.fetch_bundle("alice", "bob").await.unwrap();
        assert_eq!((fetched.signed_prekey.key_id, fetched.pq_prekey.map(|pq| pq.key_id)), (500, Some(500)));

        // Upkeep after the change: a page that still has the account as it was before (the
        // identity record it read is the old one) changes nothing; a page on the new key
        // goes on from the re-sealed record.
        let retire = PrekeyRetire { spk: vec![], pq: vec![77] };
        assert!(store.update_prekeys("alice", &id, &sha256_hex("e2e3.rec500b-new"), "e2e3.rec500c-old", None, &retire, None).await.is_err());
        assert_eq!(store.load_session("alice", "__pqspk__77").await.as_deref(), Some("e2e3.new-s-__pqspk__77"));
        let id = store.identity_blob_hash("alice").await.unwrap();
        assert!(!store.update_prekeys("alice", &id, &sha256_hex("e2e3.rec500b-old"), "e2e3.rec500c-new", None, &retire, None).await.unwrap(),
            "the record as it was before the change is not the one to replace");
        assert!(store.update_prekeys("alice", &id, &sha256_hex("e2e3.rec500b-new"), "e2e3.rec500c-new", None, &retire, None).await.unwrap());
        assert_eq!(store.load_session("alice", "__pqspk__77").await, None);
        assert_eq!(store.load_session("alice", "__spk__").await.as_deref(), Some("e2e3.rec500c-new"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_commit_interrupted_after_its_journal_is_finished_at_the_next_start() {
        for done_before_the_stop in 0..=3 {
            let dir = tmpdir();
            let store = E2EStore::new(&dir);
            let old = account(&store).await;
            let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
            store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
            // What rekey_commit writes before its first move, then the process stops after
            // `done_before_the_stop` moves.
            let user = store.user_dir("alice");
            let stage = user.join(REKEY_DIR);
            let moves = ["identity.enc", "sessions/bob.enc", "sessions/__state__.enc", "sessions/__spk__.enc",
                "sessions/%5Bcarol%5D.enc", "channels/#chat.enc", "session-close-floor.enc"];
            let new = keyring(2);
            std::fs::write(stage.join(REKEY_KEYRING), serde_json::json!({ "v": 1, "blob": new, "migrated": true, "rot": 1 }).to_string()).unwrap();
            std::fs::write(stage.join(REKEY_JOURNAL), serde_json::json!({ "v": 1, "user": "alice", "moves": moves }).to_string()).unwrap();
            for rel in &moves[..done_before_the_stop] { std::fs::rename(stage.join(rel), user.join(rel)).unwrap(); }
            leases().remove(&user);
            // Half and half is never served for writing: the first write finishes the change.
            let restarted = E2EStore::new(&dir);
            if done_before_the_stop == 3 {
                assert!(restarted.write_permit("alice", 3).await.is_some());
            } else {
                restarted.rekey_recover_all().await.unwrap();
            }
            assert_eq!(read(&restarted, "identity.enc"), "e2e3.new-identity");
            assert_eq!(restarted.load_session("alice", "bob").await.as_deref(), Some("e2e3.new-s-bob"));
            assert_eq!(restarted.load_session("alice", "[carol]").await.as_deref(), Some("e2e3.new-s--5Bcarol-5D"));
            assert_eq!(restarted.load_channel_key("alice", "#chat").await.as_deref(), Some("e2e3.new-c-#chat"));
            assert_eq!(read(&restarted, "session-close-floor.enc"), floor(2));
            assert_eq!(restarted.read_keyring("alice").await.unwrap(), Some((new.clone(), true)));
            assert_eq!(restarted.key_change_revision("alice").await, Some(sha256_hex(&new)));
            assert!(!stage.exists());
            // Finishing twice changes nothing.
            restarted.rekey_recover_all().await.unwrap();
            assert!(!restarted.rekey_blocked("alice").await);
            assert_eq!(read(&restarted, "identity.enc"), "e2e3.new-identity");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn a_key_change_needs_a_finished_upgrade_and_well_formed_records() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let old = account(&store).await;
        assert!(store.rekey_begin("alice", &keyring(9)).await.is_err(), "not the stored keyring");
        // A record in an older storage format: the upgrade comes first.
        std::fs::write(store.user_dir("alice").join("sessions").join("erin.enc"), "e2e2.older").unwrap();
        assert!(store.rekey_begin("alice", &old).await.is_err());
        std::fs::remove_file(store.user_dir("alice").join("sessions").join("erin.enc")).unwrap();
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        let bob = entries.iter().find(|e| e.id == "s:bob").unwrap();
        let put = |id: &str, blob: &str| RekeyPut { id: id.into(), expect: bob.rev.clone(), blob: Some(blob.into()) };
        assert!(store.rekey_put("alice", &token, &[put("s:bob", "e2e2.wrong-format")]).await.is_err());
        assert!(store.rekey_put("alice", &token, &[put("s:bob", "e2e3.")]).await.is_err());
        assert!(store.rekey_put("alice", &token, &[put("s:../../../escape", "e2e3.x")]).await.is_err());
        assert!(store.rekey_put("alice", &token, &[put("x:bob", "e2e3.x")]).await.is_err());
        assert!(store.rekey_put("alice", &token, &[put("floor", "e2e3.not-a-floor")]).await.is_err());
        assert!(store.rekey_put("alice", "wrong", &[put("s:bob", "e2e3.x")]).await.is_err());
        assert!(store.rekey_get("alice", "wrong", &["s:bob".into()], 1024).await.is_err());
        // The new keyring must be a final one, and a new one.
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        let transitional = {
            let body = serde_json::json!({ "v": 3, "s": STANDARD.encode([2; 16]), "w": STANDARD.encode(vec![2; 92]), "c": STANDARD.encode([2; 52]) });
            format!("e2k3.{}", STANDARD.encode(body.to_string()))
        };
        assert!(store.rekey_commit("alice", &token, &transitional, &old).await.is_err());
        assert!(store.rekey_commit("alice", &token, &old, &old).await.is_err());
        assert!(store.rekey_commit("alice", &token, "e2k2.old", &old).await.is_err());
        assert_eq!(store.read_keyring("alice").await.unwrap(), Some((old.clone(), true)));
        // Outside a key change a final keyring is not replaced by another one.
        assert!(store.store_keyring("alice", &keyring(2), true, Some(&old)).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// FB2-11-4: a staged copy is no larger than a live write could make it, and the staging
    /// area of a change nobody commits goes when its lease runs out, while a change that is
    /// still within its lease goes through untouched.
    #[tokio::test]
    async fn staged_copies_are_bounded_like_live_writes_and_an_abandoned_staging_area_expires() {
        let dir = tmpdir();
        let store = E2EStore::new(&dir);
        let old = account(&store).await;
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        let bob = entries.iter().find(|e| e.id == "s:bob").unwrap().clone();
        let put = |blob: String| vec![RekeyPut { id: bob.id.clone(), expect: bob.rev.clone(), blob: Some(blob) }];
        // The attack: 512 KiB for a record whose live file is a few bytes, for every slot.
        let big = format!("e2e3.{}", "A".repeat(REKEY_MAX_BLOB - 5));
        assert!(store.rekey_put("alice", &token, &put(big)).await.is_err(), "8x a live write is refused");
        let over = format!("e2e3.{}", "A".repeat(REKEY_STAGED_LIVE_LIKE + 1 - 5));
        assert!(store.rekey_put("alice", &token, &put(over)).await.is_err());
        // What a browser stages: up to what a live write may hold.
        let full = format!("e2e3.{}", "A".repeat(REKEY_STAGED_LIVE_LIKE - 5));
        assert_eq!(store.rekey_put("alice", &token, &put(full)).await.unwrap(), 1);
        // A live record larger than a live write (stored by an older release) can be re-sealed
        // at its own size, but not much more.
        let large = format!("e2e3.{}", "L".repeat(100 * 1024));
        store.store_session("alice", "erin", &large).await.unwrap();
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        let erin = entries.iter().find(|e| e.id == "s:erin").unwrap().clone();
        let put_erin = |len: usize| vec![RekeyPut { id: erin.id.clone(), expect: erin.rev.clone(), blob: Some(format!("e2e3.{}", "N".repeat(len - 5))) }];
        assert_eq!(store.rekey_put("alice", &token, &put_erin(large.len())).await.unwrap(), 1);
        assert!(store.rekey_put("alice", &token, &put_erin(large.len() + REKEY_STAGED_SLACK + 1)).await.is_err());
        // An honest change within its lease is not touched by the sweep and goes through.
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        assert_eq!(store.rekey_sweep_expired().await, 0);
        assert!(store.user_dir("alice").join(REKEY_DIR).exists());
        let new = keyring(2);
        assert!(matches!(store.rekey_commit("alice", &token, &new, &old).await.unwrap(), RekeyCommit::Done { .. }));
        // An abandoned one: begun, staged, never committed. Once its lease has run out the
        // sweep drops it, and a late commit changes nothing.
        let (token, entries) = store.rekey_begin("alice", &new).await.unwrap();
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        let stage = store.user_dir("alice").join(REKEY_DIR);
        assert!(stage.exists());
        assert_eq!(store.rekey_sweep_expired().await, 0, "not before its lease runs out");
        assert!(stage.exists());
        leases().get_mut(&store.user_dir("alice")).unwrap().started = Instant::now() - REKEY_LEASE - Duration::from_secs(1);
        assert_eq!(store.rekey_sweep_expired().await, 1);
        assert!(!stage.exists(), "the staging area is gone");
        assert!(leases().get(&store.user_dir("alice")).is_none());
        let bob_now = store.load_session("alice", "bob").await;
        assert!(store.rekey_commit("alice", &token, &keyring(3), &new).await.is_err());
        assert_eq!(store.read_keyring("alice").await.unwrap(), Some((new.clone(), true)), "nothing was changed");
        assert_eq!(store.load_session("alice", "bob").await, bob_now);
        // A new change starts as usual afterwards.
        let (token, entries) = store.rekey_begin("alice", &new).await.unwrap();
        store.rekey_put("alice", &token, &resealed(&entries)).await.unwrap();
        assert!(matches!(store.rekey_commit("alice", &token, &keyring(3), &new).await.unwrap(), RekeyCommit::Done { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod unfinished_tests {
    use super::*;

    /// A move that fails after the journal was written: the browser is told "decided, not
    /// finished" (never "failed"), sealed writes wait, and the next attempt finishes it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_commit_that_cannot_finish_is_reported_as_decided_and_finished_later() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cryptirc-rekey-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = E2EStore::new(&dir.to_string_lossy());
        let ring = |tag: u8| format!("e2k3.{}", STANDARD.encode(serde_json::json!({
            "v": 3, "s": STANDARD.encode([tag; 16]), "w": STANDARD.encode(vec![tag; 60]), "c": STANDARD.encode([tag; 52]) }).to_string()));
        let (old, new) = (ring(1), ring(2));
        store.store_keyring("alice", &old, true, Some("")).await.unwrap();
        store.store_identity_enc("alice", "e2e3.identity-old").await.unwrap();
        store.store_session("alice", "bob", "e2e3.bob-old").await.unwrap();
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        let items: Vec<RekeyPut> = entries.iter().map(|e| RekeyPut { id: e.id.clone(), expect: e.rev.clone(),
            blob: Some(format!("e2e3.new-{}", e.kind)) }).collect();
        store.rekey_put("alice", &token, &items).await.unwrap();
        // The sessions directory cannot be written for a moment (a failing disk, a full quota).
        let sessions = store.user_dir("alice").join("sessions");
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o500)).unwrap();
        let blocked = std::fs::write(sessions.join("probe"), "x").is_err();   // not when the tests run as root
        let outcome = store.rekey_commit("alice", &token, &new, &old).await.unwrap();
        if blocked {
            assert_eq!(outcome, RekeyCommit::Unfinished);
            assert!(store.write_permit("alice", 3).await.is_none(), "no sealed write while the account is half moved");
            assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.bob-old"));
        }
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();
        // A browser that asks for the keyring now is never handed the old one (it would
        // read that as "nothing was changed"): the change is finished first.
        assert_eq!(store.read_keyring_settled("alice").await.unwrap(), Some((new.clone(), true)));
        // Nothing was lost and nothing is half done.
        assert!(store.write_permit("alice", 3).await.is_some());
        assert_eq!(store.load_session("alice", "bob").await.as_deref(), Some("e2e3.new-session"));
        assert_eq!(store.load_identity_enc("alice").await.as_deref(), Some("e2e3.new-identity"));
        assert_eq!(store.read_keyring("alice").await.unwrap(), Some((new.clone(), true)));
        assert_eq!(store.key_change_revision("alice").await, Some(sha256_hex(&new)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ring(tag: u8) -> String {
        format!("e2k3.{}", STANDARD.encode(serde_json::json!({
            "v": 3, "s": STANDARD.encode([tag; 16]), "w": STANDARD.encode(vec![tag; 60]), "c": STANDARD.encode([tag; 52]) }).to_string()))
    }
    async fn changed_account(store: &E2EStore) -> (String, String) {
        let (old, new) = (ring(1), ring(2));
        store.store_keyring("alice", &old, true, Some("")).await.unwrap();
        store.store_identity_enc("alice", "e2e3.identity-old").await.unwrap();
        store.store_session("alice", "bob", "e2e3.bob-old").await.unwrap();
        let (token, entries) = store.rekey_begin("alice", &old).await.unwrap();
        let items: Vec<RekeyPut> = entries.iter().map(|e| RekeyPut { id: e.id.clone(), expect: e.rev.clone(),
            blob: Some(format!("e2e3.new-{}", e.kind)) }).collect();
        store.rekey_put("alice", &token, &items).await.unwrap();
        assert!(matches!(store.rekey_commit("alice", &token, &new, &old).await.unwrap(), RekeyCommit::Done { .. }));
        (old, new)
    }

    /// The check under the write lock: a frame that names another keyring than the current
    /// one gets no permit, also when it passed the early check before the key changed.
    #[tokio::test]
    async fn under_the_write_lock_a_frame_must_name_the_current_keyring() {
        let dir = std::env::temp_dir().join(format!("cryptirc-rekey-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(E2EStore::new(&dir.to_string_lossy()));
        store.store_keyring("bob", &ring(7), true, Some("")).await.unwrap();
        // An account that never changed its key: a frame without `kr` (0.5.49) is served.
        assert!(FRAME_KEYRING.scope(None, store.write_permit("bob", 3)).await.is_some());
        let (old, new) = changed_account(&store).await;
        let permit = |kr: Option<String>| { let store = store.clone(); async move { FRAME_KEYRING.scope(kr, store.write_permit("alice", 3)).await.is_some() } };
        assert!(!permit(None).await, "an older page names no keyring");
        assert!(!permit(Some(sha256_hex(&old))).await, "a page still on the old key");
        assert!(permit(Some(sha256_hex(&new))).await);
        assert!(store.write_permit("alice", 3).await.is_some(), "outside a browser frame nothing is asked");
        // The race itself: a write that waits for the account's lock while the key changes.
        let (token, entries) = store.rekey_begin("alice", &new).await.unwrap();
        let items: Vec<RekeyPut> = entries.iter().map(|e| RekeyPut { id: e.id.clone(), expect: e.rev.clone(),
            blob: Some(format!("e2e3.third-{}", e.kind)) }).collect();
        store.rekey_put("alice", &token, &items).await.unwrap();
        let held = store.slot_update_lock("alice").await;
        let waiting = tokio::spawn({ let store = store.clone(); let kr = Some(sha256_hex(&new));
            async move { FRAME_KEYRING.scope(kr, store.write_permit("alice", 3)).await.is_some() } });
        let third = ring(3);
        let commit = tokio::spawn({ let store = store.clone(); let (token, third, new) = (token.clone(), third.clone(), new.clone());
            async move { store.rekey_commit("alice", &token, &third, &new).await } });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(held);
        let (waited, committed) = (waiting.await.unwrap(), commit.await.unwrap().unwrap());
        // Whichever of the two got the lock first: the write and the new key never both win
        // with the write sealed under the key that was replaced.
        match committed {
            RekeyCommit::Done { .. } => assert!(!waited || store.load_session("alice", "bob").await.as_deref() == Some("e2e3.third-session")),
            other => panic!("unexpected commit outcome {other:?}"),
        }
        assert!(!permit(Some(sha256_hex(&new))).await, "after the change the old name is refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_key_change_forgets_every_remembered_browser_and_a_late_put_cannot_reach_another_change() {
        let dir = std::env::temp_dir().join(format!("cryptirc-rekey-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let data_dir = dir.to_string_lossy().into_owned();
        let store = E2EStore::new(&data_dir);
        let registry = crate::e2e_devices::DeviceRegistry::new(&data_dir);
        let id = "abcdefghijklmnopqrstuv";
        assert!(registry.register_secret("alice", id, "Browser", false).await.unwrap().is_some());
        let (_, new) = changed_account(&store).await;
        assert!(matches!(registry.release("alice", id, true, true).await, crate::e2e_devices::Release::NotListed),
            "the saved copy of the old key can never be opened again");
        // Two pages start a change; a put of the first that is still on its way does not
        // land in the staging area of the second, and names of files that do not exist are
        // not staged.
        let (first, entries) = store.rekey_begin("alice", &new).await.unwrap();
        let (second, _) = store.rekey_begin("alice", &new).await.unwrap();
        let late = RekeyPut { id: "s:bob".into(), expect: entries.iter().find(|e| e.id == "s:bob").unwrap().rev.clone(), blob: Some("e2e3.from-the-first-page".into()) };
        assert!(store.rekey_put("alice", &first, &[late.clone()]).await.is_err());
        assert!(!store.user_dir("alice").join(REKEY_DIR).join("sessions/bob.enc").exists());
        store.rekey_put("alice", &second, &[RekeyPut { id: "s:nobody".into(), ..late.clone() }]).await.unwrap();
        assert!(!store.user_dir("alice").join(REKEY_DIR).join("sessions/nobody.enc").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
