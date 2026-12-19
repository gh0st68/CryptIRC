/// logs.rs — Encrypted append-only log storage (per-user encryption)

use anyhow::Result;
use std::{collections::HashMap, path::{Path, PathBuf}, sync::Arc};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use crate::{crypto::CryptoManager, LogLine};

/// Hard ceiling on how many decrypted lines a single read request may
/// materialize in RAM. Without this, a target with a huge history forces the
/// whole (decrypted) history into memory before `limit` is applied. Tail/before
/// reads stop once they have `limit` lines; this bounds the scan-everything
/// paths (read_tail / read_logs_since) so one request can't exhaust memory.
const MAX_DECRYPT_LINES: usize = 50_000;

/// Hard ceiling on how many decrypted lines a single search request may scan.
const MAX_SEARCH_SCAN_LINES: usize = 50_000;

/// r3 C1-3: byte ceilings beside the line ceilings. A logged line can be ~90 KB (a
/// ~64 KiB Send body, JSON-wrapped, encrypted, base64), so "50,000 lines" alone allowed
/// multi-GB buffers. MAX_READ_BYTES bounds the ENCRYPTED lines one day-file read keeps
/// (normal ~300-byte lines: the full 50,000 still fit, so ordinary history reads are
/// unchanged); MAX_REPLY_BYTES bounds the DECRYPTED text one GetLogs / Sync / Search
/// reply carries (≈10,000 ordinary lines — more than any client keeps; every reply still
/// holds at least one line, and paging/sync continue from where it stopped).
const MAX_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_REPLY_BYTES: usize = 2 * 1024 * 1024;
/// Boundary-second lines (ts == cursor, no id cursor) of a "load older" page get at most
/// this much, so they can never crowd the older lines out of a page (no paging stall).
const MAX_REPLY_BOUNDARY_BYTES: usize = MAX_REPLY_BYTES / 2;
/// Byte size of one chunk the big-file paging fallback reads at a time.
const BIG_FILE_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// Default and absolute caps for search result counts.
const SEARCH_DEFAULT_LIMIT: usize = 500;
const SEARCH_MAX_LIMIT: usize = 1000;

/// Minimum query length for search_logs (shorter queries return empty).
const SEARCH_MIN_QUERY_LEN: usize = 2;

/// "Load older" paging (read_tail_before): every line that shares the cursor's
/// second is returned alongside the older page, because the client's cursor is
/// a whole-second timestamp and the lines of that second it has NOT shown yet
/// would otherwise be skipped forever (clients dedup by msg id). Capped so one
/// pathological second can't produce an unbounded response.
const BOUNDARY_SECOND_CAP: usize = 1000;

/// Linear-scan lines in the boundary day file that are past the binary-search
/// boundary but still checked (newest-first), to tolerate small ts reordering
/// (concurrent appends) when the big-file fallback is used.
const BIG_FILE_MARGIN_LINES: usize = 512;

/// Decrypt budget for lines the big-file fallback scans that do NOT qualify.
const BIG_FILE_SKIP_BUDGET: usize = 4096;

/// r4 C1-6: a Sync stops scanning a day file after this many consecutive already-synced
/// lines (far above the append reorder depth, which is the number of concurrent appends
/// to one target).
const SYNC_SYNCED_RUN: usize = 1024;

/// Largest single path component we ever create. ext4/xfs/btrfs NAME_MAX is 255
/// bytes; a longer component makes create_dir_all fail and the line is silently
/// never logged.
const MAX_COMPONENT_BYTES: usize = 255;

pub struct EncryptedLogger {
    data_dir: String,
    crypto:   Arc<CryptoManager>,
    /// Per-user monotonic message ID counter, sharded by username.
    ///
    /// `seq_locks` maps a username to its own `Mutex<u64>`. The outer mutex is
    /// held only briefly to look up (or create) a user's lock; all FS I/O and
    /// the await points that go with it happen under the *per-user* lock. That
    /// way one user's slow disk can't wedge id issuance for every other user
    /// (which a single global lock held across `.await` would do — see #53).
    seq_locks: Mutex<HashMap<String, Arc<Mutex<u64>>>>,
    /// De-dupe set for undecryptable-line warnings (#F22). A permanently-corrupt
    /// line (e.g. a NUL-filled tail after an unclean shutdown → "Invalid symbol
    /// 0") would otherwise log a warning on EVERY read of that target. We key by
    /// a hash of the ciphertext so each distinct bad line warns at most once; the
    /// line is still skipped regardless. Capped so a flood of distinct corrupt
    /// lines can't grow it without bound.
    warned_bad_lines: Mutex<std::collections::HashSet<u64>>,
    /// F2 (rust-ws2): conn-id dirs under logs/ whose name is a NON-canonical
    /// (upper/mixed-case) spelling of a network UUID, keyed by the canonical
    /// lower-case id. Before ids were canonicalised, a re-cased id could be used
    /// as a live conn_id and its history went to `logs/<Variant>/`. Those dirs are
    /// read-merged (and deleted) together with the canonical dir so no history is
    /// orphaned. Scanned once, lazily; nothing creates new variants any more
    /// (append canonicalises), so the cache only ever shrinks.
    variant_conn_dirs: tokio::sync::OnceCell<std::sync::Mutex<HashMap<String, Vec<String>>>>,
    /// r4 C1-6: history reads (GetLogs / Sync / Search / load-older) in flight, process-wide
    /// and per account. Each read is bounded (MAX_READ_BYTES per file, read backward;
    /// MAX_REPLY_BYTES per reply), but nothing bounded how many ran at once: one account
    /// with many sockets could keep the disk and the decrypt work saturated for everyone.
    read_slots: Arc<tokio::sync::Semaphore>,
    user_read_slots: dashmap::DashMap<String, Arc<tokio::sync::Semaphore>>,
    /// Newest reaction-log timestamp per reaction file (a catch-up Sync reads the file only
    /// when something newer than the browser has seen was recorded).
    reaction_log_newest: dashmap::DashMap<PathBuf, i64>,
    /// One writer at a time per conversation (account + network + ASCII-folded target): a
    /// line's id is taken and the line written under it, so within a conversation a later id
    /// is never on disk before an earlier one (a catch-up from an id never skips a line that
    /// was still being written). See `conversation_lock`.
    conversation_locks: dashmap::DashMap<String, Arc<Mutex<()>>>,
    /// Per account: every append holds it shared; Clear All Data holds it alone, so its
    /// position and deletion are one boundary no write crosses (hold_appends).
    clear_gates: dashmap::DashMap<String, Arc<tokio::sync::RwLock<()>>>,
    /// Conversation directories whose expired `.rx` files were removed today (the date).
    rx_pruned: dashmap::DashMap<PathBuf, String>,
    /// Newest hidden-row id written (or read) per conversation (hidden_key): a catch-up that
    /// is already past it reads no file. Every hidden row is written through append_irc_line,
    /// which raises it, so it is never below what is on disk once known.
    hidden_newest: dashmap::DashMap<String, u64>,
    /// Day-log files written since they were last synced to disk (ordinary lines are not
    /// synced at each write): committed_upto syncs those of a conversation before it hands
    /// out a position, and only those. The value is the file's newest write's number (from
    /// write_seq, never reused), so a sync clears the mark only when nothing was written since.
    unsynced: dashmap::DashMap<PathBuf, u64>,
    write_seq: std::sync::atomic::AtomicU64,
}

/// Why a hidden row was not appended (append_checked).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AppendRefused {
    /// The reaction row a result is for is not in the conversation (cleared, or never was).
    Missing,
    /// The conversation's hidden rows are at their byte budget (RX_BUDGET_BYTES).
    Full,
    /// Not written (vault locked, no such conversation, an I/O error).
    NotWritten,
}

/// r4 C1-6: concurrent history reads, process-wide and per account (a socket handles its
/// commands one at a time, so the per-account cap is what bounds a many-socket account).
const LOG_READS_MAX_CONCURRENT: usize = 4;
const LOG_READS_PER_USER: usize = 2;

/// r4 C1-6: a held history-read slot (released on drop).
struct ReadSlot {
    _user: Option<tokio::sync::OwnedSemaphorePermit>,
    _global: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl EncryptedLogger {
    pub fn new(data_dir: &str, crypto: Arc<CryptoManager>) -> Self {
        Self {
            data_dir: data_dir.to_string(),
            crypto,
            seq_locks: Mutex::new(HashMap::new()),
            warned_bad_lines: Mutex::new(std::collections::HashSet::new()),
            variant_conn_dirs: tokio::sync::OnceCell::new(),
            read_slots: Arc::new(tokio::sync::Semaphore::new(LOG_READS_MAX_CONCURRENT)),
            user_read_slots: dashmap::DashMap::new(),
            reaction_log_newest: dashmap::DashMap::new(),
            conversation_locks: dashmap::DashMap::new(),
            clear_gates: dashmap::DashMap::new(),
            rx_pruned: dashmap::DashMap::new(),
            hidden_newest: dashmap::DashMap::new(),
            unsynced: dashmap::DashMap::new(),
            write_seq: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The key of one conversation in hidden_newest (account, network, ASCII-folded target:
    /// case variants are read as one conversation).
    fn hidden_key(username: &str, conn_id: &str, target: &str) -> Option<String> {
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        Some(format!("{}\n{}\n{}", username, encode_path_component(conn_id).ok()?, encode_path_component(target).ok()?.to_ascii_lowercase()))
    }
    fn note_hidden_newest(&self, key: Option<String>, id: u64) {
        let Some(key) = key else { return };
        if self.hidden_newest.len() > 16_384 { self.hidden_newest.clear(); }
        let mut entry = self.hidden_newest.entry(key).or_insert(0);
        if *entry < id { *entry = id; }
    }

    /// The writer lock of one conversation (see `conversation_locks`). Case variants of a
    /// nick or channel share it (their directories are read as one conversation). Unused
    /// locks are dropped once the map grows.
    fn clear_gate(&self, username: &str) -> Arc<tokio::sync::RwLock<()>> {
        self.clear_gates.entry(username.to_string()).or_insert_with(|| Arc::new(tokio::sync::RwLock::new(()))).clone()
    }

    /// Clear All Data (main.rs): no line of the account is written while this is held, so the
    /// position taken under it, and the deletions made under it, are one boundary.
    pub(crate) async fn hold_appends(&self, username: &str) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        self.clear_gate(username).write_owned().await
    }

    fn conversation_lock(&self, username: &str, enc_conn: &str, enc_target: &str) -> Arc<Mutex<()>> {
        let key = format!("{}\n{}\n{}", username, enc_conn, conversation_lock_name(enc_target));
        if self.conversation_locks.len() > 4096 {
            self.conversation_locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        self.conversation_locks.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))).clone()
    }

    /// r4 C1-6: wait for a per-account, then a process-wide history-read slot (always in
    /// that order, so no two readers can hold them crosswise).
    /// Tests: holds the conversation's writer (as a write in progress would).
    #[cfg(test)]
    pub(crate) async fn hold_writer_for_tests(&self, username: &str, conn_id: &str, target: &str) -> tokio::sync::OwnedMutexGuard<()> {
        self.conversation_lock(username, &encode_path_component(conn_id).unwrap(), &encode_path_component(target).unwrap()).lock_owned().await
    }

    /// Tests: takes every read slot of the account (reads wait for them until it is dropped).
    #[cfg(test)]
    pub(crate) async fn hold_read_slots_for_tests(&self, username: &str) -> Vec<Box<dyn std::any::Any + Send>> {
        let mut slots: Vec<Box<dyn std::any::Any + Send>> = Vec::new();
        for _ in 0..LOG_READS_PER_USER { slots.push(Box::new(self.read_slot(username).await)); }
        slots
    }

    async fn read_slot(&self, username: &str) -> ReadSlot {
        let user_sem = self.user_read_slots.entry(username.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(LOG_READS_PER_USER)))
            .clone();
        let user = user_sem.acquire_owned().await.ok();
        let global = self.read_slots.clone().acquire_owned().await.ok();
        ReadSlot { _user: user, _global: global }
    }

    /// The (lazily scanned) map of non-canonical conn dirs, see `variant_conn_dirs`.
    async fn variant_map(&self) -> &std::sync::Mutex<HashMap<String, Vec<String>>> {
        self.variant_conn_dirs.get_or_init(|| async {
            let mut map: HashMap<String, Vec<String>> = HashMap::new();
            let root = PathBuf::from(&self.data_dir).join("logs");
            if let Ok(mut rd) = tokio::fs::read_dir(&root).await {
                while let Ok(Some(e)) = rd.next_entry().await {
                    let Some(name) = e.file_name().to_str().map(str::to_string) else { continue };
                    if !e.file_type().await.map(|t| t.is_dir()).unwrap_or(false) { continue; }
                    if let Some(canon) = crate::auth::validate_uuid(&name) {
                        if canon != name { map.entry(canon).or_default().push(name); }
                    }
                }
            }
            std::sync::Mutex::new(map)
        }).await
    }

    /// Every on-disk conn dir name that holds history for `conn_id`: the encoded id
    /// itself, its canonical lower-case spelling (if `conn_id` is a UUID), and any
    /// legacy re-cased variants (F2). For a canonical id with no variants this is
    /// exactly `[encode_path_component(conn_id)]`, i.e. unchanged behaviour.
    async fn conn_dir_names(&self, conn_id: &str) -> Result<Vec<String>> {
        let primary = encode_path_component(conn_id)?;
        let mut out = vec![primary];
        if let Some(canon) = crate::auth::validate_uuid(conn_id) {
            if !out.contains(&canon) { out.push(canon.clone()); }
            let variants = self.variant_map().await.lock()
                .map(|m| m.get(&canon).cloned().unwrap_or_default())
                .unwrap_or_default();
            for v in variants {
                if !out.contains(&v) { out.push(v); }
            }
        }
        Ok(out)
    }

    pub fn data_dir(&self) -> &str { &self.data_dir }

    /// Fetch (or lazily create) the per-user sequence lock. The global map lock
    /// is held only for this cheap lookup, never across FS I/O.
    async fn user_seq_lock(&self, username: &str) -> Arc<Mutex<u64>> {
        let mut map = self.seq_locks.lock().await;
        map.entry(username.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(0)))
            .clone()
    }

    /// Get next message ID for a user (loads from disk on first call per session).
    ///
    /// Locking is sharded per user (#53): we take the user's own lock, do all
    /// disk work under it, then release. A stall on one user's disk only blocks
    /// that user's id issuance, not the whole process.
    async fn next_id(&self, username: &str) -> u64 {
        let lock = self.user_seq_lock(username).await;
        let mut cur = lock.lock().await;
        if *cur == 0 {
            let path = self.seq_path(username);
            match tokio::fs::read_to_string(&path).await {
                Ok(content) => match content.trim().parse::<u64>() {
                    Ok(v) => *cur = v,
                    Err(e) => {
                        // #50: don't silently reset to 0 on a corrupt .seq file —
                        // that would re-issue already-used ids. Recover the high
                        // water mark by scanning the user's existing logs.
                        tracing::warn!(
                            "Corrupt .seq for {} ({}): recovering max id from logs",
                            username, e
                        );
                        *cur = self.recover_max_id(username).await;
                    }
                },
                Err(_) => {
                    // No .seq yet: this could be a fresh user OR a lost counter
                    // file with logs still on disk. Recover from logs to be safe.
                    *cur = self.recover_max_id(username).await;
                }
            }
        }
        *cur += 1;
        let id = *cur;
        // Persist the counter while STILL holding the (per-user) lock. If the
        // write happened after releasing it, two concurrent callers for the same
        // user could persist out of order — writing N then N-1 — leaving the
        // on-disk value below the max id actually issued; after a restart next_id
        // would reload the stale value and re-issue ids, breaking the monotonic
        // msg_id invariant the sync/dedup logic relies on. The write is a few
        // bytes and is done atomically (#50: tmp + rename).
        let path = self.seq_path(username);
        if let Some(parent) = path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        if let Err(e) = atomic_write(&path, id.to_string().as_bytes()).await {
            tracing::error!("Failed to persist .seq for {}: {}", username, e);
        }
        drop(cur);
        id
    }

    /// Scan the caller's OWN existing logs and return the maximum msg_id seen
    /// (0 if there are none). Used to recover the sequence counter when the
    /// `.seq` file is missing or corrupt (#50). L10: this recovers the max *logged*
    /// id — an id that was issued (via next_id) but whose append FAILED before any
    /// line was written leaves no on-disk record, so it can be re-issued. That is
    /// harmless (no on-disk row exists to collide with); the guarantee is only that
    /// we never re-issue an id that actually made it to disk.
    ///
    /// #10: the logs tree is namespaced only by conn_id (a UUID), never by
    /// username, so a blind walk of `logs/` would read and attempt to AES-GCM
    /// decrypt EVERY tenant's history — an unbounded cross-tenant decrypt sweep
    /// (DoS) and a timing oracle for the whole corpus size. Recovery is therefore
    /// scoped to THIS user's own conn_ids (their saved networks live at
    /// `networks/<user>/<conn_id>.json`) and capped at MAX_DECRYPT_LINES decrypt
    /// attempts, scanning newest-first so the highest (most recent) id is seen
    /// before the cap can cut the scan short. Reachable history all lives under a
    /// current network, so scoping never lowers the recovered max for data the
    /// client can still request; only unreachable logs of deleted networks are
    /// skipped, and re-issuing their ids is harmless (nothing reachable collides).
    async fn recover_max_id(&self, username: &str) -> u64 {
        let logs_root    = PathBuf::from(&self.data_dir).join("logs");
        // Raw username matches how networks/<user>/ is created in main.rs; it is
        // validated (is_safe_username) at the auth boundary before reaching here.
        let networks_dir = PathBuf::from(&self.data_dir).join("networks").join(username);

        // Gather the day files of ONLY this user's own conn_ids.
        let mut day_files: Vec<PathBuf> = Vec::new();
        let mut nets = match tokio::fs::read_dir(&networks_dir).await {
            Ok(rd) => rd,
            Err(_) => return 0,
        };
        while let Ok(Some(net_entry)) = nets.next_entry().await {
            let net_path = net_entry.path();
            // Only "<conn_id>.json" config files name a conn_id (skip .tmp etc).
            if !net_path.extension().map(|x| x == "json").unwrap_or(false) { continue; }
            let conn_id = match net_path.file_stem().and_then(|s| s.to_str()) {
                Some(s) => s.to_string(),
                None => continue,
            };
            // Resolve the exact dir append() writes to for this conn_id. For a UUID
            // this is an identity mapping; a non-UUID stem simply encodes to a dir
            // that doesn't exist, so it can never escape logs/.
            // F2: include legacy re-cased variant dirs of this conn_id, so ids that
            // live only there still count toward the recovered high-water mark.
            let conn_names = match self.conn_dir_names(&conn_id).await {
                Ok(v) => v,
                Err(_) => continue,
            };
            for conn_name in conn_names {
                let conn_dir = logs_root.join(conn_name);
                let mut targets = match tokio::fs::read_dir(&conn_dir).await {
                    Ok(rd) => rd,
                    Err(_) => continue,
                };
                while let Ok(Some(target_entry)) = targets.next_entry().await {
                    let target_path = target_entry.path();
                    if !target_path.is_dir() { continue; }
                    let mut days = match tokio::fs::read_dir(&target_path).await {
                        Ok(rd) => rd,
                        Err(_) => continue,
                    };
                    while let Ok(Some(day_entry)) = days.next_entry().await {
                        let p = day_entry.path();
                        // Hidden rows (`.rx`) take ids from the same sequence.
                        if p.extension().map(|x| x == "log" || x == RX_EXT).unwrap_or(false) {
                            day_files.push(p);
                        }
                    }
                }
            }
        }

        // Newest date first: file names are "YYYY-MM-DD.log", so lexicographic
        // order == chronological order. ids are monotonic per user, so the newest
        // file holds the highest id — scanning newest-first guarantees the max is
        // seen before the MAX_DECRYPT_LINES cap can stop the scan short.
        day_files.sort_by(|a, b| {
            let an = a.file_name().map(|n| n.to_os_string()).unwrap_or_default();
            let bn = b.file_name().map(|n| n.to_os_string()).unwrap_or_default();
            an.cmp(&bn)
        });

        let mut max_id: u64 = 0;
        let mut scanned: usize = 0;
        'outer: for p in day_files.iter().rev() {
            // #11: reconstruct the AAD from the on-disk directory names (the
            // encoded conn/target that append() bound the line to) plus the
            // date-named file, so AAD-bound lines decrypt and count toward
            // max_id; pre-#11 lines fall back to a plain decrypt.
            let aad        = file_aad(p);
            // #F21: bounded streaming read of the newest lines instead of
            // read_to_string materializing the whole day file.
            let enc_lines = read_recent_lines(p, MAX_DECRYPT_LINES).await;
            for enc_line in enc_lines.iter().rev() {
                if scanned >= MAX_DECRYPT_LINES { break 'outer; }
                scanned += 1;
                if let Ok(plain) = self.decrypt_log_line(username, enc_line, &aad).await {
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&plain) {
                        let id = v["id"].as_u64().unwrap_or(0);
                        if id > max_id { max_id = id; }
                    }
                }
            }
        }
        max_id
    }

    fn seq_path(&self, username: &str) -> PathBuf {
        PathBuf::from(&self.data_dir)
            .join("logs")
            .join(format!(".seq_{}", sanitize_username(username)))
    }

    /// Append a message to the log; returns the assigned msg_id, or 0 if the
    /// message was NOT logged.
    ///
    /// 0 reliably means "not written" (#51): we only return a non-zero id once
    /// the line has actually been encrypted, written, AND flushed to disk. Any
    /// failure along the way (locked vault, bad target, encrypt error, open/
    /// write/flush error) logs the cause and returns 0 so the caller doesn't
    /// hand out an id for a message that isn't in the log.
    pub async fn append(
        &self, username: &str, conn_id: &str, target: &str,
        ts: i64, from: &str, text: &str, kind: &str,
    ) -> u64 {
        self.append_irc_line(username, conn_id, target, ts, from, text, kind, None, None, None).await
    }

    /// FB2-5-6: the kind a bot's automatic reply to someone else's message (an AI reply to a
    /// private message, a help reply, a tell) is handed to the log with. It is written as an
    /// ordinary `privmsg` (shown as before) marked `"bot":true`, so that `has_user_line` does
    /// not take it for the user writing to that person.
    pub(crate) const BOT_REPLY_KIND: &'static str = "privmsg\u{1f}bot-reply";

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn append_irc_line(
        &self, username: &str, conn_id: &str, target: &str,
        ts: i64, from: &str, text: &str, kind: &str,
        irc_recipient: Option<&str>, irc_network: Option<&str>, pm_prefix: Option<&str>,
    ) -> u64 {
        self.append_checked(username, conn_id, target, ts, from, text, kind, irc_recipient, irc_network, pm_prefix, None).await.unwrap_or(0)
    }

    /// append_irc_line, saying why a line was not written. `reaction_row`: a browser's result
    /// for the encrypted reaction kept as that hidden row: written only while that row is in
    /// the conversation, checked under the same writer lock the append takes (Clear History
    /// takes it too), so a result never outlives its reaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn append_checked(
        &self, username: &str, conn_id: &str, target: &str,
        ts: i64, from: &str, text: &str, kind: &str,
        irc_recipient: Option<&str>, irc_network: Option<&str>, pm_prefix: Option<&str>,
        reaction_row: Option<u64>,
    ) -> std::result::Result<u64, AppendRefused> {
        use AppendRefused::NotWritten;
        if !self.crypto.is_unlocked(username).await { return Err(NotWritten); }
        // (Never across a Clear All Data: hold_appends.)
        let gate = self.clear_gate(username);
        let _gate = gate.read().await;
        // F2: a network UUID is always logged under its canonical (lower-case)
        // spelling, so no new re-cased `logs/<Variant>/` dir can ever be created.
        // Identity for every id the server generates (they are already lower-case).
        let canon_conn = crate::auth::validate_uuid(conn_id);
        let conn_id: &str = canon_conn.as_deref().unwrap_or(conn_id);
        // Only log to a path the read/delete side can actually reach. We now
        // WRITE using encode_path_component (a disambiguating, collision-free
        // encoding — see #52), and the reader validates the same way; reject
        // anything that can't be addressed.
        if encode_path_component(conn_id).is_err() || encode_path_component(target).is_err() {
            return Err(NotWritten);
        }
        let hidden = is_hidden_kind(kind);
        // A hidden row goes in the file of the day the server received it (its byte budget is
        // counted by those dates), whatever time its IRC line carries.
        let path = self.log_path(conn_id, target, if hidden { chrono::Utc::now().timestamp() } else { ts }, kind);
        // Bind the ciphertext to conn/target/date so it can't be relocated
        // between log files and still decrypt (#11). Encoded components + the
        // date-named file match exactly what the reader reconstructs.
        let enc_conn   = encode_path_component(conn_id).unwrap_or_else(|_| "_".to_string());
        let enc_target = encode_path_component(target).unwrap_or_else(|_| "_".to_string());
        let aad        = file_aad(&path);
        // One writer per conversation: the id is taken and the line written under the same
        // lock, so ids reach the disk in order within the conversation (conversation_lock).
        let lock = self.conversation_lock(username, &enc_conn, &enc_target);
        let _writer = lock.lock().await;
        // A hidden row (encrypted reaction, see is_hidden_kind) never starts a conversation:
        // it is kept only beside messages already logged (checked under the lock Clear History
        // takes, so it never brings a cleared conversation back), within its byte budget.
        if hidden {
            // (Its messages may be only in a directory of an older format: the same rules as for
            // reading its history tell whether the chat is logged, codex-rx16.)
            if !conversation_dir_exists(&path).await && !self.has_history(conn_id, target).await { return Err(NotWritten); }
            if let Some(row) = reaction_row {
                if !self.hidden_reaction_exists(username, conn_id, target, row).await { return Err(AppendRefused::Missing); }
            }
            if !self.rx_room(&path).await { return Err(AppendRefused::Full); }
        }
        let id = self.next_id(username).await;
        #[cfg(test)]
        if username == "slow-appends" && TEST_SLOW_APPENDS.load(std::sync::atomic::Ordering::Relaxed) && id % 3 == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        let (kind, bot_reply) = if kind == Self::BOT_REPLY_KIND { ("privmsg", true) } else { (kind, false) };
        let mut record = serde_json::json!({ "id": id, "ts": ts, "from": from, "text": text, "kind": kind });
        if bot_reply { record["bot"] = serde_json::Value::Bool(true); }
        if let Some(nick) = irc_recipient { record["irc_recipient"] = serde_json::Value::String(nick.into()); }
        if let Some(name) = irc_network { record["irc_network"] = serde_json::Value::String(name.into()); }
        if let Some(prefix) = pm_prefix { record["pm_prefix"] = serde_json::Value::String(prefix.into()); }
        let plaintext = record.to_string();
        let enc = match self.crypto.encrypt_aad(username, plaintext.as_bytes(), &aad).await {
            Ok(enc) => enc,
            Err(e) => {
                tracing::error!("Log encrypt failed for {}: {}", username, e);
                return Err(NotWritten);
            }
        };
        // (The nearest directory that exists before this write: a new file's name, and every
        // directory made for it, are synced into it below.)
        let mut existing = path.parent().map(Path::to_path_buf);
        while let Some(dir) = existing.as_mut() {
            if tokio::fs::metadata(&dir).await.is_ok() || !dir.pop() { break; }
        }
        if let Some(parent) = path.parent() {
            if let Err(e) = tokio::fs::create_dir_all(parent).await {
                tracing::error!("Log dir create failed ({:?}): {}", parent, e);
                return Err(NotWritten);
            }
        }
        let new_file = tokio::fs::metadata(&path).await.is_err();
        let mut file = match tokio::fs::OpenOptions::new()
            .create(true).append(true).open(&path).await
        {
            Ok(f) => f,
            Err(e) => {
                tracing::error!("Log open failed ({:?}): {}", path, e);
                return Err(NotWritten);
            }
        };
        if let Err(e) = file.write_all(format!("{}\n", enc).as_bytes()).await {
            tracing::error!("Log write failed ({:?}): {}", path, e);
            return Err(NotWritten);
        }
        if let Err(e) = file.flush().await {
            tracing::error!("Log flush failed ({:?}): {}", path, e);
            return Err(NotWritten);
        }
        // A hidden row's id is handed to the browsers as soon as it is written (a live event,
        // a result's binding): it is on disk first, so no power loss can take back a row a
        // browser already counts as there. An ordinary line's file is synced before a position
        // that names it is handed out (committed_upto).
        if hidden {
            if let Err(e) = file.sync_data().await {
                tracing::error!("Log sync failed ({:?}): {}", path, e);
                return Err(NotWritten);
            }
        } else {
            // (The write's number: a sync clears the mark only when nothing was written since.)
            if self.unsynced.len() > 16_384 { self.unsynced.clear(); }
            let seq = self.write_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            self.unsynced.insert(path.clone(), seq);
        }
        drop(file);
        // A new day file (and any directory made for it): its name is synced into its directory
        // before its id is reported, so no power loss takes back a file whose lines a position
        // handed out later names (committed_upto syncs only file contents).
        if new_file {
            let mut dir = path.parent().map(Path::to_path_buf);
            while let Some(d) = dir {
                if d.as_os_str().is_empty() { break; }
                let synced = async { tokio::fs::File::open(&d).await?.sync_all().await }.await;
                if let Err(e) = synced {
                    tracing::error!("Log dir sync failed ({:?}): {}", d, e);
                    return Err(NotWritten);
                }
                if existing.as_deref() == Some(d.as_path()) { break; }
                dir = d.parent().map(Path::to_path_buf);
            }
        }
        if hidden {
            self.note_hidden_newest(Self::hidden_key(username, conn_id, target), id);
            self.prune_rx_files(&path).await;
        }
        // Only now is the line durably appended — safe to report its id.
        Ok(id)
    }

    /// Whether the conversation of `written` (a hidden-row file) has room for another hidden
    /// row: all its `.rx` files together below RX_BUDGET_BYTES, after its oldest days (never
    /// today's) are given up for room. Call under the conversation's writer lock.
    async fn rx_room(&self, written: &Path) -> bool {
        let Some(dir) = written.parent() else { return false };
        let today = chrono::Utc::now().date_naive().to_string();
        let mut days: Vec<(String, PathBuf, u64)> = Vec::new();
        let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return true };
        while let Ok(Some(e)) = rd.next_entry().await {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some(RX_EXT) { continue; }
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()).map(str::to_string) else { continue };
            let len = e.metadata().await.map(|m| m.len()).unwrap_or(0);
            if is_day_stem(&stem) { days.push((stem, p, len)); }
        }
        days.sort();
        let mut total: u64 = days.iter().map(|d| d.2).sum();
        for (stem, p, len) in &days {
            if total < RX_BUDGET_BYTES || *stem >= today { break; }
            if tokio::fs::remove_file(p).await.is_ok() { total = total.saturating_sub(*len); }
        }
        total < RX_BUDGET_BYTES
    }

    /// Retention of hidden rows on disk: a conversation's `.rx` files older than
    /// RX_RETENTION_DAYS are deleted (here when a hidden row is written there, at most once a
    /// day per conversation; and by sweep_expired_rx for every conversation, also the quiet
    /// ones). Past RX_BUDGET_BYTES the oldest days go too (never today's). Day logs are never
    /// touched.
    async fn prune_rx_files(&self, written: &Path) {
        let Some(dir) = written.parent() else { return };
        let today = chrono::Utc::now().date_naive();
        let stamp = today.to_string();
        let checked = self.rx_pruned.get(dir).is_some_and(|d| *d == stamp);
        if !checked {
            if self.rx_pruned.len() > 4096 { self.rx_pruned.clear(); }
            self.rx_pruned.insert(dir.to_path_buf(), stamp.clone());
            prune_rx_dir(dir, &(today - chrono::Duration::days(RX_RETENTION_DAYS)).to_string()).await;
        }
        // The budget, at every write.
        let mut days: Vec<(String, PathBuf, u64)> = Vec::new();
        let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return };
        while let Ok(Some(e)) = rd.next_entry().await {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some(RX_EXT) { continue; }
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()).map(str::to_string) else { continue };
            let len = e.metadata().await.map(|m| m.len()).unwrap_or(0);
            if is_day_stem(&stem) { days.push((stem, p, len)); }
        }
        days.sort();
        let mut total: u64 = days.iter().map(|d| d.2).sum();
        for (stem, p, len) in &days {
            if total <= RX_BUDGET_BYTES || *stem >= stamp { break; }
            if tokio::fs::remove_file(p).await.is_ok() { total = total.saturating_sub(*len); }
        }
    }

    /// Whether the conversation (logged under `target`) can take another hidden row: all its
    /// `.rx` files together are below RX_BUDGET_BYTES once its oldest days are given up (the
    /// same rule the append checks under the writer lock, rx_room).
    pub(crate) async fn hidden_budget_ok(&self, conn_id: &str, target: &str) -> bool {
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        let path = self.log_path(conn_id, target, chrono::Utc::now().timestamp(), SEALED_REACTION_KIND);
        self.rx_room(&path).await
    }

    /// Retention for every conversation, also the quiet ones: deletes all `.rx` files older
    /// than RX_RETENTION_DAYS (file names only: no vault needed). Run at start and then
    /// every few hours (main.rs). Returns how many were deleted.
    /// Every conversation that has history on this server, as (network id, name): what the
    /// sweep of the accounts' encrypted-reaction records keeps (main.rs).
    /// None when one could not be named (a directory whose name is a hash of a long name, or
    /// unreadable): then the sweep removes nothing (codex-rx9).
    pub(crate) async fn conversations(&self) -> Option<Vec<(String, String)>> {
        let mut out = Vec::new();
        // (A listing that fails part way is not complete: None, codex-rx10.)
        let mut conns = match tokio::fs::read_dir(PathBuf::from(&self.data_dir).join("logs")).await {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(out),
            Err(_) => return None,
        };
        while let Some(conn) = conns.next_entry().await.ok()? {
            let Some(conn_id) = conn.file_name().to_str().and_then(crate::auth::validate_uuid) else { continue };
            let mut targets = tokio::fs::read_dir(conn.path()).await.ok()?;
            while let Some(t) = targets.next_entry().await.ok()? {
                if !t.file_type().await.ok()?.is_dir() { continue; }
                let name = t.file_name().to_str().and_then(decode_path_component)?;
                // (A long name's directory holds a hash of it, not the name: not one this knows.)
                if encode_path_component(&name).ok().as_deref() != t.file_name().to_str() { return None; }
                out.push((conn_id.clone(), name));
            }
        }
        Some(out)
    }

    pub async fn sweep_expired_rx(&self) -> usize {
        let cutoff = (chrono::Utc::now().date_naive() - chrono::Duration::days(RX_RETENTION_DAYS)).to_string();
        let mut deleted = 0;
        let Ok(mut conns) = tokio::fs::read_dir(PathBuf::from(&self.data_dir).join("logs")).await else { return 0 };
        while let Ok(Some(conn)) = conns.next_entry().await {
            if !conn.file_type().await.is_ok_and(|t| t.is_dir()) { continue; }
            let Ok(mut targets) = tokio::fs::read_dir(conn.path()).await else { continue };
            while let Ok(Some(t)) = targets.next_entry().await {
                if t.file_type().await.is_ok_and(|ty| ty.is_dir()) { deleted += prune_rx_dir(&t.path(), &cutoff).await; }
            }
        }
        deleted
    }

    /// Discover recent incoming PMs without sending any message bodies. Only
    /// records bound to their original network, conversation and day qualify.
    pub(crate) async fn recent_private_threads(&self, username: &str, conn_id: &str) -> std::io::Result<Vec<crate::PrivateThread>> {
        let Ok(conn) = encode_path_component(conn_id) else { return Ok(Vec::new()) };
        let mut dirs = match tokio::fs::read_dir(Path::new(&self.data_dir).join("logs").join(conn)).await {
            Ok(dirs) => dirs,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let _slot = self.read_slot(username).await;
        let now = chrono::Utc::now();
        let cutoff = now - chrono::Duration::days(2);
        let names: Vec<_> = (0..=2).map(|offset| {
            let day = (now - chrono::Duration::days(offset)).date_naive();
            format!("{day}.log")
        }).collect();
        let mut paths = Vec::new();
        // Scan names before charging the smaller budget for PM directories.
        let mut candidates = 0;
        for _ in 0..16384 {
            let Some(dir) = dirs.next_entry().await? else { break };
            // Exclude channel, status, and overflow directories before opening files.
            let name = dir.file_name();
            let Some(name) = name.to_str() else { continue };
            if ["_23", "_26", "_2B", "_21", "_2A"].iter().any(|prefix| name.starts_with(prefix))
                || !dir.file_type().await.is_ok_and(|ty| ty.is_dir())
            { continue; }
            if candidates == 4096 { break; }
            candidates += 1;
            for name in &names {
                let path = dir.path().join(name);
                if let Ok(md) = tokio::fs::symlink_metadata(&path).await {
                    if md.is_file() {
                        if let Ok(at) = md.modified() { paths.push((at, path)); }
                    }
                }
            }
        }
        paths.sort_unstable_by(|a,b| b.0.cmp(&a.0));
        let mut found = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (_, path) in paths.into_iter().take(96) {
            let Some(dir) = path.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str()) else { continue };
            if seen.contains(dir) { continue; }
            let aad = file_aad(&path);
            let mut lines = BudgetLines::open(&path, 16, 64 * 1024).await;
            while let Some(enc) = lines.next().await {
                let Ok(plain) = self.crypto.decrypt_aad(username, &enc, &aad).await else { continue };
                let Ok(record) = serde_json::from_slice::<serde_json::Value>(&plain) else { continue };
                let (Some(nick), Some(prefix), Some(ts)) =
                    (record["from"].as_str(), record["pm_prefix"].as_str(), record["ts"].as_i64())
                    else { continue };
                if ts < cutoff.timestamp()
                    || !matches!(record["kind"].as_str(), Some("privmsg" | "action"))
                    || record["text"].as_str().is_none_or(|text| text.starts_with("[e2ex3dh]"))
                    || !crate::is_plausible_target(nick) || nick.starts_with(['#', '&', '+', '!', '*'])
                    || !encode_path_component(nick).is_ok_and(|encoded| encoded == dir)
                { continue; }
                seen.insert(dir.to_owned());
                found.push(crate::PrivateThread { nick: nick.to_owned(), prefix: prefix.to_owned(), ts });
                break;
            }
            if found.len() == 32 { break; }
        }
        Ok(found)
    }

    /// Whether the private conversation with `nick` has, among its newest `scan` lines, a
    /// message (privmsg or action) that `nick` did not write: in a private conversation's log
    /// that is the user's own (e2e_bridge::talked_to). Notices don't count (PM protection's
    /// automatic "messages turned off" reply is one), nor do the bot's automatic replies
    /// (FB2-5-6, BOT_REPLY_KIND). False when it can't be read (vault locked, no history).
    pub(crate) async fn has_user_line(&self, username: &str, conn_id: &str, nick: &str, scan: usize) -> bool {
        if nick.is_empty() || nick.starts_with(['#', '&', '+', '!', '*']) { return false; }
        let Ok(lines) = self.read_logs(username, conn_id, nick, scan).await else { return false };
        // Round 2 (FB2-5-6): a copy of a bot reply that comes back from IRC (a bouncer's
        // playback, a self-message) is logged again without the mark: the same text as a
        // marked line in this conversation is the bot's too.
        let bot: std::collections::HashSet<&str> = lines.iter().filter(|l| l.bot).map(|l| l.text.as_str()).collect();
        lines.iter().any(|l| matches!(l.kind.as_str(), "privmsg" | "action") && !l.bot && !bot.contains(l.text.as_str())
            && !l.from.is_empty() && !l.from.starts_with('*') && !l.from.eq_ignore_ascii_case(nick))
    }

    pub async fn read_logs(&self, username: &str, conn_id: &str, target: &str, limit: usize) -> Result<Vec<LogLine>> {
        self.read_logs_view(username, conn_id, target, limit, None).await
    }

    /// read_logs, optionally keeping only one side of the shared "status" log (see
    /// StatusView). None = every line, as before.
    pub async fn read_logs_view(&self, username: &str, conn_id: &str, target: &str, limit: usize, view: Option<StatusView>) -> Result<Vec<LogLine>> {
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let _slot = self.read_slot(username).await; // r4 C1-6
        // Tail read: only the most-recent `limit` lines are wanted, so read
        // newest-first and stop early instead of decrypting the full history (#12).
        let safe_limit = limit.min(MAX_DECRYPT_LINES);
        self.read_tail(username, conn_id, target, safe_limit, MAX_DECRYPT_LINES, None, view).await
    }

    /// Return un-synced messages (id > after_id) for a target, OLDEST-first in
    /// the result, bounded to MAX_DECRYPT_LINES decrypt/parse ops per call (for
    /// sync).
    ///
    /// #F3: the prior version iterated EVERY day file and decrypted+JSON-parsed
    /// EVERY line on each Sync — only the heap SIZE was capped (bounding memory,
    /// not the decrypt/parse/read work). A client sending after_id=0 skipped
    /// nothing, forcing an unbounded per-request decrypt sweep (CPU/disk DoS).
    /// We now scan NEWEST-first and stop after MAX_DECRYPT_LINES scanned lines,
    /// returning the most-recent bounded window of un-synced (id > after_id)
    /// lines regardless of after_id, sorted oldest→newest — the ordering main.rs
    /// Sync (~3432) and the frontend appendSyncLines expect.
    ///
    /// For a normal sync (the client advances after_id to the largest id it has,
    /// so the gap is small) the newest-first scan reaches the file(s) holding the
    /// un-synced tail and skips fully-synced older files via a one-line probe,
    /// so the ENTIRE gap is returned with no hole. A backlog exceeding
    /// MAX_DECRYPT_LINES un-synced lines returns the newest cap-sized window; the
    /// remaining older tail is not delivered in that single response (the price
    /// of bounding per-request work — see caveat in #F3).
    pub async fn read_logs_since(&self, username: &str, conn_id: &str, target: &str, after_id: u64) -> Result<Vec<LogLine>> {
        self.read_logs_since_view(username, conn_id, target, after_id, None).await
    }

    /// read_logs_since with an optional StatusView filter.
    pub async fn read_logs_since_view(&self, username: &str, conn_id: &str, target: &str, after_id: u64, view: Option<StatusView>) -> Result<Vec<LogLine>> {
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let _slot = self.read_slot(username).await; // r4 C1-6

        let day_files = self.day_files(conn_id, target).await?;

        let mut collected: Vec<LogLine> = Vec::new();
        let mut scanned: usize = 0;
        let mut reply_bytes: usize = 0;
        // Iterate day files newest-first so the bounded window is the most-recent
        // un-synced tail.
        'outer: for path in day_files.iter().rev() {
            // #11/#F7: derive the AAD from the file's ACTUAL parent (target) and
            // grandparent (conn) directory names — NOT the re-encoded target — so
            // lines under BOTH the new-scheme dir (encode_path_component) and the
            // legacy dir (sanitize_lossy) decrypt. Re-encoding here builds the
            // wrong AAD for legacy-dir files and silently drops them; recover_max_id
            // already derives AAD this way.
            let date       = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let enc_target = path.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()).unwrap_or("");
            let enc_conn   = path.parent().and_then(|d| d.parent()).and_then(|d| d.file_name()).and_then(|s| s.to_str()).unwrap_or("");
            let aad        = log_aad(enc_conn, enc_target, date);

            // #F21: stream the file's most-recent lines with a bounded buffer
            // instead of read_to_string materializing a whole (possibly huge)
            // day file in RAM.
            // r4 C1-6: read backward and lazily — first only the probe window below, the
            // rest only if this file holds un-synced lines (every Sync probes every older
            // day file, which used to read each of them from start to end).
            let mut lines = BudgetLines::open(path, MAX_DECRYPT_LINES, MAX_READ_BYTES).await;
            let mut enc_lines: Vec<String> = Vec::new();   // newest first
            while enc_lines.len() < 32 {
                match lines.next().await { Some(l) => enc_lines.push(l), None => break }
            }

            // Skip a fully-synced file (max id <= after_id) after a cheap probe. NOTE: append()
            // serializes id issuance but NOT the encrypt+write, so under concurrent same-target
            // appends the highest id can be written a few lines before the physical end — the
            // last line is NOT reliably the file's max id. Trusting only the last line could skip
            // a file that still holds an un-synced higher id, permanently dropping it. So take the
            // max id over the last few lines (well above realistic reorder depth, which is bounded
            // by same-target append concurrency) and skip only if THAT max is <= after_id. On
            // decrypt/parse failure fall through to a full scan (correctness over speed). #F3-regression.
            let probe_n = enc_lines.len().min(32);
            let mut probe_max: Option<u64> = None;
            for enc in enc_lines.iter().take(probe_n) {
                if let Ok(plain) = self.decrypt_log_line(username, enc, &aad).await {
                    if let Some(line) = Self::parse_line(&plain) {
                        probe_max = Some(probe_max.map_or(line.id, |m| m.max(line.id)));
                    }
                }
            }
            if let Some(m) = probe_max {
                if m <= after_id { continue; }
            }

            // Scan this file newest-first; stop at the global scan cap (#F3).
            // (The probed lines first, then the rest of the file, still backward.)
            // r4 C1-6: and stop this file once SYNC_SYNCED_RUN consecutive lines are
            // already synced (id <= after_id): ids are issued in order and the write
            // reorder depth is the number of concurrent appends to one target (see the
            // probe note above), so nothing un-synced lies further back — the scan used to
            // continue through the whole 50,000-line / 16 MiB window on every Sync.
            let mut probed = enc_lines.into_iter();
            let mut synced_run = 0usize;
            loop {
                let Some(enc_line) = (match probed.next() { Some(l) => Some(l), None => lines.next().await }) else { break };
                let enc_line = &enc_line;
                if scanned >= MAX_DECRYPT_LINES { break 'outer; }
                scanned += 1;
                match self.decrypt_log_line(username, enc_line, &aad).await {
                    Ok(plain) => {
                        if let Some(line) = Self::parse_line(&plain) {
                            if line.id > after_id {
                                synced_run = 0;
                            } else {
                                synced_run += 1;
                                if synced_run >= SYNC_SYNCED_RUN { break; }
                            }
                            if line.id > after_id && view.map_or(true, |v| v.keeps(&line)) && shown(&line) {
                                // r3 C1-3: newest-first, so the byte cut keeps the newest
                                // un-synced lines (same shape as the scan cap above).
                                reply_bytes += line_cost(&line);
                                collected.push(line);
                                if reply_bytes >= MAX_REPLY_BYTES { break 'outer; }
                            }
                        }
                    }
                    Err(e) => self.warn_decrypt_failure(enc_line, &e).await,
                }
            }
        }

        // collected is newest-first; emit chronologically (ascending id). Reversed first
        // so id-less (pre-v0.3.0) lines, which all compare equal, keep file order.
        collected.reverse();
        collected.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(collected)
    }

    /// A catch-up page of the conversation's lines with `after_id < id <= upto`, the OLDEST
    /// `limit` of them (and at most MAX_REPLY_BYTES), oldest first. Every day file that can
    /// hold one is read whole (a line logged late goes to the file of its IRC date, so file
    /// dates do not follow ids). Returns (lines, covered): every line up to `covered` is in
    /// the page — `upto` when they all fit, the last one kept when the page is full — or None
    /// when the read stopped at its scan budget before every file was read (nothing beyond
    /// `after_id` can be vouched for then).
    #[allow(clippy::too_many_arguments)]
    pub async fn read_logs_after_view(&self, username: &str, conn_id: &str, target: &str, after_id: u64, upto: u64,
                                      limit: usize, view: Option<StatusView>) -> Result<(Vec<LogLine>, Option<u64>)> {
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let _slot = self.read_slot(username).await;
        let day_files = self.day_files(conn_id, target).await?;
        let mut collected: Vec<LogLine> = Vec::new();
        let mut scanned: usize = 0;
        let mut complete = true;
        'files: for path in day_files.iter().rev() {
            let date       = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let enc_target = path.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()).unwrap_or("");
            let enc_conn   = path.parent().and_then(|d| d.parent()).and_then(|d| d.file_name()).and_then(|s| s.to_str()).unwrap_or("");
            let aad        = log_aad(enc_conn, enc_target, date);
            let mut lines = BudgetLines::open(path, MAX_DECRYPT_LINES, MAX_READ_BYTES).await;
            let mut probe: Vec<String> = Vec::new();
            while probe.len() < 32 {
                match lines.next().await { Some(l) => probe.push(l), None => break }
            }
            // A file whose newest lines are all at or before after_id holds nothing newer
            // (see read_logs_since_view on write reordering).
            let mut probe_max: Option<u64> = None;
            for enc in &probe {
                if let Ok(plain) = self.decrypt_log_line(username, enc, &aad).await {
                    if let Some(line) = Self::parse_line(&plain) { probe_max = Some(probe_max.map_or(line.id, |m| m.max(line.id))); }
                }
            }
            if probe_max.is_some_and(|m| m <= after_id) { continue; }
            let mut probed = probe.into_iter();
            // A file's lines are in id order (one writer per conversation; at most a few
            // reordered in files of older versions): once PROBE_DEPTH lines in a row are at or
            // before the position, the rest of the file is older still — the read stops there,
            // so a short absence in a busy day reads only what is new (codex-rx9).
            let mut older_in_a_row = 0usize;
            let mut reached = false;
            loop {
                let Some(enc) = (match probed.next() { Some(l) => Some(l), None => lines.next().await }) else { break };
                if scanned >= MAX_DECRYPT_LINES { complete = false; break 'files; }
                scanned += 1;
                match self.decrypt_log_line(username, &enc, &aad).await {
                    Ok(plain) => {
                        if let Some(line) = Self::parse_line(&plain) {
                            if line.id <= after_id {
                                older_in_a_row += 1;
                                if older_in_a_row >= PROBE_DEPTH { reached = true; break; }
                                continue;
                            }
                            older_in_a_row = 0;
                            if line.id <= upto && view.map_or(true, |v| v.keeps(&line)) && shown(&line) {
                                collected.push(line);
                            }
                        }
                    }
                    Err(e) => self.warn_decrypt_failure(&enc, &e).await,
                }
            }
            // (Stopped at the byte cap before the file's start, and before the position: not complete.)
            if lines.truncated && !reached { complete = false; break; }
        }
        if !complete { return Ok((Vec::new(), None)); }
        collected.sort_by(|a, b| a.id.cmp(&b.id));
        let mut bytes = 0usize;
        let mut keep = collected.len().min(limit);
        for (i, line) in collected.iter().enumerate().take(keep) {
            bytes += line_cost(line);
            if bytes > MAX_REPLY_BYTES { keep = i.max(1); break; }
        }
        let covered = if keep < collected.len() { collected[keep - 1].id } else { upto };
        collected.truncate(keep);
        Ok((collected, Some(covered)))
    }

    /// The conversation's hidden rows (encrypted reactions and their results, see
    /// is_hidden_kind) with `after < id` (and `id < before` when given), oldest first: every
    /// one of them (tests and callers that need no page), see hidden_page.
    pub async fn hidden_rows(&self, username: &str, conn_id: &str, target: &str, after: u64, before: Option<u64>,
                             view: Option<StatusView>) -> Result<Vec<LogLine>> {
        Ok(self.hidden_page(username, conn_id, target, after, before, view, KeepEnd::Oldest).await?.rows)
    }

    /// One page of the conversation's hidden rows with `after < id < before`, oldest first.
    /// Read only from its `.rx` files within the retention period, under the same read slots
    /// as history. At most MAX_HIDDEN_ROWS rows and MAX_HIDDEN_BYTES go in one page: `keep`
    /// says which end (the oldest, for a catch-up that goes on from the page's end; the
    /// newest, for an older history page that goes on below it), and `cut` is then the last
    /// row the page holds at the other end (the page covers the range only up to it). A
    /// conversation's files hold at most RX_BUDGET_BYTES, which MAX_HIDDEN_SCAN lines always
    /// cover, so the page is exact. In the shared "status" log only for the view of the user
    /// named `status` (their private chat), never the server's own output.
    #[allow(clippy::too_many_arguments)]
    pub async fn hidden_page(&self, username: &str, conn_id: &str, target: &str, after: u64, before: Option<u64>,
                             view: Option<StatusView>, keep: KeepEnd) -> Result<HiddenPage> {
        // (Taken first: a lock from here on — also one unlocked again — is seen below.)
        let epoch = self.crypto.lock_epoch(username);
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        if target.eq_ignore_ascii_case("status") && view != Some(StatusView::Query) { return Ok(HiddenPage::default()); }
        // Nothing newer than the position was written since this process knows the newest.
        let key = Self::hidden_key(username, conn_id, target);
        if key.as_ref().and_then(|k| self.hidden_newest.get(k).map(|n| *n)).is_some_and(|newest| newest <= after) {
            return Ok(HiddenPage::default());
        }
        let _slot = self.read_slot(username).await;
        let files = self.rx_files(conn_id, target).await?;
        let mut rows: Vec<LogLine> = Vec::new();
        let mut scanned = 0usize;
        'files: for path in files.iter().rev() {
            let aad = file_aad(path);
            let mut lines = BudgetLines::open(path, MAX_HIDDEN_SCAN, MAX_READ_BYTES).await;
            // (A file it lists but cannot open is an error, never "no rows".)
            if lines.rev.is_none() && tokio::fs::metadata(path).await.is_ok_and(|m| m.len() > 0) { anyhow::bail!("could not read {:?}", path); }
            // A file the reader could not read to its start (past the byte cap) is not taken
            // for complete: nothing beyond `after` is vouched for then.
            let truncated = |lines: &BudgetLines| lines.truncated;
            while let Some(enc) = lines.next().await {
                if scanned >= MAX_HIDDEN_SCAN { break 'files; }
                scanned += 1;
                // (The vault locked meanwhile — on another device, perhaps unlocked again since:
                // the read stops, and covers nothing; never a page that skipped rows as if it
                // held them all, codex-rx32.)
                let plain = match self.decrypt_log_line(username, &enc, &aad).await {
                    Ok(plain) => plain,
                    Err(_) if self.crypto.lock_epoch(username) != epoch || !self.crypto.is_unlocked(username).await =>
                        anyhow::bail!("Vault locked during the read"),
                    Err(_) => continue,
                };
                let Some(line) = Self::parse_line(&plain) else { continue };
                // One writer per conversation: a file's lines are in id order, so everything
                // before an already-seen row is older still.
                if line.id <= after { break; }
                if before.is_some_and(|b| line.id >= b) || !is_hidden_kind(&line.kind) { continue; }
                if line.kind == SEALED_REACTION_KIND && line.from.is_empty() { continue; }
                rows.push(line);
            }
            if truncated(&lines) { return Ok(HiddenPage { rows: Vec::new(), cut: Some(after) }); }
        }
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        rows.dedup_by(|a, b| a.id == b.id);
        // A full read with no upper bound saw the newest row on disk (or there is none newer
        // than `after`): later catch-ups past it read nothing until a new one is written.
        if before.is_none() && scanned < MAX_HIDDEN_SCAN {
            self.note_hidden_newest(key, rows.last().map_or(after, |r| r.id.max(after)));
        }
        if keep == KeepEnd::Newest { rows.reverse(); }
        let all = rows.len();
        rows.truncate(MAX_HIDDEN_ROWS);
        let mut left = MAX_HIDDEN_BYTES;
        keep_within(&mut rows, &mut left);
        let cut = (rows.len() < all || scanned >= MAX_HIDDEN_SCAN).then(|| rows.last().map_or(after, |r| r.id));
        if keep == KeepEnd::Newest { rows.reverse(); }
        Ok(HiddenPage { rows, cut })
    }

    /// An older page's hidden rows: those among its own messages — (after, inner] — first (the
    /// newest of them when they are more than a page), then, in the room left, those after its
    /// last message up to `outer` (before the browser's oldest shown line), nearest that line
    /// first, as before: rows beyond the page never crowd out rows between its messages
    /// (codex-rx34).
    #[allow(clippy::too_many_arguments)]
    pub async fn hidden_page_around(&self, username: &str, conn_id: &str, target: &str, after: u64, inner: u64, outer: u64,
                                    view: Option<StatusView>) -> Result<HiddenPage> {
        let mut page = self.hidden_page(username, conn_id, target, after, inner.checked_add(1), view, KeepEnd::Newest).await?;
        if outer <= inner || page.cut.is_some() || page.rows.len() >= MAX_HIDDEN_ROWS { return Ok(page); }
        let rest = self.hidden_page(username, conn_id, target, inner.max(after), outer.checked_add(1), view, KeepEnd::Newest).await?;
        // (The newest of them that fit: kept from the newer end.)
        let mut more = rest.rows;
        more.reverse();
        more.truncate(MAX_HIDDEN_ROWS - page.rows.len());
        let mut left = MAX_HIDDEN_BYTES.saturating_sub(page.rows.iter().map(line_cost).sum::<usize>());
        keep_within(&mut more, &mut left);
        more.reverse();
        page.rows.extend(more);
        Ok(page)
    }

    /// The conversation's `.rx` files within the retention period, oldest date first (the
    /// directories its history is read from, never an ambiguous legacy one).
    async fn rx_files(&self, conn_id: &str, target: &str) -> Result<Vec<PathBuf>> {
        let cutoff = (chrono::Utc::now().date_naive() - chrono::Duration::days(RX_RETENTION_DAYS)).to_string();
        let mut files: Vec<PathBuf> = Vec::new();
        for dir in self.resolve_read_dirs(conn_id, target).await? {
            if dir.before.is_some() { continue; }
            // (A directory that cannot be listed is an error, never "no rows", codex-rx11.)
            let mut rd = match tokio::fs::read_dir(&dir.path).await {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            while let Some(e) = rd.next_entry().await? {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some(RX_EXT) { continue; }
                let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else { continue };
                if is_day_stem(stem) && stem >= cutoff.as_str() { files.push(p); }
            }
        }
        files.sort_by(|a, b| a.file_name().cmp(&b.file_name()).then_with(|| a.cmp(b)));
        Ok(files)
    }

    /// Whether the hidden row `row` of the conversation is an encrypted reaction (someone
    /// else's, or the place of our own) that is still kept: a result is only ever stored for
    /// one (not for a row Clear History removed, or one that never was).
    pub async fn hidden_reaction_exists(&self, username: &str, conn_id: &str, target: &str, row: u64) -> bool {
        if row == 0 || !self.crypto.is_unlocked(username).await { return false; }
        let Ok(files) = self.rx_files(conn_id, target).await else { return false };
        let _slot = self.read_slot(username).await;
        let mut scanned = 0usize;
        for path in files.iter().rev() {
            let aad = file_aad(path);
            let mut lines = BudgetLines::open(path, MAX_HIDDEN_SCAN, MAX_READ_BYTES).await;
            while let Some(enc) = lines.next().await {
                scanned += 1;
                if scanned > MAX_HIDDEN_SCAN { return false; }
                let Ok(plain) = self.decrypt_log_line(username, &enc, &aad).await else { continue };
                let Some(line) = Self::parse_line(&plain) else { continue };
                if line.id < row { break; }
                if line.id == row { return line.kind == SEALED_REACTION_KIND || line.kind == SEALED_OWN_KIND; }
            }
        }
        false
    }

    /// The newest id of the conversation whose write has finished (a committed position):
    /// every line of it with an id up to this one is on disk. Ids are taken and written under
    /// the conversation's writer lock, so once the lock was free after the account's newest
    /// id was read, nothing of this conversation up to that id is still being written. Its
    /// files are synced to disk too, so a position handed out never names a line a power loss
    /// could still take back.
    /// None when a file could not be synced: no position is handed out then.
    pub async fn committed_upto(&self, username: &str, conn_id: &str, target: &str) -> Option<u64> {
        let issued = self.current_id(username).await;
        if issued == u64::MAX { return None; }
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        if let (Ok(enc_conn), Ok(enc_target)) = (encode_path_component(conn_id), encode_path_component(target)) {
            let lock = self.conversation_lock(username, &enc_conn, &enc_target);
            drop(lock.lock().await);
        }
        // (Hidden rows are synced at their write; ordinary lines' files written since their
        // last sync are synced now, every one of them, and nothing else.)
        let dirs = self.resolve_read_dirs(conn_id, target).await.ok()?;
        let pending: Vec<(PathBuf, u64)> = self.unsynced.iter().map(|e| (e.key().clone(), *e.value()))
            .filter(|(p, _)| dirs.iter().any(|d| p.parent() == Some(d.path.as_path()))).collect();
        for (path, writes) in pending {
            match tokio::fs::File::open(&path).await {
                Ok(file) => {
                    if let Err(e) = file.sync_data().await {
                        tracing::warn!("Log sync failed ({:?}): {}", path, e);
                        return None;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => { tracing::warn!("Log sync failed ({:?}): {}", path, e); return None; }
            }
            self.unsynced.remove_if(&path, |_, now| *now == writes);
        }
        Some(issued)
    }

    /// Where a Clear History happens in the account's log: its newest id (recovered from the
    /// logs when the counter cannot be read), within what a browser holds exactly (2^53 - 1).
    pub(crate) async fn clear_position(&self, username: &str) -> u64 {
        let current = self.current_id(username).await;
        let position = if current == u64::MAX { self.recover_max_id(username).await } else { current };
        position.min((1u64 << 53) - 1)
    }

    /// The account's newest id issued so far (0 = none yet), without taking a new one.
    async fn current_id(&self, username: &str) -> u64 {
        let lock = self.user_seq_lock(username).await;
        let cur = lock.lock().await;
        if *cur != 0 { return *cur; }
        drop(cur);
        match tokio::fs::read_to_string(self.seq_path(username)).await {
            Ok(content) => content.trim().parse::<u64>().unwrap_or(u64::MAX),
            Err(_) => u64::MAX,
        }
    }

    /// Whether the conversation has history in any directory its history is read from (an older
    /// format's too: resolve_read_dirs).
    pub(crate) async fn has_history(&self, conn_id: &str, target: &str) -> bool {
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        self.resolve_read_dirs(conn_id, target).await.is_ok_and(|dirs| !dirs.is_empty())
    }

    /// The conversation's name as it is logged when it already has a log directory: `target`
    /// itself, or the spelling of an existing ASCII-case variant of it (`Bob` for `bob`).
    /// None when there is no conversation yet. Hidden rows are only ever written there.
    pub(crate) async fn logged_spelling(&self, conn_id: &str, target: &str) -> Option<String> {
        self.logged_spelling_as(conn_id, target, |s: &str| s.to_ascii_lowercase()).await
    }

    /// logged_spelling under the network's own case rules (`fold`: its CASEMAPPING, under
    /// which `[bob]` and `{bob}` are one nick): an existing directory whose name folds to the
    /// same is the conversation's spelling.
    pub(crate) async fn logged_spelling_as(&self, conn_id: &str, target: &str, fold: impl Fn(&str) -> String) -> Option<String> {
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        let enc_target = encode_path_component(target).ok()?;
        let conn_dir = PathBuf::from(&self.data_dir).join("logs").join(encode_path_component(conn_id).ok()?);
        if tokio::fs::metadata(conn_dir.join(&enc_target)).await.is_ok_and(|m| m.is_dir()) { return Some(target.to_string()); }
        self.logged_spellings_as(conn_id, target, fold, 1).await.into_iter().next()
    }

    /// Every spelling the conversation is logged under that folds as `target` does (`fold`: the
    /// network's own case rule), at most `max` of them (Clear History clears them all).
    pub(crate) async fn logged_spellings_as(&self, conn_id: &str, target: &str, fold: impl Fn(&str) -> String, max: usize) -> Vec<String> {
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        let mut out = Vec::new();
        let Ok(enc_conn) = encode_path_component(conn_id) else { return out };
        let conn_dir = PathBuf::from(&self.data_dir).join("logs").join(&enc_conn);
        let Ok(mut rd) = tokio::fs::read_dir(&conn_dir).await else { return out };
        let mut checked = 0usize;
        while let Ok(Some(e)) = rd.next_entry().await {
            checked += 1;
            if checked > 16_384 || out.len() >= max { break; }
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            // (A hashed long name cannot be read back: it is only matched by its encoding.)
            let Some(spelled) = decode_path_component(name) else { continue };
            if fold(&spelled) != fold(target) || !e.file_type().await.is_ok_and(|t| t.is_dir()) { continue; }
            out.push(spelled);
        }
        out
    }

    /// Search ALL logs for a target, returning matching lines in chronological
    /// order. Case-insensitive substring match on the message text, skipping
    /// status/system lines (from == "*").
    ///
    /// Defensive limits (#13): the query must be at least SEARCH_MIN_QUERY_LEN
    /// chars (else empty result); `limit` is clamped — 0 (or anything) maps to
    /// at most SEARCH_MAX_LIMIT, defaulting to SEARCH_DEFAULT_LIMIT when 0 — so
    /// it is never treated as "unbounded". At most MAX_SEARCH_SCAN_LINES of the
    /// most-recent history are scanned.
    pub async fn search_logs(&self, username: &str, conn_id: &str, target: &str, query: &str, limit: usize) -> Result<Vec<LogLine>> {
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let q = query.trim().to_lowercase();
        // Require a minimum query length to avoid scanning everything for a
        // trivial/empty query.
        if q.chars().count() < SEARCH_MIN_QUERY_LEN { return Ok(Vec::new()); }
        let _slot = self.read_slot(username).await; // r4 C1-6
        // Clamp the effective result limit: 0 is NOT unbounded.
        let eff_limit = if limit == 0 { SEARCH_DEFAULT_LIMIT } else { limit };
        let eff_limit = eff_limit.min(SEARCH_MAX_LIMIT);

        // Scan at most the most-recent MAX_SEARCH_SCAN_LINES lines, newest-first,
        // collecting matches until we have eff_limit of them.
        let matches = self
            .read_tail(username, conn_id, target, eff_limit, MAX_SEARCH_SCAN_LINES, Some(&q), None)
            .await?;
        Ok(matches)
    }

    /// Structured search across one or more chats (app.js search panel): every line of
    /// `spans` that `filter` keeps, newest first (or oldest first), at most `limit` of them,
    /// and where to go on from (`SearchPage::next`, None = the whole history was searched).
    ///
    /// The chats are read together in time order (a k-way merge of their day files), so a
    /// page holds the newest (oldest) matches of all of them and the next page continues
    /// exactly where each chat was left. The cursor holds each chat's date and file offsets.
    /// Late lines may be out of timestamp order within a file, so their positions follow
    /// append order. Days outside the filter's dates are never opened.
    ///
    /// The page has a line budget, a byte budget and a serialized hit budget. A filter
    /// excludes encrypted messages. With no filter, the device receives message rows to
    /// open and search locally.
    #[allow(clippy::too_many_arguments)]
    pub async fn search_history(
        &self, username: &str, spans: &[SearchSpan], filter: Option<&crate::search::SearchFilter>,
        oldest: bool, cursor: &[StreamPos], limit: usize,
    ) -> Result<SearchPage> {
        let epoch = self.crypto.lock_epoch(username);
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let _slot = self.read_slot(username).await;
        let limit = limit.clamp(1, SEARCH_PAGE_MAX);
        let mut streams = Vec::with_capacity(spans.len());
        for (t, span) in spans.iter().enumerate() {
            let pos = cursor.iter().find(|p| p.t == t);
            let mut groups = Vec::new();
            if !pos.is_some_and(|p| p.done) {
                let mut targets = vec![span.target.clone()];
                if let Some(cm) = span.casemapping {
                    targets.extend(self.logged_spellings_as(&span.conn_id, &span.target, |s| cm.fold(s), 64).await);
                }
                let mut files = Vec::new();
                let mut spellings = std::collections::HashSet::new();
                for target in &targets {
                    if spellings.insert(target.to_ascii_lowercase()) {
                        files.extend(self.collect_day_files(&span.conn_id, target, true).await
                            .map_err(|_| anyhow::anyhow!("History could not be listed; try again"))?);
                    }
                }
                files.sort_by(|a, b| a.file_name().cmp(&b.file_name()).then_with(|| a.cmp(b)));
                files.dedup();
                groups = same_date_groups(&files);
                groups.retain(|g| {
                    let date = search_day(&g[0]);
                    day_start_ts(date).is_some_and(|ds| filter.is_none_or(|f| f.day_ok(ds)))
                        && pos.is_none_or(|p| if oldest { date >= p.date.as_str() } else { date <= p.date.as_str() })
                });
                if !oldest { groups.reverse(); }
            }
            streams.push(SearchStream::new(t, span.view, groups, pos));
        }
        let mut budget = SearchBudget { scanned: 0, bytes: SEARCH_READ_BYTES, open: 0, files: 2048 };
        let mut hits = Vec::new();
        let mut reply_bytes = 0;
        let mut reached = None;
        'scan: loop {
            if self.crypto.lock_epoch(username) != epoch { anyhow::bail!("Vault locked"); }
            for s in &mut streams {
                if !s.fill(self, username, epoch, oldest, &mut budget).await? { break 'scan; }
            }
            let Some((i, _)) = streams.iter().enumerate().filter_map(|(i, s)| {
                s.line().map(|l| (i, (l.ts, l.id)))
            }).reduce(|a, b| if (oldest && b.1 < a.1) || (!oldest && b.1 > a.1) { b } else { a }) else { break };
            let s = &mut streams[i];
            let line = s.line().expect("picked a head");
            let message = matches!(line.kind.as_str(), "privmsg" | "action" | "notice")
                && line.from != "*" && !line.text.starts_with("e2r1:") && !line.text.starts_with("e2r1p:")
                && s.view.map_or(true, |v| v.keeps(line))
                && (filter.is_none() || (!crate::reactions::encrypted_wire(&line.text) && !line.text.starts_with("[e2ex3dh]")));
            let keeps = message && filter.is_none_or(|f| f.matches(&line.from, &line.text, line.ts, spans[s.pos.t].casemapping.unwrap_or_default()));
            if keeps {
                let cost = serde_json::to_vec(line)?.len() + 32;
                if cost > SEARCH_HIT_BYTES { anyhow::bail!("A matching message is too large to return"); }
                if reply_bytes + cost > SEARCH_HIT_BYTES { break; }
                reply_bytes += cost;
            }
            let line = s.take();
            reached = Some(line.ts);
            if keeps {
                hits.push((s.pos.t, line));
                if hits.len() >= limit { break; }
            }
        }
        if self.crypto.lock_epoch(username) != epoch || !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let next = if streams.iter().all(|s| s.pos.done) { None } else {
            let next: Vec<_> = streams.into_iter().map(|s| s.pos).filter(|p| p.done || !p.date.is_empty()).collect();
            if next == cursor { anyhow::bail!("Search could not advance within one page; search fewer chats or days"); }
            Some(next)
        };
        Ok(SearchPage { hits, next, reached })
    }

    /// Return up to `limit` messages with ts < `before`, the most-recent such, plus
    /// the lines of the `before` second itself (see read_tail_before), in
    /// chronological order. Reads newest-first and stops once `limit` matching
    /// lines are collected, instead of materializing the whole history (#12).
    pub async fn read_logs_before(&self, username: &str, conn_id: &str, target: &str, before: i64, limit: usize) -> Result<Vec<LogLine>> {
        self.read_logs_before_id(username, conn_id, target, before, None, limit).await
    }

    /// read_logs_before with an optional exact cursor: `before_id` = the id of the
    /// oldest line the client already shows (its ts is `before`). Lines of the cursor's
    /// own second then page by id (`id < before_id`), so a second holding more than
    /// BOUNDARY_SECOND_CAP lines no longer leaves a permanent hole. None = the whole-
    /// second behaviour every existing client relies on.
    pub async fn read_logs_before_id(&self, username: &str, conn_id: &str, target: &str, before: i64, before_id: Option<u64>, limit: usize) -> Result<Vec<LogLine>> {
        self.read_logs_before_view(username, conn_id, target, before, before_id, limit, None).await
    }

    /// read_logs_before_id with an optional StatusView filter.
    #[allow(clippy::too_many_arguments)]
    pub async fn read_logs_before_view(&self, username: &str, conn_id: &str, target: &str, before: i64, before_id: Option<u64>, limit: usize, view: Option<StatusView>) -> Result<Vec<LogLine>> {
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let _slot = self.read_slot(username).await; // r4 C1-6
        let safe_limit = limit.min(MAX_DECRYPT_LINES);
        self.read_tail_before(username, conn_id, target, before, before_id.filter(|&i| i > 0), safe_limit, view).await
    }

    /// Resolve the on-disk directories for a target's logs. Returns EVERY dir that
    /// exists — both the new disambiguating encoding (what we write today) AND the
    /// legacy lossy scheme (pre-#52 history) when they differ and both exist.
    ///
    /// P2 fix (#52): the prior version preferred the new dir and only fell back to
    /// legacy when the new dir was ABSENT. For channel targets the two encodings
    /// differ (`#rust` → `_23rust` vs `rust`), so the first post-upgrade append
    /// created the new dir and orphaned ALL legacy history. Returning both dirs and
    /// merging their date-named files (day_files) keeps pre-upgrade history visible.
    /// This is symmetric with delete_target, which already removes both dirs.
    ///
    /// r6 (codex P1 logs.rs:645): the legacy dir can ALSO be the current dir of another
    /// target — `#alice`'s legacy `alice` is where the DM with Alice is written today —
    /// and AAD can't tell them apart (lines are bound to the dir they are in). Such an
    /// ambiguous legacy dir (is_current_encoding) is read only for its day files dated
    /// before the network's switch to the current scheme (legacy_cutover: nothing after
    /// it was written there for this target, only for the other one), and it is NEVER
    /// deleted for this target (`deletable: false`). A legacy name that can't be any
    /// current dir (unicode, a bare '_' …) is read and deleted as before.
    async fn resolve_read_dirs(&self, conn_id: &str, target: &str) -> Result<Vec<TargetDir>> {
        let logs_root = PathBuf::from(&self.data_dir).join("logs");
        let mut dirs: Vec<TargetDir> = Vec::new();
        let has = |dirs: &Vec<TargetDir>, p: &PathBuf| dirs.iter().any(|d| d.path == *p);
        let enc_target = encode_path_component(target)?;
        // F2: the canonical conn dir first, then any legacy re-cased variants of the
        // same network id (empty for every normal install → unchanged behaviour).
        let conn_names = self.conn_dir_names(conn_id).await?;
        for (idx, enc_conn) in conn_names.iter().enumerate() {
            let conn_dir   = logs_root.join(enc_conn);
            // New scheme (what we write today).
            let new_dir = conn_dir.join(&enc_target);
            if tokio::fs::metadata(&new_dir).await.is_ok() && !has(&dirs, &new_dir) {
                dirs.push(TargetDir::own(new_dir.clone()));
            }
            // Legacy dir (pre-#52, sanitize_lossy). Include it whenever it exists and
            // differs from the new dir, so history written before the encoding change
            // is still read (#52). The legacy sanitizer can reject some inputs (e.g.
            // "#.."); in that case there simply is no addressable legacy dir.
            // (idx 0 is `conn_id` itself — keep its legacy conn component exactly as
            // before; variant dirs are UUIDs, for which sanitize_lossy is the identity.)
            let legacy_conn = if idx == 0 { sanitize_path_component(conn_id) } else { sanitize_path_component(enc_conn) };
            if let (Ok(lc), Ok(lt)) = (legacy_conn, sanitize_path_component(target)) {
                let legacy_dir = logs_root.join(&lc).join(&lt);
                if legacy_dir != new_dir && tokio::fs::metadata(&legacy_dir).await.is_ok() && !has(&dirs, &legacy_dir) {
                    if is_current_encoding(&lt) {
                        // r6: also another target's current dir — see the doc comment.
                        let before = legacy_cutover(&logs_root.join(&lc)).await;
                        dirs.push(TargetDir { path: legacy_dir, before, deletable: false });
                    } else {
                        dirs.push(TargetDir::own(legacy_dir));
                    }
                }
            }
            // LOW (logs.rs encode_path_component): an over-long target is now written
            // under a NAME_MAX-safe hashed name. On a filesystem whose NAME_MAX is larger
            // than 255 the full-length encoding may already exist — keep reading it.
            let full = encode_path_component_unbounded(target);
            if full != enc_target {
                let full_dir = conn_dir.join(&full);
                if tokio::fs::metadata(&full_dir).await.is_ok() && !has(&dirs, &full_dir) {
                    dirs.push(TargetDir::own(full_dir));
                }
            }
            // Case-insensitive sibling dirs. IRC channel AND nick names are case-insensitive,
            // but historically we wrote the display-case dir — so one channel's history can be
            // split across e.g. `_23Channel` (canonical, holds PRIVMSGs echoed by the server)
            // and `_23channel` (holds JOIN/QUIT logged under the as-joined case), and one
            // query across `Bob`/`bob`. Merge every sibling whose encoded name is a case
            // variant of the target's. Safe because case variants of the SAME IRC entity share
            // identical special-char escapes (only letters differ), so an ASCII-case-insensitive
            // compare of the encoded names matches exactly the same-entity dirs. Per-file AAD
            // (see read_tail, derived from each file's ACTUAL dir) decrypts each dir correctly,
            // so this is purely additive — it never renames/moves data.
            if let Ok(mut rd) = tokio::fs::read_dir(&conn_dir).await {
                while let Ok(Some(e)) = rd.next_entry().await {
                    let name = e.file_name();
                    let Some(name_s) = name.to_str() else { continue };
                    if name_s.eq_ignore_ascii_case(&enc_target) && name_s != enc_target {
                        if e.file_type().await.map(|t| t.is_dir()).unwrap_or(false) {
                            let p = e.path();
                            if !has(&dirs, &p) { dirs.push(TargetDir::own(p)); }
                        }
                    }
                }
            }
        }
        Ok(dirs)
    }

    /// Collect the sorted (chronological) list of `*.log` day files for a target,
    /// merged across the new and legacy dirs (#52). Files are sorted by their
    /// date-based FILE NAME (not full path) so records from the two dirs interleave
    /// chronologically rather than grouping by directory.
    async fn day_files(&self, conn_id: &str, target: &str) -> Result<Vec<PathBuf>> {
        self.collect_day_files(conn_id, target, false).await
    }

    async fn collect_day_files(&self, conn_id: &str, target: &str, strict: bool) -> Result<Vec<PathBuf>> {
        let dirs = self.resolve_read_dirs(conn_id, target).await?;
        let mut day_files = Vec::new();
        for dir in dirs {
            let mut rd = match tokio::fs::read_dir(&dir.path).await {
                Ok(rd) => rd,
                Err(e) if strict => return Err(e.into()),
                Err(_) => continue,
            };
            loop {
                let e = match rd.next_entry().await {
                    Ok(Some(e)) => e,
                    Err(e) if strict => return Err(e.into()),
                    _ => break,
                };
                let p = e.path();
                if p.extension().is_some_and(|x| x == "log") {
                    if dir.before.as_deref().is_some_and(|before| search_day(&p) >= before) { continue; }
                    day_files.push(p);
                }
            }
        }
        // Sort by the date-named FILE NAME so files from the new and legacy dirs
        // interleave chronologically (lexicographic == chronological for "YYYY-MM-DD.log").
        // A stable tiebreak keeps same-date files from the two dirs adjacent and ordered.
        day_files.sort_by(|a, b| {
            let an = a.file_name().map(|n| n.to_os_string()).unwrap_or_default();
            let bn = b.file_name().map(|n| n.to_os_string()).unwrap_or_default();
            an.cmp(&bn).then_with(|| a.cmp(b))
        });
        Ok(day_files)
    }

    /// Parse a single decrypted JSON record into a LogLine.
    fn parse_line(plain: &[u8]) -> Option<LogLine> {
        let v = serde_json::from_slice::<serde_json::Value>(plain).ok()?;
        Some(LogLine {
            id:   v["id"].as_u64().unwrap_or(0),
            ts:   v["ts"].as_i64().unwrap_or(0),
            from: v["from"].as_str().unwrap_or("").to_string(),
            text: v["text"].as_str().unwrap_or("").to_string(),
            kind: v["kind"].as_str().unwrap_or("privmsg").to_string(),
            irc_recipient: v["irc_recipient"].as_str().map(str::to_string),
            irc_network: v["irc_network"].as_str().map(str::to_string),
            bot: v["bot"].as_bool() == Some(true),
        })
    }

    /// Decrypt a stored log line. Lines written since #11 are AAD-bound to
    /// conn/target/date; pre-#11 lines had no AAD, so fall back to a plain
    /// decrypt to keep existing history readable.
    async fn decrypt_log_line(&self, username: &str, enc_line: &str, aad: &[u8]) -> Result<Vec<u8>> {
        match self.crypto.decrypt_aad(username, enc_line, aad).await {
            Ok(pt) => Ok(pt),
            Err(_) => self.crypto.decrypt(username, enc_line).await,
        }
    }

    /// Warn about an undecryptable log line AT MOST ONCE per distinct line (#F22).
    /// A permanently-corrupt line (e.g. a NUL-filled tail after an unclean
    /// shutdown → "Invalid symbol 0") would otherwise emit a `warn` on every
    /// subsequent read of that target. Keyed by a hash of the ciphertext so the
    /// first occurrence is still surfaced for diagnosis; repeats are suppressed.
    /// The line is skipped either way — only the log volume changes.
    async fn warn_decrypt_failure(&self, enc_line: &str, err: &anyhow::Error) {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        enc_line.hash(&mut h);
        let key = h.finish();
        {
            let mut seen = self.warned_bad_lines.lock().await;
            if seen.contains(&key) { return; }
            // Bound the set so a flood of distinct corrupt lines can't grow it
            // without limit; once full we simply stop emitting (line still skipped).
            if seen.len() >= 4096 { return; }
            seen.insert(key);
        }
        tracing::warn!("Log decrypt failed (repeats for this line suppressed): {}", err);
    }

    /// Read the most-recent `limit` log lines for a target, newest-first, and
    /// return them in chronological order. Stops decrypting once `limit` lines
    /// are collected, so a tail read never touches the whole history (#12).
    ///
    /// If `filter_query` is Some, only lines whose text contains the (already
    /// lowercased) query and whose `from != "*"` count toward the limit (used by
    /// search). Decryption is also hard-capped at `max_scan` lines scanned.
    #[allow(clippy::too_many_arguments)]
    async fn read_tail(
        &self, username: &str, conn_id: &str, target: &str,
        limit: usize, max_scan: usize, filter_query: Option<&str>, view: Option<StatusView>,
    ) -> Result<Vec<LogLine>> {
        if limit == 0 { return Ok(Vec::new()); }
        let day_files = self.day_files(conn_id, target).await?;

        let mut collected: Vec<LogLine> = Vec::new();
        let mut scanned: usize = 0;
        let mut reply_bytes: usize = 0;
        // Iterate DATES newest-first. A date can have several files when a channel's
        // lines are merged from case-variant / legacy sibling dirs (`_23chan` and
        // `_23Chan` both holding today's file). Those files must be merged by id BEFORE
        // the limit applies: reading one whole file first used to fill `limit` from an
        // older variant and never look at a sibling holding the newest lines (codex P1
        // logs.rs:692). A k-way merge newest-first keeps the decrypt budget spent on
        // the newest lines across all of that date's files.
        for group in same_date_groups(&day_files).into_iter().rev() {
            let mut heads: Vec<MergeHead> = Vec::with_capacity(group.len());
            for path in &group {
                // #11/#F7: derive the AAD from the file's ACTUAL parent/grandparent
                // dir names (as recover_max_id does) so both new-scheme and legacy-dir
                // lines decrypt; re-encoding the target would mis-derive the AAD for
                // legacy files and silently drop them.
                let aad = file_aad(path);
                // #F21 / r3 C1-3: at most `max_scan` lines and MAX_READ_BYTES of this file.
                // r4 C1-6: read lazily from the END of the file, so a request costs the
                // lines it consumes, not a scan of the whole day file.
                let lines = BudgetLines::open(path, max_scan, MAX_READ_BYTES).await;
                heads.push(MergeHead { lines, aad, head: None });
            }
            loop {
                // Refill every empty head (newest not-yet-taken parsable line of its file).
                for h in heads.iter_mut() {
                    while h.head.is_none() {
                        if scanned >= max_scan { break; }
                        let Some(enc_line) = h.lines.next().await else { break };
                        scanned += 1;
                        match self.decrypt_log_line(username, &enc_line, &h.aad).await {
                            Ok(plain) => { h.head = Self::parse_line(&plain); }
                            Err(e) => self.warn_decrypt_failure(&enc_line, &e).await,
                        }
                    }
                }
                // Take the newest head across the date's files (id, then ts).
                let Some(best) = heads.iter().enumerate()
                    .filter_map(|(i, h)| h.head.as_ref().map(|l| (i, l.id, l.ts)))
                    .max_by(|a, b| (a.1, a.2).cmp(&(b.1, b.2)))
                    .map(|(i, _, _)| i) else { break };
                let line = heads[best].head.take().expect("head present");
                if let Some(q) = filter_query {
                    if line.from == "*" || !line.text.to_lowercase().contains(q) {
                        continue;
                    }
                }
                if let Some(v) = view { if !v.keeps(&line) { continue; } }
                if !shown(&line) { continue; }
                reply_bytes += line_cost(&line);
                collected.push(line);
                if collected.len() >= limit || reply_bytes >= MAX_REPLY_BYTES { break; }
            }
            if collected.len() >= limit || scanned >= max_scan || reply_bytes >= MAX_REPLY_BYTES { break; }
        }
        // Order by the monotonic per-message id (ts tiebreak). A plain reverse() was
        // only correct when every line came from one dir in file order; now that a
        // channel's lines can be MERGED from case-variant/legacy sibling dirs whose
        // files share the same date, same-day lines must be interleaved by id, not
        // grouped by directory. ids are per-user monotonic, so this is chronological.
        // `collected` is newest-first: reverse it first so lines that compare equal —
        // id-less (pre-v0.3.0) lines of one second — keep their file (= time) order
        // through the stable sort instead of coming back reversed.
        collected.reverse();
        collected.sort_by(|a, b| a.id.cmp(&b.id).then(a.ts.cmp(&b.ts)));
        Ok(collected)
    }

    /// "Load older" page: up to `limit` most-recent lines with ts < `before`, PLUS
    /// every line whose ts == `before` (up to BOUNDARY_SECOND_CAP), returned
    /// chronologically (by id).
    ///
    /// MEDIUM (rust-core-auth, logs.rs:614-655):
    /// (a) Clients page with `before = oldest_shown.ts` (a whole second). The old
    ///     strict `ts < before` skipped every not-yet-shown line of that same second
    ///     — a silent hole on any same-second burst. Returning the whole boundary
    ///     second fixes that for every existing client (web, TUI, stale cached
    ///     app.js): they all dedup by msg id, so lines they already show are
    ///     dropped client-side and only the missing ones are added.
    /// (b) The 50k decrypt budget used to be spent on lines NEWER than the cursor,
    ///     so history more than ~50k lines back was unreachable. Day files only ever
    ///     hold lines of their own UTC date (log_path), so files that start after
    ///     `before` are now skipped without decrypting, and only the not-qualifying
    ///     lines of the cursor's own day count against the budget. If that one day
    ///     alone has more than MAX_DECRYPT_LINES lines after the cursor, the cursor
    ///     is located inside the file by binary search (tail_before_big_file)
    ///     instead of giving up. Per-request work stays bounded.
    #[allow(clippy::too_many_arguments)]
    async fn read_tail_before(
        &self, username: &str, conn_id: &str, target: &str,
        before: i64, before_id: Option<u64>, limit: usize, view: Option<StatusView>,
    ) -> Result<Vec<LogLine>> {
        if limit == 0 { return Ok(Vec::new()); }
        let day_files = self.day_files(conn_id, target).await?;

        let mut older: Vec<LogLine> = Vec::new();     // qualifying (counts toward limit)
        let mut boundary: Vec<LogLine> = Vec::new();  // ts == before, no usable id cursor
        let mut skipped: usize = 0;                   // decrypted/failed lines that didn't qualify
        // r3 C1-3: the reply's byte allowance (older lines; boundary lines separately, so
        // they can never take a page's whole allowance and stall "load older").
        let mut left = PageBytes { older: MAX_REPLY_BYTES, boundary: MAX_REPLY_BOUNDARY_BYTES };
        // Dates newest-first; a date's files from case-variant / legacy sibling dirs are
        // each read for the full remaining need and then merged by id, so the page is the
        // newest qualifying lines across ALL of them (codex P1 logs.rs:692 — reading one
        // variant to the limit first skipped a sibling's newer lines).
        for group in same_date_groups(&day_files).into_iter().rev() {
            // A day file only holds lines of its own UTC date, so one that starts
            // after the cursor cannot contain a qualifying line — skip it unread.
            let date = group[0].file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let day_start = day_start_ts(date);
            if let Some(s) = day_start { if s > before { continue; } }
            let need = limit - older.len();
            let room = BOUNDARY_SECOND_CAP.saturating_sub(boundary.len());
            let mut g_older: Vec<LogLine> = Vec::new();
            let mut g_boundary: Vec<LogLine> = Vec::new();
            let mut stop = false;
            for path in &group {
                let (o, bnd, st) = self.tail_before_one_file(
                    username, path, day_start.is_some(), before, before_id, need, room, left, &mut skipped, view,
                ).await;
                g_older.extend(o);
                g_boundary.extend(bnd);
                if st { stop = true; break; }
            }
            if group.len() > 1 {
                // Keep only the newest `need` / `room` across the merged files.
                g_older.sort_by(|a, b| (b.id, b.ts).cmp(&(a.id, a.ts)));
                g_older.truncate(need);
                g_boundary.sort_by(|a, b| (b.id, b.ts).cmp(&(a.id, a.ts)));
                g_boundary.truncate(room);
            }
            // r3 C1-3: ...and within what is left of the byte allowance (newest first).
            keep_within(&mut g_older, &mut left.older);
            keep_within(&mut g_boundary, &mut left.boundary);
            older.extend(g_older);
            boundary.extend(g_boundary);
            if stop || older.len() >= limit || left.older == 0 { break; }
        }
        // Chronological by id (ts tiebreak) — merged case-variant/legacy sibling dirs
        // can interleave same-date lines, so file order isn't chronological. See read_tail.
        // Both lists are newest-first and the boundary lines are the newest: chain them
        // newest-first and reverse, so equal keys (id-less lines of one second) keep file
        // order through the stable sort (TUI report: they came back reversed per second).
        let mut collected = boundary;
        collected.extend(older);
        collected.reverse();
        collected.sort_by(|a, b| a.id.cmp(&b.id).then(a.ts.cmp(&b.ts)));
        // The big-file fallback can revisit lines the linear pass already took.
        collected.dedup_by(|a, b| a.id != 0 && a.id == b.id);
        Ok(collected)
    }

    /// One day file of read_tail_before: newest-first, collect up to `need` qualifying
    /// lines and up to `room` boundary lines (see classify_before). `skipped` is the
    /// shared budget of decrypted-but-not-qualifying lines; when the cursor's own day has
    /// more of those than MAX_DECRYPT_LINES, the cursor is located by binary search
    /// (tail_before_big_file). Returns (qualifying, boundary, stop-everything).
    #[allow(clippy::too_many_arguments)]
    async fn tail_before_one_file(
        &self, username: &str, path: &std::path::Path, dated: bool,
        before: i64, before_id: Option<u64>, need: usize, room: usize, left: PageBytes,
        skipped: &mut usize, view: Option<StatusView>,
    ) -> (Vec<LogLine>, Vec<LogLine>, bool) {
        let mut older: Vec<LogLine> = Vec::new();
        let mut boundary: Vec<LogLine> = Vec::new();
        if need == 0 || left.older == 0 { return (older, boundary, false); }
        // r3 C1-3: bytes taken from this reply's allowance by this file.
        let (mut ob, mut bb) = (0usize, 0usize);
        // #11/#F7: per-file AAD from the file's ACTUAL parent/grandparent dir
        // names (as recover_max_id does) so both new-scheme and legacy-dir
        // lines decrypt.
        let aad = file_aad(path);
        let per_file_cap = MAX_DECRYPT_LINES + need + BOUNDARY_SECOND_CAP;
        // #F21: bounded streaming read instead of read_to_string (r3 C1-3: and bounded
        // in bytes; `truncated` = older lines of this file were not kept).
        // r4 C1-6: read backward and lazily — only what this page consumes.
        let mut lines = BudgetLines::open(path, per_file_cap, MAX_READ_BYTES).await;
        while let Some(enc_line) = lines.next().await {
            let enc_line = &enc_line;
            match self.decrypt_log_line(username, enc_line, &aad).await {
                Ok(plain) => {
                    if let Some(line) = Self::parse_line(&plain).filter(|l| view.map_or(true, |v| v.keeps(l)) && shown(l)) {
                        match classify_before(&line, before, before_id) {
                            BeforeClass::Qualifies => {
                                ob += line_cost(&line);
                                older.push(line);
                                if older.len() >= need || ob >= left.older { return (older, boundary, false); }
                                continue;
                            }
                            BeforeClass::Boundary if boundary.len() < room && bb < left.boundary => {
                                bb += line_cost(&line);
                                boundary.push(line);
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
                Err(e) => self.warn_decrypt_failure(enc_line, &e).await,
            }
            *skipped += 1;
            if *skipped >= MAX_DECRYPT_LINES {
                // The cursor's own day has more newer lines than the budget. Every
                // OLDER day file qualifies in full, so find the cursor inside this
                // file by position and carry on with the older files.
                if dated {
                    let rest = PageBytes { older: left.older.saturating_sub(ob), boundary: left.boundary.saturating_sub(bb) };
                    let (o, b) = self.tail_before_big_file(
                        username, path, &aad, before, before_id,
                        need - older.len(), room.saturating_sub(boundary.len()), rest, view,
                    ).await;
                    older.extend(o);
                    boundary.extend(b);
                    *skipped = 0;
                    return (older, boundary, false);
                }
                return (older, boundary, true);
            }
        }
        // r3 C1-3: the byte-bounded read ran out before reaching the cursor's position in
        // this file (the day holds more than MAX_READ_BYTES of lines newer than it). Locate
        // the cursor by position exactly like the line-budget case above, instead of moving
        // on to the older days and leaving the rest of this one as a paging hole.
        if lines.truncated && older.len() < need {
            if dated {
                let rest = PageBytes { older: left.older.saturating_sub(ob), boundary: left.boundary.saturating_sub(bb) };
                let (o, b) = self.tail_before_big_file(
                    username, path, &aad, before, before_id,
                    need - older.len(), room.saturating_sub(boundary.len()), rest, view,
                ).await;
                older.extend(o);
                boundary.extend(b);
                *skipped = 0;
                return (older, boundary, false);
            }
            return (older, boundary, true);
        }
        (older, boundary, false)
    }

    /// Big-file fallback for read_tail_before: `path` (the cursor's own day) has more
    /// lines newer than `before` than the decrypt budget allows. Lines are appended in
    /// time order, so binary-search the cursor's position (O(log n) decrypts), then scan
    /// newest-first from a small margin past it. Returns (older-than-before,
    /// equal-to-before) lines.
    /// r4 C1-6: the search runs over BYTE positions (each probe reads the first line that
    /// starts at or after a position) and the scan reads backward from a byte offset, so
    /// no whole-file line-offset index is built per request any more (it read the entire
    /// file and kept 8 bytes per line outside every byte budget).
    #[allow(clippy::too_many_arguments)]
    async fn tail_before_big_file(
        &self, username: &str, path: &std::path::Path, aad: &[u8],
        before: i64, before_id: Option<u64>, need_older: usize, boundary_room: usize,
        left: PageBytes, view: Option<StatusView>,
    ) -> (Vec<LogLine>, Vec<LogLine>) {
        let mut older = Vec::new();
        let mut boundary = Vec::new();
        if need_older == 0 || left.older == 0 { return (older, boundary); }
        let file_len = tokio::fs::metadata(path).await.map(|m| m.len()).unwrap_or(0);
        if file_len == 0 { return (older, boundary); }
        let (mut ob, mut bb) = (0usize, 0usize);
        // Start (byte offset) of the first line whose ts > before, assuming non-decreasing
        // ts in file order. A probe that can't decrypt/parse tries up to 8 following lines.
        let (mut lo, mut hi) = (0u64, file_len);
        let mut probes = 0usize;
        while lo < hi && probes < 256 {
            let mid = lo + (hi - lo) / 2;
            let mut found: Option<(u64, i64)> = None;   // (end offset of the line, its ts)
            let mut at = mid;
            for _ in 0..8 {
                probes += 1;
                let Some((end, enc)) = line_at_or_after(path, at, hi).await else { break };
                if let Ok(plain) = self.decrypt_log_line(username, &enc, aad).await {
                    if let Some(line) = Self::parse_line(&plain) { found = Some((end, line.ts)); break; }
                }
                at = end;
            }
            match found {
                Some((end, ts)) if ts <= before => lo = end,
                _ => hi = mid,
            }
        }
        // Scan newest-first from up to BIG_FILE_MARGIN_LINES lines (and at most
        // BIG_FILE_CHUNK_BYTES) past that position.
        let scan_end = forward_end(path, lo, BIG_FILE_MARGIN_LINES, BIG_FILE_CHUNK_BYTES).await.unwrap_or(file_len);
        let Some(mut rev) = RevLines::open(path, Some(scan_end)).await else { return (older, boundary) };
        let mut skipped = 0usize;
        while let Some(enc) = rev.next_line().await {
            match self.decrypt_log_line(username, &enc, aad).await {
                Ok(plain) => {
                    if let Some(line) = Self::parse_line(&plain).filter(|l| view.map_or(true, |v| v.keeps(l)) && shown(l)) {
                        match classify_before(&line, before, before_id) {
                            BeforeClass::Qualifies => {
                                ob += line_cost(&line);
                                older.push(line);
                                if older.len() >= need_older || ob >= left.older { break; }
                                continue;
                            }
                            BeforeClass::Boundary if boundary.len() < boundary_room && bb < left.boundary => {
                                bb += line_cost(&line);
                                boundary.push(line);
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
                Err(e) => self.warn_decrypt_failure(&enc, &e).await,
            }
            skipped += 1;
            if skipped >= BIG_FILE_SKIP_BUDGET { break; }
        }
        (older, boundary)
    }

    /// Permanently delete all logs for a target (channel or query). Returns
    /// Ok(true) if a directory existed and was removed, Ok(false) if there was
    /// nothing to delete. The per-user sequence counter is intentionally NOT
    /// reset — new messages keep getting monotonically larger ids so any
    /// in-flight sync from another session can't resurrect deleted records.
    ///
    /// Deletes EVERY dir the read side merges for this target (resolve_read_dirs):
    /// the new-scheme dir, the legacy lossy dir (#52), ASCII-case sibling dirs of
    /// the same channel/nick, and legacy re-cased conn-id dirs (F2). Previously the
    /// case-sibling and variant dirs survived a "clear history" and their lines
    /// came straight back on the next load.
    pub async fn delete_target(&self, username: &str, conn_id: &str, target: &str) -> Result<bool> {
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        encode_path_component(conn_id)?;
        encode_path_component(target)?;
        // r6: remember the scheme-switch date before any current-scheme dir goes (see
        // legacy_cutover) — it is what keeps an ambiguous legacy dir's later days out.
        let logs_root = PathBuf::from(&self.data_dir).join("logs");
        for enc_conn in self.conn_dir_names(conn_id).await? {
            let _ = legacy_cutover(&logs_root.join(enc_conn)).await;
        }
        let mut removed = false;
        for dir in self.resolve_read_dirs(conn_id, target).await? {
            // r6 (codex P1 logs.rs:645): never through an ambiguous legacy dir — it is also
            // another target's current dir (`alice` for `#alice`: the DM with Alice).
            if !dir.deletable { continue; }
            // Under the conversation's writer lock: a hidden row (a result checked against its
            // reaction's row) is written wholly before, or not at all.
            let enc_target = dir.path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            let enc_conn = dir.path.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()).unwrap_or("").to_string();
            let lock = self.conversation_lock(username, &enc_conn, &enc_target);
            let _writer = lock.lock().await;
            if tokio::fs::metadata(&dir.path).await.is_ok() {
                tokio::fs::remove_dir_all(&dir.path).await?;
                removed = true;
            }
        }
        Ok(removed)
    }

    /// Clear History of one conversation (src/main.rs), under every spelling given, and (`rule`:
    /// the network's announced case rule) every spelling it is logged under that the rule makes
    /// the same chat — listed under the writer lock every such spelling takes, so none is made
    /// between the listing and the clear (codex-rx14). Every directory its history is read from
    /// is removed with the writer locks held, and the clear's position (the account's newest log
    /// id) is taken while they are held. So every row at or below it is gone, and every row after
    /// it is written after the clear, and kept. Returns that position.
    pub(crate) async fn clear_conversation(&self, username: &str, conn_id: &str, targets: &[&str],
                                           rule: Option<cryptirc::ircproto::CaseMapping>) -> Result<ClearHeld> {
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        let enc_conn = encode_path_component(conn_id)?;
        let logs_root = PathBuf::from(&self.data_dir).join("logs");
        for name in self.conn_dir_names(conn_id).await? { let _ = legacy_cutover(&logs_root.join(name)).await; }
        // The writer locks of every spelling first (ASCII-case variants share one), in one
        // order; the directories are found under them, so none made meanwhile is left out.
        let mut keys: Vec<(String, String)> = Vec::new();
        for target in targets { let enc = encode_path_component(target)?; keys.push((conversation_lock_name(&enc), enc)); }
        keys.sort();
        keys.dedup_by(|a, b| a.0 == b.0);
        let mut writers = Vec::with_capacity(keys.len());
        for (_, enc) in &keys { writers.push(self.conversation_lock(username, &enc_conn, enc).lock_owned().await); }
        let position = self.clear_position(username).await;
        // (Under those locks: a spelling the rule makes the same chat takes one of them.)
        let mut spellings: Vec<String> = targets.iter().map(|t| t.to_string()).collect();
        if let Some(mapping) = rule {
            for target in targets {
                for spelled in self.logged_spellings_as(conn_id, target, |s: &str| mapping.fold(s), 64).await {
                    if !spellings.contains(&spelled) { spellings.push(spelled); }
                }
            }
        }
        let mut dirs: Vec<PathBuf> = Vec::new();
        for target in &spellings {
            for dir in self.resolve_read_dirs(conn_id, target).await? {
                // r6 (codex P1 logs.rs:645): never through an ambiguous legacy dir.
                if dir.deletable && !dirs.contains(&dir.path) { dirs.push(dir.path); }
            }
        }
        for dir in &dirs {
            if tokio::fs::metadata(dir).await.is_ok() { tokio::fs::remove_dir_all(dir).await?; }
        }
        Ok(ClearHeld { position, _writers: writers })
    }

    /// Clear History of one of the two windows that share the "status" log (src/main.rs): the
    /// network's own output (StatusView::Server) or the private chat with the user named
    /// "status" (StatusView::Query) — the lines that window reads (StatusView::keeps, the one
    /// rule for reads and clears) go and the other's stay. The private chat's hidden rows and
    /// reaction files go with it (the network's output has none). The position is taken under
    /// the log's writer lock, as clear_conversation.
    pub(crate) async fn clear_status_view(&self, username: &str, conn_id: &str, view: StatusView) -> Result<ClearHeld> {
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked"); }
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        let writer = self.conversation_lock(username, &encode_path_component(conn_id)?, "status").lock_owned().await;
        let position = self.clear_position(username).await;
        // Every file of the log is read first: one that cannot be listed or read fails the clear
        // before anything is removed (codex-rx13: a clear confirmed over lines it skipped
        // brought them back at the next load).
        let (mut removals, mut rewrites) = (Vec::new(), Vec::new());
        for dir in self.resolve_read_dirs(conn_id, "status").await? {
            if !dir.deletable { continue; }
            let mut entries = match tokio::fs::read_dir(&dir.path).await {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            while let Some(entry) = entries.next_entry().await? {
                let path = entry.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
                let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("").to_string();
                if ext == RX_EXT || name == REACTION_LOG_FILE || name == ANCHOR_FILE {
                    if view == StatusView::Query { removals.push(path); }
                    continue;
                }
                if ext != "log" { continue; }
                let all = tokio::fs::read_to_string(&path).await?;
                let aad = file_aad(&path);
                let (mut kept, mut dropped) = (String::new(), false);
                for line in all.lines().filter(|l| !l.is_empty()) {
                    let gone = match self.crypto.decrypt_aad(username, line, &aad).await {
                        Ok(plain) => Self::parse_line(&plain).is_some_and(|l| view.keeps(&l)),
                        // (The vault locked meanwhile — on another device: nothing could be told,
                        // so nothing is removed and the clear fails, codex-rx30. A line that does
                        // not open with the vault open stays, as before.)
                        Err(_) if !self.crypto.is_unlocked(username).await => anyhow::bail!("Vault locked during the clear"),
                        Err(_) => false,
                    };
                    if gone { dropped = true; } else { kept.push_str(line); kept.push('\n'); }
                }
                if !dropped { continue; }
                if kept.is_empty() { removals.push(path); } else { rewrites.push((path, kept)); }
            }
        }
        if !self.crypto.is_unlocked(username).await { anyhow::bail!("Vault locked during the clear"); }
        for (path, kept) in rewrites { atomic_write(&path, kept.as_bytes()).await?; }
        for path in removals {
            match tokio::fs::remove_file(&path).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(ClearHeld { position, _writers: vec![writer] })
    }

    /// F16: remove ALL history of one network (RemoveNetwork / Clear All Data): the
    /// canonical `logs/<id>/` dir plus any legacy re-cased variant dirs (F2). Only
    /// network UUIDs are accepted (callers have already checked ownership). Returns
    /// how many conn dirs were removed.
    pub async fn delete_conn_logs(&self, conn_id: &str) -> usize {
        let Some(canon) = crate::auth::validate_uuid(conn_id) else { return 0 };
        let root = PathBuf::from(&self.data_dir).join("logs");
        let names = match self.conn_dir_names(&canon).await { Ok(v) => v, Err(_) => return 0 };
        let mut n = 0usize;
        for name in names {
            let d = root.join(&name);
            if tokio::fs::metadata(&d).await.map(|m| m.is_dir()).unwrap_or(false) {
                match tokio::fs::remove_dir_all(&d).await {
                    Ok(()) => n += 1,
                    Err(e) => tracing::warn!("Log dir delete failed ({:?}): {}", d, e),
                }
            }
        }
        if let Ok(mut m) = self.variant_map().await.lock() { m.remove(&canon); }
        n
    }

    /// F16: "Clear All Data" must also erase history of networks the user REMOVED
    /// earlier (and legacy re-cased F2 dirs) — those `logs/<id>/` dirs have no config
    /// any more, so nothing names them. logs/ is not keyed by username, so ownership
    /// is PROVEN cryptographically: a conn dir is deleted only if one of its lines
    /// AES-GCM-decrypts under THIS user's vault key (an authenticated decrypt cannot
    /// succeed with another user's key). `keep` = lower-cased ids of every network
    /// that still has a config (any user); those dirs are never touched here. Needs
    /// the vault unlocked (returns 0 otherwise). Returns the number of dirs removed.
    pub async fn delete_unowned_user_logs(&self, username: &str, keep: &std::collections::HashSet<String>) -> usize {
        if !self.crypto.is_unlocked(username).await { return 0; }
        let root = PathBuf::from(&self.data_dir).join("logs");
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        if let Ok(mut rd) = tokio::fs::read_dir(&root).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let Some(name) = e.file_name().to_str().map(str::to_string) else { continue };
                if name.starts_with('.') { continue; }
                if keep.contains(&name.to_ascii_lowercase()) { continue; }
                if !e.file_type().await.map(|t| t.is_dir()).unwrap_or(false) { continue; }
                candidates.push((name, e.path()));
            }
        }
        let mut n = 0usize;
        for (name, dir) in candidates {
            if self.conn_dir_owned_by(username, &name, &dir).await {
                match tokio::fs::remove_dir_all(&dir).await {
                    Ok(()) => n += 1,
                    Err(e) => tracing::warn!("Log dir delete failed ({:?}): {}", dir, e),
                }
            }
        }
        if n > 0 {
            if let Ok(mut m) = self.variant_map().await.lock() {
                m.retain(|_, v| { v.retain(|name| root.join(name).exists()); !v.is_empty() });
            }
        }
        n
    }

    /// True if some line in the conn dir `dir` (named `enc_conn`) decrypts under
    /// `username`'s key. Probes up to 3 lines of 2 files in 8 targets — the owner's
    /// first line normally decrypts at once; a foreign dir costs <= 48 failed AEAD
    /// checks, so the scan stays cheap without ever decrypting history.
    async fn conn_dir_owned_by(&self, username: &str, enc_conn: &str, dir: &std::path::Path) -> bool {
        let Ok(mut targets) = tokio::fs::read_dir(dir).await else { return false };
        let mut tdirs = 0usize;
        while let Ok(Some(t)) = targets.next_entry().await {
            if tdirs >= 8 { break; }
            if !t.file_type().await.map(|ft| ft.is_dir()).unwrap_or(false) { continue; }
            tdirs += 1;
            let Some(enc_target) = t.file_name().to_str().map(str::to_string) else { continue };
            let Ok(mut days) = tokio::fs::read_dir(t.path()).await else { continue };
            let mut files = 0usize;
            while let Ok(Some(d)) = days.next_entry().await {
                let p = d.path();
                if !p.extension().map(|x| x == "log").unwrap_or(false) { continue; }
                if files >= 2 { break; }
                files += 1;
                let date = p.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
                let aad = log_aad(enc_conn, &enc_target, &date);
                for line in read_first_lines(&p, 3).await {
                    if self.decrypt_log_line(username, &line, &aad).await.is_ok() { return true; }
                }
            }
        }
        false
    }

    // ── Reaction anchors (message id ↔ IRC msgid) ─────────────────────────────
    // A Like/Heart addresses the IRC msgid of the message. The live path learns it from the
    // line's tags, but logged history never carried it, so every message shown after a page
    // reload, a reconnect or a web restart offered only Reply. This per-conversation sidecar
    // keeps that mapping, encrypted and AAD-bound like the day logs (domain "reaction-anchors"
    // can never equal a YYYY-MM-DD date). It lives in the conversation's own directory, so
    // deleting a conversation, a network or all data removes it too. Readers of older versions
    // only ever open `*.log`, so they ignore it.

    fn anchor_file(conn_id: &str, target: &str, data_dir: &str) -> Option<(PathBuf, Vec<u8>)> {
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        let enc_conn = encode_path_component(conn_id).ok()?;
        let enc_target = encode_path_component(target).ok()?;
        let path = PathBuf::from(data_dir).join("logs").join(&enc_conn).join(&enc_target).join(ANCHOR_FILE);
        Some((path, log_aad(&enc_conn, &enc_target, ANCHOR_DOMAIN)))
    }

    /// Remember which IRC msgid a logged message carries (best effort: a failure only
    /// means that message cannot be reacted to after a reload).
    pub async fn append_reaction_anchor(&self, username: &str, conn_id: &str, target: &str,
                                        msg_id: u64, reference: &str, encrypted: bool) {
        if msg_id == 0 || reference.is_empty() || !self.crypto.is_unlocked(username).await { return; }
        let Some((path, aad)) = Self::anchor_file(conn_id, target, &self.data_dir) else { return };
        let record = serde_json::json!({ "id": msg_id, "ref": reference, "enc": encrypted }).to_string();
        let Ok(enc) = self.crypto.encrypt_aad(username, record.as_bytes(), &aad).await else { return };
        let _guard = anchor_write_lock().lock().await;
        if !conversation_dir_exists(&path).await { return; }
        let Ok(mut file) = tokio::fs::OpenOptions::new().create(true).append(true).open(&path).await else { return };
        if file.write_all(format!("{}\n", enc).as_bytes()).await.is_err() { return; }
        let _ = file.flush().await;
        drop(file);
        // Bounded: past the size cap keep only the newest ANCHOR_KEEP records (atomic rewrite).
        if tokio::fs::metadata(&path).await.map_or(false, |m| m.len() > ANCHOR_COMPACT_BYTES) {
            if let Ok(all) = tokio::fs::read_to_string(&path).await {
                let lines: Vec<&str> = all.lines().filter(|l| !l.is_empty()).collect();
                let keep = &lines[lines.len().saturating_sub(ANCHOR_KEEP)..];
                let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
                if tokio::fs::write(&tmp, format!("{}\n", keep.join("\n"))).await.is_ok() {
                    if tokio::fs::rename(&tmp, &path).await.is_err() { let _ = tokio::fs::remove_file(&tmp).await; }
                }
            }
        }
    }

    /// The stored anchors of one conversation: msg_id → (IRC msgid, encrypted). The newest
    /// record for an id wins.
    pub async fn reaction_anchors(&self, username: &str, conn_id: &str, target: &str) -> HashMap<u64, (String, bool)> {
        let mut out = HashMap::new();
        if !self.crypto.is_unlocked(username).await { return out; }
        let Some((path, aad)) = Self::anchor_file(conn_id, target, &self.data_dir) else { return out };
        let Ok(all) = tokio::fs::read_to_string(&path).await else { return out };
        for line in all.lines().filter(|l| !l.is_empty()) {
            let Ok(plain) = self.crypto.decrypt_aad(username, line, &aad).await else { continue };
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&plain) else { continue };
            if let (Some(id), Some(reference)) = (v["id"].as_u64(), v["ref"].as_str()) {
                out.insert(id, (reference.to_string(), v["enc"].as_bool().unwrap_or(false)));
            }
        }
        out
    }

    // ── Reaction log (who reacted with what, per conversation) ──────────────────
    // Reactions used to live only in each browser, so a phone's Like never reached the
    // computer unless the computer was open at that moment. The web server sees every
    // reaction on the user's connections (their own from any device, and everyone else's),
    // so it keeps them here, encrypted and AAD-bound like the day logs (domain "reactions"),
    // in the conversation's directory (deleted with it). Plaintext reactions only: sealed
    // ones are ciphertext the server cannot read.

    fn reaction_log_file(conn_id: &str, target: &str, data_dir: &str) -> Option<(PathBuf, Vec<u8>)> {
        let canon = crate::auth::validate_uuid(conn_id);
        let conn_id = canon.as_deref().unwrap_or(conn_id);
        let enc_conn = encode_path_component(conn_id).ok()?;
        let enc_target = encode_path_component(target).ok()?;
        let path = PathBuf::from(data_dir).join("logs").join(&enc_conn).join(&enc_target).join(REACTION_LOG_FILE);
        Some((path, log_aad(&enc_conn, &enc_target, REACTION_LOG_DOMAIN)))
    }

    /// Append one reaction (best effort: a failure only means other devices miss it).
    pub async fn append_reaction_op(&self, username: &str, conn_id: &str, target: &str, op: &ReactionOp) {
        if !self.crypto.is_unlocked(username).await { return; }
        let Some((path, aad)) = Self::reaction_log_file(conn_id, target, &self.data_dir) else { return };
        let Ok(record) = serde_json::to_string(op) else { return };
        let Ok(enc) = self.crypto.encrypt_aad(username, record.as_bytes(), &aad).await else { return };
        let _guard = anchor_write_lock().lock().await;
        if !conversation_dir_exists(&path).await { return; }
        let Ok(mut file) = tokio::fs::OpenOptions::new().create(true).append(true).open(&path).await else { return };
        if file.write_all(format!("{}\n", enc).as_bytes()).await.is_err() { return; }
        let _ = file.flush().await;
        drop(file);
        self.reaction_log_newest.entry(path.clone()).and_modify(|t| *t = (*t).max(op.ts)).or_insert(op.ts);
        if tokio::fs::metadata(&path).await.map_or(false, |m| m.len() > REACTION_LOG_COMPACT_BYTES) {
            if let Ok(all) = tokio::fs::read_to_string(&path).await {
                let lines: Vec<&str> = all.lines().filter(|l| !l.is_empty()).collect();
                let keep = &lines[lines.len().saturating_sub(REACTION_LOG_KEEP)..];
                let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
                if tokio::fs::write(&tmp, format!("{}\n", keep.join("\n"))).await.is_ok() {
                    if tokio::fs::rename(&tmp, &path).await.is_err() { let _ = tokio::fs::remove_file(&tmp).await; }
                }
            }
        }
    }

    /// Whether the conversation's reaction log may hold anything newer than `after`
    /// (true when unknown, so the first catch-up after a restart reads the file once).
    /// The newest recorded reaction's time, once the file has been read or written.
    pub fn reactions_newest(&self, conn_id: &str, target: &str) -> Option<i64> {
        let (path, _) = Self::reaction_log_file(conn_id, target, &self.data_dir)?;
        self.reaction_log_newest.get(&path).map(|t| *t)
    }

    pub fn reactions_newer_than(&self, conn_id: &str, target: &str, after: i64) -> bool {
        let Some((path, _)) = Self::reaction_log_file(conn_id, target, &self.data_dir) else { return false };
        self.reaction_log_newest.get(&path).map_or(true, |t| *t > after)
    }

    /// The conversation's reactions, oldest first, reduced to the newest change per
    /// (message, emoji, person): replaying them in order rebuilds every device's view.
    pub async fn reaction_ops(&self, username: &str, conn_id: &str, target: &str) -> Vec<ReactionOp> {
        newest_reaction_ops(self.recorded_reaction_ops(username, conn_id, target).await)
    }

    /// Every recorded change of the conversation's reaction log, in file order.
    pub(crate) async fn recorded_reaction_ops(&self, username: &str, conn_id: &str, target: &str) -> Vec<ReactionOp> {
        if !self.crypto.is_unlocked(username).await { return Vec::new(); }
        let Some((path, aad)) = Self::reaction_log_file(conn_id, target, &self.data_dir) else { return Vec::new() };
        let Ok(all) = tokio::fs::read_to_string(&path).await else {
            self.reaction_log_newest.insert(path, 0);
            return Vec::new();
        };
        let mut ops: Vec<ReactionOp> = Vec::new();
        for line in all.lines().filter(|l| !l.is_empty()) {
            let Ok(plain) = self.crypto.decrypt_aad(username, line, &aad).await else { continue };
            if let Ok(op) = serde_json::from_slice::<ReactionOp>(&plain) { ops.push(op); }
        }
        let newest_ts = ops.iter().map(|op| op.ts).max().unwrap_or(0);
        self.reaction_log_newest.insert(path.clone(), newest_ts);
        ops
    }

    /// Whether the conversation's reaction log already holds this change from the same IRC
    /// line (same message, emoji, person, add or take back, and IRC time).
    pub async fn has_reaction_op(&self, username: &str, conn_id: &str, target: &str, op: &ReactionOp) -> bool {
        op.irc_ts != 0 && self.recorded_reaction_ops(username, conn_id, target).await.iter().any(|seen| seen.irc_ts == op.irc_ts
            && seen.remove == op.remove && seen.reference == op.reference && seen.emoji == op.emoji && seen.actor == op.actor)
    }

    fn log_path(&self, conn_id: &str, target: &str, ts: i64, kind: &str) -> PathBuf {
        // Write with the disambiguating encoding so distinct targets/conn_ids
        // never collide onto the same directory (#52). encode_path_component is
        // validated in append() before we get here.
        let safe_conn   = encode_path_component(conn_id).unwrap_or_else(|_| "_".to_string());
        let safe_target = encode_path_component(target).unwrap_or_else(|_| "_".to_string());
        let dt = chrono::DateTime::from_timestamp(ts, 0)
            .unwrap_or_else(|| chrono::Utc::now().into());
        let date = dt.date_naive().to_string();
        PathBuf::from(&self.data_dir)
            .join("logs")
            .join(safe_conn)
            .join(safe_target)
            .join(format!("{}.{}", date, if is_hidden_kind(kind) { RX_EXT } else { "log" }))
    }
}

/// Per-file AAD from the file's ACTUAL date stem and parent/grandparent dir names
/// (#11/#F7), so lines under both the new-scheme and the legacy dir decrypt.
/// A hidden-row file (`YYYY-MM-DD.rx`) is bound to "rx:" + its date, so no line can move
/// between a day log and the hidden rows of the same day and still open.
pub(crate) fn file_aad(path: &std::path::Path) -> Vec<u8> {
    let date       = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let enc_target = path.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()).unwrap_or("");
    let enc_conn   = path.parent().and_then(|d| d.parent()).and_then(|d| d.file_name()).and_then(|s| s.to_str()).unwrap_or("");
    if path.extension().and_then(|x| x.to_str()) == Some(RX_EXT) {
        return log_aad(enc_conn, enc_target, &format!("rx:{date}"));
    }
    log_aad(enc_conn, enc_target, date)
}

/// Split day_files' output (sorted by file name, i.e. by date) into runs of files
/// that share one date — several when a target's history is merged from case-variant
/// or legacy sibling dirs. Oldest date first.
fn same_date_groups(files: &[PathBuf]) -> Vec<Vec<PathBuf>> {
    let mut out: Vec<Vec<PathBuf>> = Vec::new();
    for f in files {
        let same = out.last().and_then(|g| g.first())
            .map_or(false, |first| first.file_name() == f.file_name());
        if same { out.last_mut().expect("non-empty").push(f.clone()); }
        else { out.push(vec![f.clone()]); }
    }
    out
}

/// One file's cursor in read_tail's newest-first k-way merge of same-date files.
/// r4 C1-6: reads its file lazily, backward (BudgetLines), instead of holding the
/// newest MAX_READ_BYTES of it up front.
struct MergeHead {
    lines: BudgetLines,
    aad: Vec<u8>,
    /// Decrypted newest not-yet-taken line, if any.
    head: Option<LogLine>,
}

/// One side of the shared "status" log (agy-clients LOW: a real user whose nick is
/// `status` lands in the same log as the server's own output). Selected by the optional
/// GetLogs / Sync field `status_view`; without it every line is returned, as before.
///  - Query: that user's conversation — PRIVMSG/ACTION lines (theirs and ours to them),
///    and NOTICEs whose sender is `status`.
///  - Server: everything else (numerics, server notices, off-channel QUIT/NICK/AWAY,
///    user-mode changes, manual WHO output).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatusView { Server, Query }

impl StatusView {
    pub fn parse(s: &str) -> Option<Self> {
        match s { "server" => Some(StatusView::Server), "query" => Some(StatusView::Query), _ => None }
    }
    pub fn keeps(self, l: &LogLine) -> bool { self.keeps_kind(&l.kind, &l.from) }
    /// (Also for lines still held while the vault is locked: irc::clear_status_with_held. The
    /// private chat's hidden rows are its own.)
    pub fn keeps_kind(self, kind: &str, from: &str) -> bool {
        let query = matches!(kind, "privmsg" | "action") || (kind == "notice" && from.eq_ignore_ascii_case("status"))
            || is_hidden_kind(kind);
        match self { StatusView::Query => query, StatusView::Server => !query }
    }
}

/// Whether a logged line is read back as a message. A reaction line (kind "reaction": the
/// readable line of a plaintext reaction, kept in the log as it was sent, see
/// reactions::receive_line) is shown as a chip from the reaction log instead. Hidden rows
/// (is_hidden_kind) are never messages either: they live in `.rx` files, which no history,
/// search or catch-up read of messages opens, and are read only by `hidden_rows`.
fn shown(line: &LogLine) -> bool {
    line.kind != "reaction" && !is_hidden_kind(&line.kind)
}

// ── Hidden rows: encrypted reactions in the conversation's order ───────────────────────────
// An encrypted ("sealed") reaction someone makes is ciphertext only the account's browsers
// can open. It is kept in its conversation like a message (same per-account id sequence,
// written in arrival order by the same path, held while the vault is locked), but as a
// hidden row: in the conversation directory's `YYYY-MM-DD.rx` files, never in a day log.
// A browser asks for them with its own history load or catch-up (GetLogs / Sync with
// `sealed`), and opens them in log order together with the messages around them. When a
// browser has opened one, it keeps what it said (the result) for the account's other
// browsers: sealed under the account's end-to-end key, as a hidden row of its own.

/// An encrypted reaction someone else made: `from` = their nick as IRC gave it, `text` = the
/// `e2r1:` / `e2r1p:` wire, `ts` = the line's time.
pub const SEALED_REACTION_KIND: &str = "sealed-reaction";
/// What a browser of this account read in one: `text` = "<row id>:<blob sealed under the
/// account's end-to-end key>", `from` empty.
pub const SEALED_RESULT_KIND: &str = "sealed-result";
/// An encrypted reaction this account made (IRC's echo of it): only its place, `from` = our
/// nick, no text. The browser that made it keeps what it said for the account's other
/// browsers as the result of this row; the ciphertext is not kept (no other browser of the
/// account could open it from history).
pub const SEALED_OWN_KIND: &str = "sealed-own";
/// File extension of the hidden-row files.
const RX_EXT: &str = "rx";
/// Hidden rows are deleted from disk after this many days (prune_rx_files).
pub const RX_RETENTION_DAYS: i64 = 30;
/// At most this many hidden rows, and this many bytes of them, go with one reply, read from
/// at most this many lines (the newest are kept).
/// A Clear History done (logs::clear_conversation, clear_status_view): its position, and the
/// conversation's writer locks, still held, so nothing new is written to it until the caller
/// has cleared the chat's shared record and told the browsers (then it is dropped).
pub(crate) struct ClearHeld {
    pub position: u64,
    _writers: Vec<tokio::sync::OwnedMutexGuard<()>>,
}

/// How many lines in a row at or before a position end a read back through a day file (its
/// lines are in id order but for at most a few reordered writes of older versions).
const PROBE_DEPTH: usize = 32;
const MAX_HIDDEN_ROWS: usize = 256;
const MAX_HIDDEN_BYTES: usize = 256 * 1024;
/// Every row a conversation can hold (RX_BUDGET_BYTES; an encrypted row line is far longer
/// than 128 bytes), so a page's scan is always complete: it never leaves out older rows and
/// then covers past them.
const MAX_HIDDEN_SCAN: usize = (RX_BUDGET_BYTES / 128) as usize;
/// A conversation's hidden-row files hold at most this much: past it, the oldest days go;
/// a day that alone reached it takes no more hidden rows (live ones are still shown).
pub const RX_BUDGET_BYTES: u64 = 4 * 1024 * 1024;

/// Deletes the `.rx` files of one conversation directory dated before `cutoff`.
async fn prune_rx_dir(dir: &Path, cutoff: &str) -> usize {
    let mut deleted = 0;
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return 0 };
    while let Ok(Some(e)) = rd.next_entry().await {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some(RX_EXT) { continue; }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else { continue };
        if is_day_stem(stem) && stem < cutoff && tokio::fs::remove_file(&p).await.is_ok() { deleted += 1; }
    }
    deleted
}

/// Tests: every third append waits after taking its id (a slow encrypt or disk), so appends
/// that are not serialized per conversation would reach the disk out of id order.
#[cfg(test)]
pub(crate) static TEST_SLOW_APPENDS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Which end of a range a page of hidden rows keeps when the range holds more (hidden_page).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepEnd { Oldest, Newest }

/// One page of hidden rows, oldest first; `cut`: the range was more than one page, and the
/// page covers it only up to this row (KeepEnd::Oldest) or down to it (KeepEnd::Newest).
#[derive(Debug, Default)]
pub struct HiddenPage { pub rows: Vec<LogLine>, pub cut: Option<u64> }

pub fn is_hidden_kind(kind: &str) -> bool {
    kind == SEALED_REACTION_KIND || kind == SEALED_RESULT_KIND || kind == SEALED_OWN_KIND
}

enum BeforeClass { Qualifies, Boundary, Neither }

/// read_tail_before's cursor test. Without an id cursor: ts < before qualifies and
/// ts == before is a boundary line (whole-second cursor, see BOUNDARY_SECOND_CAP).
/// With `before_id`, a line of the cursor's second that has an id qualifies exactly
/// when its id is older than the cursor; id-less (pre-v0.3.0) lines of that second
/// keep the boundary treatment, since they can't be compared.
fn classify_before(line: &LogLine, before: i64, before_id: Option<u64>) -> BeforeClass {
    if line.ts < before { return BeforeClass::Qualifies; }
    if line.ts != before { return BeforeClass::Neither; }
    match before_id {
        Some(bid) if line.id != 0 => if line.id < bid { BeforeClass::Qualifies } else { BeforeClass::Neither },
        _ => BeforeClass::Boundary,
    }
}

/// Stream a day file forward with a buffered reader, retaining at most `cap` of
/// the most-recent NON-EMPTY lines (#F21). read_to_string materialized the whole
/// (possibly huge) day file before `.lines()`, so peak memory per read equaled
/// the largest day-file size. This bounds peak memory to `cap` encrypted lines
/// while streaming the file line-by-line. Returned in file order (oldest→newest);
/// callers iterate `.rev()` for the newest-first scans. The read paths only ever
/// consume the newest `cap` lines of any file, so dropping older lines here is
/// behavior-preserving.
async fn read_recent_lines(path: &std::path::Path, cap: usize) -> Vec<String> {
    read_recent_lines_budget(path, cap, MAX_READ_BYTES).await.0
}

/// read_recent_lines with an explicit byte ceiling (r3 C1-3): keeps the newest lines
/// whose total size stays within `max_bytes` as well as `cap` (always at least the newest
/// line). The bool is true when older lines of the file were dropped by either limit.
/// r4 C1-6: reads the file BACKWARD from its end (RevLines), so the work is what is
/// returned, not the whole file (it used to stream every day file from its first byte).
async fn read_recent_lines_budget(path: &std::path::Path, cap: usize, max_bytes: usize) -> (Vec<String>, bool) {
    let mut lines = BudgetLines::open(path, cap, max_bytes).await;
    let mut out = Vec::new();
    while let Some(l) = lines.next().await { out.push(l); }
    out.reverse();
    (out, lines.truncated)
}

#[cfg(test)]
thread_local! {
    /// r4 C1-6: bytes the log readers read, per thread, in tests (a `#[tokio::test]` runs its
    /// futures on the test's own thread, so concurrent tests don't disturb each other).
    static TEST_READ_BYTES: std::cell::Cell<u64> = std::cell::Cell::new(0);
}
#[cfg(test)]
fn test_count_read(n: usize) { TEST_READ_BYTES.with(|c| c.set(c.get() + n as u64)); }
#[cfg(not(test))]
#[inline]
fn test_count_read(_n: usize) {}

/// r4 C1-6: block size of the backward line reader.
const REV_BLOCK_BYTES: usize = 64 * 1024;
/// r4 C1-6: longest log line the readers keep. A logged line is at most ~120 KB (a 64 KiB
/// body, JSON-wrapped, encrypted, base64); a longer "line" (e.g. a NUL-filled tail after an
/// unclean shutdown) is skipped instead of buffered.
const MAX_LOG_LINE_BYTES: usize = 4 * 1024 * 1024;

/// r4 C1-6: a log file's lines read BACKWARD from a byte offset (newest first), one
/// REV_BLOCK_BYTES block at a time. Same line rules as the old forward reader: split on
/// '\n', trailing '\r's stripped, empty lines skipped, lossy UTF-8 (a corrupt line just
/// fails to decrypt later). Memory: one block of lines + the line being assembled.
struct RevLines {
    file: tokio::fs::File,
    /// File bytes [0, pos) have not been read yet.
    pos: u64,
    /// The start of the line that continues past the blocks already read, as pieces in
    /// REVERSE file order (each newly read, earlier piece is pushed last).
    carry: Vec<Vec<u8>>,
    carry_len: usize,
    /// The line being assembled is longer than MAX_LOG_LINE_BYTES: drop it.
    carry_overflow: bool,
    /// Complete lines of the last block read, newest first.
    ready: std::collections::VecDeque<(Vec<u8>, u64)>,
    done: bool,
}

impl RevLines {
    /// Read backward from `end` (None = the end of the file).
    async fn open(path: &std::path::Path, end: Option<u64>) -> Option<Self> {
        let file = tokio::fs::File::open(path).await.ok()?;
        let len = file.metadata().await.ok()?.len();
        Some(Self::at(file, end.map_or(len, |e| e.min(len))))
    }

    fn at(file: tokio::fs::File, pos: u64) -> Self {
        Self { file, pos, carry: Vec::new(), carry_len: 0, carry_overflow: false,
            ready: std::collections::VecDeque::new(), done: false }
    }

    /// `head` (the earlier bytes) + the carried pieces as one line; None when it is too long.
    fn take_carry(&mut self, head: &[u8]) -> Option<Vec<u8>> {
        let overflow = self.carry_overflow || head.len() + self.carry_len > MAX_LOG_LINE_BYTES;
        let mut line = Vec::new();
        if !overflow {
            line.reserve(head.len() + self.carry_len);
            line.extend_from_slice(head);
            for piece in self.carry.iter().rev() { line.extend_from_slice(piece); }
        }
        self.carry.clear();
        self.carry_len = 0;
        self.carry_overflow = false;
        if overflow { None } else { Some(line) }
    }

    /// The next older non-empty line, or None at the start of the range / on an I/O error.
    async fn next_line(&mut self) -> Option<String> {
        self.next_positioned(None).await.ok().flatten().map(|(line, _)| line)
    }

    async fn next_positioned(&mut self, mut bytes: Option<&mut usize>) -> Result<Option<(String, u64)>> {
        loop {
            if let Some((mut raw, start)) = self.ready.pop_front() {
                while raw.last() == Some(&b'\r') { raw.pop(); }
                if raw.is_empty() && bytes.is_none() { continue; }
                return Ok(Some((String::from_utf8_lossy(&raw).into_owned(), start)));
            }
            if self.done { return Ok(None); }
            if self.pos == 0 {
                self.done = true;
                let first = self.take_carry(&[]).unwrap_or_default();
                self.ready.push_back((first, 0));
                continue;
            }
            if let Some(left) = bytes.as_deref_mut() {
                if *left == 0 { return Ok(None); }
                *left = left.saturating_sub(self.pos.min(REV_BLOCK_BYTES as u64) as usize);
            }
            self.read_block().await?;
        }
    }

    fn queue_line(&mut self, line: Vec<u8>, start: u64) {
        if line.is_empty() {
            if let Some((previous, offset)) = self.ready.back_mut() {
                if previous.is_empty() { *offset = start; return; }
            }
        }
        self.ready.push_back((line, start));
    }

    async fn read_block(&mut self) -> std::io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let n = self.pos.min(REV_BLOCK_BYTES as u64) as usize;
        let start = self.pos - n as u64;
        let mut block = vec![0u8; n];
        self.file.seek(std::io::SeekFrom::Start(start)).await?;
        self.file.read_exact(&mut block).await?;
        test_count_read(n);
        self.pos = start;
        let mut seg_end = n;
        for i in (0..n).rev() {
            if block[i] != b'\n' { continue; }
            if seg_end == n {
                // The newest segment of this block continues with the carried bytes.
                let line = self.take_carry(&block[i + 1..n]).unwrap_or_default();
                self.queue_line(line, start + i as u64 + 1);
            } else {
                self.queue_line(block[i + 1..seg_end].to_vec(), start + i as u64 + 1);
            }
            seg_end = i;
        }
        if seg_end == n {
            // No newline in this block: all of it belongs to the line being assembled.
            if !self.carry_overflow {
                if self.carry_len + n > MAX_LOG_LINE_BYTES {
                    self.carry.clear();
                    self.carry_len = 0;
                    self.carry_overflow = true;
                } else {
                    self.carry_len += n;
                    self.carry.push(block);
                }
            }
        } else {
            // block[..seg_end] starts the next (older) line; the old carry was consumed.
            block.truncate(seg_end);
            self.carry_len = block.len();
            self.carry.push(block);
        }
        Ok(())
    }
}

// ── search_history: chats read together in time order ──────────────────────────────────────

/// Search resumes at byte boundaries without decrypting skipped rows to find an id.
const SEARCH_PAGE_MAX: usize = 200;
const SEARCH_READ_BYTES: usize = 4 * MAX_READ_BYTES;
const SEARCH_HIT_BYTES: usize = MAX_REPLY_BYTES - 64 * 1024;
pub const SEARCH_OPEN_FILES: usize = 512;

#[derive(Debug, Clone)]
pub struct SearchSpan {
    pub conn_id: String,
    pub target: String,
    pub view: Option<StatusView>,
    pub casemapping: Option<cryptirc::ircproto::CaseMapping>,
}

/// The consumed position in every file of one chat's current day. Empty offsets
/// are unstarted files. Byte boundaries also distinguish id-less rows.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StreamPos {
    pub t: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub date: String,
    #[serde(default, skip_serializing_if = "crate::is_zero_u64")] pub id: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub offsets: Vec<Option<u64>>,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub files: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")] pub done: bool,
}

#[derive(Debug)]
pub struct SearchPage {
    pub hits: Vec<(usize, LogLine)>,
    pub next: Option<Vec<StreamPos>>,
    pub reached: Option<i64>,
}

fn search_day(path: &Path) -> &str { path.file_stem().and_then(|x| x.to_str()).unwrap_or("") }

struct SearchBudget { scanned: usize, bytes: usize, open: usize, files: usize }

enum DayReader {
    Back(RevLines),
    Fwd(tokio::io::BufReader<tokio::io::Take<tokio::fs::File>>, u64, Vec<u8>, bool),
}

impl DayReader {
    async fn open(path: &Path, oldest: bool, offset: Option<u64>, metadata: &std::fs::Metadata) -> Result<Self> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        if !metadata.is_file() { anyhow::bail!("Not a history file"); }
        let mut file = tokio::fs::File::open(path).await?;
        let len = metadata.len();
        if offset.is_some_and(|n| n > len) { anyhow::bail!("History changed; start the search again"); }
        let start = offset.unwrap_or(if oldest { 0 } else { len });
        if oldest {
            let discarding = if start == 0 { false } else {
                file.seek(std::io::SeekFrom::Start(start - 1)).await?;
                file.read_u8().await? != b'\n'
            };
            Ok(Self::Fwd(tokio::io::BufReader::with_capacity(REV_BLOCK_BYTES, file.take(len - start)), start, Vec::new(), discarding))
        } else {
            Ok(Self::Back(RevLines::at(file, start)))
        }
    }

    async fn next(&mut self, bytes: &mut usize) -> Result<Option<(String, u64)>> {
        match self {
            Self::Back(r) => r.next_positioned(Some(bytes)).await,
            Self::Fwd(r, pos, buf, discarding) => {
                let l = read_line_bounded(r, buf, if *discarding { 0 } else { MAX_LOG_LINE_BYTES }).await?;
                if l.consumed == 0 { return Ok(None); }
                *pos += l.consumed;
                *bytes = bytes.saturating_sub(l.consumed as usize);
                while buf.last() == Some(&b'\r') { buf.pop(); }
                let line = if l.fits && !*discarding { String::from_utf8_lossy(buf).into_owned() } else { String::new() };
                *discarding = !l.newline && !l.fits;
                Ok(Some((line, *pos)))
            }
        }
    }
}

struct SearchHead {
    reader: DayReader,
    aad: Vec<u8>,
    head: Option<(LogLine, u64)>,
    eof: bool,
}

struct SearchStream {
    view: Option<StatusView>,
    groups: std::vec::IntoIter<Vec<PathBuf>>,
    heads: Vec<SearchHead>,
    pick: Option<usize>,
    pos: StreamPos,
}

impl SearchStream {
    fn new(t: usize, view: Option<StatusView>, groups: Vec<Vec<PathBuf>>, pos: Option<&StreamPos>) -> Self {
        Self { view, groups: groups.into_iter(), heads: Vec::new(), pick: None,
            pos: pos.cloned().unwrap_or(StreamPos { t, ..Default::default() }) }
    }

    async fn fill(&mut self, logger: &EncryptedLogger, username: &str, epoch: u64, oldest: bool, budget: &mut SearchBudget) -> Result<bool> {
        use std::hash::{DefaultHasher, Hash, Hasher};
        if self.pos.done || self.pick.is_some() { return Ok(true); }
        loop {
            if self.heads.is_empty() {
                let Some(group) = self.groups.next() else {
                    self.pos = StreamPos { t: self.pos.t, done: true, ..Default::default() };
                    return Ok(true);
                };
                if budget.open + group.len() > SEARCH_OPEN_FILES {
                    anyhow::bail!("Too many history files; search fewer chats");
                }
                if group.len() > budget.files { return Ok(false); }
                budget.files -= group.len();
                let date = search_day(&group[0]);
                let mut hash = DefaultHasher::new();
                group.hash(&mut hash);
                let mut metadata = Vec::with_capacity(group.len());
                for path in &group {
                    let m = tokio::fs::metadata(path).await.map_err(|_| anyhow::anyhow!("History could not be read; start the search again"))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        (m.dev(), m.ino()).hash(&mut hash);
                    }
                    m.created().ok().hash(&mut hash);
                    metadata.push(m);
                }
                let files = format!("{:016x}", hash.finish());
                if self.pos.date == date {
                    if self.pos.files != files || self.pos.offsets.len() != group.len() {
                        anyhow::bail!("History files changed; start the search again");
                    }
                } else {
                    self.pos.date = date.to_owned();
                    self.pos.id = 0;
                    self.pos.files = files;
                    self.pos.offsets = vec![None; group.len()];
                }
                for (i, path) in group.iter().enumerate() {
                    let reader = DayReader::open(path, oldest, self.pos.offsets[i], &metadata[i]).await
                        .map_err(|_| anyhow::anyhow!("History could not be read; start the search again"))?;
                    if self.pos.offsets[i].is_none() && !oldest {
                        if let DayReader::Back(r) = &reader { self.pos.offsets[i] = Some(r.pos); }
                    }
                    self.heads.push(SearchHead { reader, aad: file_aad(path), head: None, eof: false });
                }
                budget.open += group.len();
            }
            for (i, h) in self.heads.iter_mut().enumerate() {
                while !h.eof && h.head.is_none() {
                    if logger.crypto.lock_epoch(username) != epoch { anyhow::bail!("Vault locked"); }
                    if budget.scanned >= MAX_SEARCH_SCAN_LINES || budget.bytes == 0 { return Ok(false); }
                    let Some((enc, offset)) = h.reader.next(&mut budget.bytes).await? else {
                        if budget.bytes == 0 { return Ok(false); }
                        h.eof = true;
                        break;
                    };
                    let line = if enc.is_empty() { None } else {
                        budget.scanned += 1;
                        match logger.decrypt_log_line(username, &enc, &h.aad).await {
                            Ok(plain) => EncryptedLogger::parse_line(&plain),
                            Err(e) => { logger.warn_decrypt_failure(&enc, &e).await; None }
                        }
                    };
                    if let Some(line) = line { h.head = Some((line, offset)); }
                    else { self.pos.offsets[i] = Some(offset); }
                }
            }
            self.pick = self.heads.iter().enumerate()
                .filter_map(|(i, h)| h.head.as_ref().map(|(l, _)| (i, (l.id, l.ts))))
                .reduce(|a, b| if (oldest && b.1 < a.1) || (!oldest && b.1 > a.1) { b } else { a })
                .map(|(i, _)| i);
            if self.pick.is_some() { return Ok(true); }
            budget.open -= self.heads.len();
            self.heads.clear();
        }
    }

    fn line(&self) -> Option<&LogLine> {
        self.heads.get(self.pick?).and_then(|h| h.head.as_ref()).map(|(l, _)| l)
    }

    fn take(&mut self) -> LogLine {
        let i = self.pick.take().expect("picked a file");
        let (line, offset) = self.heads[i].head.take().expect("picked a head");
        self.pos.offsets[i] = Some(offset);
        self.pos.id = line.id;
        line
    }
}

/// r4 C1-6: RevLines from the end of a file with the per-file budget the readers always
/// applied: at most `cap` lines (0 = no cap) and `max_bytes` of them (always at least the
/// newest line). `truncated` = an older line exists that the budget left out.
struct BudgetLines {
    rev: Option<RevLines>,
    cap: usize,
    max_bytes: usize,
    lines: usize,
    bytes: usize,
    truncated: bool,
}

impl BudgetLines {
    async fn open(path: &std::path::Path, cap: usize, max_bytes: usize) -> Self {
        Self { rev: RevLines::open(path, None).await, cap, max_bytes, lines: 0, bytes: 0, truncated: false }
    }

    async fn next(&mut self) -> Option<String> {
        let rev = self.rev.as_mut()?;
        let Some(l) = rev.next_line().await else { self.rev = None; return None };
        if (self.cap > 0 && self.lines >= self.cap) || (self.lines > 0 && self.bytes + l.len() > self.max_bytes) {
            self.truncated = true;
            self.rev = None;
            return None;
        }
        self.lines += 1;
        self.bytes += l.len();
        Some(l)
    }
}

/// r4 C1-6: one line read forward: consumes through the next '\n' (or EOF), keeping at
/// most `keep` bytes of it in `buf` (without the '\n'); gives up after MAX_LOG_LINE_BYTES
/// without a newline (an overlong / corrupt region).
struct FwdLine { consumed: u64, newline: bool, fits: bool }

async fn read_line_bounded<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>, keep: usize) -> std::io::Result<FwdLine> {
    use tokio::io::AsyncBufReadExt;
    buf.clear();
    let mut consumed: u64 = 0;
    let mut fits = true;
    loop {
        let (take, newline) = {
            let avail = r.fill_buf().await?;
            if avail.is_empty() { return Ok(FwdLine { consumed, newline: false, fits }); }
            let (take, newline) = match avail.iter().position(|&b| b == b'\n') {
                Some(i) => (i + 1, true),
                None => (avail.len(), false),
            };
            let content = &avail[..if newline { take - 1 } else { take }];
            if fits {
                if buf.len() + content.len() > keep { fits = false; buf.clear(); }
                else { buf.extend_from_slice(content); }
            }
            (take, newline)
        };
        r.consume(take);
        test_count_read(take);
        consumed += take as u64;
        if newline { return Ok(FwdLine { consumed, newline: true, fits }); }
        if consumed > MAX_LOG_LINE_BYTES as u64 { return Ok(FwdLine { consumed, newline: false, fits: false }); }
    }
}

/// r4 C1-6: the first non-empty line that STARTS at or after byte `at` and before `hi`:
/// (its end offset = the next line's start, the line). For tail_before_big_file's search.
async fn line_at_or_after(path: &std::path::Path, at: u64, hi: u64) -> Option<(u64, String)> {
    use tokio::io::AsyncSeekExt;
    let mut file = tokio::fs::File::open(path).await.ok()?;
    let seek_to = at.saturating_sub(1);
    file.seek(std::io::SeekFrom::Start(seek_to)).await.ok()?;
    let mut r = tokio::io::BufReader::with_capacity(REV_BLOCK_BYTES, file);
    let mut buf: Vec<u8> = Vec::new();
    let mut start = at;
    if at > 0 {
        // Finish the line byte at-1 belongs to (just its '\n' when `at` is a line start).
        let l = read_line_bounded(&mut r, &mut buf, 0).await.ok()?;
        if !l.newline { return None; }
        start = seek_to + l.consumed;
    }
    loop {
        if start >= hi { return None; }
        let l = read_line_bounded(&mut r, &mut buf, MAX_LOG_LINE_BYTES).await.ok()?;
        if l.consumed == 0 { return None; }
        let end = start + l.consumed;
        while buf.last() == Some(&b'\r') { buf.pop(); }
        if l.fits && !buf.is_empty() { return Some((end, String::from_utf8_lossy(&buf).into_owned())); }
        if !l.newline { return None; }
        start = end;
    }
}

/// r4 C1-6: the byte offset just past up to `max_lines` lines (at most ~`max_bytes`)
/// that follow byte `from` (a line start).
async fn forward_end(path: &std::path::Path, from: u64, max_lines: usize, max_bytes: u64) -> Option<u64> {
    use tokio::io::AsyncSeekExt;
    let mut file = tokio::fs::File::open(path).await.ok()?;
    file.seek(std::io::SeekFrom::Start(from)).await.ok()?;
    let mut r = tokio::io::BufReader::with_capacity(REV_BLOCK_BYTES, file);
    let mut buf: Vec<u8> = Vec::new();
    let mut pos = from;
    let mut lines = 0usize;
    while lines < max_lines && pos - from < max_bytes {
        let l = read_line_bounded(&mut r, &mut buf, 0).await.ok()?;
        if l.consumed == 0 { break; }
        pos += l.consumed;
        if !l.newline { break; }
        lines += 1;
    }
    Some(pos)
}

/// r3 C1-3: approximate size one line adds to a reply (its strings + JSON/field overhead).
fn line_cost(l: &LogLine) -> usize {
    l.text.len() + l.from.len() + l.kind.len() + 64
}

/// r3 C1-3: what is left of one "load older" reply's byte allowance.
#[derive(Clone, Copy, Debug)]
struct PageBytes { older: usize, boundary: usize }

/// r3 C1-3: keep the leading (newest-first) lines of `v` while allowance is left,
/// charging each kept line to `left` (a line that overshoots is still kept, so a page
/// with any allowance left always makes progress).
fn keep_within(v: &mut Vec<LogLine>, left: &mut usize) {
    let mut keep = 0usize;
    for l in v.iter() {
        if *left == 0 { break; }
        *left = left.saturating_sub(line_cost(l));
        keep += 1;
    }
    v.truncate(keep);
}

/// Unix timestamp of 00:00:00 UTC of a "YYYY-MM-DD" day-file stem (None if the
/// name isn't a date). log_path has always named day files by the line's UTC date.
fn day_start_ts(date: &str) -> Option<i64> {
    let d = chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()?;
    Some(d.and_hms_opt(0, 0, 0)?.and_utc().timestamp())
}

/// Read `count` non-empty lines starting at line index `from` of `offsets` (byte offsets
/// of line starts; read_first_lines passes `[0]`). Lossy UTF-8, like
/// read_recent_lines, so a corrupt line just fails to decrypt later.
async fn read_lines_at(path: &std::path::Path, offsets: &[u64], from: usize, count: usize) -> Vec<String> {
    use tokio::io::{AsyncBufReadExt, AsyncSeekExt};
    let mut out = Vec::new();
    if from >= offsets.len() || count == 0 { return out; }
    let Ok(mut file) = tokio::fs::File::open(path).await else { return out };
    if file.seek(std::io::SeekFrom::Start(offsets[from])).await.is_err() { return out; }
    let mut reader = tokio::io::BufReader::new(file);
    let mut raw: Vec<u8> = Vec::new();
    while out.len() < count {
        raw.clear();
        match reader.read_until(b'\n', &mut raw).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        while matches!(raw.last(), Some(b'\n') | Some(b'\r')) { raw.pop(); }
        if raw.is_empty() { continue; }
        out.push(String::from_utf8_lossy(&raw).into_owned());
    }
    out
}

/// The first `count` non-empty lines of a file (ownership probe for F16).
async fn read_first_lines(path: &std::path::Path, count: usize) -> Vec<String> {
    read_lines_at(path, &[0], 0, count).await
}

/// Atomically write `bytes` to `path` (write to a sibling tmp file, then
/// rename over the target). Prevents a torn/partial `.seq` file if the process
/// dies mid-write — a partial write is exactly what produces the corrupt-counter
/// case in #50.
async fn atomic_write(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = match path.file_name() {
        Some(name) => {
            let mut t = name.to_os_string();
            t.push(".tmp");
            path.with_file_name(t)
        }
        None => path.with_extension("tmp"),
    };
    {
        let mut f = tokio::fs::File::create(&tmp).await?;
        f.write_all(bytes).await?;
        f.flush().await?;
        f.sync_all().await?;
    }
    tokio::fs::rename(&tmp, path).await?;
    Ok(())
}

/// Build the AEAD additional-authenticated-data that binds a log line to its
/// logical location (#11): length-prefixed (encoded conn_id, encoded target,
/// date "YYYY-MM-DD"). Prevents relocating/pasting a ciphertext line between
/// conn/target/date files and having it still decrypt. Length prefixes make the
/// concatenation unambiguous.
/// One reaction change in a conversation's reaction log (see EncryptedLogger::append_reaction_op).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ReactionOp {
    /// The reacted-to message's IRC msgid (or CryptIRC text reference).
    #[serde(rename = "r")] pub reference: String,
    #[serde(rename = "e")] pub emoji: String,
    /// Who reacted: their case-folded nick, or "" for the account's own reactions.
    #[serde(rename = "a")] pub actor: String,
    /// Their nick as shown.
    #[serde(rename = "n")] pub from: String,
    #[serde(rename = "x", default)] pub remove: bool,
    /// When the web server recorded it (milliseconds since the epoch; strictly increasing
    /// within one web process, see reactions::op_stamp). A change seen only in an IRC
    /// history batch is recorded at its IRC time instead. The newest stamp wins.
    #[serde(rename = "t", default)] pub ts: i64,
    /// The IRC time (seconds) of the line that carried it, 0 when unknown: a bouncer's or
    /// chathistory's playback of the same line is recognised by it and not recorded again.
    #[serde(rename = "s", default, skip_serializing_if = "is_zero")] pub irc_ts: i64,
}

fn is_zero(value: &i64) -> bool { *value == 0 }

/// The newest change per (message, emoji, person), oldest first: replaying them in order
/// rebuilds every device's view. Newest by stamp, not by place in the file: the detached
/// writes of an add and its take-back can land in either order (file order breaks ties).
fn newest_reaction_ops(ops: Vec<ReactionOp>) -> Vec<ReactionOp> {
    let mut newest: HashMap<(&str, &str, &str), usize> = HashMap::new();
    for (at, op) in ops.iter().enumerate() {
        let key = (op.reference.as_str(), op.emoji.as_str(), op.actor.as_str());
        if newest.get(&key).map_or(true, |&kept| ops[kept].ts <= op.ts) { newest.insert(key, at); }
    }
    let mut keep: Vec<usize> = newest.into_values().collect();
    keep.sort_unstable();
    let mut keep = keep.into_iter().peekable();
    ops.into_iter().enumerate().filter_map(|(at, op)| (keep.peek() == Some(&at)).then(|| { keep.next(); op })).collect()
}

/// Per-conversation reaction log sidecar.
const REACTION_LOG_FILE: &str = "reactions.idx";
const REACTION_LOG_DOMAIN: &str = "reactions";
const REACTION_LOG_KEEP: usize = 4096;
const REACTION_LOG_COMPACT_BYTES: u64 = 4 * 1024 * 1024;

/// Per-conversation reaction-anchor sidecar (see EncryptedLogger::append_reaction_anchor).
const ANCHOR_FILE: &str = "reaction-anchors.idx";
const ANCHOR_DOMAIN: &str = "reaction-anchors";
const ANCHOR_KEEP: usize = 4096;
const ANCHOR_COMPACT_BYTES: u64 = 4 * 1024 * 1024;
fn anchor_write_lock() -> &'static Mutex<()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// P2-FILE-LG2: the reaction sidecars (`side_file` = …/logs/<conn>/<target>/<sidecar>) are
/// written only into a conversation directory that already exists — made by that
/// conversation's own log lines, which are subject to the daily new-target budget
/// (irc.rs). They used to create it, so reactions from many unknown nicks made one log
/// directory each past that budget; and the anchor of a line routed to *overflow* made a
/// directory under its original target (which holds no such line).
async fn conversation_dir_exists(side_file: &Path) -> bool {
    match side_file.parent() {
        Some(dir) => tokio::fs::metadata(dir).await.map_or(false, |m| m.is_dir()),
        None => false,
    }
}

fn log_aad(enc_conn: &str, enc_target: &str, date: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + enc_conn.len() + enc_target.len() + date.len());
    for part in [enc_conn, enc_target, date] {
        aad.extend_from_slice(&(part.len() as u32).to_be_bytes());
        aad.extend_from_slice(part.as_bytes());
    }
    aad
}

/// r6: one directory a target's history is read from (resolve_read_dirs).
#[derive(Debug, Clone)]
struct TargetDir {
    path: PathBuf,
    /// Some(date) = only day files dated before it belong to this target (an ambiguous
    /// legacy dir, see resolve_read_dirs).
    before: Option<String>,
    /// May delete_target remove it for this target?
    deletable: bool,
}

impl TargetDir {
    fn own(path: PathBuf) -> Self { TargetDir { path, before: None, deletable: true } }
}

/// r6: is `name` what encode_path_component writes today for SOME target — i.e. the
/// current dir of that target? (Plain [A-Za-z0-9-] names are their own encoding; `_HH`
/// escapes must decode to a byte that is escaped today, giving valid UTF-8.)
fn is_current_encoding(name: &str) -> bool {
    let b = name.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if is_plain_byte(c) { out.push(c); i += 1; continue; }
        if c != b'_' { return false; }
        let hex = |x: u8| match x { b'0'..=b'9' => Some(x - b'0'), b'A'..=b'F' => Some(x - b'A' + 10), _ => None };
        let (Some(h), Some(l)) = (b.get(i + 1).and_then(|&x| hex(x)), b.get(i + 2).and_then(|&x| hex(x))) else { return false };
        let byte = h * 16 + l;
        if is_plain_byte(byte) { return false; }   // never escaped today
        out.push(byte);
        i += 3;
    }
    match String::from_utf8(out) {
        Ok(s) => !s.is_empty() && encode_path_component_unbounded(&s) == name,
        Err(_) => false,
    }
}

/// r6: the date this network's logs switched to the current encoding: the oldest day file
/// in any dir that only the current scheme can have written (a name starting with an
/// escape, e.g. every channel's `_23…`). Remembered in `<conn dir>/.legacy_cutover` so
/// clearing those dirs later can't lose it. None = no post-switch history at all (then
/// an ambiguous legacy dir is read whole, as before the switch).
async fn legacy_cutover(conn_dir: &std::path::Path) -> Option<String> {
    let marker = conn_dir.join(".legacy_cutover");
    let remembered = tokio::fs::read_to_string(&marker).await.ok()
        .map(|s| s.trim().to_string())
        .filter(|s| is_day_stem(s));
    let scanned = scan_legacy_cutover(conn_dir).await;
    let best = match (&remembered, &scanned) {
        (Some(a), Some(b)) => Some(if a <= b { a.clone() } else { b.clone() }),
        (a, b) => a.clone().or_else(|| b.clone()),
    };
    if best.is_some() && best != remembered {
        let _ = atomic_write(&marker, best.as_deref().unwrap_or("").as_bytes()).await;
    }
    best
}

/// r7: is `s` exactly a day-file stem as log_path writes it ("YYYY-MM-DD", a real date)?
fn is_day_stem(s: &str) -> bool {
    s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-'
        && chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()
}

async fn scan_legacy_cutover(conn_dir: &std::path::Path) -> Option<String> {
    let mut min: Option<String> = None;
    let mut rd = tokio::fs::read_dir(conn_dir).await.ok()?;
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name();
        let Some(n) = name.to_str() else { continue };
        if !n.starts_with('_') || !is_current_encoding(n) { continue; }
        if !e.file_type().await.map(|t| t.is_dir()).unwrap_or(false) { continue; }
        let Ok(mut days) = tokio::fs::read_dir(e.path()).await else { continue };
        while let Ok(Some(d)) = days.next_entry().await {
            let p = d.path();
            if p.extension().map_or(true, |x| x != "log") { continue; }
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else { continue };
            // r7 (agy P1 logs.rs:1750): only a real day file counts — a stray `audit.log`
            // (or `0.log`) must not become the cutover and hide legacy history.
            if !is_day_stem(stem) { continue; }
            if min.as_deref().map_or(true, |m| stem < m) { min = Some(stem.to_string()); }
        }
    }
    min
}

fn sanitize_path_component(s: &str) -> Result<String> {
    let out = sanitize_lossy(s);
    if out.is_empty()        { anyhow::bail!("Empty path component"); }
    if out == ".."           { anyhow::bail!("Path traversal attempt"); }
    if out.contains("..") || out.starts_with('.') {
        anyhow::bail!("Invalid path component");
    }
    Ok(out)
}

/// Reversible, collision-free path-component encoding used for WRITING log dirs
/// (#52). Unlike sanitize_lossy — which maps many distinct inputs (e.g. "#chan"
/// vs "chan", "a.b" vs "a_b") onto the same directory and so mixes unrelated
/// channel/query history — this preserves a 1:1 mapping: every distinct input
/// yields a distinct, filesystem-safe output.
///
/// Scheme: characters in the safe set [A-Za-z0-9-] pass through unchanged;
/// a literal '_' is escaped (since '_' is also our escape lead-in). Any
/// other byte (including '#', '.', '/', unicode, etc.) is encoded as `_<HH>`
/// where HH is its uppercase hex. Because every produced component is non-empty
/// for any non-empty input, can never be "." / ".." (those would be encoded),
/// and never starts with a bare '.', it is also path-traversal safe.
///
/// Errors only on an empty input (nothing addressable to write).
///
/// LOW (rust-core-auth, logs.rs:805-820): the 3x escape had no length cap, so a long
/// non-ASCII/special target (e.g. a 44-char Cyrillic channel → 261 bytes) exceeded
/// NAME_MAX (255): create_dir_all failed and the line was silently never logged.
/// Every encoding that fits in MAX_COMPONENT_BYTES is returned UNCHANGED (so all
/// existing log dirs keep their exact names and AAD); only an over-long one — which
/// could never have been created on disk — becomes `<readable prefix>_z<sha256 hex>`.
/// `_z` cannot occur in a normal encoding ('_' is always followed by two uppercase
/// hex digits), so a hashed name never collides with a normal one. The hash is over
/// the ASCII-lower-cased input so ASCII-case variants of one channel/nick still match
/// resolve_read_dirs's case-insensitive sibling merge.
pub(crate) fn encode_path_component(s: &str) -> Result<String> {
    if s.is_empty() { anyhow::bail!("Empty path component"); }
    let out = encode_path_component_unbounded(s);
    if out.len() <= MAX_COMPONENT_BYTES { return Ok(out); }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(s.to_ascii_lowercase().as_bytes());
    let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
    let keep = MAX_COMPONENT_BYTES - 2 - hex.len();
    // Readable prefix made of whole tokens (never splits an `_HH` escape).
    let mut prefix = String::with_capacity(keep);
    for b in s.bytes() {
        let tok_len = if is_plain_byte(b) { 1 } else { 3 };
        if prefix.len() + tok_len > keep { break; }
        push_encoded_byte(&mut prefix, b);
    }
    Ok(format!("{}_z{}", prefix, hex))
}

/// The name `encode_path_component` was given, from its encoding (None for a hashed long
/// name or anything that is not an encoding).
/// The writer lock a conversation's spelling takes: one for every spelling any IRC case rule can
/// make the same chat — any letter case, and `[]\~` / `{}|^` (RFC1459, the widest rule) — so a
/// Clear History that holds it lists the chat's spellings with none made meanwhile (codex-rx14).
/// (Two chats of an ASCII network that only RFC1459 would join merely share a lock.)
fn conversation_lock_name(enc_target: &str) -> String {
    match decode_path_component(enc_target) {
        Some(name) => format!("d:{}", cryptirc::ircproto::CaseMapping::Rfc1459.fold(&name)),
        None => format!("e:{}", enc_target.to_ascii_lowercase()),
    }
}

fn decode_path_component(name: &str) -> Option<String> {
    let b = name.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'_' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            if !hex.bytes().all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c)) { return None; }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else if is_plain_byte(b[i]) {
            out.push(b[i]);
            i += 1;
        } else {
            return None;
        }
    }
    let s = String::from_utf8(out).ok()?;
    (encode_path_component(&s).ok()? == name).then_some(s)
}

/// The raw 1:1 encoding (see encode_path_component), with no length cap.
fn encode_path_component_unbounded(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for b in s.bytes() {
        push_encoded_byte(&mut out, b);
    }
    out
}

fn is_plain_byte(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-')
}

fn push_encoded_byte(out: &mut String, b: u8) {
    if is_plain_byte(b) {
        out.push(b as char);
    } else {
        // '_' is our escape character, so it is encoded too, keeping the
        // mapping unambiguous/reversible.
        out.push('_');
        out.push_str(&format!("{:02X}", b));
    }
}

/// Per-user path key for the .seq counter. Uses the SAME non-trimming,
/// collision-preserving sanitizer as the per-user vault/e2e dirs
/// (crypto::sanitize_username / e2e::user_dir): filter to the registered
/// username charset ([alphanumeric] | '_' | '-') and DROP everything else,
/// without trimming. Unlike sanitize_lossy (which trim_matches('_')), this
/// keeps distinct registered usernames distinct (e.g. "_alice" vs "alice"),
/// preventing two users from sharing one .seq file and corrupting msg_ids.
/// Identity for all valid usernames (auth::is_safe_username enforces the
/// same charset), so behavior is unchanged for normal inputs.
fn sanitize_username(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-').collect()
}

/// Legacy lossy sanitizer. Retained ONLY for READ fallback (resolve_read_dir)
/// and traversal validation (sanitize_path_component) against pre-#52 logs;
/// new writes use encode_path_component. Lossy: many inputs collapse together.
fn sanitize_lossy(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last_dot = false;
    for c in s.chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
            last_dot = false;
        } else if c == '.' && !last_dot {
            out.push('_');
            last_dot = true;
        } else {
            out.push('_');
            last_dot = false;
        }
    }
    out.trim_matches('_').to_string()
}

#[cfg(test)]
mod ws_fix_tests {
    use super::*;
    use crate::crypto::CryptoManager;

    async fn setup(tag: &str, users: &[&str]) -> (EncryptedLogger, String) {
        let dir = std::env::temp_dir().join(format!("cryptirc-logs-{}-{}", tag, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.to_string_lossy().to_string();
        let crypto = Arc::new(CryptoManager::new(&dir).unwrap());
        for u in users { crypto.unlock(u, &format!("vault pass for {u}")).await.unwrap(); }
        (EncryptedLogger::new(&dir, crypto), dir)
    }

    const CONN: &str = "11111111-2222-3333-4444-555555555555";

    /// codex-rx30: the vault locks (on another device) while Clear History of a "status" window
    /// scans the log: nothing is removed, and the clear fails rather than look done.
    #[tokio::test]
    async fn a_status_clear_fails_when_the_vault_locks_during_it() {
        let (lg, dir) = setup("statuslock", &["alice"]).await;
        let t = chrono::Utc::now().timestamp();
        assert!(lg.append("alice", CONN, "status", t, "irc.example.net", "Welcome", "notice").await > 0);
        assert!(lg.append("alice", CONN, "status", t + 1, "status", "a private line", "privmsg").await > 0);
        // The clear waits for the conversation's writer (held here); the vault locks meanwhile.
        let writer = lg.conversation_lock("alice", &encode_path_component(CONN).unwrap(), "status").lock_owned().await;
        let (cleared, _) = tokio::join!(lg.clear_status_view("alice", CONN, StatusView::Query), async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            lg.crypto.lock("alice").await;
            drop(writer);
        });
        assert!(cleared.is_err(), "not confirmed");
        lg.crypto.unlock("alice", "vault pass for alice").await.unwrap();
        let texts: Vec<String> = lg.read_logs("alice", CONN, "status", 50).await.unwrap().into_iter().map(|l| l.text).collect();
        assert_eq!(texts, vec!["Welcome".to_string(), "a private line".to_string()], "nothing removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx32: the vault locks (on another device) while a page of hidden rows is read: the
    /// read fails, never a page that skipped the rows as if it held them all.
    #[tokio::test]
    async fn a_hidden_read_interrupted_by_a_lock_fails() {
        let (lg, dir) = setup("hiddenlock", &["alice"]).await;
        let t = chrono::Utc::now().timestamp();
        assert!(lg.append("alice", CONN, "bob", t, "bob", "a message", "privmsg").await > 0);
        assert!(lg.append_checked("alice", CONN, "bob", t + 1, "bob", "e2r1:x", SEALED_REACTION_KIND, None, None, None, None).await.is_ok());
        assert_eq!(lg.hidden_rows("alice", CONN, "bob", 0, None, None).await.unwrap().len(), 1);
        // The read waits for a read slot (all held here); the vault locks meanwhile.
        let slots = lg.hold_read_slots_for_tests("alice").await;
        let (page, _) = tokio::join!(lg.hidden_page("alice", CONN, "bob", 0, None, None, KeepEnd::Oldest), async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            lg.crypto.lock("alice").await;
            drop(slots);
        });
        assert!(page.is_err(), "the read fails: {:?}", page.map(|p| (p.rows.len(), p.cut)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx6 #4 / codex-rx8: the two windows of the "status" log are cleared apart, each by
    /// the rule it reads its lines with (StatusView::keeps): the private chat with the user
    /// named "status" loses its lines (theirs, and ours to them under any nick we had) and its
    /// hidden rows, the network's own output stays; clearing that output keeps the private
    /// chat's. (In 7b60c0f clearing the private chat cleared the query window's name and left
    /// the real "status" log; clearing the output removed the private chat too.)
    #[tokio::test]
    async fn the_status_log_windows_are_cleared_apart() {
        let (lg, dir) = setup("statusq", &["alice"]).await;
        let t = chrono::Utc::now().timestamp();
        async fn write(lg: &EncryptedLogger, t: i64) {
            assert!(lg.append("alice", CONN, "status", t, "irc.example.net", "Welcome to ExampleNet", "notice").await > 0);
            assert!(lg.append("alice", CONN, "status", t + 1, "*", "Connected", "server").await > 0);
            assert!(lg.append("alice", CONN, "status", t + 2, "status", "hi, I am a person named status", "privmsg").await > 0);
            assert!(lg.append("alice", CONN, "status", t + 3, "me", "hello status", "privmsg").await > 0);
            assert!(lg.append("alice", CONN, "status", t + 4, "oldnick", "sent under the nick I had before", "privmsg").await > 0);
            assert!(lg.append("alice", CONN, "status", t + 5, "Status", "a notice from them", "notice").await > 0);
            assert!(lg.append_checked("alice", CONN, "status", t + 6, "status", "e2r1:x", SEALED_REACTION_KIND, None, None, None, None).await.is_ok());
        }
        async fn texts(lg: &EncryptedLogger) -> Vec<String> {
            lg.read_logs("alice", CONN, "status", 50).await.unwrap().into_iter().map(|l| l.text).collect()
        }
        let rx = |dir: &str| std::fs::read_dir(std::path::Path::new(dir).join("logs")).unwrap().flatten()
            .flat_map(|c| std::fs::read_dir(c.path()).into_iter().flatten().flatten())
            .flat_map(|t| std::fs::read_dir(t.path()).into_iter().flatten().flatten())
            .filter(|f| f.path().extension().is_some_and(|x| x == RX_EXT)).count();
        write(&lg, t).await;
        assert_eq!(texts(&lg).await.len(), 6);
        let mark = lg.clear_status_view("alice", CONN, StatusView::Query).await.unwrap().position;
        assert!(mark >= 7, "the clear's position is past every line it removed");
        assert_eq!(texts(&lg).await, vec!["Welcome to ExampleNet".to_string(), "Connected".to_string()]);
        assert_eq!(rx(&dir), 0, "its hidden rows are gone");
        // The other way: clearing the network's output keeps the private chat.
        write(&lg, t + 10).await;
        lg.clear_status_view("alice", CONN, StatusView::Server).await.unwrap();
        assert_eq!(texts(&lg).await.len(), 4, "the output's lines go (the earlier two and the new two); the private chat's four stay");
        assert!(texts(&lg).await.iter().all(|t| !t.starts_with("Welcome") && t != "Connected"));
        assert_eq!(rx(&dir), 1, "and its hidden row");
        // codex-rx13: a day file that cannot be read fails the clear, and nothing is removed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let logs: Vec<_> = std::fs::read_dir(std::path::Path::new(&dir).join("logs")).unwrap().flatten()
                .flat_map(|c| std::fs::read_dir(c.path()).into_iter().flatten().flatten())
                .flat_map(|t| std::fs::read_dir(t.path()).into_iter().flatten().flatten())
                .map(|f| f.path()).filter(|p| p.extension().is_some_and(|x| x == "log")).collect();
            let other = logs[0].with_file_name("2000-01-01.log");
            std::fs::copy(&logs[0], &other).unwrap();
            std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&other).is_err() {
                let before = texts(&lg).await;
                assert!(lg.clear_status_view("alice", CONN, StatusView::Query).await.is_err(), "not confirmed over a file it could not read");
                assert_eq!(rx(&dir), 1, "its hidden row stays");
                std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600)).unwrap();
                std::fs::remove_file(&other).unwrap();
                assert_eq!(texts(&lg).await, before, "and every line");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx8: Clear History takes its position under the conversation's writer locks, for
    /// every spelling of the chat at once (`[bob]` and `{bob}` under RFC1459): what it removed is
    /// at or below it, what comes after is above it and stays.
    #[tokio::test]
    async fn a_clear_takes_its_position_under_the_writer_locks() {
        let (lg, dir) = setup("clearpos", &["alice"]).await;
        let t = chrono::Utc::now().timestamp();
        let a = lg.append("alice", CONN, "[bob]", t, "[bob]", "one", "privmsg").await;
        let b = lg.append("alice", CONN, "{bob}", t, "{bob}", "two", "privmsg").await;
        let held = lg.clear_conversation("alice", CONN, &["[bob]", "{bob}"], None).await.unwrap();
        let mark = held.position;
        assert!(mark >= a.max(b));
        assert!(lg.read_logs("alice", CONN, "[bob]", 10).await.unwrap().is_empty());
        assert!(lg.read_logs("alice", CONN, "{bob}", 10).await.unwrap().is_empty());
        // codex-rx9: a write waits while the clear is held (the record is cleared and the
        // browsers told meanwhile), then comes after it.
        let lg = std::sync::Arc::new(lg);
        let writer = { let lg = lg.clone(); tokio::spawn(async move { lg.append("alice", CONN, "[bob]", t, "[bob]", "after", "privmsg").await }) };
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!writer.is_finished(), "waits for the clear");
        drop(held);
        let c = writer.await.unwrap();
        assert!(c > mark);
        assert_eq!(lg.read_logs("alice", CONN, "[bob]", 10).await.unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx14: Clear History of `{bob}` on an RFC1459 network holds the one writer lock every
    /// spelling of the chat takes, and lists its spellings under it: a first line under `[bob]`
    /// waits for the clear (then comes after it), and one logged before is cleared with it.
    #[tokio::test]
    async fn a_clear_lists_the_chats_spellings_under_the_lock_they_all_take() {
        use cryptirc::ircproto::CaseMapping;
        let (lg, dir) = setup("clearfold", &["alice"]).await;
        let t = chrono::Utc::now().timestamp();
        lg.append("alice", CONN, "{bob}", t, "{bob}", "one", "privmsg").await;
        lg.append("alice", CONN, "[BOB]", t, "[BOB]", "logged under another spelling", "privmsg").await;
        let held = lg.clear_conversation("alice", CONN, &["{bob}"], Some(CaseMapping::Rfc1459)).await.unwrap();
        let mark = held.position;
        assert!(lg.read_logs("alice", CONN, "[BOB]", 10).await.unwrap().is_empty(), "a spelling only the rule names is cleared");
        let lg = std::sync::Arc::new(lg);
        let writer = { let lg = lg.clone(); tokio::spawn(async move { lg.append("alice", CONN, "[bob]", t, "[bob]", "a first line under [bob]", "privmsg").await }) };
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!writer.is_finished(), "a new spelling's first line waits for the clear");
        drop(held);
        assert!(writer.await.unwrap() > mark, "and comes after it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx9: a short absence in a busy day: the catch-up reads back through the day file
    /// only to the browser's position (its lines are in id order), never into the read budget
    /// (50,000 lines) for the rest of the day, so it covers what it read.
    #[tokio::test]
    async fn a_short_absence_in_a_busy_day_reads_only_what_is_new() {
        let (lg, dir) = setup("busyday", &["alice"]).await;
        let t = chrono::Utc::now().timestamp();
        // 50,040 lines of the day already (written as the logger writes them, at once).
        let path = lg.log_path(CONN, "bob", t, "privmsg");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let aad = file_aad(&path);
        let mut day = String::new();
        for id in 1..=50_040u64 {
            let line = serde_json::json!({"id": id, "ts": t, "from": "bob", "text": "busy", "kind": "privmsg"}).to_string();
            day.push_str(&lg.crypto.encrypt_aad("alice", line.as_bytes(), &aad).await.unwrap());
            day.push('\n');
        }
        std::fs::write(&path, day).unwrap();
        let seq = lg.seq_path("alice");
        std::fs::create_dir_all(seq.parent().unwrap()).unwrap();
        std::fs::write(&seq, "50040").unwrap();
        let new = lg.append("alice", CONN, "bob", t, "bob", "new one", "privmsg").await;
        assert!(new > 50_040);
        let (lines, covered) = lg.read_logs_after_view("alice", CONN, "bob", 50_035, new, 2000, None).await.unwrap();
        assert_eq!(covered, Some(new), "it covers what it read");
        assert_eq!(lines.iter().map(|l| l.id).collect::<Vec<_>>(), (50_036..=50_040).chain([new]).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx9: Clear All Data holds every write of the account while it takes its position
    /// and deletes (hold_appends): a write waits, then comes after.
    #[tokio::test]
    async fn clear_all_data_is_one_boundary_for_writes() {
        let (lg, dir) = setup("cleargate", &["alice"]).await;
        let t = chrono::Utc::now().timestamp();
        let lg = std::sync::Arc::new(lg);
        let before = lg.append("alice", CONN, "bob", t, "bob", "before", "privmsg").await;
        let gate = lg.hold_appends("alice").await;
        let mark = lg.clear_position("alice").await;
        let writer = { let lg = lg.clone(); tokio::spawn(async move { lg.append("alice", CONN, "bob", t, "bob", "after", "privmsg").await }) };
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!writer.is_finished(), "waits while the clear holds the account");
        drop(gate);
        assert!(mark >= before && writer.await.unwrap() > mark);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx8: a catch-up page of hidden rows starts at the oldest after the position even
    /// when the conversation holds more rows than the old scan limit (8192): the scan always
    /// covers what the conversation can hold, so a page never covers past rows it left out.
    #[tokio::test]
    async fn a_hidden_page_starts_at_the_oldest_row_whatever_their_number() {
        let (lg, dir) = setup("rxscan", &["alice"]).await;
        let t = chrono::Utc::now().timestamp();
        assert!(lg.append("alice", CONN, "bob", t, "bob", "hello", "privmsg").await > 0);
        let mut first = 0;
        for i in 0..8300u32 {
            let id = lg.append_checked("alice", CONN, "bob", t, "bob", &format!("e2r1:{i}"), SEALED_REACTION_KIND, None, None, None, None).await.unwrap();
            if i == 0 { first = id; }
        }
        let page = lg.hidden_page("alice", CONN, "bob", 0, None, None, KeepEnd::Oldest).await.unwrap();
        assert_eq!(page.rows.first().map(|r| r.id), Some(first), "from the oldest");
        assert_eq!(page.cut, page.rows.last().map(|r| r.id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Reactions after a reload: a logged message's IRC msgid comes back with its id, only for
    /// that conversation and account, is never read as a chat line, and goes with the logs.
    #[tokio::test]
    async fn reaction_anchor_sidecar_round_trip_scope_and_cleanup() {
        let (lg, dir) = setup("anchors", &["alice", "bob"]).await;
        let id = lg.append("alice", CONN, "#chan", 1_700_000_000, "carol", "hello", "privmsg").await;
        assert!(id > 0);
        lg.append_reaction_anchor("alice", CONN, "#chan", id, "Abc123msgid", false).await;
        lg.append_reaction_anchor("alice", CONN, "#chan", id + 99, "Enc456msgid", true).await;
        let got = lg.reaction_anchors("alice", CONN, "#chan").await;
        assert_eq!(got.get(&id), Some(&("Abc123msgid".to_string(), false)));
        assert_eq!(got.get(&(id + 99)), Some(&("Enc456msgid".to_string(), true)));
        assert!(lg.reaction_anchors("alice", CONN, "#other").await.is_empty(), "bound to its conversation");
        assert!(lg.reaction_anchors("bob", CONN, "#chan").await.is_empty(), "another account's key cannot read it");
        // History readers never return the sidecar as a message.
        let lines = lg.read_logs("alice", CONN, "#chan", 50).await.unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, "hello");
        // A copy moved to another conversation does not decrypt (AAD-bound).
        let (src, _) = EncryptedLogger::anchor_file(CONN, "#chan", &lg.data_dir).unwrap();
        let (dst, _) = EncryptedLogger::anchor_file(CONN, "#moved", &lg.data_dir).unwrap();
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::copy(&src, &dst).unwrap();
        assert!(lg.reaction_anchors("alice", CONN, "#moved").await.is_empty());
        // Deleting the conversation removes its anchors too.
        assert!(lg.delete_target("alice", CONN, "#chan").await.unwrap());
        assert!(!src.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reaction_log_replays_the_newest_change_per_person_and_emoji() {
        let (lg, dir) = setup("reactlog", &["alice", "bob"]).await;
        let id = lg.append("alice", CONN, "#chan", 1_700_000_000, "carol", "hello", "privmsg").await;
        let op = |r: &str, e: &str, a: &str, x: bool, ts: i64| ReactionOp {
            reference: r.into(), emoji: e.into(), actor: a.into(), from: if a.is_empty() { "Alice".into() } else { a.into() }, remove: x, ts, irc_ts: 0 };
        assert!(lg.reactions_newer_than(CONN, "#chan", 0), "unknown until read or written");
        assert!(lg.reaction_ops("alice", CONN, "#chan").await.is_empty());
        assert_eq!(lg.reactions_newest(CONN, "#chan"), Some(0), "an absent log is known to be empty");
        assert!(!lg.reactions_newer_than(CONN, "#chan", 0));
        for o in [op("Ref1", "❤️", "", false, 10), op("Ref1", "🦄", "", false, 11), op("Ref1", "😂", "bob", false, 12),
                  op("Ref1", "🦄", "", true, 13), op("Ref2", "👍", "carol", false, 14), op("Ref1", "❤️", "", false, 15)] {
            lg.append_reaction_op("alice", CONN, "#chan", &o).await;
        }
        assert_eq!(lg.reactions_newest(CONN, "#chan"), Some(15));
        assert!(lg.reactions_newer_than(CONN, "#chan", 14) && !lg.reactions_newer_than(CONN, "#chan", 15));
        let got = lg.reaction_ops("alice", CONN, "#chan").await;
        let keys: Vec<(String, String, bool)> = got.iter().map(|o| (o.reference.clone() + "/" + &o.actor, o.emoji.clone(), o.remove)).collect();
        assert_eq!(keys, vec![
            ("Ref1/bob".into(), "😂".into(), false),
            ("Ref1/".into(), "🦄".into(), true),
            ("Ref2/carol".into(), "👍".into(), false),
            ("Ref1/".into(), "❤️".into(), false),
        ], "the newest change per (message, emoji, person), oldest first");
        assert!(lg.reaction_ops("bob", CONN, "#chan").await.is_empty(), "another account's key cannot read it");
        assert!(lg.reaction_ops("alice", CONN, "#other").await.is_empty(), "bound to its conversation");
        let lines = lg.read_logs("alice", CONN, "#chan", 50).await.unwrap();
        assert_eq!(lines.len(), 1, "never read back as a message");
        assert_eq!(lines[0].id, id);
        let (path, _) = EncryptedLogger::reaction_log_file(CONN, "#chan", &lg.data_dir).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("Ref1"), "stored encrypted");
        assert!(lg.delete_target("alice", CONN, "#chan").await.unwrap());
        assert!(!path.exists(), "deleted with the conversation");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R2-B L2: the writes of an add and its take-back are detached and can land in either
    /// order; the newest STAMP wins, so the reaction never ends up "still there". R2-B L4: a
    /// change is found again by its IRC line (same IRC time), so a playback is not recorded twice.
    #[tokio::test]
    async fn reaction_log_keeps_the_newest_stamp_whatever_order_the_writes_landed_in() {
        let (lg, dir) = setup("reactorder", &["alice"]).await;
        lg.append("alice", CONN, "#chan", 1_700_000_000, "bob", "x", "privmsg").await;
        let op = |x: bool, ts: i64, irc_ts: i64| ReactionOp { reference: "Ref1".into(), emoji: "❤️".into(), actor: "carol".into(),
            from: "carol".into(), remove: x, ts, irc_ts };
        // The take-back (stamped later) was written first.
        lg.append_reaction_op("alice", CONN, "#chan", &op(true, 20, 1_700_000_002)).await;
        lg.append_reaction_op("alice", CONN, "#chan", &op(false, 10, 1_700_000_001)).await;
        let got = lg.reaction_ops("alice", CONN, "#chan").await;
        assert_eq!(got.len(), 1);
        assert!(got[0].remove, "taken back: the later change wins, not the later write");
        assert_eq!(lg.reactions_newest(CONN, "#chan"), Some(20));
        // Equal stamps (records from before stamps were strictly increasing): file order decides.
        lg.append_reaction_op("alice", CONN, "#chan", &op(false, 20, 0)).await;
        assert!(!lg.reaction_ops("alice", CONN, "#chan").await[0].remove);
        // Found again by its IRC line; unknown IRC time is never a match.
        assert!(lg.has_reaction_op("alice", CONN, "#chan", &op(true, 99, 1_700_000_002)).await);
        assert!(!lg.has_reaction_op("alice", CONN, "#chan", &op(false, 99, 1_700_000_002)).await);
        assert!(!lg.has_reaction_op("alice", CONN, "#chan", &op(false, 99, 0)).await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A plaintext reaction's readable line is kept in the log as it was sent (kind
    /// "reaction"), but history, catch-up Sync, "load older" and search read only messages:
    /// the reaction shows as a chip (reaction log) on every device instead.
    #[tokio::test]
    async fn reaction_lines_are_kept_but_never_read_back_as_messages() {
        let (lg, dir) = setup("reactline", &["alice"]).await;
        let t = 1_700_000_000;
        let first = lg.append("alice", CONN, "#chan", t, "bob", "pizza tonight?", "privmsg").await;
        let line = lg.append("alice", CONN, "#chan", t + 1, "carol", "hearted bob's \"pizza tonight?\"", "reaction").await;
        let me = lg.append("alice", CONN, "#chan", t + 2, "carol", "hearted bob's \"pizza\"", "action").await;
        assert!(first > 0 && line > first && me > line, "written, in order");
        let ids = |lines: Vec<LogLine>| lines.into_iter().map(|l| l.id).collect::<Vec<_>>();
        assert_eq!(ids(lg.read_logs("alice", CONN, "#chan", 50).await.unwrap()), vec![first, me], "history");
        assert_eq!(ids(lg.read_logs("alice", CONN, "#chan", 1).await.unwrap()), vec![me]);
        assert_eq!(ids(lg.read_logs_since("alice", CONN, "#chan", 0).await.unwrap()), vec![first, me], "catch-up Sync");
        assert_eq!(ids(lg.read_logs_before("alice", CONN, "#chan", t + 3, 50).await.unwrap()), vec![first, me], "load older");
        assert_eq!(ids(lg.search_logs("alice", CONN, "#chan", "hearted", 50).await.unwrap()), vec![me], "search");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Encrypted reactions (and browsers' results for them) are hidden rows of their
    /// conversation: written in its `.rx` files with ids from the same sequence as its
    /// messages, never read back by history, catch-up, "load older", search or the private
    /// message inbox, never starting a conversation, read only by hidden_rows in log order
    /// within the asked range. A line moved between a day log and a hidden-row file does not
    /// open there.
    #[tokio::test]
    async fn hidden_rows_are_kept_in_order_with_messages_and_read_only_on_request() {
        let (lg, dir) = setup("hidden-rows", &["alice"]).await;
        let t = chrono::Utc::now().timestamp() - 600;
        let wire = |n: u32| format!("e2r1:{}.0.{n}.{}", "A".repeat(87), "B".repeat(40));
        assert_eq!(lg.append("alice", CONN, "bob", t, "bob", &wire(0), SEALED_REACTION_KIND).await, 0, "no conversation yet: not kept");
        assert!(!std::path::Path::new(&dir).join("logs").join(CONN).join("bob").exists(), "and no directory made for it");
        let m1 = lg.append("alice", CONN, "bob", t, "bob", "[e2edm2]one", "privmsg").await;
        let r1 = lg.append("alice", CONN, "bob", t + 1, "bob", &wire(1), SEALED_REACTION_KIND).await;
        let m2 = lg.append("alice", CONN, "bob", t + 2, "bob", "[e2edm2]two", "privmsg").await;
        let x1 = lg.append("alice", CONN, "bob", t + 3, "", &format!("{r1}:e2e3.result"), SEALED_RESULT_KIND).await;
        let r2 = lg.append("alice", CONN, "bob", t + 4, "bob", &wire(2), SEALED_REACTION_KIND).await;
        assert!(m1 > 0 && r1 > m1 && m2 > r1 && x1 > m2 && r2 > x1, "one id sequence, in arrival order");
        let ids = |lines: Vec<LogLine>| lines.into_iter().map(|l| l.id).collect::<Vec<_>>();
        assert_eq!(ids(lg.read_logs("alice", CONN, "bob", 50).await.unwrap()), vec![m1, m2], "history: messages only");
        assert_eq!(ids(lg.read_logs_since("alice", CONN, "bob", 0).await.unwrap()), vec![m1, m2], "catch-up Sync");
        assert_eq!(ids(lg.read_logs_before("alice", CONN, "bob", t + 10, 50).await.unwrap()), vec![m1, m2], "load older");
        assert!(lg.search_logs("alice", CONN, "bob", "e2r1", 50).await.unwrap().is_empty(), "search");
        let day = chrono::DateTime::from_timestamp(t, 0).unwrap().date_naive();
        let conv = std::path::Path::new(&dir).join("logs").join(CONN).join("bob");
        assert!(conv.join(format!("{day}.rx")).exists() && conv.join(format!("{day}.log")).exists());
        // Read on request, in order, within the range.
        let rows = lg.hidden_rows("alice", CONN, "bob", 0, None, None).await.unwrap();
        assert_eq!(ids(rows.clone()), vec![r1, x1, r2]);
        assert_eq!(rows[0].kind, SEALED_REACTION_KIND);
        assert_eq!((rows[0].from.as_str(), rows[0].text.as_str(), rows[0].ts), ("bob", wire(1).as_str(), t + 1));
        assert_eq!(ids(lg.hidden_rows("alice", CONN, "bob", r1, None, None).await.unwrap()), vec![x1, r2], "after a position");
        assert!(lg.hidden_rows("alice", CONN, "bob", r2, None, None).await.unwrap().is_empty(), "past the newest: none");
        assert_eq!(lg.hidden_newest.get(&EncryptedLogger::hidden_key("alice", CONN, "BOB").unwrap()).map(|n| *n), Some(r2), "known without a read");
        assert_eq!(ids(lg.hidden_rows("alice", CONN, "bob", m1, Some(r2), None).await.unwrap()), vec![r1, x1], "an older page's range");
        // Another conversation and another account have none of them.
        lg.append("alice", CONN, "carol", t, "carol", "hi", "privmsg").await;
        assert!(lg.hidden_rows("alice", CONN, "carol", 0, None, None).await.unwrap().is_empty());
        // Moved between files: does not open (AAD binds the hidden-row file).
        let rx = std::fs::read_to_string(conv.join(format!("{day}.rx"))).unwrap();
        let log = std::fs::read_to_string(conv.join(format!("{day}.log"))).unwrap();
        std::fs::write(conv.join(format!("{day}.log")), format!("{log}{rx}")).unwrap();
        std::fs::write(conv.join(format!("{day}.rx")), format!("{rx}{log}")).unwrap();
        assert_eq!(ids(lg.read_logs("alice", CONN, "bob", 50).await.unwrap()), vec![m1, m2]);
        assert_eq!(ids(lg.hidden_rows("alice", CONN, "bob", 0, None, None).await.unwrap()), vec![r1, x1, r2]);
        // Clear History removes them with the conversation.
        assert!(lg.delete_target("alice", CONN, "bob").await.unwrap());
        assert!(lg.hidden_rows("alice", CONN, "bob", 0, None, None).await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The conversation as it is logged (`Bob`) takes a hidden row asked for in another case,
    /// and is read under either spelling; the shared "status" log gives its hidden rows only to
    /// the view of the user named `status`.
    #[tokio::test]
    async fn hidden_rows_follow_nick_case_and_the_status_query() {
        let (lg, dir) = setup("hidden-case", &["alice"]).await;
        let t = chrono::Utc::now().timestamp() - 60;
        lg.append("alice", CONN, "Bob", t, "Bob", "[e2edm2]hi", "privmsg").await;
        assert_eq!(lg.logged_spelling(CONN, "bob").await.as_deref(), Some("Bob"));
        assert_eq!(lg.logged_spelling(CONN, "Bob").await.as_deref(), Some("Bob"));
        assert_eq!(lg.logged_spelling(CONN, "dave").await, None);
        let r = lg.append("alice", CONN, "Bob", t + 1, "Bob", "e2r1:x", SEALED_REACTION_KIND).await;
        assert!(r > 0);
        for spelling in ["bob", "BOB", "Bob"] {
            assert_eq!(lg.hidden_rows("alice", CONN, spelling, 0, None, None).await.unwrap().len(), 1, "{spelling}");
        }
        lg.append("alice", CONN, "status", t, "*", "server notice", "notice").await;
        let s = lg.append("alice", CONN, "status", t + 1, "status", "e2r1:y", SEALED_REACTION_KIND).await;
        assert!(s > 0);
        assert!(lg.hidden_rows("alice", CONN, "status", 0, None, None).await.unwrap().is_empty(), "the server's view");
        assert!(lg.hidden_rows("alice", CONN, "status", 0, None, Some(StatusView::Server)).await.unwrap().is_empty());
        assert_eq!(lg.hidden_rows("alice", CONN, "status", 0, None, Some(StatusView::Query)).await.unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Retention on disk: a conversation's hidden-row files older than RX_RETENTION_DAYS are
    /// deleted when the next hidden row is written there, and never read before that.
    #[tokio::test]
    async fn hidden_row_files_past_retention_are_deleted() {
        let (lg, dir) = setup("hidden-retention", &["alice"]).await;
        let now = chrono::Utc::now().timestamp();
        let old = now - (RX_RETENTION_DAYS + 2) * 86_400;
        lg.append("alice", CONN, "#chan", old, "bob", "old message", "privmsg").await;
        let conv = std::path::Path::new(&dir).join("logs").join(CONN).join("_23chan");
        // (Already checked today: the expired file made below stays until the next check.)
        lg.rx_pruned.insert(conv.clone(), chrono::Utc::now().date_naive().to_string());
        // A hidden row goes in the file of the day the server received it, whatever time its
        // IRC line carries (its byte budget counts by those days).
        let gone = lg.append("alice", CONN, "#chan", old, "bob", "e2r1p:old", SEALED_REACTION_KIND).await;
        assert!(gone > 0);
        let today = chrono::Utc::now().date_naive();
        let old_day = chrono::DateTime::from_timestamp(old, 0).unwrap().date_naive();
        assert!(conv.join(format!("{today}.rx")).exists() && !conv.join(format!("{old_day}.rx")).exists());
        // A file from that long ago (kept by an earlier version, or a clock): never read.
        std::fs::rename(conv.join(format!("{today}.rx")), conv.join(format!("{old_day}.rx"))).unwrap();
        assert!(lg.hidden_rows("alice", CONN, "#chan", 0, None, None).await.unwrap().is_empty(), "past retention: not read");
        lg.rx_pruned.clear();   // as on a new day
        let kept = lg.append("alice", CONN, "#chan", now, "bob", "e2r1p:new", SEALED_REACTION_KIND).await;
        assert!(!conv.join(format!("{old_day}.rx")).exists(), "deleted from disk");
        assert!(conv.join(format!("{old_day}.log")).exists(), "the day log is never touched");
        assert_eq!(lg.hidden_rows("alice", CONN, "#chan", 0, None, None).await.unwrap().iter().map(|l| l.id).collect::<Vec<_>>(), vec![kept]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx2 #11: a catch-up page is the OLDEST lines after the browser's position (one
    /// end chosen first), also those logged late into an earlier day's file (a playback with
    /// its original times); a full page says how far it covers, and the rest follows from
    /// there. (It used to be the newest window, leaving a hole below it.)
    #[tokio::test]
    async fn a_catch_up_page_is_the_oldest_lines_after_the_position_and_says_how_far_it_covers() {
        let (lg, dir) = setup("after-view", &["alice"]).await;
        let now = chrono::Utc::now().timestamp();
        let mut ids = Vec::new();
        for i in 0..5 { ids.push(lg.append("alice", CONN, "bob", now - 10 + i, "bob", &format!("today {i}"), "privmsg").await); }
        // A playback line from two days ago, logged after them: in an older day's file.
        let late = lg.append("alice", CONN, "bob", now - 2 * 86_400, "bob", "played back", "privmsg").await;
        let upto = lg.committed_upto("alice", CONN, "bob").await.unwrap();
        let (all, covered) = lg.read_logs_after_view("alice", CONN, "bob", ids[0], upto, 100, None).await.unwrap();
        assert_eq!(all.iter().map(|l| l.id).collect::<Vec<_>>(), vec![ids[1], ids[2], ids[3], ids[4], late]);
        assert_eq!(covered, Some(upto));
        let (page, covered) = lg.read_logs_after_view("alice", CONN, "bob", ids[0], upto, 2, None).await.unwrap();
        assert_eq!(page.iter().map(|l| l.id).collect::<Vec<_>>(), vec![ids[1], ids[2]], "the oldest first");
        assert_eq!(covered, Some(ids[2]));
        let (rest, covered) = lg.read_logs_after_view("alice", CONN, "bob", ids[2], upto, 100, None).await.unwrap();
        assert_eq!(rest.iter().map(|l| l.id).collect::<Vec<_>>(), vec![ids[3], ids[4], late]);
        assert_eq!(covered, Some(upto));
        // Nothing after the chosen end, even when written meanwhile.
        let after = lg.append("alice", CONN, "bob", now, "bob", "later", "privmsg").await;
        let (page, _) = lg.read_logs_after_view("alice", CONN, "bob", ids[2], upto, 100, None).await.unwrap();
        assert!(!page.iter().any(|l| l.id == after));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// codex-rx2 #13: the budget of a conversation's hidden rows counts all of its `.rx`
    /// files under the writer lock (not only today's), and a row past it is refused as full
    /// (never held to be retried).
    #[tokio::test]
    async fn the_hidden_row_budget_counts_every_day_under_the_writer_lock() {
        let (lg, dir) = setup("rx-budget", &["alice"]).await;
        let now = chrono::Utc::now().timestamp();
        lg.append("alice", CONN, "bob", now, "bob", "hello", "privmsg").await;
        let conv = std::path::Path::new(&dir).join("logs").join(CONN).join("bob");
        // Yesterday's rows already take the whole budget (today's file is empty).
        let yesterday = (chrono::Utc::now().date_naive() - chrono::Duration::days(1)).to_string();
        let today = chrono::Utc::now().date_naive().to_string();
        std::fs::write(conv.join(format!("{yesterday}.rx")), vec![b'x'; RX_BUDGET_BYTES as usize]).unwrap();
        // Room is made by giving up the oldest day, never today's.
        assert!(lg.append_checked("alice", CONN, "bob", now, "bob", "e2r1:a", SEALED_REACTION_KIND, None, None, None, None).await.is_ok());
        assert!(!conv.join(format!("{yesterday}.rx")).exists());
        let big = std::fs::read(conv.join(format!("{today}.rx"))).unwrap();
        std::fs::write(conv.join(format!("{today}.rx")), [big, vec![b'\n'; RX_BUDGET_BYTES as usize]].concat()).unwrap();
        assert_eq!(lg.append_checked("alice", CONN, "bob", now, "bob", "e2r1:b", SEALED_REACTION_KIND, None, None, None, None).await,
                   Err(AppendRefused::Full));
        assert!(!lg.hidden_budget_ok(CONN, "bob").await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A restart of the web server keeps positions right: ids continue from where they were
    /// (also when the counter file is lost and recovered from the logs, hidden rows included),
    /// and a catch-up from a position taken before the restart gets exactly the later rows.
    #[tokio::test]
    async fn hidden_row_positions_survive_a_restart() {
        let (lg, dir) = setup("hidden-restart", &["alice"]).await;
        let t = chrono::Utc::now().timestamp() - 60;
        lg.append("alice", CONN, "bob", t, "bob", "[e2edm2]one", "privmsg").await;
        let before = lg.append("alice", CONN, "bob", t + 1, "bob", "e2r1:a", SEALED_REACTION_KIND).await;
        let crypto = lg.crypto.clone();
        drop(lg);
        // Restart: a new logger on the same data.
        let lg = EncryptedLogger::new(&dir, crypto.clone());
        let after = lg.append("alice", CONN, "bob", t + 2, "bob", "e2r1:b", SEALED_REACTION_KIND).await;
        assert!(after > before);
        assert_eq!(lg.hidden_rows("alice", CONN, "bob", before, None, None).await.unwrap().iter().map(|l| l.id).collect::<Vec<_>>(), vec![after]);
        // The counter file is lost: the highest id is recovered from the logs AND the
        // hidden rows (the newest line written was a hidden row).
        drop(lg);
        std::fs::remove_file(std::path::Path::new(&dir).join("logs").join(".seq_alice")).unwrap();
        // The networks list names the conversation's network (recover_max_id reads only those).
        std::fs::create_dir_all(std::path::Path::new(&dir).join("networks").join("alice")).unwrap();
        std::fs::write(std::path::Path::new(&dir).join("networks").join("alice").join(format!("{CONN}.json")), "{}").unwrap();
        let lg = EncryptedLogger::new(&dir, crypto);
        let next = lg.append("alice", CONN, "bob", t + 3, "bob", "[e2edm2]two", "privmsg").await;
        assert!(next > after, "{next} > {after}: no id is issued twice");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One writer per conversation: under concurrent appends to one conversation (messages
    /// and hidden rows, from several tasks), every file holds its lines in id order, so a
    /// position (the newest id a browser has) never passes a line still being written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_appends_reach_the_disk_in_id_order() {
        let (lg, dir) = setup("hidden-order", &["slow-appends"]).await;
        let lg = Arc::new(lg);
        let t = chrono::Utc::now().timestamp() - 60;
        lg.append("slow-appends", CONN, "bob", t, "bob", "first", "privmsg").await;
        lg.append("slow-appends", CONN, "BOB", t, "BOB", "second", "privmsg").await;
        TEST_SLOW_APPENDS.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut tasks = Vec::new();
        for task in 0..8 {
            let lg = lg.clone();
            tasks.push(tokio::spawn(async move {
                for i in 0..25 {
                    let (text, kind) = if (task + i) % 2 == 0 { (format!("m{task}-{i}"), "privmsg") } else { (format!("e2r1:{task}-{i}"), SEALED_REACTION_KIND) };
                    assert!(lg.append("slow-appends", CONN, if i % 3 == 0 { "BOB" } else { "bob" }, t, "bob", &text, kind).await > 0);
                }
            }));
        }
        for task in tasks { task.await.unwrap(); }
        TEST_SLOW_APPENDS.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut files = 0;
        for variant in ["bob", "BOB"] {
            let conv = std::path::Path::new(&dir).join("logs").join(CONN).join(variant);
            for entry in std::fs::read_dir(&conv).unwrap() {
                let path = entry.unwrap().path();
                let aad = file_aad(&path);
                let mut last = 0;
                for enc in std::fs::read_to_string(&path).unwrap().lines() {
                    let plain = lg.decrypt_log_line("slow-appends", enc, &aad).await.unwrap();
                    let id = EncryptedLogger::parse_line(&plain).unwrap().id;
                    assert!(id > last, "{path:?}: {id} after {last}");
                    last = id;
                }
                files += 1;
            }
        }
        assert!(files >= 3);
        let lines = lg.read_logs_since("slow-appends", CONN, "bob", 0).await.unwrap();
        let hidden = lg.hidden_rows("slow-appends", CONN, "bob", 0, None, None).await.unwrap();
        assert_eq!(lines.len() + hidden.len(), 202);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A page of hidden rows is exact: more than a page gives the oldest (or, for an older
    /// history page, the newest) MAX_HIDDEN_ROWS and the row it ends at, and going on from
    /// there gives the rest, none twice, none skipped.
    #[tokio::test]
    async fn hidden_rows_come_in_exact_pages() {
        let (lg, dir) = setup("hidden-pages", &["alice"]).await;
        let t = chrono::Utc::now().timestamp() - 60;
        lg.append("alice", CONN, "#chan", t, "bob", "hello", "privmsg").await;
        let mut ids = Vec::new();
        for i in 0..(MAX_HIDDEN_ROWS + 40) {
            ids.push(lg.append("alice", CONN, "#chan", t, "bob", &format!("e2r1p:{i}"), SEALED_REACTION_KIND).await);
        }
        let first = lg.hidden_page("alice", CONN, "#chan", 0, None, None, KeepEnd::Oldest).await.unwrap();
        assert_eq!(first.rows.len(), MAX_HIDDEN_ROWS);
        assert_eq!(first.rows[0].id, ids[0]);
        assert_eq!(first.cut, Some(ids[MAX_HIDDEN_ROWS - 1]), "it ends at its last row");
        let rest = lg.hidden_page("alice", CONN, "#chan", first.cut.unwrap(), None, None, KeepEnd::Oldest).await.unwrap();
        assert_eq!(rest.cut, None, "the rest fits");
        let all: Vec<u64> = first.rows.iter().chain(rest.rows.iter()).map(|l| l.id).collect();
        assert_eq!(all, ids, "every row once, in order");
        let newest = lg.hidden_page("alice", CONN, "#chan", 0, Some(ids[100]), None, KeepEnd::Newest).await.unwrap();
        assert_eq!(newest.rows.len(), 100);
        assert_eq!(newest.cut, None);
        let near = lg.hidden_page("alice", CONN, "#chan", 0, None, None, KeepEnd::Newest).await.unwrap();
        assert_eq!(near.rows.last().map(|l| l.id), ids.last().copied());
        assert_eq!(near.cut, Some(ids[40]), "an older page keeps the rows nearest its cursor");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A committed position: when committed_upto returns, every line of the conversation up to
    /// it is written (a write that took its id before is waited for), so a catch-up that
    /// covers up to it can never pass a line still being written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn committed_position_waits_for_writes_in_flight() {
        let (lg, dir) = setup("hidden-committed", &["slow-appends"]).await;
        let lg = Arc::new(lg);
        let t = chrono::Utc::now().timestamp() - 60;
        lg.append("slow-appends", CONN, "bob", t, "bob", "first", "privmsg").await;
        TEST_SLOW_APPENDS.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut writers = Vec::new();
        for i in 0..12 {
            let lg = lg.clone();
            writers.push(tokio::spawn(async move { lg.append("slow-appends", CONN, "bob", t, "bob", &format!("e2r1:{i}"), SEALED_REACTION_KIND).await }));
        }
        for _ in 0..6 {
            tokio::time::sleep(std::time::Duration::from_millis(7)).await;
            let upto = lg.committed_upto("slow-appends", CONN, "bob").await.expect("synced");
            let rows = lg.hidden_rows("slow-appends", CONN, "bob", 0, Some(upto + 1), None).await.unwrap();
            let hidden_ids: Vec<u64> = rows.iter().map(|l| l.id).collect();
            // Every id up to the position that is this conversation's is there.
            for id in 2..=upto { assert!(hidden_ids.contains(&id), "id {id} <= {upto} is on disk: {hidden_ids:?}"); }
        }
        for w in writers { assert!(w.await.unwrap() > 0); }
        TEST_SLOW_APPENDS.store(false, std::sync::atomic::Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Retention also for quiet conversations: the sweep deletes expired hidden-row files of
    /// every conversation; a conversation's hidden rows stay within RX_BUDGET_BYTES (the oldest
    /// days go), and a day that reached it takes no more.
    #[tokio::test]
    async fn hidden_row_files_are_swept_and_kept_within_a_budget() {
        let (lg, dir) = setup("hidden-sweep", &["alice"]).await;
        let now = chrono::Utc::now().timestamp();
        lg.append("alice", CONN, "quiet", now - 60, "quiet", "hi", "privmsg").await;
        let conv = std::path::Path::new(&dir).join("logs").join(CONN).join("quiet");
        let old = chrono::DateTime::from_timestamp(now - (RX_RETENTION_DAYS + 3) * 86_400, 0).unwrap().date_naive();
        std::fs::write(conv.join(format!("{old}.rx")), "x\n").unwrap();
        assert_eq!(lg.sweep_expired_rx().await, 1);
        assert!(!conv.join(format!("{old}.rx")).exists() && conv.join(format!("{}.log", chrono::DateTime::from_timestamp(now - 60, 0).unwrap().date_naive())).exists());
        // Budget: two old days that together pass it; the oldest goes at the next write.
        let day = |n: i64| chrono::DateTime::from_timestamp(now - n * 86_400, 0).unwrap().date_naive();
        let big = "y".repeat((RX_BUDGET_BYTES / 2 + 10) as usize);
        std::fs::write(conv.join(format!("{}.rx", day(3))), &big).unwrap();
        std::fs::write(conv.join(format!("{}.rx", day(2))), &big).unwrap();
        assert!(lg.hidden_budget_ok(CONN, "quiet").await);
        assert!(lg.append("alice", CONN, "quiet", now, "quiet", "e2r1:a", SEALED_REACTION_KIND).await > 0);
        assert!(!conv.join(format!("{}.rx", day(3))).exists(), "the oldest day went");
        assert!(conv.join(format!("{}.rx", day(2))).exists());
        // Today's file at the budget: no more today.
        std::fs::write(conv.join(format!("{}.rx", day(0))), "z".repeat(RX_BUDGET_BYTES as usize)).unwrap();
        assert!(!lg.hidden_budget_ok(CONN, "quiet").await);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The conversation's spelling under the network's case rules: `{bob}` is the `[bob]`
    /// already logged on an RFC1459 network; a kept encrypted reaction is found by its row.
    #[tokio::test]
    async fn hidden_rows_use_the_networks_case_rules_and_are_found_by_row() {
        let (lg, dir) = setup("hidden-casemap", &["alice"]).await;
        let t = chrono::Utc::now().timestamp() - 60;
        lg.append("alice", CONN, "[bob]", t, "[bob]", "hi", "privmsg").await;
        let rfc = cryptirc::ircproto::CaseMapping::Rfc1459;
        assert_eq!(lg.logged_spelling_as(CONN, "{BOB}", |s: &str| rfc.fold(s)).await.as_deref(), Some("[bob]"));
        assert_eq!(lg.logged_spelling(CONN, "{bob}").await, None, "not by ASCII rules");
        let r = lg.append("alice", CONN, "[bob]", t + 1, "{bob}", "e2r1:x", SEALED_REACTION_KIND).await;
        let x = lg.append("alice", CONN, "[bob]", t + 2, "", &format!("{r}:e2e3.x"), SEALED_RESULT_KIND).await;
        assert!(lg.hidden_reaction_exists("alice", CONN, "[bob]", r).await);
        assert!(!lg.hidden_reaction_exists("alice", CONN, "[bob]", x).await, "a result is not a reaction");
        assert!(!lg.hidden_reaction_exists("alice", CONN, "[bob]", r + 100).await);
        lg.delete_target("alice", CONN, "[bob]").await.unwrap();
        assert!(!lg.hidden_reaction_exists("alice", CONN, "[bob]", r).await, "gone with Clear History");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P2-FILE-LG2: reaction sidecars never create a conversation directory (that is left to
    /// the budgeted log lines); once the conversation exists they are written as before.
    #[tokio::test]
    async fn reaction_sidecars_never_create_a_conversation_directory() {
        let (lg, dir) = setup("sidecar-nodir", &["alice"]).await;
        let op = ReactionOp { reference: "Ref1".into(), emoji: "❤️".into(), actor: "stranger".into(), from: "stranger".into(), remove: false, ts: 10, irc_ts: 0 };
        lg.append_reaction_anchor("alice", CONN, "newnick", 42, "Ref1", false).await;
        lg.append_reaction_op("alice", CONN, "stranger", &op).await;
        lg.append_reaction_anchor("alice", CONN, "#unlogged", 43, "Ref2", false).await;
        let conn_dir = PathBuf::from(&lg.data_dir).join("logs").join(encode_path_component(CONN).unwrap());
        for target in ["newnick", "stranger", "#unlogged"] {
            assert!(!conn_dir.join(encode_path_component(target).unwrap()).exists(), "{target}: no directory made");
        }
        assert!(lg.reaction_anchors("alice", CONN, "newnick").await.is_empty());
        assert!(lg.reaction_ops("alice", CONN, "stranger").await.is_empty());
        // The conversation's first logged line makes the directory; then the sidecars work.
        let id = lg.append("alice", CONN, "newnick", 1_700_000_000, "newnick", "hi", "privmsg").await;
        assert!(id > 0);
        lg.append_reaction_anchor("alice", CONN, "newnick", id, "Ref1", false).await;
        lg.append_reaction_op("alice", CONN, "newnick", &op).await;
        assert_eq!(lg.reaction_anchors("alice", CONN, "newnick").await.get(&id), Some(&("Ref1".to_string(), false)));
        assert_eq!(lg.reaction_ops("alice", CONN, "newnick").await.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reaction_anchor_sidecar_is_compacted_to_the_newest_records() {
        let (lg, dir) = setup("anchorcap", &["alice"]).await;
        let (path, _) = EncryptedLogger::anchor_file(CONN, "#busy", &lg.data_dir).unwrap();
        // Pre-fill past the size cap with valid records, then one append triggers compaction.
        let (_, aad) = EncryptedLogger::anchor_file(CONN, "#busy", &lg.data_dir).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut body = String::new();
        let mut n = 0u64;
        while (body.len() as u64) <= ANCHOR_COMPACT_BYTES {
            n += 1;
            let rec = serde_json::json!({"id": n, "ref": format!("ref{n}"), "enc": false}).to_string();
            body.push_str(&lg.crypto.encrypt_aad("alice", rec.as_bytes(), &aad).await.unwrap());
            body.push('\n');
        }
        std::fs::write(&path, body).unwrap();
        lg.append_reaction_anchor("alice", CONN, "#busy", n + 1, "newest", false).await;
        let got = lg.reaction_anchors("alice", CONN, "#busy").await;
        assert_eq!(got.len(), ANCHOR_KEEP, "only the newest records are kept");
        assert_eq!(got.get(&(n + 1)).map(|v| v.0.as_str()), Some("newest"));
        assert!(!got.contains_key(&1), "the oldest went first");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Write a day file directly (fast fixture for big histories), AAD-bound exactly
    /// like append() does. Returns the next id.
    fn write_day(lg: &EncryptedLogger, user: &str, conn_dir: &str, target: &str, date: &str,
                 ts0: i64, n: usize, mut id: u64) -> u64 {
        let enc_tgt = encode_path_component(target).unwrap();
        let base = PathBuf::from(&lg.data_dir).join("logs").join(conn_dir).join(&enc_tgt);
        std::fs::create_dir_all(&base).unwrap();
        let aad = log_aad(conn_dir, &enc_tgt, date);
        let mut out = String::new();
        for k in 0..n {
            id += 1;
            let rec = serde_json::json!({"id": id, "ts": ts0 + k as i64, "from": "bob", "text": format!("m{id}"), "kind": "privmsg"}).to_string();
            let crypto = lg.crypto.clone();
            let (rec2, aad2, u) = (rec.clone(), aad.clone(), user.to_string());
            let enc = tokio::task::block_in_place(|| tokio::runtime::Handle::current()
                .block_on(crypto.encrypt_aad(&u, rec2.as_bytes(), &aad2))).unwrap();
            out.push_str(&enc);
            out.push('\n');
        }
        std::fs::write(base.join(format!("{date}.log")), out).unwrap();
        id
    }

    // MEDIUM (a): page boundary inside a same-second burst. Was: page2=0, 100 lines lost.
    #[tokio::test]
    async fn paging_returns_same_second_lines() {
        let (lg, dir) = setup("page", &["alice"]).await;
        for i in 0..300i64 {
            let ts = if i < 150 { 1_700_000_000 } else { 1_700_000_001 };
            assert!(lg.append("alice", CONN, "#chan", ts, "bob", &format!("m{}", i), "privmsg").await > 0);
        }
        let first = lg.read_logs("alice", CONN, "#chan", 10000).await.unwrap();
        let page1: Vec<_> = first[first.len() - 200..].to_vec();
        let oldest_ts = page1[0].ts;
        let page2 = lg.read_logs_before("alice", CONN, "#chan", oldest_ts, 200).await.unwrap();
        // Client-side dedup by id, as app.js prependLogs / the TUI do.
        let mut seen: std::collections::HashSet<u64> = page1.iter().map(|l| l.id).collect();
        for l in &page2 { seen.insert(l.id); }
        println!("WSFIX paging: page1={} page2={} distinct_seen={} of 300", page1.len(), page2.len(), seen.len());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(seen.len(), 300, "every line must be reachable");
        assert!(page2.windows(2).all(|w| w[0].id < w[1].id), "chronological, no dups");
    }

    // MEDIUM (b): history behind more than 50k newer lines (spread over days).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn paging_reaches_past_50k_newer_lines_across_days() {
        let (lg, dir) = setup("deep", &["alice"]).await;
        let mut id = 0;
        id = write_day(&lg, "alice", CONN, "#chan", "2026-01-01", 1_767_225_600, 10, id);
        id = write_day(&lg, "alice", CONN, "#chan", "2026-01-02", 1_767_312_000, 30_000, id);
        let _ = write_day(&lg, "alice", CONN, "#chan", "2026-01-03", 1_767_398_400, 30_000, id);
        // Cursor: 2nd line of 01-02 → everything of 01-01 plus line 1 of 01-02 qualify.
        let got = lg.read_logs_before("alice", CONN, "#chan", 1_767_312_001, 200).await.unwrap();
        println!("WSFIX deep paging (days): returned={}", got.len());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.len(), 12, "10 old-day lines + line ts==before-1 + the boundary line");
        assert_eq!(got.iter().filter(|l| l.ts < 1_767_225_600 + 86_400).count(), 10);
    }

    // MEDIUM (b), the auditor's exact shape: the cursor's own day holds > 50k newer lines.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn paging_reaches_past_50k_newer_lines_in_one_day() {
        let (lg, dir) = setup("deep1", &["alice"]).await;
        let mut id = 0;
        id = write_day(&lg, "alice", CONN, "#chan", "2026-01-01", 1_767_225_600, 10, id);
        let _ = write_day(&lg, "alice", CONN, "#chan", "2026-01-02", 1_767_312_000, MAX_DECRYPT_LINES + 10, id);
        let before = 1_767_312_000;
        let got = lg.read_logs_before("alice", CONN, "#chan", before, 200).await.unwrap();
        println!("WSFIX deep paging (one day): old-day available=10, returned_older={}", got.iter().filter(|l| l.ts < before).count());
        // And a cursor in the middle of the big day pages correctly too.
        let mid = lg.read_logs_before("alice", CONN, "#chan", before + 20_000, 200).await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.iter().filter(|l| l.ts < before).count(), 10);
        assert_eq!(mid.iter().filter(|l| l.ts < before + 20_000).count(), 200);
        assert_eq!(mid.last().unwrap().ts, before + 20_000, "boundary-second line included");
        assert_eq!(mid.iter().filter(|l| l.ts < before + 20_000).last().unwrap().ts, before + 19_999);
    }

    // LOW: long non-ASCII target was silently not logged (append_id=0).
    #[tokio::test]
    async fn long_unicode_target_is_logged_readable_and_deletable() {
        let (lg, dir) = setup("long", &["alice"]).await;
        let tgt = format!("#{}", "\u{0436}".repeat(43));
        let enc = encode_path_component(&tgt).unwrap();
        assert!(enc.len() <= 255, "encoded len {}", enc.len());
        let id = lg.append("alice", CONN, &tgt, 1_700_000_000, "bob", "hi", "privmsg").await;
        println!("WSFIX long target: encoded_len={} unbounded_len={} append_id={}", enc.len(), encode_path_component_unbounded(&tgt).len(), id);
        assert!(id > 0);
        let lines = lg.read_logs("alice", CONN, &tgt, 50).await.unwrap();
        assert_eq!(lines.len(), 1);
        // ASCII-case variant of a long target merges (case-insensitive sibling logic).
        let tgt_up = format!("#ABC{}", "\u{0436}".repeat(43));
        let tgt_lo = format!("#abc{}", "\u{0436}".repeat(43));
        assert!(lg.append("alice", CONN, &tgt_up, 1_700_000_001, "bob", "a", "privmsg").await > 0);
        assert!(lg.append("alice", CONN, &tgt_lo, 1_700_000_002, "bob", "b", "privmsg").await > 0);
        assert_eq!(lg.read_logs("alice", CONN, &tgt_lo, 50).await.unwrap().len(), 2);
        assert!(lg.delete_target("alice", CONN, &tgt).await.unwrap());
        assert!(lg.read_logs("alice", CONN, &tgt, 50).await.unwrap().is_empty());
        // Distinct long targets never share a dir.
        let other = format!("#{}x", "\u{0436}".repeat(43));
        assert_ne!(encode_path_component(&other).unwrap(), enc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Existing on-disk names must not change (AAD + dir names of all current logs).
    #[test]
    fn short_encodings_are_unchanged() {
        assert_eq!(encode_path_component("#rust").unwrap(), "_23rust");
        assert_eq!(encode_path_component("a_b.c").unwrap(), "a_5Fb_2Ec");
        assert_eq!(encode_path_component(CONN).unwrap(), CONN);
        assert_eq!(encode_path_component("status").unwrap(), "status");
        let max_ok = "x".repeat(255);
        assert_eq!(encode_path_component(&max_ok).unwrap(), max_ok);
        let over = "x".repeat(256);
        let h = encode_path_component(&over).unwrap();
        assert!(h.len() <= 255 && h.contains("_z"));
        assert!(encode_path_component("").is_err());
    }

    // F2: history written under a re-cased conn id dir stays readable via the canonical
    // id, appends are canonicalised, and the network delete removes every variant.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recased_conn_dirs_are_merged_and_deleted() {
        let (lg, dir) = setup("variant", &["alice"]).await;
        let canon = "abcdef12-2222-3333-4444-555555555555";
        let var1 = "ABCDEF12-2222-3333-4444-555555555555";
        let var2 = "AbCdEf12-2222-3333-4444-555555555555";
        let mut id = 0;
        id = write_day(&lg, "alice", var1, "#chan", "2026-01-01", 1_767_225_600, 3, id);
        let _ = write_day(&lg, "alice", var2, "#chan", "2026-01-02", 1_767_312_000, 2, id);
        assert!(lg.append("alice", var2, "#chan", 1_767_398_400, "bob", "new", "privmsg").await > 0);
        let root = PathBuf::from(&dir).join("logs");
        assert!(root.join(canon).is_dir(), "append with a re-cased id goes to the canonical dir");
        let all = lg.read_logs("alice", canon, "#chan", 100).await.unwrap();
        assert_eq!(all.len(), 6, "canonical + both variant dirs are read");
        assert_eq!(lg.delete_conn_logs(canon).await, 3);
        assert!(!root.join(canon).exists() && !root.join(var1).exists() && !root.join(var2).exists());
        assert!(lg.read_logs("alice", canon, "#chan", 100).await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // F16: Clear All Data removes the user's orphaned (removed-network) logs only.
    #[tokio::test]
    async fn orphan_logs_deleted_only_for_their_owner() {
        let (lg, dir) = setup("orphan", &["alice", "bob"]).await;
        let alice_live = "aaaaaaaa-0000-0000-0000-000000000001";
        let alice_gone = "aaaaaaaa-0000-0000-0000-000000000002";
        let bob_gone   = "bbbbbbbb-0000-0000-0000-000000000002";
        assert!(lg.append("alice", alice_live, "#a", 1_700_000_000, "x", "1", "privmsg").await > 0);
        assert!(lg.append("alice", alice_gone, "#a", 1_700_000_000, "x", "2", "privmsg").await > 0);
        assert!(lg.append("bob", bob_gone, "#b", 1_700_000_000, "x", "3", "privmsg").await > 0);
        let root = PathBuf::from(&dir).join("logs");
        let mut keep = std::collections::HashSet::new();
        keep.insert(alice_live.to_string());
        assert_eq!(lg.delete_unowned_user_logs("alice", &keep).await, 1);
        assert!(root.join(alice_live).is_dir(), "configured network untouched");
        assert!(!root.join(alice_gone).exists(), "alice's removed network cleared");
        assert!(root.join(bob_gone).is_dir(), "another user's orphan is never touched");
        assert!(root.join(".seq_alice").exists(), "seq counters untouched");
        // Locked vault → nothing is deleted.
        lg.crypto.lock("bob").await;
        assert_eq!(lg.delete_unowned_user_logs("bob", &keep).await, 0);
        assert!(root.join(bob_gone).is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // delete_target now clears ASCII-case sibling dirs too (they are read-merged).
    #[tokio::test]
    async fn delete_target_clears_case_siblings() {
        let (lg, dir) = setup("sib", &["alice"]).await;
        assert!(lg.append("alice", CONN, "#Chan", 1_700_000_000, "x", "1", "privmsg").await > 0);
        assert!(lg.append("alice", CONN, "#chan", 1_700_000_001, "x", "2", "join").await > 0);
        assert_eq!(lg.read_logs("alice", CONN, "#chan", 10).await.unwrap().len(), 2);
        assert!(lg.delete_target("alice", CONN, "#chan").await.unwrap());
        assert!(lg.read_logs("alice", CONN, "#Chan", 10).await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // codex P1 logs.rs:692: same-date files of case-variant dirs are merged by id BEFORE
    // the limit. Was: `_23chan` (older lines) filled the limit, `_23Chan`'s newest lines
    // (after a case change) never showed in the initial load or in "load older".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn same_day_case_variants_merge_before_limit() {
        let (lg, dir) = setup("casemerge", &["alice"]).await;
        let t0 = 1_767_225_600; // 2026-01-01
        let id = write_day(&lg, "alice", CONN, "#chan", "2026-01-01", t0, 1000, 0);        // ids 1..=1000
        let _ = write_day(&lg, "alice", CONN, "#Chan", "2026-01-01", t0 + 5000, 50, id);  // ids 1001..=1050
        let tail = lg.read_logs("alice", CONN, "#chan", 200).await.unwrap();
        let page = lg.read_logs_before("alice", CONN, "#chan", t0 + 5010, 100).await.unwrap();
        let hits = lg.search_logs("alice", CONN, "#chan", "m10", 5).await.unwrap();
        println!("R2 casemerge: tail {}..{} ({}), page {}..{} ({})",
            tail.first().map_or(0, |l| l.id), tail.last().map_or(0, |l| l.id), tail.len(),
            page.first().map_or(0, |l| l.id), page.last().map_or(0, |l| l.id), page.len());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(tail.len(), 200);
        assert_eq!((tail[0].id, tail[199].id), (851, 1050), "newest 200 across both dirs");
        assert!(tail.windows(2).all(|w| w[0].id < w[1].id));
        // ts < t0+5010 → ids 911..=1010 (100), plus the boundary-second line id 1011.
        assert_eq!(page.len(), 101);
        assert_eq!((page[0].id, page[100].id), (911, 1011));
        // search is newest-first across both dirs too ("m10.." hits: 1050..1000 newest).
        assert_eq!(hits.len(), 5);
        assert_eq!(hits.last().unwrap().id, 1050);
    }

    // INFO (v-srv-b NEW 6): more than BOUNDARY_SECOND_CAP lines in one second left a
    // permanent hole when paging by whole-second cursor. The optional id cursor pages
    // through them exactly; the whole-second form is unchanged for existing clients.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn id_cursor_pages_through_a_huge_second() {
        let (lg, dir) = setup("bigsec", &["alice"]).await;
        let s0 = 1_700_000_000i64;
        for i in 0..10 { assert!(lg.append("alice", CONN, "#c", s0 - 1, "bob", &format!("old{i}"), "privmsg").await > 0); }
        for i in 0..1500 { assert!(lg.append("alice", CONN, "#c", s0, "bob", &format!("burst{i}"), "privmsg").await > 0); }
        let mut shown: Vec<LogLine> = lg.read_logs("alice", CONN, "#c", 200).await.unwrap();
        let mut ids: std::collections::HashSet<u64> = shown.iter().map(|l| l.id).collect();
        for _ in 0..50 {
            let oldest = shown.iter().min_by_key(|l| (l.ts, l.id)).unwrap().clone();
            let page = lg.read_logs_before_id("alice", CONN, "#c", oldest.ts, Some(oldest.id), 200).await.unwrap();
            let before = ids.len();
            for l in &page { ids.insert(l.id); }
            shown.extend(page);
            if ids.len() == before { break; }
        }
        // Whole-second cursor (old clients): unchanged shape — 10 older + 1000 boundary.
        let legacy = lg.read_logs_before("alice", CONN, "#c", s0, 200).await.unwrap();
        println!("R2 bigsec: reached {} of 1510 with the id cursor; legacy page {}", ids.len(), legacy.len());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(ids.len(), 1510, "every line reachable with the id cursor");
        assert_eq!(legacy.len(), 10 + BOUNDARY_SECOND_CAP);
    }

    /// Write id-less (pre-v0.3.0 shape) records, AAD-bound like append().
    fn write_legacy_day(lg: &EncryptedLogger, user: &str, target: &str, date: &str, recs: &[(i64, &str)]) {
        let enc_tgt = encode_path_component(target).unwrap();
        let base = PathBuf::from(&lg.data_dir).join("logs").join(CONN).join(&enc_tgt);
        std::fs::create_dir_all(&base).unwrap();
        let aad = log_aad(CONN, &enc_tgt, date);
        let mut out = String::new();
        for (ts, text) in recs {
            let rec = serde_json::json!({"ts": ts, "from": "bob", "text": text, "kind": "privmsg"}).to_string();
            let crypto = lg.crypto.clone();
            let (aad2, u) = (aad.clone(), user.to_string());
            let enc = tokio::task::block_in_place(|| tokio::runtime::Handle::current()
                .block_on(crypto.encrypt_aad(&u, rec.as_bytes(), &aad2))).unwrap();
            out.push_str(&enc); out.push('\n');
        }
        std::fs::write(base.join(format!("{date}.log")), out).unwrap();
    }

    // TUI report (round 2): id-less lines came back reversed within each second.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idless_lines_keep_time_order_within_a_second() {
        let (lg, dir) = setup("idless", &["alice"]).await;
        let s0 = 1_700_000_000i64; // 2023-11-14
        let recs: Vec<(i64, String)> = (0..6).map(|i| (s0 + i / 3, format!("old{i}"))).collect();
        let r: Vec<(i64, &str)> = recs.iter().map(|(t, x)| (*t, x.as_str())).collect();
        write_legacy_day(&lg, "alice", "#c", "2023-11-14", &r);
        let tail: Vec<String> = lg.read_logs("alice", CONN, "#c", 50).await.unwrap().into_iter().map(|l| l.text).collect();
        let page: Vec<String> = lg.read_logs_before("alice", CONN, "#c", s0 + 1, 50).await.unwrap().into_iter().map(|l| l.text).collect();
        println!("R2 idless: tail {:?} page {:?}", tail, page);
        let _ = std::fs::remove_dir_all(&dir);
        let all: Vec<String> = (0..6).map(|i| format!("old{i}")).collect();
        assert_eq!(tail, all);
        assert_eq!(page, all, "older second + the whole boundary second, in time order");
    }

    // clients LOW: a user nicked `status` shares the "status" log with the server output.
    #[tokio::test]
    async fn status_view_splits_server_output_from_status_dms() {
        let (lg, dir) = setup("statusv", &["alice"]).await;
        let t = 1_700_000_000i64;
        for (from, text, kind) in [("*", "Welcome to the network", "notice"), ("status", "hi, I am a user called status", "privmsg"),
                                   ("me", "hello status", "privmsg"), ("joe", "⊗ joe quit", "quit"),
                                   ("status", "a notice from status", "notice"), ("irc.example", "server notice", "notice")] {
            assert!(lg.append("alice", CONN, "status", t, from, text, kind).await > 0);
        }
        let texts = |v: Vec<LogLine>| v.into_iter().map(|l| l.text).collect::<Vec<_>>();
        let all = texts(lg.read_logs("alice", CONN, "status", 50).await.unwrap());
        let srv = texts(lg.read_logs_view("alice", CONN, "status", 50, Some(StatusView::Server)).await.unwrap());
        let q = texts(lg.read_logs_view("alice", CONN, "status", 50, Some(StatusView::Query)).await.unwrap());
        let qb = texts(lg.read_logs_before_view("alice", CONN, "status", t + 1, None, 50, Some(StatusView::Query)).await.unwrap());
        let qs = texts(lg.read_logs_since_view("alice", CONN, "status", 0, Some(StatusView::Query)).await.unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(all.len(), 6, "no field = everything, as before");
        assert_eq!(srv, vec!["Welcome to the network", "⊗ joe quit", "server notice"]);
        assert_eq!(q, vec!["hi, I am a user called status", "hello status", "a notice from status"]);
        assert_eq!(qb, q);
        assert_eq!(qs, q);
    }
}

#[cfg(test)]
mod srv_b_r3_budget_tests {
    //! r3 C1-3: byte budgets on log reads and replies, with paging still complete.
    use super::*;
    use crate::crypto::CryptoManager;

    const CONN: &str = "99999999-2222-3333-4444-555555555555";
    const USER: &str = "alice";

    async fn setup(tag: &str) -> (EncryptedLogger, String) {
        let dir = std::env::temp_dir().join(format!("cryptirc-logbudget-{}-{}", tag, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.to_string_lossy().to_string();
        let crypto = Arc::new(CryptoManager::new(&dir).unwrap());
        crypto.unlock(USER, "vault pass for alice").await.unwrap();
        (EncryptedLogger::new(&dir, crypto), dir)
    }

    /// One day file of `n` lines of `text_len` bytes each, ids from `id0+1`, one second
    /// apart (or all in one second with `same_second`), AAD-bound like append().
    async fn write_big_day(lg: &EncryptedLogger, target: &str, date: &str, ts0: i64, n: usize,
                           text_len: usize, id0: u64, same_second: bool) -> u64 {
        let enc_tgt = encode_path_component(target).unwrap();
        let base = PathBuf::from(&lg.data_dir).join("logs").join(CONN).join(&enc_tgt);
        std::fs::create_dir_all(&base).unwrap();
        let aad = log_aad(CONN, &enc_tgt, date);
        let mut out = String::new();
        let mut id = id0;
        for k in 0..n {
            id += 1;
            let body: String = std::iter::repeat('x').take(text_len.saturating_sub(12)).collect();
            let ts = if same_second { ts0 } else { ts0 + k as i64 };
            let rec = serde_json::json!({"id": id, "ts": ts, "from": "bob", "text": format!("{:010}:{}", id, body), "kind": "privmsg"}).to_string();
            out.push_str(&lg.crypto.encrypt_aad(USER, rec.as_bytes(), &aad).await.unwrap());
            out.push('\n');
        }
        std::fs::write(base.join(format!("{date}.log")), out).unwrap();
        id
    }

    fn reply_bytes(lines: &[LogLine]) -> usize { lines.iter().map(line_cost).sum() }

    const DATE: &str = "2026-01-05";
    fn day0() -> i64 { day_start_ts(DATE).unwrap() }

    #[tokio::test]
    async fn line_reader_keeps_the_newest_lines_within_the_byte_budget() {
        let dir = std::env::temp_dir().join(format!("cryptirc-rrl-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f.log");
        let lines: Vec<String> = (0..100).map(|i| format!("{:03}{}", i, "y".repeat(997))).collect();
        std::fs::write(&p, lines.join("\n") + "\n").unwrap();
        let (got, cut) = read_recent_lines_budget(&p, 50_000, 10_000).await;
        assert!(cut);
        assert_eq!(got.len(), 10);
        assert!(got.last().unwrap().starts_with("099") && got.first().unwrap().starts_with("090"));
        let (got, cut) = read_recent_lines_budget(&p, 50_000, 1).await;
        assert!(cut && got.len() == 1, "always keeps the newest line");
        let (got, cut) = read_recent_lines_budget(&p, 50_000, 1 << 30).await;
        assert!(!cut && got.len() == 100);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Sync of a backlog of ~60 KB lines: 0d3570d returned all of them (12 MB here, up
    /// to 50,000 lines in general); now at most MAX_REPLY_BYTES, newest lines, in order.
    #[tokio::test]
    async fn sync_reply_is_byte_bounded_and_keeps_the_newest() {
        let (lg, dir) = setup("sync").await;
        let last = write_big_day(&lg, "#big", DATE, day0() + 100, 200, 60_000, 0, false).await;
        let got = lg.read_logs_since(USER, CONN, "#big", 0).await.unwrap();
        let bytes = reply_bytes(&got);
        assert!(bytes <= MAX_REPLY_BYTES + 61_000, "sync reply {} bytes", bytes);
        assert!(!got.is_empty() && got.len() < 200);
        assert_eq!(got.last().unwrap().id, last, "newest line included");
        assert!(got.windows(2).all(|w| w[0].id + 1 == w[1].id), "contiguous newest window, ascending");
        // A normal-size backlog is unaffected.
        let (lg2, dir2) = setup("sync-small").await;
        write_big_day(&lg2, "#small", DATE, day0() + 100, 3000, 120, 0, false).await;
        assert_eq!(lg2.read_logs_since(USER, CONN, "#small", 0).await.unwrap().len(), 3000);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    #[tokio::test]
    async fn initial_load_and_search_are_byte_bounded() {
        let (lg, dir) = setup("tail").await;
        let last = write_big_day(&lg, "#big", DATE, day0() + 100, 200, 60_000, 0, false).await;
        let got = lg.read_logs(USER, CONN, "#big", 500).await.unwrap();
        assert!(reply_bytes(&got) <= MAX_REPLY_BYTES + 61_000, "{}", reply_bytes(&got));
        assert_eq!(got.last().unwrap().id, last);
        let hits = lg.search_logs(USER, CONN, "#big", "xxxx", 1000).await.unwrap();
        assert!(!hits.is_empty() && reply_bytes(&hits) <= MAX_REPLY_BYTES + 61_000);
        // normal lines: the full 500 come back
        let (lg2, dir2) = setup("tail-small").await;
        write_big_day(&lg2, "#small", DATE, day0() + 100, 3000, 120, 0, false).await;
        assert_eq!(lg2.read_logs(USER, CONN, "#small", 500).await.unwrap().len(), 500);
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir2);
    }

    /// Page a day whose encrypted size (~32 MB) exceeds MAX_READ_BYTES, newest to oldest,
    /// like the app / TUI do: every line is returned exactly once, no page is empty
    /// before the start, every page is byte-bounded. With and without before_id.
    async fn page_everything(with_id: bool) {
        let (lg, dir) = setup(if with_id { "page-id" } else { "page-ts" }).await;
        let n = 400usize;
        write_big_day(&lg, "#big", DATE, day0() + 100, n, 60_000, 0, false).await;
        let mut seen = std::collections::BTreeSet::new();
        let mut page = lg.read_logs(USER, CONN, "#big", 200).await.unwrap();
        let mut rounds = 0;
        loop {
            assert!(reply_bytes(&page) <= MAX_REPLY_BYTES + MAX_REPLY_BOUNDARY_BYTES + 130_000, "page {} bytes", reply_bytes(&page));
            let before_len = seen.len();
            for l in &page { seen.insert(l.id); }
            let oldest = page.first().cloned();
            let Some(oldest) = oldest else { break };
            if oldest.id == 1 { break; }
            assert!(seen.len() > before_len, "paging made progress");
            page = lg.read_logs_before_id(USER, CONN, "#big", oldest.ts, if with_id { Some(oldest.id) } else { None }, 200).await.unwrap();
            rounds += 1;
            assert!(rounds < 200, "paging did not terminate");
        }
        assert_eq!(seen.len(), n, "every line reached exactly once (no hole)");
        assert_eq!(*seen.iter().next().unwrap(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn paging_a_byte_heavy_day_has_no_hole_with_before_id() { page_everything(true).await; }

    #[tokio::test]
    async fn paging_a_byte_heavy_day_has_no_hole_with_ts_cursor() { page_everything(false).await; }

    /// A same-second burst bigger than the boundary allowance can't stall ts-only paging:
    /// older lines always get into the page.
    #[tokio::test]
    async fn heavy_boundary_second_does_not_stall_ts_paging() {
        let (lg, dir) = setup("boundary").await;
        let mut id = write_big_day(&lg, "#b", "2026-01-04", day_start_ts("2026-01-04").unwrap() + 10, 20, 100, 0, false).await;
        id = write_big_day(&lg, "#b", DATE, day0() + 500, 120, 60_000, id, true).await; // 7 MB in ONE second
        let page = lg.read_logs_before_id(USER, CONN, "#b", day0() + 500, None, 200).await.unwrap();
        assert!(page.iter().any(|l| l.ts < day0() + 500), "older lines present despite the heavy boundary second");
        assert!(reply_bytes(&page) <= MAX_REPLY_BYTES + MAX_REPLY_BOUNDARY_BYTES + 130_000);
        let _ = id;
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod srv_b_r4_reader_tests {
    //! r4 C1-6: backward log reading (work bounded by what is returned), no whole-file
    //! offset index, Sync stops at the synced boundary, history-read slots.
    use super::*;
    use crate::crypto::CryptoManager;

    const CONN: &str = "88888888-2222-3333-4444-555555555555";
    const USER: &str = "alice";
    const DATE: &str = "2026-01-05";
    fn day0() -> i64 { day_start_ts(DATE).unwrap() }

    async fn setup(tag: &str) -> (EncryptedLogger, String) {
        let dir = std::env::temp_dir().join(format!("cryptirc-r4rd-{}-{}", tag, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.to_string_lossy().to_string();
        let crypto = Arc::new(CryptoManager::new(&dir).unwrap());
        crypto.unlock(USER, "vault pass for alice").await.unwrap();
        (EncryptedLogger::new(&dir, crypto), dir)
    }

    fn reset_reads() { TEST_READ_BYTES.with(|c| c.set(0)); }
    fn reads() -> u64 { TEST_READ_BYTES.with(|c| c.get()) }

    /// The r3 forward reader, verbatim, as the reference the backward one must match.
    async fn forward_ref(path: &std::path::Path, cap: usize, max_bytes: usize) -> (Vec<String>, bool) {
        use tokio::io::AsyncBufReadExt;
        let file = match tokio::fs::File::open(path).await { Ok(f) => f, Err(_) => return (Vec::new(), false) };
        let mut reader = tokio::io::BufReader::new(file);
        let mut buf: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        let mut bytes: usize = 0;
        let mut truncated = false;
        let mut raw: Vec<u8> = Vec::new();
        loop {
            raw.clear();
            match reader.read_until(b'\n', &mut raw).await { Ok(0) => break, Ok(_) => {}, Err(_) => break }
            while matches!(raw.last(), Some(b'\n') | Some(b'\r')) { raw.pop(); }
            if raw.is_empty() { continue; }
            let line = String::from_utf8_lossy(&raw).into_owned();
            bytes += line.len();
            buf.push_back(line);
            while (cap > 0 && buf.len() > cap) || (bytes > max_bytes && buf.len() > 1) {
                if let Some(old) = buf.pop_front() { bytes -= old.len(); }
                truncated = true;
            }
        }
        (buf.into(), truncated)
    }

    #[tokio::test]
    async fn backward_reader_matches_the_forward_reader() {
        let dir = std::env::temp_dir().join(format!("cryptirc-r4rev-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cases: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"\n\n\n".to_vec(),
            b"only".to_vec(),
            b"a\nb\nc\n".to_vec(),
            b"a\r\n\r\nb\r\r\n\nc".to_vec(),
            b"x\xff\xfey\nok\n\xc3\n".to_vec(),
        ];
        // Lines straddling the 64 KiB blocks, some longer than a block, no final newline.
        let mut big = Vec::new();
        for (i, len) in [10usize, 70_000, 3, 65_535, 65_536, 200_000, 1, 131_072, 5].iter().enumerate() {
            big.extend(std::iter::repeat(b'a' + i as u8).take(*len));
            big.extend_from_slice(if i % 3 == 0 { b"\r\n" } else { b"\n" });
            if i % 4 == 0 { big.extend_from_slice(b"\n\n"); }
        }
        big.extend_from_slice(b"tail-without-newline");
        cases.push(big);
        let many: Vec<u8> = (0..20_000).flat_map(|i| format!("line-{i:05}-{}\n", "z".repeat(i % 97)).into_bytes()).collect();
        cases.push(many);
        for (n, content) in cases.iter().enumerate() {
            let p = dir.join(format!("c{n}.log"));
            std::fs::write(&p, content).unwrap();
            for cap in [0usize, 1, 2, 3, 7, 50_000] {
                for budget in [1usize, 100, 70_000, 300_000, 1 << 30] {
                    let a = read_recent_lines_budget(&p, cap, budget).await;
                    let b = forward_ref(&p, cap, budget).await;
                    assert_eq!(a, b, "case {n} cap {cap} budget {budget}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A NUL-filled region with no newline (unclean shutdown) is skipped, not buffered,
    /// and the lines on both sides of it are still read.
    #[tokio::test]
    async fn backward_reader_skips_an_overlong_region() {
        let dir = std::env::temp_dir().join(format!("cryptirc-r4nul-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("nul.log");
        let mut c = b"old1\nold2\n".to_vec();
        c.extend(std::iter::repeat(0u8).take(MAX_LOG_LINE_BYTES + 100_000));
        c.extend_from_slice(b"\nnew1\nnew2\n");
        std::fs::write(&p, &c).unwrap();
        let mut r = RevLines::open(&p, None).await.unwrap();
        let mut got = Vec::new();
        while let Some(l) = r.next_line().await { got.push(l); }
        assert_eq!(got, vec!["new2", "new1", "old2", "old1"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn positional_helpers_find_line_starts() {
        let dir = std::env::temp_dir().join(format!("cryptirc-r4pos-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("pos.log");
        std::fs::write(&p, b"aaa\nbb\n\ncccc\nd").unwrap();   // starts: 0, 4, 7(blank), 8, 13
        let len = 14u64;
        assert_eq!(line_at_or_after(&p, 0, len).await, Some((4, "aaa".into())));
        assert_eq!(line_at_or_after(&p, 1, len).await, Some((7, "bb".into())));
        assert_eq!(line_at_or_after(&p, 4, len).await, Some((7, "bb".into())));
        assert_eq!(line_at_or_after(&p, 5, len).await, Some((13, "cccc".into())), "skips the blank line");
        assert_eq!(line_at_or_after(&p, 9, len).await, Some((14, "d".into())), "final unterminated line");
        assert_eq!(line_at_or_after(&p, 5, 8).await, None, "no line starts before hi");
        assert_eq!(line_at_or_after(&p, 14, len).await, None);
        assert_eq!(forward_end(&p, 0, 2, 1 << 20).await, Some(7));
        assert_eq!(forward_end(&p, 4, 100, 1 << 20).await, Some(14));
        assert_eq!(forward_end(&p, 0, 100, 1).await, Some(4), "byte cap stops after the first line");
        let mut r = RevLines::open(&p, Some(8)).await.unwrap();
        assert_eq!(r.next_line().await.as_deref(), Some("bb"));
        assert_eq!(r.next_line().await.as_deref(), Some("aaa"));
        assert_eq!(r.next_line().await, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 40 MiB of older (undecryptable) lines, then 2,000 real lines: a tail read, a
    /// search-free Sync of the last ids, and a page of older lines read a few hundred KB,
    /// not the file (the r3 reader streamed all 40 MiB on every request).
    #[tokio::test]
    async fn tail_reads_cost_what_they_return_not_the_file_size() {
        let (lg, dir) = setup("cost").await;
        let enc_tgt = encode_path_component("#cost").unwrap();
        let base = PathBuf::from(&lg.data_dir).join("logs").join(CONN).join(&enc_tgt);
        std::fs::create_dir_all(&base).unwrap();
        let aad = log_aad(CONN, &enc_tgt, DATE);
        let mut f = String::with_capacity(42 << 20);
        let junk = "j".repeat(1023);
        for _ in 0..(40 * 1024) { f.push_str(&junk); f.push('\n'); }
        for id in 1..=2000u64 {
            let rec = serde_json::json!({"id": id, "ts": day0() + id as i64, "from": "bob", "text": format!("line {id}"), "kind": "privmsg"}).to_string();
            f.push_str(&lg.crypto.encrypt_aad(USER, rec.as_bytes(), &aad).await.unwrap());
            f.push('\n');
        }
        std::fs::write(base.join(format!("{DATE}.log")), f).unwrap();

        reset_reads();
        let got = lg.read_logs(USER, CONN, "#cost", 50).await.unwrap();
        assert_eq!((got.len(), got[0].id, got[49].id), (50, 1951, 2000));
        assert!(reads() < 256 * 1024, "initial load read {} bytes", reads());

        reset_reads();
        let got = lg.read_logs_since(USER, CONN, "#cost", 1990).await.unwrap();
        assert_eq!(got.iter().map(|l| l.id).collect::<Vec<_>>(), (1991..=2000).collect::<Vec<_>>());
        assert!(reads() < 1024 * 1024, "sync read {} bytes", reads());

        reset_reads();
        let got = lg.read_logs_before(USER, CONN, "#cost", day0() + 1500, 100).await.unwrap();
        assert_eq!(got.first().map(|l| l.id), Some(1400));
        assert_eq!(got.last().map(|l| l.id), Some(1500), "boundary second included");
        assert!(reads() < 1024 * 1024, "load-older read {} bytes", reads());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Fully-synced older day files are probed from their END only.
    #[tokio::test]
    async fn sync_probes_older_days_from_their_end() {
        let (lg, dir) = setup("probe").await;
        let enc_tgt = encode_path_component("#days").unwrap();
        let base = PathBuf::from(&lg.data_dir).join("logs").join(CONN).join(&enc_tgt);
        std::fs::create_dir_all(&base).unwrap();
        let mut id = 0u64;
        for d in 1..=20u32 {
            let date = format!("2026-02-{d:02}");
            let aad = log_aad(CONN, &enc_tgt, &date);
            let mut f = String::new();
            for _ in 0..4000 {
                id += 1;
                let rec = serde_json::json!({"id": id, "ts": day_start_ts(&date).unwrap() + 60, "from": "bob", "text": "x".repeat(200), "kind": "privmsg"}).to_string();
                f.push_str(&lg.crypto.encrypt_aad(USER, rec.as_bytes(), &aad).await.unwrap());
                f.push('\n');
            }
            std::fs::write(base.join(format!("{date}.log")), f).unwrap();
        }
        let total: u64 = std::fs::read_dir(&base).unwrap().map(|e| e.unwrap().metadata().unwrap().len()).sum();
        reset_reads();
        let got = lg.read_logs_since(USER, CONN, "#days", id - 5).await.unwrap();
        assert_eq!(got.len(), 5);
        assert!(reads() < total / 4, "sync read {} of {} bytes", reads(), total);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// At most LOG_READS_PER_USER reads of one account run at once, and at most
    /// LOG_READS_MAX_CONCURRENT overall; slots are released.
    #[tokio::test]
    async fn read_slots_are_bounded_per_account_and_overall() {
        let (lg, dir) = setup("slots").await;
        let a1 = lg.read_slot("alice").await;
        let a2 = lg.read_slot("alice").await;
        assert!(tokio::time::timeout(std::time::Duration::from_millis(100), lg.read_slot("alice")).await.is_err(), "third alice read waits");
        let b1 = lg.read_slot("bob").await;
        let b2 = lg.read_slot("bob").await;
        assert!(tokio::time::timeout(std::time::Duration::from_millis(100), lg.read_slot("carol")).await.is_err(), "global cap reached");
        drop(a1);
        let c1 = tokio::time::timeout(std::time::Duration::from_millis(500), lg.read_slot("carol")).await.expect("slot freed");
        drop((a2, b1, b2, c1));
        let _x = tokio::time::timeout(std::time::Duration::from_millis(500), lg.read_slot("alice")).await.expect("all free");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod srv_b_r6_legacy_tests {
    //! r6 (codex P1 logs.rs:645): `#alice`'s legacy (pre-#52) dir `alice` is the CURRENT dir
    //! of the DM with Alice — the channel must neither show nor delete the DM's history, in
    //! either direction, while pre-#52 channel history stays readable.
    use super::*;
    use crate::crypto::CryptoManager;
    const CONN: &str = "77777777-2222-3333-4444-555555555555";
    const U: &str = "alice";

    async fn setup(tag: &str) -> (EncryptedLogger, String) {
        let dir = std::env::temp_dir().join(format!("cryptirc-r6leg-{}-{}", tag, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.to_string_lossy().to_string();
        let crypto = Arc::new(CryptoManager::new(&dir).unwrap());
        crypto.unlock(U, "vault pass for alice").await.unwrap();
        (EncryptedLogger::new(&dir, crypto), dir)
    }
    fn ts(date: &str) -> i64 { day_start_ts(date).unwrap() + 3600 }
    async fn texts(lg: &EncryptedLogger, target: &str) -> Vec<String> {
        lg.read_logs(U, CONN, target, 500).await.unwrap().into_iter().map(|l| l.text).collect()
    }

    async fn seed(lg: &EncryptedLogger) {
        // pre-#52 era: the lossy scheme wrote `#alice` into `alice` (mixed with the DM)
        lg.append(U, CONN, "alice", ts("2025-12-01"), "bob", "legacy-chan-line", "privmsg").await;
        // the current scheme: channel in `_23alice`, the DM in `alice`
        lg.append(U, CONN, "#alice", ts("2026-01-10"), "carol", "chan-new", "privmsg").await;
        lg.append(U, CONN, "alice", ts("2026-01-12"), "alice", "dm-new", "privmsg").await;
    }

    #[tokio::test]
    async fn channel_view_does_not_include_the_dms_current_history() {
        let (lg, dir) = setup("read").await;
        seed(&lg).await;
        let chan = texts(&lg, "#alice").await;
        assert!(chan.contains(&"chan-new".to_string()));
        assert!(chan.contains(&"legacy-chan-line".to_string()), "pre-#52 channel history still readable (#52)");
        assert!(!chan.contains(&"dm-new".to_string()), "the DM's current history is not mixed in: {chan:?}");
        let dm = texts(&lg, "alice").await;
        assert!(dm.contains(&"dm-new".to_string()) && !dm.contains(&"chan-new".to_string()), "{dm:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn clearing_the_channel_keeps_the_dm_and_vice_versa() {
        let (lg, dir) = setup("del").await;
        seed(&lg).await;
        assert!(lg.delete_target(U, CONN, "#alice").await.unwrap());
        assert!(texts(&lg, "alice").await.contains(&"dm-new".to_string()), "clearing #alice kept the DM");
        assert!(!texts(&lg, "#alice").await.contains(&"chan-new".to_string()));
        // the other direction
        lg.append(U, CONN, "#alice", ts("2026-01-15"), "carol", "chan-again", "privmsg").await;
        assert!(lg.delete_target(U, CONN, "alice").await.unwrap());
        assert!(texts(&lg, "#alice").await.contains(&"chan-again".to_string()), "clearing the DM kept #alice");
        assert!(texts(&lg, "alice").await.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A legacy name that can't be any target's current dir (here `#a.b` → `a_b`) is read
    /// and cleared with its channel as before.
    #[tokio::test]
    async fn an_unambiguous_legacy_dir_is_still_read_and_cleared() {
        let (lg, dir) = setup("unamb").await;
        let legacy = PathBuf::from(&lg.data_dir).join("logs").join(CONN).join("a_b");
        std::fs::create_dir_all(&legacy).unwrap();
        let date = "2025-11-01";
        let rec = serde_json::json!({"id": 1, "ts": ts(date), "from": "bob", "text": "old-ab", "kind": "privmsg"}).to_string();
        let enc = lg.crypto.encrypt_aad(U, rec.as_bytes(), &log_aad(CONN, "a_b", date)).await.unwrap();
        std::fs::write(legacy.join(format!("{date}.log")), enc + "\n").unwrap();
        lg.append(U, CONN, "#a.b", ts("2026-01-10"), "carol", "new-ab", "privmsg").await;
        let got = texts(&lg, "#a.b").await;
        assert!(got.contains(&"old-ab".to_string()) && got.contains(&"new-ab".to_string()), "{got:?}");
        assert!(lg.delete_target(U, CONN, "#a.b").await.unwrap());
        assert!(!legacy.exists(), "unambiguous legacy dir cleared with its channel");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// codex-rx16: a quiet chat whose messages are only in a directory of an older format still
    /// keeps a new encrypted reaction (in the current directory), as its history is read.
    #[tokio::test]
    async fn a_chat_logged_only_in_an_older_format_keeps_a_new_reaction() {
        let (lg, dir) = setup("legacyrx").await;
        let legacy = PathBuf::from(&lg.data_dir).join("logs").join(CONN).join("a_b");
        std::fs::create_dir_all(&legacy).unwrap();
        let date = "2025-11-01";
        let rec = serde_json::json!({"id": 1, "ts": ts(date), "from": "bob", "text": "old-ab", "kind": "privmsg"}).to_string();
        let enc = lg.crypto.encrypt_aad(U, rec.as_bytes(), &log_aad(CONN, "a_b", date)).await.unwrap();
        std::fs::write(legacy.join(format!("{date}.log")), enc + "\n").unwrap();
        assert!(lg.append_checked(U, CONN, "#a.b", chrono::Utc::now().timestamp(), "bob", "e2r1p:x", SEALED_REACTION_KIND, None, None, None, None).await.is_ok(),
            "kept beside its messages");
        assert_eq!(lg.hidden_rows(U, CONN, "#a.b", 0, None, None).await.unwrap().len(), 1);
        // (A chat with no history at all still starts none.)
        assert!(lg.append_checked(U, CONN, "#nowhere", chrono::Utc::now().timestamp(), "bob", "e2r1p:x", SEALED_REACTION_KIND, None, None, None, None).await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// r7 (agy P1 logs.rs:1750): a non-date `*.log` in a current-scheme dir is not a cutover.
    #[tokio::test]
    async fn stray_log_files_do_not_become_the_cutover() {
        let (lg, dir) = setup("stray").await;
        seed(&lg).await;
        let chan_dir = PathBuf::from(&lg.data_dir).join("logs").join(CONN).join("_23alice");
        for stray in ["audit.log", "0.log", "2026-1-5.log", "2026-13-01.log"] {
            std::fs::write(chan_dir.join(stray), "junk\n").unwrap();
        }
        let conn_dir = PathBuf::from(&lg.data_dir).join("logs").join(CONN);
        assert_eq!(legacy_cutover(&conn_dir).await.as_deref(), Some("2026-01-10"));
        let chan = texts(&lg, "#alice").await;
        assert!(chan.contains(&"legacy-chan-line".to_string()), "legacy history still visible: {chan:?}");
        assert!(!chan.contains(&"dm-new".to_string()));
        // a corrupt remembered marker is ignored and rewritten
        std::fs::write(conn_dir.join(".legacy_cutover"), "audit").unwrap();
        assert_eq!(legacy_cutover(&conn_dir).await.as_deref(), Some("2026-01-10"));
        assert!(is_day_stem("2026-01-10") && !is_day_stem("2026-1-10") && !is_day_stem("audit") && !is_day_stem("2026-02-30"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn current_encoding_detection() {
        for n in ["alice", "Bob-1", "_23alice", "_5Bbob_5D", "x_23y", "_C3_A9"] { assert!(is_current_encoding(n), "{n}"); }
        for n in ["a_b", "über", "_41", "a_2", "", "a_zz", "_FF"] { assert!(!is_current_encoding(n), "{n}"); }
    }
}

#[cfg(test)]
mod search_history_tests {
    use super::*;
    use crate::search::{SearchFilter, SearchFilterWire};

    const CONN: &str = "11111111-2222-3333-4444-555555555555";

    async fn setup(tag: &str) -> (EncryptedLogger, String) {
        let dir = std::env::temp_dir().join(format!("cryptirc-search-{}-{}", tag, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.to_string_lossy().to_string();
        let crypto = Arc::new(CryptoManager::new(&dir).unwrap());
        crypto.unlock("alice", "vault pass for alice").await.unwrap();
        (EncryptedLogger::new(&dir, crypto), dir)
    }

    fn filt(w: SearchFilterWire) -> SearchFilter { SearchFilter::from_wire(w).unwrap() }
    fn text(t: &str) -> SearchFilter { filt(SearchFilterWire { text: vec![t.into()], ..Default::default() }) }
    fn span(t: &str) -> SearchSpan { SearchSpan { conn_id: CONN.into(), target: t.into(), view: None, casemapping: None } }

    /// Every page until the end: the hits' texts in order, and how many pages it took.
    async fn all_pages(lg: &EncryptedLogger, spans: &[SearchSpan], f: &SearchFilter, oldest: bool, limit: usize) -> (Vec<String>, usize) {
        let mut cursor: Vec<StreamPos> = Vec::new();
        let mut out = Vec::new();
        let mut pages = 0;
        loop {
            let page = lg.search_history("alice", spans, Some(f), oldest, &cursor, limit).await.unwrap();
            pages += 1;
            assert!(page.hits.len() <= limit);
            out.extend(page.hits.into_iter().map(|(t, l)| format!("{t}:{}", l.text)));
            match page.next { Some(n) => { assert_ne!(n, cursor); cursor = n; }, None => break }
            assert!(pages < 256, "paging does not end");
        }
        (out, pages)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_chats_in_time_order_and_pages_are_exact() {
        let (lg, dir) = setup("order").await;
        let day = 86_400;
        let t0 = 1_767_225_600; // 2026-01-01
        // #a and #b interleaved over three days; every 3rd line matches.
        let mut want_newest = Vec::new();
        lg.append("alice", CONN, "#a", t0 - 10, "*", "hit as a status line", "notice").await;
        lg.append("alice", CONN, "#a", t0 - 9, "carol", "hit carol joined", "join").await;
        for i in 0..90i64 {
            let (target, t) = if i % 2 == 0 { ("#a", 0) } else { ("#b", 1) };
            let ts = t0 + (i / 30) * day + i * 60;
            let body = if i % 3 == 0 { format!("hit {i}") } else { format!("miss {i}") };
            lg.append("alice", CONN, target, ts, "bob", &body, "privmsg").await;
            if i % 3 == 0 { want_newest.push(format!("{t}:hit {i}")); }
        }
        // (A line logged late with an older time — a bouncer's playback — holds its chat back
        // in this order: nothing is lost or repeated (late_lines_…), and the browser sorts what
        // it has by time.)
        let spans = [span("#a"), span("#b")];
        let f = text("hit");
        want_newest.reverse();
        for limit in [1, 4, 7, 100] {
            let (got, _) = all_pages(&lg, &spans, &f, false, limit).await;
            assert_eq!(got, want_newest, "newest first, limit {limit}");
            let (got, _) = all_pages(&lg, &spans, &f, true, limit).await;
            let mut asc = want_newest.clone(); asc.reverse();
            assert_eq!(got, asc, "oldest first, limit {limit}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_lines_are_neither_skipped_nor_repeated() {
        let (lg, dir) = setup("late").await;
        let t0 = 1_767_225_600;
        for i in 0..40i64 { lg.append("alice", CONN, "#a", t0 + i * 10, "bob", &format!("x{i}"), "privmsg").await; }
        // A bouncer's playback: older times logged after newer lines (same day).
        for i in 0..10i64 { lg.append("alice", CONN, "#a", t0 + 5 + i * 3, "bob", &format!("late{i}"), "privmsg").await; }
        let f = filt(SearchFilterWire { from: vec!["bob".into()], ..Default::default() });
        for oldest in [false, true] {
            for limit in [1, 3, 11] {
                let (got, _) = all_pages(&lg, &[span("#a")], &f, oldest, limit).await;
                let mut seen = got.clone(); seen.sort(); seen.dedup();
                assert_eq!(seen.len(), 50, "oldest {oldest} limit {limit}: every line once ({got:?})");
                assert_eq!(got.len(), 50);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dates_skip_days_and_filters_apply() {
        let (lg, dir) = setup("dates").await;
        let day = 86_400;
        let t0 = 1_767_225_600;
        for d in 0..5i64 {
            lg.append("alice", CONN, "#a", t0 + d * day + 100, "bob", &format!("day{d} https://github.com/x"), "privmsg").await;
            lg.append("alice", CONN, "#a", t0 + d * day + 200, "carol", &format!("day{d} https://example.com/p.png"), "privmsg").await;
        }
        let out_of_range = lg.log_path(CONN, "#a", t0 - day, "privmsg");
        std::fs::create_dir(&out_of_range).unwrap();
        let f = filt(SearchFilterWire { has: vec!["image".into()], since: Some(t0 + day), until: Some(t0 + 3 * day), ..Default::default() });
        let (got, _) = all_pages(&lg, &[span("#a")], &f, false, 50).await;
        assert_eq!(got, vec!["0:day2 https://example.com/p.png", "0:day1 https://example.com/p.png"]);
        assert!(lg.search_history("alice", &[span("#a")], Some(&text("any")), true, &[], 50).await.is_err());
        std::fs::remove_dir(out_of_range).unwrap();
        let f = filt(SearchFilterWire { domains: vec!["github.com".into()], not_from: vec!["carol".into()], ..Default::default() });
        let (got, _) = all_pages(&lg, &[span("#a")], &f, true, 2).await;
        assert_eq!(got.len(), 5);
        assert!(got.iter().all(|g| g.contains("github")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Lines logged before ids existed (id 0, pre-0.3) come first in their day: a page that ends
    // among them goes on with the next one, not the next day.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idless_legacy_lines_page_exactly() {
        let (lg, dir) = setup("idless").await;
        let date = "2026-01-01";
        let t0 = 1_767_225_600;
        let enc_tgt = encode_path_component("#old").unwrap();
        let base = PathBuf::from(&lg.data_dir).join("logs").join(CONN).join(&enc_tgt);
        std::fs::create_dir_all(&base).unwrap();
        let aad = log_aad(CONN, &enc_tgt, date);
        let mut out = String::new();
        for k in 0..12u64 {
            let id = if k < 6 { 0 } else { k };
            let rec = serde_json::json!({"id": id, "ts": t0 + k as i64, "from": "bob", "text": format!("line {k}"), "kind": "privmsg"}).to_string();
            out.push_str(&lg.crypto.encrypt_aad("alice", rec.as_bytes(), &aad).await.unwrap());
            out.push('\n');
        }
        std::fs::write(base.join(format!("{date}.log")), out).unwrap();
        lg.append("alice", CONN, "#old", t0 + 86_400, "bob", "line next day", "privmsg").await;
        let f = text("line");
        for oldest in [false, true] {
            for limit in [1, 2, 5] {
                let (got, _) = all_pages(&lg, &[span("#old")], &f, oldest, limit).await;
                let mut seen = got.clone(); seen.sort(); seen.dedup();
                assert_eq!((got.len(), seen.len()), (13, 13), "oldest {oldest} limit {limit}: {got:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ciphertext_and_reactions_are_not_results_and_lock_refuses() {
        let (lg, dir) = setup("wire").await;
        let t0 = 1_767_225_600;
        lg.append("alice", CONN, "bob", t0, "bob", "[e2edm2]sd-ciphertext", "privmsg").await;
        lg.append("alice", CONN, "bob", t0 + 1, "bob", "sd8~abcsd", "privmsg").await;
        lg.append("alice", CONN, "bob", t0 + 2, "bob", "[e2ex3dh]sd", "privmsg").await;
        lg.append("alice", CONN, "bob", t0 + 3, "bob", "plain sd", "privmsg").await;
        lg.append("alice", CONN, "bob", t0 + 4, "bob", "sd reaction", "reaction").await;
        lg.append("alice", CONN, "bob", t0 + 5, "bob", "e2r1:sd", "privmsg").await;
        let page = lg.search_history("alice", &[span("bob")], Some(&text("sd")), false, &[], 50).await.unwrap();
        assert_eq!(page.hits.iter().map(|(_, l)| l.text.as_str()).collect::<Vec<_>>(), vec!["plain sd"]);
        assert!(page.next.is_none());
        let mut private = span("bob");
        let one = lg.search_history("alice", &[private.clone()], None, false, &[], 1).await.unwrap();
        let older = lg.search_history("alice", &[private.clone()], None, false, &one.next.unwrap(), 50).await.unwrap();
        assert_eq!(older.hits.iter().map(|(_, l)| l.text.as_str()).collect::<Vec<_>>(),
            vec!["[e2ex3dh]sd", "sd8~abcsd", "[e2edm2]sd-ciphertext"]);
        assert!(older.next.is_none());
        // Both status views share a log but only one contains the nick's query.
        lg.append("alice", CONN, "status", t0, "status", "query view", "privmsg").await;
        lg.append("alice", CONN, "status", t0, "server.name", "server view", "notice").await;
        private.target = "status".into();
        private.view = Some(StatusView::Query);
        let page = lg.search_history("alice", &[private], None, false, &[], 50).await.unwrap();
        assert_eq!(page.hits.iter().map(|(_, l)| l.text.as_str()).collect::<Vec<_>>(), vec!["query view"]);
        // An empty chat (no files) is simply done.
        let page = lg.search_history("alice", &[span("nobody"), span("bob")], Some(&text("plain")), false, &[], 50).await.unwrap();
        assert_eq!(page.hits.len(), 1);
        assert_eq!(page.hits[0].0, 1);
        lg.crypto.lock("alice").await;
        assert!(lg.search_history("alice", &[span("bob")], Some(&text("sd")), false, &[], 50).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn search_merges_legacy_day_files_without_repeating_idless_rows() {
        let (lg, dir) = setup("siblings").await;
        let t0 = 1_767_225_600;
        for (target, rows) in [("#Split", [1, 3, 5, 7]), ("#split", [2, 4, 6, 8])] {
            let path = lg.log_path(CONN, target, t0, "privmsg");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let aad = file_aad(&path);
            let mut wire = String::new();
            for k in rows {
                let rec = serde_json::json!({"id": if k <= 4 { 0 } else { k }, "ts": t0 + k,
                    "from": "bob", "text": format!("row {k}")}).to_string();
                wire.push_str(&lg.crypto.encrypt_aad("alice", rec.as_bytes(), &aad).await.unwrap());
                wire.push('\n');
            }
            std::fs::write(path, wire).unwrap();
        }
        for oldest in [true, false] {
            let mut expected: Vec<_> = (1..=8).map(|k| format!("0:row {k}")).collect();
            if !oldest { expected.reverse(); }
            assert_eq!(all_pages(&lg, &[span("#split")], &text("row"), oldest, 1).await.0, expected);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn search_advances_past_both_the_old_day_cap_and_the_scan_budget() {
        let (lg, dir) = setup("long-day").await;
        let t0 = 1_767_225_600;
        let path = lg.log_path(CONN, "#large", t0, "privmsg");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let aad = file_aad(&path);
        let record = |s: &str| serde_json::json!({"ts": t0, "from": "bob", "text": s}).to_string();
        let first = lg.crypto.encrypt_aad("alice", record("needle first").as_bytes(), &aad).await.unwrap();
        let miss = lg.crypto.encrypt_aad("alice", record(&"x".repeat(320)).as_bytes(), &aad).await.unwrap();
        let last = lg.crypto.encrypt_aad("alice", record("needle last").as_bytes(), &aad).await.unwrap();
        let wire = format!("{first}\n{}{last}\n", format!("{miss}\n").repeat(MAX_SEARCH_SCAN_LINES + 10));
        assert!(wire.len() > MAX_READ_BYTES && wire.len() < SEARCH_READ_BYTES);
        let (head, tail) = wire.split_once('\n').unwrap();
        let wire = format!("{head}\n{}\n{tail}", "X".repeat(MAX_LOG_LINE_BYTES + 500));
        std::fs::write(path, wire).unwrap();
        for oldest in [true, false] {
            let first = if oldest { "0:needle first" } else { "0:needle last" };
            let last = if oldest { "0:needle last" } else { "0:needle first" };
            let (got, pages) = all_pages(&lg, &[span("#large")], &text("needle"), oldest, 10).await;
            assert_eq!(got, [first, last]);
            assert_eq!(pages, 2);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn search_serialized_reply_budget_keeps_the_first_overflowing_hit_for_next_page() {
        let (lg, dir) = setup("reply").await;
        let t0 = 1_767_225_600;
        for k in 0..20 {
            lg.append("alice", CONN, "#large", t0 + k, "bob", &format!("hit {k} {}", "\x01".repeat(35_000)), "privmsg").await;
        }
        let mut next = Vec::new();
        let mut found = Vec::new();
        for _ in 0..5 {
            let page = lg.search_history("alice", &[span("#large")], Some(&text("hit")), true, &next, 200).await.unwrap();
            assert!(serde_json::to_vec(&(&page.hits, &page.next, page.reached)).unwrap().len() < MAX_REPLY_BYTES);
            found.extend(page.hits.into_iter().map(|(_, l)| l.ts));
            let Some(cursor) = page.next else { break };
            next = cursor;
        }
        assert_eq!(found, (t0..t0 + 20).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn search_refuses_when_vault_locks_and_reopens_while_waiting_for_a_read_slot() {
        let (lg, dir) = setup("lock").await;
        let slots = lg.hold_read_slots_for_tests("alice").await;
        let spans = [span("#a")];
        let needle = text("hit");
        let (page, _) = tokio::join!(
            lg.search_history("alice", &spans, Some(&needle), true, &[], 10),
            async {
                lg.crypto.lock("alice").await;
                lg.crypto.unlock("alice", "vault pass for alice").await.unwrap();
                drop(slots);
            }
        );
        assert_eq!(page.unwrap_err().to_string(), "Vault locked");
        let _ = std::fs::remove_dir_all(&dir);
    }

}
