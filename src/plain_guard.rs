//! FBL-7: the checks for senders that cannot encrypt.
//!
//! A CryptIRC page encrypts and decides from its own sealed settings what may go out in
//! clear; the server holds it to `protected_names`. Everything else that puts text on IRC
//! under the user's nick has no encryption of its own: the terminal client, MCP tools, bots
//! and the AI, a network's perform commands and its configured quit message. They are held
//! to `E2EStore::guard_names` (e2e_guard.rs), the union of everything the server knows is
//! encrypted, and for them an IRC command CryptIRC does not know fails closed when it names
//! such a conversation (FBL-7-5).

use crate::{e2e, AppState, ClearTextLine, ClearTextOutcome, MessageKind, NetworkConfig, OrdinarySendRefusal, ServerEvent};

/// Who is sending a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendFrom {
    /// A CryptIRC page (its WebSocket carries an Origin header, or it announced the E2E
    /// protocol when it signed in): it encrypts.
    Browser,
    /// Another client on the WebSocket, such as the terminal client: no encryption.
    Native,
    /// An MCP tool call: no encryption, no E2E wire, no confirmation.
    Mcp,
}

impl SendFrom {
    /// MCP sends neither E2E wire nor CTCP requests (see `e2e_guarded_targets`).
    pub(crate) fn strict(self) -> bool { self == SendFrom::Mcp }
    /// Held to everything the server knows is encrypted, not only to `protected_names`.
    pub(crate) fn cannot_encrypt(self) -> bool { self != SendFrom::Browser }
}

/// The shared-key channels and private chats `from` may not write to in clear.
pub(crate) async fn names_for(store: &e2e::E2EStore, username: &str, from: SendFrom) -> anyhow::Result<(Vec<String>, Vec<String>)> {
    if from.cannot_encrypt() { store.guard_names(username).await } else { store.protected_names(username).await }
}

/// `e2e_ordinary_send_permit` for any sender: the line is checked against the names that
/// sender is held to, under the account's slot lock, which an allowed line gets back to
/// hold through its IRC handoff. (A message that leaves in several lines, a long plain text
/// or an f1 group, is only queued on the connection's lane under the lock; `irc::lane_run`
/// sends its lines later without checking again.)
pub(crate) async fn send_permit(
    store: &e2e::E2EStore, username: &str, conn_id: &str, raw: &str, from: SendFrom, revision_permit_held: bool,
) -> Result<Option<tokio::sync::OwnedMutexGuard<()>>, OrdinarySendRefusal> {
    if revision_permit_held { return Ok(None); }
    let Some(targets) = crate::e2e_guarded_targets(raw, from.strict()) else { return Ok(None) };
    let (guard, channels, peers) = if from.cannot_encrypt() { store.guard_names_permit(username).await }
        else { store.protected_names_permit(username).await }.map_err(|_| OrdinarySendRefusal::Unverified)?;
    match crate::match_e2e_target(&targets, conn_id, channels, peers) {
        Some(name) => Err(OrdinarySendRefusal::Protected(name)),
        None => Ok(Some(guard)),
    }
}

fn notice(conn_id: &str, target: String, text: String) -> ServerEvent {
    ServerEvent::IrcMessage { history: false,
        replayed: false, conn_id: conn_id.to_owned(), from: "*".into(), target, text,
        ts: chrono::Utc::now().timestamp(), kind: MessageKind::Notice, msg_id: 0, prefix: None,
    }
}

fn shown(name: String) -> String {
    if crate::is_plausible_target(&name) { name } else { "status".to_string() }
}

/// What a client without encryption is told when its line to `bare` was refused. (A page
/// gets `e2e_blocked_notice`: "unlock encrypted chat". That advice is wrong here: this
/// client can never encrypt.)
pub(crate) fn blocked_notice(conn_id: &str, bare: String) -> ServerEvent {
    let shown = shown(bare);
    let text = format!("🔒 Not sent: {shown} is end-to-end encrypted in CryptIRC, and this client cannot encrypt. \
        Send it from the CryptIRC app, or turn encryption off for {shown} there first (/encrypt off).");
    notice(conn_id, shown, text)
}

/// What the same client is told when a command it typed was refused (FBL-7-5).
pub(crate) fn command_blocked_notice(conn_id: &str, verb: &str, name: String) -> ServerEvent {
    let shown = shown(name);
    let text = format!("🔒 {verb} not sent: it names {shown}, which is end-to-end encrypted, and CryptIRC cannot tell \
        that this command puts no readable text there. Use the CryptIRC app for {shown}.");
    notice(conn_id, shown, text)
}

/// The same for an MCP caller.
pub(crate) const MCP_COMMAND_REFUSED: &str = "This command names a conversation protected by end-to-end encryption, \
    and CryptIRC cannot tell that it puts no readable text there. It was not sent. Use CryptIRC for that conversation.";

/// FBL-7-5: a command that is neither a chat line nor one of the commands with a check of
/// their own (see `bots::raw_command_text_target`), from a sender that cannot encrypt: refused
/// when it names a conversation that sender is kept from. `members`: channel membership on
/// this connection, for MCP's MODE rule. Not under the slot lock (the line carries no chat
/// text; a protection saved at the same moment is not ordered against it).
pub(crate) async fn other_command_check(
    store: &e2e::E2EStore, username: &str, conn_id: &str, raw: &str, from: SendFrom,
    members: impl Fn(&str, &str) -> Option<bool>,
) -> Result<(), OrdinarySendRefusal> {
    if !from.cannot_encrypt() || crate::e2e_chat_line(raw).is_some() { return Ok(()); }
    // Cheap first: most commands are text-free or have their own check.
    if crate::bots::raw_command_text_target(raw, |t| Some(t.to_string()), |_, _| None, true).is_none() { return Ok(()); }
    let (channels, peers) = store.guard_names(username).await.map_err(|_| OrdinarySendRefusal::Unverified)?;
    let prot = |t: &str| crate::match_e2e_target(t, conn_id, channels.clone(), peers.clone());
    match crate::bots::raw_command_text_target(raw, prot, members, from.strict()) {
        Some(name) => Err(OrdinarySendRefusal::Protected(name)),
        None => Ok(()),
    }
}

// ─── Perform commands (FBL-7-4) ─────────────────────────────────────────────────────────

/// The IRC line one perform line becomes, as irc-core's registration burst builds it
/// (irc_daemon.rs: /msg, /notice, /ns, /cs, /identify, /ghost, /quote, /raw, any other
/// /command, or a raw line). None: it sends nothing. Keep in step with irc-core.
fn perform_wire_line(line: &str) -> Option<String> {
    let raw = crate::strip_crlf(line.trim());
    if raw.is_empty() { return None; }
    let Some(rest) = raw.strip_prefix('/') else { return Some(raw) };
    let mut it = rest.splitn(2, ' ');
    let cmd = it.next().unwrap_or("").to_ascii_uppercase();
    let args = it.next().unwrap_or("").trim_start();
    let to = |verb: &str| {
        let mut parts = args.splitn(2, ' ');
        let (target, text) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        (!target.is_empty() && !text.is_empty()).then(|| format!("{verb} {target} :{text}"))
    };
    let service = |line: String| (!args.is_empty()).then_some(line);
    match cmd.as_str() {
        "MSG" | "PRIVMSG" => to("PRIVMSG"),
        "NOTICE" => to("NOTICE"),
        "NS" | "NICKSERV" => service(format!("PRIVMSG NickServ :{args}")),
        "CS" | "CHANSERV" => service(format!("PRIVMSG ChanServ :{args}")),
        "IDENTIFY" | "ID" => service(format!("PRIVMSG NickServ :IDENTIFY {args}")),
        "GHOST" => service(format!("PRIVMSG NickServ :GHOST {args}")),
        "QUOTE" | "RAW" => service(args.to_string()),
        _ => Some(rest.to_string()),
    }
}

/// The protected conversation a perform entry would put text into in clear, if any.
/// `joins`: the channels the connection joins by itself (for QUIT / AWAY / SETNAME text,
/// which every channel of the connection shows). `names`: None when the account's
/// encryption state can't be read: every conversation then counts as protected.
fn perform_entry_hit(entry: &str, conn_id: &str, joins: &[String], names: Option<&(Vec<String>, Vec<String>)>) -> Option<String> {
    let hit = |targets: &str, channels_only: bool| -> Option<String> {
        if targets.is_empty() { return None; }
        match names {
            Some((channels, peers)) => crate::match_e2e_target(targets, conn_id, channels.clone(), if channels_only { Vec::new() } else { peers.clone() }),
            None => Some(targets.split(',').next().unwrap_or("status").to_string()),
        }
    };
    for line in entry.split(['\n', '\r']) {
        let Some(wire) = perform_wire_line(line) else { continue };
        // A chat line: the strict reading (no E2E wire, no CTCP: a perform line is typed text).
        if let Some(targets) = crate::e2e_guarded_targets(&wire, true) {
            if let Some(name) = hit(&targets, false) { return Some(name); }
            continue;
        }
        match crate::e2e_clear_text_line(&wire) {
            Some(ClearTextLine::Channel { targets, .. }) => { if let Some(name) = hit(&targets, true) { return Some(name); } }
            Some(ClearTextLine::Joined { verb, .. }) => {
                if let Some(name) = hit(&joins.join(","), true) { return Some(name); }
                // An away message is also shown to everyone who messages this connection.
                let private_chat = verb == "AWAY" && names.is_none_or(|(_, peers)| peers.iter().filter(|p| !p.starts_with("__"))
                    .any(|p| crate::scoped_psk_name(p).is_none_or(|(scope, _)| scope.eq_ignore_ascii_case(conn_id))));
                if private_chat { return Some("status".into()); }
            }
            None => {
                if let Some(name) = crate::bots::raw_command_text_target(&wire, |t| hit(t, false), |_, _| None, false) { return Some(name); }
            }
        }
    }
    None
}

/// FBL-7-4: the perform commands of `cfg` that may be handed to irc-core, and the protected
/// conversations the others would have written to. irc-core sends perform lines straight to
/// IRC at every registration and knows nothing about encryption, so the check happens here,
/// each time CryptIRC dials the network.
pub(crate) async fn checked_perform(store: &e2e::E2EStore, username: &str, cfg: &NetworkConfig, entries: Vec<String>) -> (Vec<String>, Vec<String>) {
    if entries.is_empty() { return (entries, Vec::new()); }
    let names = store.guard_names(username).await.ok();
    let mut refused = Vec::new();
    let kept = entries.into_iter().filter(|entry| match perform_entry_hit(entry, &cfg.id, &cfg.auto_join, names.as_ref()) {
        Some(name) => { if !refused.contains(&name) { refused.push(name); } false }
        None => true,
    }).collect();
    (kept, refused)
}

/// What the owner is told when a perform command was held back at connect.
pub(crate) fn perform_refused_notice(conn_id: &str, names: &[String]) -> ServerEvent {
    let list = names.iter().map(|n| shown(n.clone())).filter(|n| n != "status").collect::<Vec<_>>().join(", ");
    let whom = if list.is_empty() { "an end-to-end encrypted conversation".to_string() } else { list };
    notice(conn_id, "status".into(), format!("🔒 A perform command of this network was not sent: it would put text into {whom} \
        unencrypted, and that is end-to-end encrypted. Remove it under Perform in the network's settings, or send it from CryptIRC."))
}

// ─── Perform commands irc-core already holds (FBL-7-4, the core's own reconnects) ───────
//
// irc-core keeps the perform list of the last Dial and sends it again at every registration,
// also on reconnects it starts by itself (ping timeout, netsplit, server restart). The check
// above runs when CryptIRC dials, so a command whose target became end-to-end encrypted
// AFTER that Dial would still be sent on such a reconnect. irc-core has no message that
// changes the settings of a connection it holds, and it is not changed for this: the only
// message that carries settings is a Dial, which replaces the connection. So:
//
// - the web process remembers, per connection, the perform list it handed over;
// - when irc-core reports that a connection is waiting to reconnect (`Reconnecting`, always
//   sent before the wait, which is at least 2.5 s), the remembered list is checked against
//   what is protected now. If a command would write into a protected conversation, the
//   connection is dialled again with the list checked afresh: the connection is down at
//   that moment anyway, so nothing is interrupted, and irc-core reconnects without it.
//   The same at `Connecting` (the start of every attempt): a web process that attached
//   while irc-core was already waiting never saw the `Reconnecting`;
// - when what is protected grows while the connection is up, the connection is NOT bounced
//   (a registered connection is never re-dialled for a settings change, see UpdateNetwork);
//   the owner is told once, and the swap happens at the next reconnect as above.
//
// What this cannot cover is in `perform_stale_notice` and the tests below: irc-core
// reconnecting while no web process is attached, or while the owner's vault is locked (the
// web cannot rebuild the connection's settings then).

/// What irc-core was handed at this web process's last Dial of a connection.
struct DialedPerform {
    username: String,
    entries: Vec<String>,
}
fn dialed_perform() -> &'static dashmap::DashMap<String, DialedPerform> {
    static MAP: std::sync::OnceLock<dashmap::DashMap<String, DialedPerform>> = std::sync::OnceLock::new();
    MAP.get_or_init(dashmap::DashMap::new)
}
/// Per connection: the names the owner was already told about, and the last re-dial for a
/// stale list that did not lead to a Dial (settings too large to send: it must not repeat
/// at every status; a Dial that was sent clears it).
#[derive(Default)]
struct StaleNote {
    told: Vec<String>,
    redialed: Option<std::time::Instant>,
}
fn stale_notes() -> &'static dashmap::DashMap<String, StaleNote> {
    static MAP: std::sync::OnceLock<dashmap::DashMap<String, StaleNote>> = std::sync::OnceLock::new();
    MAP.get_or_init(dashmap::DashMap::new)
}
const STALE_REDIAL_GAP: std::time::Duration = std::time::Duration::from_secs(20);
/// Connections irc-core reported as not up (connecting, or waiting to reconnect), with the
/// IPC link the report came on. A connection is only ever dialled again on that word: a
/// page-side "not registered" alone can also mean "not synced yet" right after a reattach,
/// and a healthy connection must not be bounced.
fn core_not_up() -> &'static dashmap::DashMap<String, u64> {
    static MAP: std::sync::OnceLock<dashmap::DashMap<String, u64>> = std::sync::OnceLock::new();
    MAP.get_or_init(dashmap::DashMap::new)
}
/// irc-core just said that `conn_id` is connecting or waiting to reconnect.
pub(crate) fn note_core_not_up(conn_id: &str) {
    core_not_up().insert(conn_id.to_string(), crate::ipc_client::current_link());
}

/// A Dial for `conn_id` is being sent with these (already checked) perform commands.
pub(crate) fn note_dialed_perform(conn_id: &str, username: &str, entries: &[String]) {
    dialed_perform().insert(conn_id.to_string(), DialedPerform { username: username.to_string(), entries: entries.to_vec() });
    // irc-core gets a new list: what was said about the old one, and the pause after a
    // re-dial that could not be sent, no longer apply.
    if let Some(mut note) = stale_notes().get_mut(conn_id) { note.told.clear(); note.redialed = None; }
}
/// irc-core no longer holds `conn_id` (dropped, or its session ended).
pub(crate) fn forget_dialed_perform(conn_id: &str) {
    dialed_perform().remove(conn_id);
    stale_notes().remove(conn_id);
    core_not_up().remove(conn_id);
}

/// The perform commands irc-core holds for `cfg`'s connection, as far as this web process
/// knows: what it handed over itself, else (it was restarted since that Dial) the saved
/// list, which is what a Dial would have carried unless the list was edited since. Entries
/// still sealed in the vault cannot be read and are left out.
fn held_perform(cfg: &NetworkConfig, username: &str) -> Vec<String> {
    match dialed_perform().get(&cfg.id) {
        Some(dialed) if dialed.username == username => dialed.entries.clone(),
        _ => cfg.perform_commands.iter().filter(|c| !AppState::is_enc_blob(c)).cloned().collect(),
    }
}

/// The protected conversations the perform list irc-core holds for `cfg` would write into
/// now. Empty: nothing to do.
pub(crate) async fn stale_perform(store: &e2e::E2EStore, username: &str, cfg: &NetworkConfig) -> Vec<String> {
    let held = held_perform(cfg, username);
    if held.is_empty() { return Vec::new(); }
    // When the account's encryption state cannot be read right now, nothing is known to have
    // changed: a Dial built at this moment would drop every perform command that names a
    // conversation (also the login to services), so the connection is left as it is.
    if store.guard_names(username).await.is_err() { return Vec::new(); }
    checked_perform(store, username, cfg, held).await.1
}

/// What the owner is told when a command irc-core still holds became one that writes into
/// an encrypted conversation while the connection is up.
pub(crate) fn perform_stale_notice(conn_id: &str, names: &[String]) -> ServerEvent {
    let list = names.iter().map(|n| shown(n.clone())).filter(|n| n != "status").collect::<Vec<_>>().join(", ");
    let whom = if list.is_empty() { "a conversation".to_string() } else { list };
    notice(conn_id, "status".into(), format!("🔒 A perform command of this network writes into {whom}, which is end-to-end encrypted now. \
        When this connection drops, CryptIRC reconnects it without that command. \
        That needs CryptIRC to be running with your vault unlocked at that moment. To be sure, remove the command under Perform \
        in the network's settings, or use Disconnect and then Connect once."))
}

/// irc-core reported that `conn_id` is connecting or waiting to reconnect: if the perform
/// list it holds would now write into a protected conversation, dial the connection again,
/// with the list checked afresh. Never for a connection that is up, one the owner
/// disconnected, or while the vault is locked (a Dial built then would lose the connection's
/// credentials).
pub(crate) async fn redial_if_perform_stale(state: AppState, username: String, conn_id: String) {
    // The same lock as Connect / Disconnect / RemoveNetwork: their Dial and Drop are ordered
    // against this one.
    let lock = crate::network_config_lock(&username, &conn_id);
    let _guard = lock.lock().await;
    let Some(conn) = state.connections.get(&conn_id).map(|c| c.clone()) else { return };
    if state.conn_owners.get(&conn_id).is_none_or(|owner| owner.as_str() != username) { return; }
    // Not up by irc-core's own word on this link, and not registered since.
    if core_not_up().get(&conn_id).map(|link| *link) != Some(crate::ipc_client::current_link()) { return; }
    if conn.lock().await.registered { return; }
    if state.disconnect_requested(&conn_id) || crate::user_disconnected(&conn_id) { return; }
    let Some(cfg) = state.get_network_config(&conn_id, &username).await else { return };
    // (As Connect decides: with the vault locked, a Dial would lose what is sealed in it.)
    if state.dial_deferred_for_locked_vault(&username, &cfg).await { return; }
    let refused = stale_perform(&state.e2e_store, &username, &cfg).await;
    if refused.is_empty() { return; }
    {
        let mut note = stale_notes().entry(conn_id.clone()).or_default();
        if note.redialed.is_some_and(|at| at.elapsed() < STALE_REDIAL_GAP) { return; }
        note.redialed = Some(std::time::Instant::now());
    }
    // Registered meanwhile (the checks above read files): a connection that is up is never bounced.
    if conn.lock().await.registered { return; }
    tracing::info!("[{}] irc-core holds a perform command that would now write into an end-to-end encrypted conversation: dialling again without it", conn_id);
    crate::ipc_client::dial_current(&state, &username, cfg).await;
}

/// What `username`'s account protects may have grown (a browser's report, a new shared key,
/// a protected contact's new nick). For every connection of the account whose held perform
/// list would now write into a protected conversation: a connection irc-core reported as
/// not up is dialled again at once; for one that is up the owner is told (once per set of
/// names).
pub(crate) async fn guard_grew(state: AppState, username: String) {
    let conns: Vec<String> = state.conn_owners.iter().filter(|entry| entry.value().as_str() == username).map(|entry| entry.key().clone()).collect();
    for conn_id in conns {
        // Cheap first: a connection this process dialled without perform commands.
        if dialed_perform().get(&conn_id).is_some_and(|d| d.username == username && d.entries.is_empty()) { continue; }
        let Some(conn) = state.connections.get(&conn_id).map(|c| c.clone()) else { continue };
        let Some(cfg) = state.get_network_config(&conn_id, &username).await else { continue };
        let refused = stale_perform(&state.e2e_store, &username, &cfg).await;
        if refused.is_empty() { continue; }
        if !conn.lock().await.registered {
            redial_if_perform_stale(state.clone(), username.clone(), conn_id).await;
            continue;
        }
        let tell = {
            let mut note = stale_notes().entry(conn_id.clone()).or_default();
            if note.told == refused { false } else { note.told = refused.clone(); true }
        };
        if tell { state.send_to_user(&username, perform_stale_notice(&conn_id, &refused)); }
    }
}

/// MCP may not save a perform command that writes into a protected conversation (it could
/// not send that text itself either). Checked again at every dial for everyone.
pub(crate) async fn mcp_perform_check(store: &e2e::E2EStore, username: &str, cfg: &NetworkConfig) -> Result<(), String> {
    // Entries still sealed in the vault are not readable here; MCP can only have written plain ones.
    let entries: Vec<String> = cfg.perform_commands.iter().filter(|c| !AppState::is_enc_blob(c)).cloned().collect();
    let (_, refused) = checked_perform(store, username, &with_network_id(cfg), entries).await;
    if refused.is_empty() { return Ok(()); }
    Err("A perform command would send text into a conversation protected by end-to-end encryption. \
         Not saved. Send from CryptIRC, or remove that command.".into())
}

/// FB2-7-3: the real name goes to IRC at every connect and is shown in the channels the
/// connection joins (join lines, WHO, WHOIS). MCP may not change it while those include an
/// end-to-end encrypted channel: the same rule as a SETNAME from MCP. (irc-core sends the
/// saved real name as it is; a page's own choice in the network settings is the owner's.)
///
/// `before`: the saved network (None for a new one). Its auto-join list counts too, so that
/// one call cannot change the real name and drop the encrypted channel at once (review O-3).
pub(crate) async fn mcp_realname_check(state: &AppState, username: &str, before: Option<&NetworkConfig>, cfg: &NetworkConfig) -> Result<(), String> {
    if before.is_some_and(|b| cfg.realname == b.realname) || cfg.realname.trim().is_empty() { return Ok(()); }
    let mut joins = cfg.auto_join.clone();
    if let Some(before) = before { joins.extend(before.auto_join.iter().cloned()); }
    if !cfg.id.is_empty() { joins.extend(crate::joined_channel_names(state, &cfg.id).await); }
    let line = ClearTextLine::Joined { verb: "SETNAME".into(), without_text: None };
    match crate::e2e_clear_text_check_for(&state.e2e_store, username, &with_network_id(cfg).id, &line, &joins, false, true).await {
        ClearTextOutcome::Send => Ok(()),
        _ => Err("This network joins a channel protected by end-to-end encryption: the real name would be shown there \
                  in clear. Not saved. Change it from CryptIRC.".into()),
    }
}

/// A network MCP is adding has no id yet. An empty id would let a channel key or name kept
/// for any one network count for it (review O-2); a fresh id matches only what is kept for
/// every network, which is all that can apply to a network that does not exist yet.
fn with_network_id(cfg: &NetworkConfig) -> std::borrow::Cow<'_, NetworkConfig> {
    if !cfg.id.is_empty() { return std::borrow::Cow::Borrowed(cfg); }
    let mut cfg = cfg.clone();
    cfg.id = uuid::Uuid::new_v4().to_string();
    std::borrow::Cow::Owned(cfg)
}

// ─── The configured quit message (FBL-7-4) ──────────────────────────────────────────────

/// The quit reason for a disconnect without a typed one: the network's configured quit
/// message, unless a channel this connection is in is end-to-end encrypted (it would be
/// shown there in clear) and nobody confirmed that in CryptIRC (`confirmed`): then the
/// default text, and the channel is returned so the caller can say why.
pub(crate) async fn configured_quit_reason(state: &AppState, username: &str, conn_id: &str, confirmed: bool) -> (String, Option<String>) {
    let Some(cfg) = state.get_network_config(conn_id, username).await else { return (crate::DEFAULT_QUIT_MESSAGE.to_string(), None) };
    let reason = crate::strip_crlf(crate::quit_reason_for(&cfg));
    if confirmed || reason == crate::DEFAULT_QUIT_MESSAGE { return (reason, None); }
    let joined = crate::joined_channel_names(state, conn_id).await;
    let line = ClearTextLine::Joined { verb: "QUIT".into(), without_text: Some("QUIT".into()) };
    match crate::e2e_clear_text_check_for(&state.e2e_store, username, conn_id, &line, &joined, false, true).await {
        ClearTextOutcome::Send => (reason, None),
        ClearTextOutcome::Rewrite { shown_in, .. } | ClearTextOutcome::Refuse(shown_in) => (crate::DEFAULT_QUIT_MESSAGE.to_string(), Some(shown_in)),
        ClearTextOutcome::RewriteForPrivateChats { .. } => (crate::DEFAULT_QUIT_MESSAGE.to_string(), Some("status".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: &str = "7b2f3c4d-5e6f-4a70-8b9c-2d3e4f5a6b7c";

    /// The perform lines are read exactly as irc-core turns them into IRC lines.
    #[test]
    fn perform_lines_are_read_as_irc_core_sends_them() {
        for (line, wire) in [
            ("/msg bob hello there", Some("PRIVMSG bob :hello there")), ("/PRIVMSG bob hi", Some("PRIVMSG bob :hi")),
            ("/notice #chan a b", Some("NOTICE #chan :a b")), ("/msg bob", None), ("/ns identify pw", Some("PRIVMSG NickServ :identify pw")),
            ("/cs op #chan", Some("PRIVMSG ChanServ :op #chan")), ("/identify pw", Some("PRIVMSG NickServ :IDENTIFY pw")),
            ("/ghost old pw", Some("PRIVMSG NickServ :GHOST old pw")), ("/quote PRIVMSG bob :x", Some("PRIVMSG bob :x")), ("/raw", None),
            ("/mode $me +x", Some("mode $me +x")), ("PRIVMSG bob :raw", Some("PRIVMSG bob :raw")), ("  JOIN #a  ", Some("JOIN #a")), ("", None),
        ] {
            assert_eq!(perform_wire_line(line).as_deref(), wire, "{line:?}");
        }
        // The same mapping lives in irc-core's registration burst: both must name the same commands.
        let core = include_str!("irc_daemon.rs");
        for arm in ["\"MSG\" | \"PRIVMSG\" =>", "\"NOTICE\" =>", "\"NS\" | \"NICKSERV\" =>", "\"CS\" | \"CHANSERV\" =>", "\"IDENTIFY\" | \"ID\" =>", "\"GHOST\" =>", "\"QUOTE\" | \"RAW\" =>"] {
            assert!(core.contains(arm), "irc-core no longer has {arm}: update perform_wire_line");
        }
    }

    #[test]
    fn a_perform_entry_is_refused_for_what_it_would_write_into() {
        let names = (vec![format!("@{NET}:#sec")], vec![format!("@{NET}:bob"), "__state__".to_string()]);
        let hit = |entry: &str, joins: &[&str]| perform_entry_hit(entry, NET, &joins.iter().map(|j| j.to_string()).collect::<Vec<_>>(), Some(&names));
        assert_eq!(hit("/msg Bob hi", &[]).as_deref(), Some("Bob"));
        assert_eq!(hit("/msg carol,bob hi", &[]).as_deref(), Some("bob"));
        assert_eq!(hit("PRIVMSG @#sec :ops only", &[]).as_deref(), Some("#sec"));
        assert_eq!(hit("/quote CPRIVMSG bob #open :x", &[]).as_deref(), Some("bob"));
        assert_eq!(hit("/msg bob \x01VERSION\x01", &[]).as_deref(), Some("bob"), "no CTCP to a protected chat from a perform line");
        assert_eq!(hit("JOIN #open\nPRIVMSG bob :second line", &[]).as_deref(), Some("bob"), "every line of an entry");
        assert_eq!(hit("KICK #sec troll :bye", &[]).as_deref(), Some("#sec"));
        assert_eq!(hit("QUIT :gone", &["#sec"]).as_deref(), Some("#sec"));
        assert_eq!(hit("SETNAME :New Name", &["#sec"]).as_deref(), Some("#sec"));
        assert!(hit("AWAY :busy", &[]).is_some(), "an away message is shown to bob");
        for fine in ["/msg carol hi", "/ns identify pw", "JOIN #sec key", "MODE #sec +o bob", "MODE $me +x", "AWAY", "KICK #sec troll", "PART #sec",
                     "TOPIC #sec", "WHOIS bob", "/msg bob", "QUIT :gone", "PRIVMSG #open :hello", "KNOCK #sec"] {
            assert_eq!(hit(fine, &["#open"]), None, "{fine}");
        }
        // On another network bob and #sec are someone and something else.
        assert_eq!(perform_entry_hit("/msg bob hi", "7b2f3c4d-5e6f-4a70-8b9c-000000000000", &[], Some(&names)), None);
        // The encryption state can't be read: every conversation counts as protected.
        assert!(perform_entry_hit("/msg carol hi", NET, &[], None).is_some());
        assert!(perform_entry_hit("TOPIC #open :x", NET, &[], None).is_some());
        assert_eq!(perform_entry_hit("JOIN #open", NET, &[], None), None);
    }

    #[test]
    fn the_notices_say_what_happened_and_what_to_do() {
        let text = |ev: ServerEvent| match ev { ServerEvent::IrcMessage { text, target, .. } => (target, text), _ => unreachable!() };
        let (target, said) = text(blocked_notice(NET, "bob".into()));
        assert_eq!(target, "bob");
        assert!(said.contains("Not sent") && said.contains("this client cannot encrypt") && said.contains("CryptIRC app") && said.contains("/encrypt off"));
        let (target, said) = text(blocked_notice(NET, "bad target\u{7}".into()));
        assert!(target == "status" && said.contains("status"));
        let (_, said) = text(command_blocked_notice(NET, "REDACT", "#sec".into()));
        assert!(said.starts_with("🔒 REDACT not sent") && said.contains("#sec"));
        let (target, said) = text(perform_refused_notice(NET, &["bob".into(), "#sec".into()]));
        assert!(target == "status" && said.contains("bob, #sec") && said.contains("Perform"));
        assert!(SendFrom::Mcp.strict() && !SendFrom::Native.strict() && SendFrom::Native.cannot_encrypt() && !SendFrom::Browser.cannot_encrypt());
    }

    /// A page is recognised by its Origin header or by the E2E protocol it announced at
    /// sign-in, so a proxy that drops Origin cannot make every page a client that "cannot
    /// encrypt"; the terminal client sends neither (a sign-in without `e2e` reads as 0).
    #[test]
    fn a_page_is_told_from_the_terminal_client() {
        let main = include_str!("main.rs");
        assert!(main.contains(concat!("let page = browser || client_e2e_", "proto >= 4;")));
        for used in ["&cmd, legacy_web, page).await", "supports_history_sync, page) {", "browser: page,"] { assert!(main.contains(used), "{used}"); }
        assert!(matches!(serde_json::from_str::<crate::ClientMessage>(r#"{"type":"auth","token":"t"}"#).unwrap(), crate::ClientMessage::Auth { e2e: 0, .. }));
    }
}
