//! FB2-7-1 … FB2-7-4: what the fix keeps working (pages, ordinary channels and chats, MCP's
//! own part) and the parts that only exist with it.

use super::*;
use crate::{ClientMessage, CommandSource, ServerEvent};

const NET: &str = "4d5e6f7a-8b9c-4d0e-9f1a-2b3c4d5e6f7a";

fn key(nick: &str) -> String { format!("@{NET}:{nick}") }

async fn setup(user: &str) -> (crate::AppState, Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    let conn = r3s_conn(&state, user, NET);
    conn.lock().await.e2e_bridge.pacer.learn("ergo-v2.14.0");
    let irc = rv_linked(&conn).await;
    (state, conn, irc, tmp)
}

async fn ws(state: &crate::AppState, user: &str, irc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, cmd: ClientMessage, browser: bool)
    -> (Vec<String>, Vec<String>, Vec<Option<String>>) {
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    if !crate::e2e_send_blocked(state, user, &tx, &cmd, false, browser).await {
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(cmd, user, state, &tx, CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser }).await;
    }
    let (mut shown, mut reactions) = (Vec::new(), Vec::new());
    while let Ok(ev) = rx.try_recv() {
        match ev {
            ServerEvent::IrcMessage { text, .. } => shown.push(text),
            ServerEvent::Error { message } => shown.push(message),
            ServerEvent::IrcDeliveryWarning { text, .. } => shown.push(text),
            ServerEvent::ReactionResult { error, .. } => reactions.push(error),
            _ => {}
        }
    }
    (rv_sent(irc), shown, reactions)
}

fn network(auto_join: &[&str]) -> crate::NetworkConfig {
    crate::NetworkConfig { id: NET.into(), label: "test".into(), server: "irc.example.net".into(), nick: "me".into(),
        realname: "CryptIRC User".into(), auto_join: auto_join.iter().map(|c| c.to_string()).collect(), ..Default::default() }
}

fn part(channel: &str) -> ClientMessage { ClientMessage::PartChannel { conn_id: NET.into(), channel: channel.into() } }

/// FB2-7-1: what still works. A part reason for an ordinary channel goes out whole (it used
/// to be cut to its first word without a colon); a bare part, a channel list and a page's
/// part are unchanged; a page is held to what it was held to before; MCP's part is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_keeps_working_and_only_an_encrypted_channels_reason_is_dropped() {
    let user = "fb2o71f";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.save_network(&network(&["#sec", "#open", "#a", "#b", "#gone"]), user).await.unwrap();
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    // #gone: a shared-key channel only an unlocked page's report knows (the server lost its slot).
    state.e2e_store.set_guard_report(user, "0123456789abcdef", vec![], vec![format!("@{NET}:#gone")], vec![]).await.unwrap();
    for (typed, wire) in [("#open bye all", "PART #open :bye all"), ("#open :bye all", "PART #open :bye all"), ("#open", "PART #open"),
                          ("  #open  ", "PART #open"), ("#open :", "PART #open"), ("#a,#b", "PART #a,#b"), ("#open\tbye", "PART #open :bye")] {
        let (sent, shown, _) = ws(&state, user, &mut irc, part(typed), false).await;
        assert_eq!(sent, vec![wire.to_string()], "{typed:?}: {shown:?}");
        assert!(shown.is_empty(), "{shown:?}");
    }
    // The terminal client is held to everything the server knows; a page to what it was before.
    let (sent, shown, _) = ws(&state, user, &mut irc, part("#gone see you"), false).await;
    assert_eq!(sent, vec!["PART #gone".to_string()]);
    assert_eq!(ws(&state, user, &mut irc, part("#gone\tsee you"), false).await.0, vec!["PART #gone".to_string()], "a tab is no way around it");
    assert!(shown.iter().any(|t| t.contains("The reason was not sent: #gone is end-to-end encrypted")), "{shown:?}");
    assert_eq!(ws(&state, user, &mut irc, part("#sec see you"), true).await.0, vec!["PART #sec".to_string()]);
    assert_eq!(ws(&state, user, &mut irc, part("#sec"), true).await.0, vec!["PART #sec".to_string()]);
    // MCP's irc_part takes one valid channel name, as before.
    let mcp_part = serde_json::json!({"network": NET, "channel": "#sec"});
    assert!(crate::mcp::call_for_test(&state, user, "irc_part", &mcp_part).await.is_ok());
    assert_eq!(rv_sent(&mut irc), vec!["PART #sec".to_string()]);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-7-1: a part while the network is offline: nothing goes to IRC; the channel the user
/// named is taken out of auto-join and the sidebar entry is removed (the reason is not part
/// of the channel's name).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_part_with_a_reason_forgets_the_channel() {
    let user = "fb2o71o";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.save_network(&network(&["#sec", "#open"]), user).await.unwrap();
    state.connections.remove(NET);
    let mut events = state.user_subscribe(user);
    let (sent, _, _) = ws(&state, user, &mut irc, part("#sec :later"), false).await;
    assert!(sent.is_empty());
    assert_eq!(state.get_network_config(NET, user).await.unwrap().auto_join, vec!["#open".to_string()]);
    let mut parted = None;
    while let Ok(ev) = events.try_recv() { if let ServerEvent::IrcPart { channel, .. } = ev { parted = Some(channel); } }
    assert_eq!(parted.as_deref(), Some("#sec"));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-7-3: MCP may change the real name where no end-to-end encrypted channel shows it, and
/// may save other settings with the real name unchanged; the live connection's channels count
/// as well as auto-join; a new network that would auto-join such a channel is refused too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_real_name_changes_are_held_only_where_an_encrypted_channel_shows_them() {
    let user = "fb2o73f";
    let (state, conn, _irc, tmp) = setup(user).await;
    state.save_network(&network(&["#open"]), user).await.unwrap();
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    state.e2e_store.store_channel_key(user, "#everywhere", "e2e3.key").await.unwrap();
    let update = |settings: serde_json::Value| serde_json::json!({"action": "update", "network": NET, "settings": settings});
    let call = |args: serde_json::Value| { let state = state.clone(); async move { crate::mcp::call_for_test(&state, user, "irc_network", &args).await } };
    assert!(call(update(serde_json::json!({"realname": "Jane Doe"}))).await.is_ok(), "no encrypted channel: allowed");
    assert_eq!(state.get_network_config(NET, user).await.unwrap().realname, "Jane Doe");
    // The live connection is in #sec (joined by hand, not in auto-join).
    {
        let mut c = conn.lock().await;
        let folded = c.casemapping.fold("#sec");
        c.channels.insert(folded, ChannelState { name: "#sec".into(), topic: String::new(), names: vec![], key: None });
    }
    let refused = call(update(serde_json::json!({"realname": "Jane at the usual place"}))).await;
    assert!(refused.as_ref().is_err_and(|e| e.contains("real name would be shown there in clear")), "{refused:?}");
    assert_eq!(state.get_network_config(NET, user).await.unwrap().realname, "Jane Doe");
    // The same real name sent back with another change, and clearing it, are not new text.
    assert!(call(update(serde_json::json!({"realname": "Jane Doe", "label": "renamed"}))).await.is_ok());
    assert_eq!(state.get_network_config(NET, user).await.unwrap().label, "renamed");
    assert!(call(update(serde_json::json!({"label": "again"}))).await.is_ok());
    // A new network that auto-joins a channel whose key is kept for every network.
    let add = serde_json::json!({"action": "add", "settings": {"server": "irc.example.org", "port": 6697, "nick": "me",
        "realname": "Jane Doe", "auto_join": ["#everywhere"]}});
    assert!(call(add).await.is_err());
    let add = serde_json::json!({"action": "add", "settings": {"server": "irc.example.org", "port": 6697, "nick": "me",
        "realname": "Jane Doe", "auto_join": ["#public"]}});
    assert!(call(add).await.is_ok());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-7-4: a page's own clear-text paths are unchanged (it decides from its sealed settings),
/// and a client that cannot encrypt still reacts and sends where nothing is encrypted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pages_keep_their_clear_text_paths_and_other_clients_their_ordinary_ones() {
    let user = "fb2o74f";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.auth.register(user, "", "TestOnly-Password-91!", None, false).await.unwrap();
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { explicit_add: vec![key("erin")], ..Default::default() }).await.unwrap();
    let react = |target: &str, author: &str, quote: &str| ClientMessage::React { conn_id: NET.into(), target: target.into(),
        request_id: uuid::Uuid::new_v4().to_string(),
        reaction: crate::reactions::ReactionSend::Plain { reference: crate::reactions::text_reference(author, "privmsg", quote),
            emoji: "👍".into(), remove: false, text: Some(quote.into()), author: Some(author.into()) } };
    let revision_send = |raw: &str| ClientMessage::Send { conn_id: NET.into(), raw: raw.into(), e2e_identity_revision: None,
        e2e_plain_revision: Some(String::new()), e2e_lookup_timeout: None, e2e_clear_ok: false, client_id: None };
    // A page: as before.
    let (sent, _, results) = ws(&state, user, &mut irc, react("erin", "erin", "lunch?"), true).await;
    assert_eq!((sent.len(), results), (1, vec![None]));
    assert_eq!(ws(&state, user, &mut irc, revision_send("PRIVMSG erin :from the page"), true).await.0, vec!["PRIVMSG erin :from the page".to_string()]);
    // The terminal client, where nothing is encrypted.
    let (sent, _, results) = ws(&state, user, &mut irc, react("dave", "dave", "lunch?"), false).await;
    assert_eq!((sent.len(), results), (1, vec![None]));
    assert_eq!(ws(&state, user, &mut irc, revision_send("PRIVMSG dave :hi"), false).await.0, vec!["PRIVMSG dave :hi".to_string()]);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-7-4, checked and not a gap: Signal wire takes the identity permit by its second
/// parameter alone, but from a client that cannot encrypt the early check reads the whole
/// text first, so words after the wire (no colon) never reach the identity permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signal_wire_with_words_after_it_stays_refused_for_a_client_that_cannot_encrypt() {
    let user = "fb2o74c";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { explicit_add: vec![key("erin")], ..Default::default() }).await.unwrap();
    let wire = r3s_signal(1, None);
    let line = |raw: String| ClientMessage::Send { conn_id: NET.into(), raw, e2e_identity_revision: None,
        e2e_plain_revision: None, e2e_lookup_timeout: None, e2e_clear_ok: false, client_id: None };
    let (sent, shown, _) = ws(&state, user, &mut irc, line(format!("PRIVMSG erin {wire} the door code is 4471")), false).await;
    assert!(sent.is_empty(), "text after the wire went out: {sent:?}");
    assert!(shown.iter().any(|t| t.contains("erin is end-to-end encrypted")), "{shown:?}");
    // The wire on its own still passes (the client cannot make it, but it is not text).
    assert_eq!(ws(&state, user, &mut irc, line(format!("PRIVMSG erin :{wire}")), false).await.0, vec![format!("PRIVMSG erin :{wire}")]);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Review O-2 (round 2): MCP `add` was checked with an empty network id, and an empty id let
/// a channel key kept for one network count for every network: a new network elsewhere that
/// auto-joins #sec was refused only because #sec has a key on NET. Only keys that apply to
/// the new network count now (one kept for every network still does).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_add_counts_only_the_keys_that_apply_to_the_new_network() {
    let user = "fb2o2o2";
    let (state, _conn, _irc, tmp) = setup(user).await;
    state.save_network(&network(&["#open"]), user).await.unwrap();
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    state.e2e_store.store_channel_key(user, "#everywhere", "e2e3.key").await.unwrap();
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { explicit_add: vec![key("erin")], ..Default::default() }).await.unwrap();
    let add = |auto_join: &[&str], perform: &[&str]| serde_json::json!({"action": "add", "settings": {"server": "irc.other.example", "port": 6697,
        "nick": "me", "realname": "Jane Doe", "auto_join": auto_join, "perform_commands": perform}});
    let call = |args: serde_json::Value| { let state = state.clone(); async move { crate::mcp::call_for_test(&state, user, "irc_network", &args).await } };
    let r = call(add(&["#sec"], &[])).await;
    assert!(r.is_ok(), "a key scoped to {NET} refused a new network elsewhere: {r:?}");
    let r = call(add(&[], &["/msg erin hello"])).await;
    assert!(r.is_ok(), "a chat encrypted on {NET} refused a perform command of a new network elsewhere: {r:?}");
    assert!(call(add(&["#everywhere"], &[])).await.is_err(), "a key kept for every network still counts");
    assert!(call(add(&[], &["/msg #everywhere hello"])).await.is_err());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Review O-3 (round 2): MCP changed the real name and dropped the encrypted channel from
/// auto-join in one call (not connected), then put the channel back. The saved auto-join list
/// counts as well as the new one now, so the first call is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_cannot_change_the_real_name_by_dropping_the_encrypted_channel_in_the_same_call() {
    let user = "fb2o2o3";
    let (state, _conn, _irc, tmp) = setup(user).await;
    state.connections.remove(NET);
    state.save_network(&network(&["#sec"]), user).await.unwrap();
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    let update = |settings: serde_json::Value| serde_json::json!({"action": "update", "network": NET, "settings": settings});
    let direct = crate::mcp::call_for_test(&state, user, "irc_network", &update(serde_json::json!({"realname": "secret words"}))).await;
    let one = crate::mcp::call_for_test(&state, user, "irc_network", &update(serde_json::json!({"realname": "secret words", "auto_join": []}))).await;
    let two = crate::mcp::call_for_test(&state, user, "irc_network", &update(serde_json::json!({"auto_join": ["#sec"]}))).await;
    let cfg = state.get_network_config(NET, user).await.unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(direct.is_err(), "direct change refused");
    assert!(one.is_err(), "real name changed while the saved network auto-joins #sec: {one:?}");
    assert!(two.is_ok());
    assert_eq!((cfg.realname.as_str(), cfg.auto_join), ("CryptIRC User", vec!["#sec".to_string()]));
}

/// Review O-4 (round 2): part reasons from the terminal client, edge cases. No reason goes
/// to an encrypted channel; a line that starts with a colon goes out as typed (the IRC server
/// reads "#sec :bye all" as one channel name, which is no channel, so nothing is shown).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn part_reason_edges_from_the_terminal_client() {
    let user = "fb2o2o4";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.save_network(&network(&["#sec", "#open"]), user).await.unwrap();
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    for (typed, wire, told) in [("#open,#sec bye all", "PART #open,#sec", true), ("#SEC bye", "PART #SEC", true), ("#sec\u{a0}bye", "PART #sec", false),
                                (":#sec :bye all", "PART :#sec :bye all", false), ("#sec ::bye", "PART #sec", true), ("#open,#SeC :x", "PART #open,#SeC", true)] {
        let (sent, shown, _) = ws(&state, user, &mut irc, part(typed), false).await;
        assert_eq!(sent, vec![wire.to_string()], "{typed:?}: {shown:?}");
        if told { assert!(shown.iter().any(|t| t.contains("The reason was not sent")), "{typed:?}: {shown:?}"); }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
