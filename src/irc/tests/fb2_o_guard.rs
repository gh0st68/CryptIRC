//! FB2-7-1 … FB2-7-4 (second E2E audit, area 7): the failures, reproduced through the entry
//! points the terminal client, MCP, a WebSocket client and an IRC line take. Every test here
//! uses only what existed before the fix (plus the test entry `mcp::call_for_test`, three
//! lines), so the same file run against 0.5.50-rc fails on the assertion that states the finding.

use super::*;
use crate::{ClientMessage, CommandSource, ServerEvent};

const NET: &str = "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f";

fn key(nick: &str) -> String { format!("@{NET}:{nick}") }

async fn setup(user: &str) -> (crate::AppState, Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    let conn = r3s_conn(&state, user, NET);
    conn.lock().await.e2e_bridge.pacer.learn("ergo-v2.14.0");
    let irc = rv_linked(&conn).await;
    (state, conn, irc, tmp)
}

/// One command from a WebSocket client, as its read loop runs it (the early check, then the
/// handler). `browser`: a CryptIRC page, else a client that cannot encrypt (the terminal
/// client). Returns (lines handed to IRC, notices and errors shown, reaction results).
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

/// FB2-7-1: the terminal client's `/part #sec see you at the usual place` sends everything
/// after /part as the channel; the server put it on IRC as typed, and the reason was shown
/// to every member of the shared-key channel #sec in clear (and #sec stayed in auto-join).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_7_1_a_part_reason_from_the_terminal_client_is_not_shown_in_an_encrypted_channel() {
    let user = "fb2o71";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.save_network(&network(&["#sec", "#open"]), user).await.unwrap();
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    for typed in ["#sec :see you at the usual place", "#sec see you at the usual place"] {
        let part = ClientMessage::PartChannel { conn_id: NET.into(), channel: typed.into() };
        let (sent, shown, _) = ws(&state, user, &mut irc, part, false).await;
        assert!(!sent.iter().any(|l| l.contains("usual place")), "the reason went to IRC in clear: {sent:?}");
        assert_eq!(sent, vec!["PART #sec".to_string()], "{shown:?}");
        assert!(shown.iter().any(|t| t.contains("#sec is end-to-end encrypted")), "the user is told: {shown:?}");
    }
    let cfg = state.get_network_config(NET, user).await.unwrap();
    assert_eq!(cfg.auto_join, vec!["#open".to_string()], "the channel it left is not joined again at the next connect");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-7-2: the server's nick-follow list was one list of 256 for the whole account, oldest
/// out first. One protected contact renaming again and again pushed out every other
/// contact's followed nick, and kept up to 256 nicks of its choice closed for 7 days.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_7_2_one_contacts_renames_do_not_push_out_another_contacts_followed_nick() {
    let user = "fb2o72";
    let (state, conn, _irc, tmp) = setup(user).await;
    for nick in ["bob", "carol"] { state.e2e_store.store_session(user, &key(nick), "e2e3.session").await.unwrap(); }
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(true), asked: Some(true), ..Default::default() }).await.unwrap();
    let refused = |nick: &'static str| { let state = state.clone(); async move {
        let (channels, peers) = state.e2e_store.guard_names(user).await.unwrap();
        crate::match_e2e_target(nick, NET, channels, peers).is_some()
    } };
    // carol is away under carol|away (the server saw it): closed to the terminal client, MCP and bots.
    r3s_feed(&state, user, &conn, &[":carol!u@host.example NICK :carol|away".to_string()]).await;
    assert!(refused("carol|away").await);
    // bob changes nick 300 times.
    let now = chrono::Utc::now().timestamp() as u64;
    let mut old = "bob".to_string();
    for i in 1..=300 {
        let new = format!("bob{i}");
        assert!(state.e2e_store.note_nick_follow(user, NET, &old, &new, now).await.unwrap(), "{old} -> {new} followed");
        old = new;
    }
    assert!(refused("bob300").await, "bob's newest nick is followed");
    assert!(refused("carol|away").await, "carol's followed nick was pushed out by bob's renames");
    let (_, peers) = state.e2e_store.guard_names(user).await.unwrap();
    let held = (1..=300).filter(|i| crate::match_e2e_target(&format!("bob{i}"), NET, Vec::new(), peers.clone()).is_some()).count();
    assert!(held <= 8, "one contact keeps {held} nicks closed for 7 days");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-7-3: MCP is refused a SETNAME while the connection is in an end-to-end encrypted
/// channel, but could save the same text as the network's real name, which goes to IRC at
/// the next connect and is shown in that channel (join lines, WHO, WHOIS).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_7_3_mcp_cannot_put_a_real_name_into_an_encrypted_channel_through_the_settings() {
    let user = "fb2o73";
    let (state, _conn, _irc, tmp) = setup(user).await;
    state.save_network(&network(&["#sec"]), user).await.unwrap();
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    let update = serde_json::json!({"action": "update", "network": NET, "settings": {"realname": "meet at the usual place at 9"}});
    let result = crate::mcp::call_for_test(&state, user, "irc_network", &update).await;
    assert!(result.is_err(), "MCP saved a real name that #sec would show in clear: {result:?}");
    let cfg = state.get_network_config(NET, user).await.unwrap();
    assert_eq!(cfg.realname, "CryptIRC User");
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    crate::ipc_client::dial(&state, user, cfg, &tx).await;
    let Some(cryptirc::ipc::IpcMessage::Dial { params, .. }) = rx.recv().await else { panic!("no dial") };
    assert_eq!(params.realname, "CryptIRC User", "the next connect would show it in #sec");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-7-4: WebSocket paths that held every sender to what a page is held to. A client that
/// cannot encrypt could write into a chat that only the server's wider list knows (here:
/// erin, encrypted on purpose, no session yet). (a) A plain reaction: it quotes the
/// reacted-to message in clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_7_4_a_plain_reaction_from_a_client_that_cannot_encrypt_takes_its_check() {
    let user = "fb2o74a";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.auth.register(user, "", "TestOnly-Password-91!", None, false).await.unwrap();
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { explicit_add: vec![key("erin")], ..Default::default() }).await.unwrap();
    let quote = "the door code is 4471";
    let react = ClientMessage::React { conn_id: NET.into(), target: "erin".into(), request_id: uuid::Uuid::new_v4().to_string(),
        reaction: crate::reactions::ReactionSend::Plain { reference: crate::reactions::text_reference("erin", "privmsg", quote),
            emoji: "❤️".into(), remove: false, text: Some(quote.into()), author: Some("erin".into()) } };
    let (sent, _, results) = ws(&state, user, &mut irc, react, false).await;
    assert!(sent.is_empty(), "a plain reaction quoted erin's message in clear: {sent:?}");
    assert!(matches!(results.as_slice(), [Some(_)]), "the reaction is refused: {results:?}");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-7-4 (b): a `send` carrying a page's "reply in clear" revision (none saved yet: the
/// empty one matches) skipped the check of everything the server knows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_7_4_a_reply_in_clear_revision_from_a_client_that_cannot_encrypt_is_not_taken() {
    let user = "fb2o74b";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { explicit_add: vec![key("erin")], ..Default::default() }).await.unwrap();
    let revision_send = ClientMessage::Send { conn_id: NET.into(), raw: "PRIVMSG erin :the door code is 4471".into(), e2e_identity_revision: None,
        e2e_plain_revision: Some(String::new()), e2e_lookup_timeout: None, e2e_clear_ok: false, client_id: None };
    let (sent, shown, _) = ws(&state, user, &mut irc, revision_send, false).await;
    assert!(sent.is_empty(), "the revision let clear text through to erin: {sent:?}");
    assert!(shown.iter().any(|t| t.contains("erin is end-to-end encrypted")), "{shown:?}");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Documentation item 3 ("When a chat or channel becomes end-to-end encrypted while a network
/// is connected, you are told at once"): a new Signal session makes a chat encrypted by itself
/// when the account setting is on, but nothing looked at the perform commands irc-core holds
/// until a browser's report came (a 0.5.49 page never sends one).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_7_doc_a_new_encrypted_chat_is_checked_against_held_perform_commands_at_once() {
    use super::fbl_h_perform::{dialled, notices};
    let (user, id) = ("fb2o7d", "4d5e6f7a-8b9c-4d0e-9f1a-2b3c4d5e6f70");
    let (state, _conn, _frames, mut events, tmp) = dialled(user, id, &["/msg bob I am back"]).await;
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(true), asked: Some(true), ..Default::default() }).await.unwrap();
    // An account on the current storage format (its sessions are written as e2e3).
    let ring = serde_json::json!({ "v": 3, "s": r3s_b64(&[1; 16]), "w": r3s_b64(&[1; 60]), "c": r3s_b64(&[1; 52]) });
    state.e2e_store.store_keyring(user, &format!("e2k3.{}", r3s_b64(ring.to_string().as_bytes())), true, Some("")).await.unwrap();
    let (socket, mut answers) = tokio::sync::mpsc::channel(16);
    let mut basis = crate::preferences::SocketBasis::default();
    crate::handle_command(ClientMessage::E2ECommitSession { partner: format!("@{id}:bob"), blob: "e2e3.session".into(), expect: String::new(),
        req: uuid::Uuid::new_v4().to_string(), dv: "device-0001".into(), snd: false, create: true, floor_expect: None, id_hash: None, live_receive: false },
        user, &state, &socket, CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
    let committed = std::iter::from_fn(|| answers.try_recv().ok()).any(|ev| matches!(ev, ServerEvent::E2ESessionCommitted { ok: true, .. }));
    assert!(committed, "the session was saved");
    let mut told = Vec::new();
    for _ in 0..100 { told = notices(&mut events); if !told.is_empty() { break; } tokio::time::sleep(std::time::Duration::from_millis(20)).await; }
    assert!(told.iter().any(|t| t.contains("writes into bob")), "the owner was not told: {told:?}");
    let _ = std::fs::remove_dir_all(&tmp);
}
