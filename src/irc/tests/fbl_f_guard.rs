//! FBL-7-1 … FBL-7-5: the audit's failures, reproduced through the entry points an MCP call,
//! a bot, a dial or an IRC line takes. Every test here uses only what existed before the
//! fix, so the same file run against 0.5.49 fails on the assertion that states the finding.

use super::*;
use crate::{ClientMessage, CommandSource, ServerEvent};

const NET: &str = "5f0d1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";

fn key(nick: &str) -> String { format!("@{NET}:{nick}") }

/// An account with one registered connection whose lines reach `irc` (as irc-core would get them).
async fn setup(user: &str) -> (crate::AppState, Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    let conn = r3s_conn(&state, user, NET);
    conn.lock().await.e2e_bridge.pacer.learn("ergo-v2.14.0");
    let irc = rv_linked(&conn).await;
    (state, conn, irc, tmp)
}

/// One MCP send (`irc_send` / `irc_command` end in this handler). Returns (the lines handed
/// to IRC, the error the caller was given).
async fn mcp_send(state: &crate::AppState, user: &str, irc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, raw: &str) -> (Vec<String>, Option<String>) {
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let cmd = ClientMessage::Send { conn_id: NET.into(), raw: raw.into(), e2e_identity_revision: None, e2e_plain_revision: None,
        e2e_lookup_timeout: None, e2e_clear_ok: false, client_id: None };
    crate::handle_command(cmd, user, state, &tx, CommandSource::Mcp).await;
    let mut error = None;
    while let Ok(ev) = rx.try_recv() { if let ServerEvent::Error { message } = ev { error = Some(message); } }
    (rv_sent(irc), error)
}

async fn encrypted_chat(state: &crate::AppState, user: &str, nick: &str) {
    state.e2e_store.store_session(user, &key(nick), "e2e3.session").await.unwrap();
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(true), asked: Some(true), ..Default::default() }).await.unwrap();
}

/// FBL-7-1: bob's chat is encrypted; bob becomes bob|away. The browser links the new nick to
/// the chat, but only in its own storage: MCP, bots and the terminal client used to send
/// clear text to bob|away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_7_1_a_renamed_contacts_new_nick_is_not_written_to_in_clear() {
    let user = "fbl71";
    let (state, conn, mut irc, tmp) = setup(user).await;
    encrypted_chat(&state, user, "bob").await;
    let (sent, error) = mcp_send(&state, user, &mut irc, "PRIVMSG bob :hello").await;
    assert!(sent.is_empty() && error.is_some(), "the chat itself was always refused: {sent:?}");
    r3s_feed(&state, user, &conn, &[":bob!u@host.example NICK :bob|away".to_string()]).await;
    let (sent, error) = mcp_send(&state, user, &mut irc, "PRIVMSG bob|away :the account number is 4471").await;
    assert!(sent.is_empty(), "clear text reached the renamed contact: {sent:?}");
    assert!(error.is_some_and(|e| e.contains("end-to-end encryption")));
    assert!(crate::bots::e2e_protected_target(&state, user, "bob|away").await.is_some(), "bot and AI output too");
    // Someone else's rename changes nothing.
    r3s_feed(&state, user, &conn, &[":dave!u@host.example NICK :dave2".to_string()]).await;
    let (sent, _) = mcp_send(&state, user, &mut irc, "PRIVMSG dave2 :hi").await;
    assert_eq!(sent, vec!["PRIVMSG dave2 :hi".to_string()]);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FBL-7-2: `/encrypt on erin` before erin's keys arrived (or after the session was closed):
/// the browser holds every message, the server guard knew only names with a session file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_7_2_a_chat_encrypted_on_purpose_is_protected_before_its_session_exists() {
    let user = "fbl72";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { explicit_add: vec![key("erin")], ..Default::default() }).await.unwrap();
    for raw in ["PRIVMSG erin :this must wait for the keys", "NOTICE Erin :so must this"] {
        let (sent, error) = mcp_send(&state, user, &mut irc, raw).await;
        assert!(sent.is_empty() && error.is_some(), "{raw} went out in clear: {sent:?}");
    }
    assert!(crate::bots::e2e_protected_target(&state, user, "erin").await.is_some());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FBL-7-3: the account setting reads "off" in the server's policy file (never confirmed on
/// an unlocked device), or the file marks the contact as "keeps encryption off". The browser
/// keeps the chat encrypted; the guard followed the file alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_7_3_the_policy_file_alone_does_not_open_a_saved_chat() {
    let user = "fbl73";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    state.e2e_store.store_session(user, &key("bob"), "e2e3.session").await.unwrap();
    // No policy file at all (an account from before the setting existed).
    let (sent, _) = mcp_send(&state, user, &mut irc, "PRIVMSG bob :no policy file").await;
    assert!(sent.is_empty(), "{sent:?}");
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(false), asked: Some(true), ..Default::default() }).await.unwrap();
    let (sent, error) = mcp_send(&state, user, &mut irc, "PRIVMSG bob :account off").await;
    assert!(sent.is_empty() && error.is_some(), "{sent:?}");
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(true), plain_add: vec![key("bob")], ..Default::default() }).await.unwrap();
    let (sent, _) = mcp_send(&state, user, &mut irc, "PRIVMSG bob :plain mark").await;
    assert!(sent.is_empty(), "{sent:?}");
    assert!(crate::bots::e2e_protected_target(&state, user, "bob").await.is_some());
    let _ = std::fs::remove_dir_all(&tmp);
}

fn network(user_nick: &str) -> crate::NetworkConfig {
    crate::NetworkConfig { id: NET.into(), label: "test".into(), server: "irc.example.net".into(), nick: user_nick.into(), ..Default::default() }
}

/// FBL-7-4: perform commands go from the saved settings straight to irc-core, which sends
/// them at every connect; nothing checked them against the protected conversations.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_7_4_perform_commands_do_not_write_into_encrypted_conversations() {
    let user = "fbl74p";
    let (state, _conn, _irc, tmp) = setup(user).await;
    encrypted_chat(&state, user, "bob").await;
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    let mut cfg = network("me");
    cfg.auto_join = vec!["#sec".into()];
    cfg.perform_commands = vec![
        "/msg bob hello from perform".into(), "PRIVMSG NickServ :IDENTIFY hunter2".into(), "/notice #sec text for the channel".into(),
        "MODE $me +x".into(), "TOPIC #sec :a topic".into(), "/quote PRIVMSG bob :raw text".into(), "/msg carol hi carol".into(),
        "AWAY :gone fishing".into(), "REDACT bob abc :why".into(), "JOIN #open".into(),
    ];
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    crate::ipc_client::dial(&state, user, cfg, &tx).await;
    let Some(cryptirc::ipc::IpcMessage::Dial { params, .. }) = rx.recv().await else { panic!("no dial") };
    assert_eq!(params.perform_commands, vec!["PRIVMSG NickServ :IDENTIFY hunter2".to_string(), "MODE $me +x".into(), "/msg carol hi carol".into(), "JOIN #open".into()],
        "only the commands that put no text into bob's chat or #sec go to irc-core");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FBL-7-4: the configured quit message is free text shown in every channel of the
/// connection. MCP can set it and then disconnect; a typed quit reason was already checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_7_4_the_configured_quit_message_is_not_shown_in_an_encrypted_channel() {
    let user = "fbl74q";
    let (state, conn, _irc, tmp) = setup(user).await;
    let mut cfg = network("me");
    cfg.quit_message = Some("the launch code is 0000".into());
    state.save_network(&cfg, user).await.unwrap();
    let (tx, mut drops) = tokio::sync::mpsc::unbounded_channel();
    *state.ipc_out.lock().await = Some(tx);
    let quit = |state: crate::AppState| async move {
        let (socket, _rx) = tokio::sync::mpsc::channel(16);
        crate::handle_command(ClientMessage::Disconnect { id: NET.into(), reason: None, from_lock: false, reason_clear_ok: false },
            user, &state, &socket, CommandSource::Mcp).await;
    };
    // Not in an encrypted channel: the configured message, as before.
    quit(state.clone()).await;
    let Some(cryptirc::ipc::IpcMessage::Drop { reason, .. }) = drops.recv().await else { panic!("no drop") };
    assert_eq!(reason, "the launch code is 0000");
    // In #sec, which has a shared key: the default text instead.
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    {
        let mut c = conn.lock().await;
        let folded = c.casemapping.fold("#sec");
        c.channels.insert(folded, ChannelState { name: "#sec".into(), topic: String::new(), names: vec![], key: None });
    }
    state.clear_disconnect_request(NET);
    quit(state.clone()).await;
    let Some(cryptirc::ipc::IpcMessage::Drop { reason, .. }) = drops.recv().await else { panic!("no drop") };
    assert_eq!(reason, crate::DEFAULT_QUIT_MESSAGE, "the configured text would be shown in #sec in clear");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FBL-7-5: the guard knew a list of text-carrying verbs; any other verb went through, also
/// when it named a protected conversation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_7_5_unknown_commands_naming_an_encrypted_conversation_are_refused() {
    let user = "fbl75";
    let (state, _conn, mut irc, tmp) = setup(user).await;
    encrypted_chat(&state, user, "bob").await;
    state.e2e_store.store_channel_key(user, &format!("@{NET}:#sec"), "e2e3.key").await.unwrap();
    for raw in ["REDACT bob msgid123 :this reason is free text", "METADATA #sec SET url :free text", "NPC #sec narrator :free text",
                "MS SEND bob :a memo", "MODE #sec +k secret-word", "MODE #sec +b text!as@a.mask"] {
        let (sent, error) = mcp_send(&state, user, &mut irc, raw).await;
        assert!(sent.is_empty(), "{raw} was sent: {sent:?}");
        assert!(error.is_some(), "{raw}: the caller is told");
    }
    // Commands without text, and the same verbs for other conversations, are unchanged.
    for raw in ["WHOIS bob", "NAMES #sec", "MODE #sec", "INVITE bob #open", "REDACT carol msgid123 :reason", "MODE #open +k word", "NICK newnick"] {
        let (sent, error) = mcp_send(&state, user, &mut irc, raw).await;
        assert_eq!(sent, vec![raw.to_string()], "{raw}: {error:?}");
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
