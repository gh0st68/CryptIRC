//! FBL-7: what only exists with the fix (the terminal client as its own kind of sender,
//! the page's report).

use super::*;
use crate::{ClientMessage, CommandSource, ServerEvent};

const NET: &str = "6a1e2b3c-4d5e-4f60-8a9b-1c2d3e4f5a6b";

fn key(nick: &str) -> String { format!("@{NET}:{nick}") }

async fn setup(user: &str) -> (crate::AppState, Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    let conn = r3s_conn(&state, user, NET);
    conn.lock().await.e2e_bridge.pacer.learn("ergo-v2.14.0");
    let irc = rv_linked(&conn).await;
    (state, conn, irc, tmp)
}

/// One command from a WebSocket client, as the socket's read loop runs it: the early check,
/// then the handler. `browser`: a CryptIRC page, else the terminal client. Returns (lines
/// handed to IRC, notices and errors the client was shown).
async fn ws(state: &crate::AppState, user: &str, irc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, cmd: ClientMessage, browser: bool) -> (Vec<String>, Vec<String>) {
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    if !crate::e2e_send_blocked(state, user, &tx, &cmd, false, browser).await {
        let mut basis = crate::preferences::SocketBasis::default();
        crate::handle_command(cmd, user, state, &tx, CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser }).await;
    }
    let mut shown = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        match ev {
            ServerEvent::IrcMessage { text, .. } => shown.push(text),
            ServerEvent::Error { message } => shown.push(message),
            _ => {}
        }
    }
    (rv_sent(irc), shown)
}
fn send(raw: &str) -> ClientMessage {
    ClientMessage::Send { conn_id: NET.into(), raw: raw.into(), e2e_identity_revision: None, e2e_plain_revision: None,
        e2e_lookup_timeout: None, e2e_clear_ok: false, client_id: None }
}

/// The terminal client is held to everything the server knows is encrypted and told so in
/// its own words; a page is held to exactly what it was held to before (it decides the rest
/// from its sealed settings), and its report is what releases a saved chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_terminal_client_is_refused_where_a_page_decides_for_itself() {
    let user = "fblf-native";
    let (state, conn, mut irc, tmp) = setup(user).await;
    // A saved chat with bob while the policy file says "off"; a chat with erin encrypted on purpose, no session yet.
    state.e2e_store.store_session(user, &key("bob"), "e2e3.session").await.unwrap();
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(false), asked: Some(true), explicit_add: vec![key("erin")], ..Default::default() }).await.unwrap();
    for target in ["bob", "erin"] {
        let (sent, shown) = ws(&state, user, &mut irc, send(&format!("PRIVMSG {target} :typed in the terminal")), false).await;
        assert!(sent.is_empty(), "{target}: {sent:?}");
        assert!(shown.iter().any(|t| t.contains(&format!("{target} is end-to-end encrypted")) && t.contains("this client cannot encrypt") && t.contains("/encrypt off")), "{shown:?}");
    }
    // A page is held to the saved session too: it keeps the chat encrypted whatever
    // auto-encrypt says, so plain text there is refused even from a page (an old page, or
    // one that acts on a forged "auto-encrypt off").
    let (sent, _) = ws(&state, user, &mut irc, send("PRIVMSG bob :from the page"), true).await;
    assert!(sent.is_empty(), "{sent:?}");
    // The contact renames: the new nick is closed to the terminal client as well.
    r3s_feed(&state, user, &conn, &[":bob!u@host.example NICK bob_".to_string()]).await;
    let (sent, shown) = ws(&state, user, &mut irc, send("PRIVMSG bob_ :to the new nick"), false).await;
    assert!(sent.is_empty() && shown.iter().any(|t| t.contains("bob_ is end-to-end encrypted")), "{sent:?} {shown:?}");
    // Only a page's report is taken; the terminal client cannot send one.
    let report = |peers: Vec<String>| ClientMessage::E2EGuardNames { device: "0123456789abcdef".into(), peers, channels: vec![], local: vec![] };
    ws(&state, user, &mut irc, report(vec![]), false).await;
    assert!(ws(&state, user, &mut irc, send("PRIVMSG bob :still closed"), false).await.0.is_empty());
    // The owner turns encryption off for bob (/encrypt off) and the page reports that its own
    // settings treat neither chat as encrypted: bob opens, and with him the nick he was
    // renamed to. erin stays: the policy file lists her, and a report only ever adds.
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { off_add: vec![key("bob")], ..Default::default() }).await.unwrap();
    ws(&state, user, &mut irc, report(vec![]), true).await;
    assert_eq!(ws(&state, user, &mut irc, send("PRIVMSG bob :open now"), false).await.0.len(), 1);
    assert_eq!(ws(&state, user, &mut irc, send("PRIVMSG bob_ :open too"), false).await.0.len(), 1);
    assert!(ws(&state, user, &mut irc, send("PRIVMSG erin :still held"), false).await.0.is_empty());
    // The page reports bob as encrypted again (the owner turned it back on): closed whatever the policy file says.
    ws(&state, user, &mut irc, report(vec![key("bob")]), true).await;
    assert!(ws(&state, user, &mut irc, send("NOTICE bob :closed again"), false).await.0.is_empty());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Commands whose text a channel or a chat partner sees, from the terminal client: checked
/// against everything the server knows, and only a page can confirm them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_terminal_clients_commands_are_checked_against_everything_known() {
    let user = "fblf-cmds";
    let (state, conn, mut irc, tmp) = setup(user).await;
    // #gone: a shared-key channel only the page's report knows (the server lost its slot).
    state.e2e_store.set_guard_report(user, "0123456789abcdef", vec![key("bob")], vec![format!("@{NET}:#gone")], vec![]).await.unwrap();
    {
        let mut c = conn.lock().await;
        let folded = c.casemapping.fold("#gone");
        c.channels.insert(folded, ChannelState { name: "#gone".into(), topic: String::new(), names: vec!["@me".into(), "bob".into()], key: None });
    }
    let confirmed = |raw: &str| ClientMessage::Send { conn_id: NET.into(), raw: raw.into(), e2e_identity_revision: None, e2e_plain_revision: None,
        e2e_lookup_timeout: None, e2e_clear_ok: true, client_id: None };
    // A topic: refused, also when the client claims the user confirmed it.
    for cmd in [send("TOPIC #gone :the plan"), confirmed("TOPIC #gone :the plan")] {
        let (sent, shown) = ws(&state, user, &mut irc, cmd, false).await;
        assert!(sent.is_empty() && shown.iter().any(|t| t.contains("Topic for #gone not set")), "{sent:?} {shown:?}");
    }
    assert_eq!(ws(&state, user, &mut irc, confirmed("TOPIC #gone :the plan"), true).await.0, vec!["TOPIC #gone :the plan".to_string()], "a page can confirm");
    // Kick and part reasons are dropped, an away message is replaced.
    assert_eq!(ws(&state, user, &mut irc, send("KICK #gone bob :because"), false).await.0, vec!["KICK #gone bob".to_string()]);
    assert_eq!(ws(&state, user, &mut irc, send("AWAY :at the dentist until four"), false).await.0, vec!["AWAY :Away".to_string()]);
    // A command CryptIRC does not know: refused when it names the encrypted chat or channel.
    for raw in ["REDACT bob msgid1 :the reason", "METADATA #gone SET note :text"] {
        let (sent, shown) = ws(&state, user, &mut irc, send(raw), false).await;
        assert!(sent.is_empty(), "{raw}: {sent:?}");
        assert!(shown.iter().any(|t| t.contains("not sent: it names") && t.contains("end-to-end encrypted")), "{shown:?}");
    }
    // Setting a channel mode stays possible for a person at the terminal client (MCP: see fbl_f.rs),
    // and so does everything that names no encrypted conversation.
    // (An oper login that happens to be a contact's nick is not a message to that contact.)
    for raw in ["MODE #gone +b troll!*@*", "MODE #gone +o bob", "WHOIS bob", "REDACT dave msgid1 :the reason", "OPER bob hunter2"] {
        let (sent, shown) = ws(&state, user, &mut irc, send(raw), false).await;
        assert_eq!(sent, vec![raw.to_string()], "{shown:?}");
    }
    // MCP's MODE rule knows who is in the channel: giving a member op is text-free, a key is not.
    let mcp = |raw: &'static str| { let state = state.clone(); async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        crate::handle_command(send(raw), user, &state, &tx, CommandSource::Mcp).await;
        let mut error = None;
        while let Ok(ev) = rx.try_recv() { if let ServerEvent::Error { message } = ev { error = Some(message); } }
        error
    } };
    assert_eq!(mcp("MODE #gone +o bob").await, None);
    assert_eq!(rv_sent(&mut irc), vec!["MODE #gone +o bob".to_string()]);
    assert_eq!(mcp("MODE #gone +o stranger").await.as_deref(), Some(crate::plain_guard::MCP_COMMAND_REFUSED));
    assert!(rv_sent(&mut irc).is_empty());
    let _ = std::fs::remove_dir_all(&tmp);
}
