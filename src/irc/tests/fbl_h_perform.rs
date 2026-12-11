//! FBL-7-4, the part group F left: irc-core keeps the perform list of the last Dial and sends
//! it again when it reconnects by itself, so a command whose target became end-to-end
//! encrypted after that Dial was still sent. irc-core is not changed for this. The web
//! process dials the connection again, without the command, while irc-core waits to
//! reconnect; a connection that is up is never bounced, the owner is told instead.
//!
//! This file reproduces the failure with what existed before the fix (plus the test entry
//! `ipc_client::handle_for_test`), so it also runs against the tree before it, where it
//! fails on the assertion that states the finding. `fbl_h_perform_fix.rs`: the rest.

use super::*;
use crate::ServerEvent;
use cryptirc::ipc::{ConnLifecycle, IpcMessage};

pub(super) type Frames = tokio::sync::mpsc::UnboundedReceiver<IpcMessage>;

pub(super) fn network(id: &str, perform: &[&str]) -> crate::NetworkConfig {
    crate::NetworkConfig {
        id: id.into(), label: "test".into(), server: "irc.example.net".into(), nick: "me".into(),
        perform_commands: perform.iter().map(|c| c.to_string()).collect(), ..Default::default()
    }
}

/// An account with one saved network that CryptIRC dialled with `perform` (nothing is
/// encrypted yet). Returns the frames that go to irc-core from here on, and the owner's events.
pub(super) async fn dialled(user: &str, id: &str, perform: &[&str])
    -> (crate::AppState, Arc<Mutex<IrcConnection>>, Frames, tokio::sync::broadcast::Receiver<ServerEvent>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    let conn = r3s_conn(&state, user, id);
    let cfg = network(id, perform);
    state.save_network(&cfg, user).await.unwrap();
    conn.lock().await.cfg = cfg.clone();
    let (tx, mut frames) = tokio::sync::mpsc::unbounded_channel();
    *state.ipc_out.lock().await = Some(tx.clone());
    crate::ipc_client::dial(&state, user, state.get_network_config(id, user).await.unwrap(), &tx).await;
    let Some(IpcMessage::Dial { params, .. }) = frames.recv().await else { panic!("no dial") };
    assert_eq!(params.perform_commands, perform.iter().map(|c| c.to_string()).collect::<Vec<_>>(), "nothing is encrypted yet: all of it goes to irc-core");
    let events = state.user_subscribe(user);
    (state, conn, frames, events, tmp)
}

pub(super) async fn encrypt_chat(state: &crate::AppState, user: &str, id: &str, nick: &str) {
    state.e2e_store.store_session(user, &format!("@{id}:{nick}"), "e2e3.session").await.unwrap();
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(true), asked: Some(true), ..Default::default() }).await.unwrap();
}

/// irc-core says: this connection dropped, I reconnect in a few seconds.
pub(super) async fn core_reconnects(state: &crate::AppState, id: &str) {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    crate::ipc_client::handle_for_test(IpcMessage::ConnStatus { conn_id: id.into(),
        state: ConnLifecycle::Reconnecting { attempt: 1, delay_secs: 5, reason: "Server closed the connection".into() } }, state, &tx).await;
}

/// irc-core says: I am connecting this connection now (the first message after a Dial).
pub(super) async fn core_connects(state: &crate::AppState, id: &str) {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    crate::ipc_client::handle_for_test(IpcMessage::ConnStatus { conn_id: id.into(), state: ConnLifecycle::Connecting }, state, &tx).await;
}

/// The next Dial sent to irc-core within `ms`, if any (its perform list).
pub(super) async fn next_dial(frames: &mut Frames, ms: u64) -> Option<Vec<String>> {
    let wait = async { loop { match frames.recv().await { Some(IpcMessage::Dial { params, .. }) => break Some(params.perform_commands), Some(_) => continue, None => break None } } };
    tokio::time::timeout(std::time::Duration::from_millis(ms), wait).await.ok().flatten()
}

pub(super) fn notices(events: &mut tokio::sync::broadcast::Receiver<ServerEvent>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(ev) = events.try_recv() { if let ServerEvent::IrcMessage { text, target, .. } = ev { if target == "status" { out.push(text); } } }
    out
}

/// The finding's remaining case: the command was fine when CryptIRC dialled; bob's chat is
/// encrypted afterwards; the connection drops and irc-core reconnects by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_7_4_a_command_whose_target_became_encrypted_is_not_repeated_on_irc_cores_own_reconnect() {
    let (user, id) = ("fblh1", "6a1e2b3c-4d5e-4f60-8a7b-9c0d1e2f3a41");
    let perform = ["/msg bob I am back", "PRIVMSG NickServ :IDENTIFY hunter2", "/msg carol hi carol", "MODE $me +x"];
    let (state, _conn, mut frames, mut events, tmp) = dialled(user, id, &perform).await;
    // A reconnect while nothing is encrypted: irc-core keeps its list, no new Dial.
    core_reconnects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 300).await, None, "nothing to change: the connection is left to irc-core");
    // bob's chat becomes end-to-end encrypted; later the connection drops.
    encrypt_chat(&state, user, id, "bob").await;
    core_reconnects(&state, id).await;
    let redialled = next_dial(&mut frames, 5000).await;
    assert_eq!(redialled, Some(vec!["PRIVMSG NickServ :IDENTIFY hunter2".to_string(), "/msg carol hi carol".into(), "MODE $me +x".into()]),
        "irc-core would repeat \"/msg bob I am back\" in clear: it must get the list without it before it reconnects");
    assert!(notices(&mut events).iter().any(|t| t.contains("A perform command of this network was not sent") && t.contains("bob")), "the owner is told");
    // irc-core now holds the checked list: its next reconnects need nothing.
    core_reconnects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 300).await, None, "one Dial, not one per reconnect");
    let _ = std::fs::remove_dir_all(&tmp);
}
