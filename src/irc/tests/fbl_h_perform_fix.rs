//! FBL-7-4 (irc-core's own reconnects): the parts that only exist with the fix. The failure
//! itself is reproduced in `fbl_h_perform.rs`.

use super::fbl_h_perform::{core_connects, core_reconnects, dialled, encrypt_chat, next_dial, notices};

/// A connection that is up is never bounced for this: the owner is told once, and the
/// command is dropped when the connection next reconnects.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_is_up_is_not_bounced_and_the_owner_is_told_once() {
    let (user, id) = ("fblh2", "6a1e2b3c-4d5e-4f60-8a7b-9c0d1e2f3a42");
    let (state, conn, mut frames, mut events, tmp) = dialled(user, id, &["/notice #sec back online", "JOIN #open"]).await;
    assert!(conn.lock().await.registered);
    // A shared key for #sec is stored (what the browser's /encrypt keygen or add ends in);
    // the store handler, a browser's report and a protected contact's nick change run this.
    state.e2e_store.store_channel_key(user, &format!("@{id}:#sec"), "e2e3.key").await.unwrap();
    crate::plain_guard::guard_grew(state.clone(), user.to_string()).await;
    let told = notices(&mut events);
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0], "🔒 A perform command of this network writes into #sec, which is end-to-end encrypted now. \
        When this connection drops, CryptIRC reconnects it without that command. \
        That needs CryptIRC to be running with your vault unlocked at that moment. To be sure, remove the command under Perform \
        in the network's settings, or use Disconnect and then Connect once.");
    assert_eq!(next_dial(&mut frames, 300).await, None, "a registered connection is not dialled again");
    // Told once, not at every change of what is protected.
    crate::plain_guard::guard_grew(state.clone(), user.to_string()).await;
    assert!(notices(&mut events).is_empty());
    // When it drops, irc-core gets the list without the command.
    core_reconnects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 5000).await, Some(vec!["JOIN #open".to_string()]));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The same through the page's own report (`e2e_guard_names`): a chat the browser treats as
/// encrypted is one the perform command must no longer write into.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browsers_report_of_an_encrypted_chat_reaches_the_perform_check() {
    let (user, id) = ("fblh6", "6a1e2b3c-4d5e-4f60-8a7b-9c0d1e2f3a46");
    let (state, _conn, mut frames, mut events, tmp) = dialled(user, id, &["/msg erin I am back"]).await;
    let (socket, _rx) = tokio::sync::mpsc::channel(16);
    let mut basis = crate::preferences::SocketBasis::default();
    crate::handle_command(crate::ClientMessage::E2EGuardNames { device: "device-0001".into(), peers: vec![format!("@{id}:erin")], channels: vec![], local: vec![] },
        user, &state, &socket, crate::CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
    let mut told = Vec::new();
    for _ in 0..150 { told = notices(&mut events); if !told.is_empty() { break; } tokio::time::sleep(std::time::Duration::from_millis(20)).await; }
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].contains("writes into erin"), "{}", told[0]);
    core_reconnects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 5000).await, Some(Vec::new()), "and it is gone at the next reconnect");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// What is protected grows while irc-core is still connecting (or waiting to reconnect): the
/// connection is dialled again at once, as a changed network setting is. A connection that
/// merely reads "not registered" on the web side, without irc-core's word, is left alone:
/// right after a reattach that only means "not synced yet".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_irc_core_reported_as_not_up_is_dialled_again_at_once() {
    let (user, id) = ("fblh3", "6a1e2b3c-4d5e-4f60-8a7b-9c0d1e2f3a43");
    let (state, conn, mut frames, mut events, tmp) = dialled(user, id, &["/msg bob hi", "JOIN #open"]).await;
    encrypt_chat(&state, user, id, "bob").await;
    conn.lock().await.registered = false;                // the web's view alone
    crate::plain_guard::guard_grew(state.clone(), user.to_string()).await;
    assert_eq!(next_dial(&mut frames, 300).await, None, "no word from irc-core: not dialled again");
    assert!(notices(&mut events).is_empty());
    core_connects(&state, id).await;                      // irc-core: connecting
    crate::plain_guard::guard_grew(state.clone(), user.to_string()).await;
    assert_eq!(next_dial(&mut frames, 5000).await, Some(vec!["JOIN #open".to_string()]));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// When no new Dial is sent: the owner disconnected the network, the connection registered
/// again meanwhile, or the vault is locked (a Dial built then would lose the credentials).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_dial_for_a_disconnected_network_a_registered_connection_or_a_locked_vault() {
    let (user, id) = ("fblh4", "6a1e2b3c-4d5e-4f60-8a7b-9c0d1e2f3a44");
    let (state, conn, mut frames, _events, tmp) = dialled(user, id, &["/msg bob hi"]).await;
    encrypt_chat(&state, user, id, "bob").await;
    let cfg = state.get_network_config(id, user).await.unwrap();
    assert_eq!(crate::plain_guard::stale_perform(&state.e2e_store, user, &cfg).await, vec!["bob".to_string()], "the held list is stale");
    let stale = |state: crate::AppState| crate::plain_guard::redial_if_perform_stale(state, user.to_string(), id.to_string());
    // Registered (the reconnect already happened, or the status was late): never bounced.
    crate::plain_guard::note_core_not_up(id);
    stale(state.clone()).await;
    assert_eq!(next_dial(&mut frames, 200).await, None);
    conn.lock().await.registered = false;
    // The owner pressed Disconnect.
    crate::set_user_disconnected(id, true);
    stale(state.clone()).await;
    assert_eq!(next_dial(&mut frames, 200).await, None);
    crate::set_user_disconnected(id, false);
    // The vault is locked: the saved perform list is sealed, a Dial would lose it.
    state.crypto.lock(user).await;
    stale(state.clone()).await;
    assert_eq!(next_dial(&mut frames, 200).await, None, "the stated limit: nothing can be rebuilt with the vault locked");
    state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
    stale(state.clone()).await;
    assert_eq!(next_dial(&mut frames, 5000).await, Some(Vec::new()));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A web process that attached while irc-core was already waiting to reconnect never saw
/// the `Reconnecting`. The start of the attempt (`Connecting`) is checked as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_start_of_an_attempt_is_checked_too() {
    let (user, id) = ("fblh7", "6a1e2b3c-4d5e-4f60-8a7b-9c0d1e2f3a47");
    let (state, _conn, mut frames, _events, tmp) = dialled(user, id, &["/msg bob hi", "JOIN #open"]).await;
    core_connects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 300).await, None, "nothing protected: the attempt goes on");
    encrypt_chat(&state, user, id, "bob").await;
    crate::plain_guard::forget_dialed_perform(id);          // a web process started since the Dial
    core_connects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 5000).await, Some(vec!["JOIN #open".to_string()]));
    // The new attempt's own `Connecting` changes nothing more.
    core_connects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 300).await, None);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// After a restart of the web process nothing remembers what irc-core was handed: the saved
/// list stands in for it (it is what the Dial carried unless it was edited since).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_web_restart_the_saved_list_stands_in_for_what_irc_core_holds() {
    let (user, id) = ("fblh5", "6a1e2b3c-4d5e-4f60-8a7b-9c0d1e2f3a45");
    let (state, _conn, mut frames, _events, tmp) = dialled(user, id, &["/msg bob hi", "MODE $me +x"]).await;
    crate::plain_guard::forget_dialed_perform(id);          // a new web process
    core_reconnects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 300).await, None, "nothing protected: left alone");
    encrypt_chat(&state, user, id, "bob").await;
    core_reconnects(&state, id).await;
    assert_eq!(next_dial(&mut frames, 5000).await, Some(vec!["MODE $me +x".to_string()]));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// irc-core has no message that changes a held connection's settings: the fix uses only the
/// messages it already understands, and its files are not part of this change.
#[test]
fn the_fix_needs_no_new_message_to_irc_core() {
    // Where the check runs: when irc-core announces a reconnect, and when what the account
    // protects grows (a browser's report, a stored shared key, a protected contact's new nick,
    // a new session: FB2-7 documentation item 3).
    let (client, main, irc) = (include_str!("../../ipc_client.rs"), include_str!("../../main.rs"), include_str!("../../irc.rs"));
    assert_eq!(client.matches("tokio::spawn(crate::plain_guard::redial_if_perform_stale(state.clone(), username.clone(), conn_id.clone()));").count(), 2, "at Connecting and at Reconnecting");
    assert_eq!(client.matches("crate::plain_guard::note_core_not_up(&conn_id);").count(), 2, "at Connecting and at Reconnecting");
    assert_eq!(main.matches("tokio::spawn(plain_guard::guard_grew(state.clone(), username.to_string()));").count(), 4);
    assert!(irc.contains("tokio::spawn(crate::plain_guard::guard_grew(state.clone(), username.to_string()));"));
    let ipc = include_str!("../../ipc.rs");
    assert!(ipc.contains("Dial { conn_id: String, params: Box<DialParams> }") && ipc.contains("the Dial REPLACES it"),
        "a Dial for an owned connection replaces it: the one way to hand irc-core a new perform list");
    let core = include_str!("../../irc_daemon.rs");
    assert!(core.contains("for entry in &params.perform_commands {"), "irc-core sends the list of its Dial at every registration");
    assert!(core.contains("state: ConnLifecycle::Reconnecting {"), "and announces every reconnect of its own before it waits");
}
