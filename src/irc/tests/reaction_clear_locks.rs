//! codex-rx13: a plain reaction on a network without echo-message is written to the log after it
//! is sent. The send held the account's encryption-storage lock (its identity or protection
//! permit) while it waited to write that line, and a Clear History or Clear All Data holds the
//! log's write locks while it takes the same lock to clear the encrypted-reaction records: each
//! waited for the other, and the account's records could not be read or written any more.

use super::*;

const NET: &str = "6e7f8091-a2b3-4c5d-9e6f-708192a3b4c5";

/// Until the reaction is with IRC (the send then goes on to write its log line).
async fn wait_sent(irc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>) -> bool {
    for _ in 0..500 {
        if rv_sent(irc).iter().any(|line| line.starts_with("PRIVMSG #chat :\x01ACTION ")) { return true; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_reaction_never_holds_the_encryption_lock_while_it_waits_for_the_log() {
    let user = "rx-lock-order";
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    state.auth.register(user, "", "TestOnly-Password-91!", None, false).await.unwrap();
    let conn = r3s_conn(&state, user, NET);
    let mut irc = rv_linked(&conn).await;
    assert!(!conn.lock().await.echo_message_enabled, "a network without echo-message");
    let now = chrono::Utc::now();
    let words = "lunch at noon?";
    dispatch_line(&state, user, NET, &conn, &format!("@msgid=M1;time={} :peggy!u@h PRIVMSG #chat :{words}",
        now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)), false, false, now.timestamp()).await.unwrap();
    for _ in 0..200 {
        if state.logger.reaction_anchors(user, NET, "#chat").await.values().any(|(r, _)| r == "M1") { break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let react = |remove: bool| crate::reactions::ReactionSend::Plain {
        reference: "M1".into(), emoji: "👍".into(), remove, text: Some(words.into()), author: Some("peggy".into()),
    };
    // Clear All Data: no line of the account is written while it clears (the log gate), and it
    // takes the encryption-storage lock to clear the records meanwhile.
    let gate = state.logger.hold_appends(user).await;
    let sending = crate::reactions::send(&state, user, NET, "#chat", uuid::Uuid::new_v4().to_string(), react(false), false,
        crate::plain_guard::SendFrom::Browser);
    let clearing = async {
        assert!(wait_sent(&mut irc).await, "the reaction was handed to IRC");
        let cleared = tokio::time::timeout(std::time::Duration::from_secs(5),
            state.e2e_store.clear_reaction_records(user, None, 1)).await;
        drop(gate);
        cleared
    };
    let (sent, cleared) = tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(sending, clearing) })
        .await.expect("neither waits for good");
    assert!(cleared.is_ok(), "Clear All Data took the records' lock while the reaction waited for the log");
    cleared.unwrap().unwrap();
    assert_eq!(sent, Ok(()), "and the reaction was sent and logged after it");

    // Clear History of the chat: its writer locks are held until the browsers are told, and the
    // chat's record is cleared meanwhile.
    let held = state.logger.clear_conversation(user, NET, &["#chat"], None).await.unwrap();
    let sending = crate::reactions::send(&state, user, NET, "#chat", uuid::Uuid::new_v4().to_string(), react(true), false,
        crate::plain_guard::SendFrom::Browser);
    let name = crate::e2e::E2EStore::reaction_record_name(NET, "#chat");
    let clearing = async {
        assert!(wait_sent(&mut irc).await, "the reaction was handed to IRC");
        let cleared = tokio::time::timeout(std::time::Duration::from_secs(5),
            state.e2e_store.clear_reaction_records(user, Some(&[name.clone()]), held.position)).await;
        drop(held);
        cleared
    };
    let (sent, cleared) = tokio::time::timeout(std::time::Duration::from_secs(30), async { tokio::join!(sending, clearing) })
        .await.expect("neither waits for good");
    assert!(cleared.is_ok(), "Clear History took the records' lock while the reaction waited for the log");
    cleared.unwrap().unwrap();
    assert_eq!(sent, Ok(()));
    let _ = std::fs::remove_dir_all(&tmp);
}
