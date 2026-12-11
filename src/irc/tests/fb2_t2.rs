//! Live-test triage after round 2 (T2): bob asked alice for keys, alice's CryptIRC answered
//! "encryption is off" (and showed her the "bob wants to encrypt this chat" prompt), and alice
//! pressed Turn on while that answer still waited for the IRC server's pace. Her "ready" was a
//! second paced line, sent by its own task: it could leave first. Bob's CryptIRC counts a
//! "ready" only for a request it knows was answered "off", so it dropped it, and bob's chat
//! stayed "they've been asked" for good (blocked-pm-live.mjs on UnrealIRCd and Bahamut). This
//! file uses only what existed before the fix, so the same file run against the tree before it
//! fails on the order assertion.

use super::*;
use crate::{ClientMessage, CommandSource};

const NET_A: &str = "7b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c60";
const ID: &str = "00112233445566778899aabbccddee01";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turn_on_ready_never_overtakes_the_answer_it_follows() {
    let user = "fb2t2-alice";
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    // alice keeps encryption off (so bob's request is answered "setup" and she is asked).
    let base = std::path::Path::new(&state.data_dir).join("e2e").join(user);
    std::fs::create_dir_all(base.join("otpk")).unwrap();
    let bundle = crate::e2e::KeyBundle {
        identity_sign_key: "sig".into(), identity_dh_key: "dh".into(),
        signed_prekey: crate::e2e::SignedPrekey { key_id: 1, public_key: "spk".into(), signature: "s".into() },
        one_time_prekeys: vec![], pq_prekey: None,
    };
    std::fs::write(base.join("bundle.json"), serde_json::to_string(&bundle).unwrap()).unwrap();
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(false), asked: Some(true), ..Default::default() }).await.unwrap();
    let conn = r3s_conn(&state, user, NET_A);
    let typing = {
        let mut c = conn.lock().await;
        c.nick = "alice".into();
        c.dial_endpoint = Some(("irc.example.net".into(), 6697));
        c.e2e_bridge.pacer.learn("ergo-v2.14.0");
        c.frag.user_waiting.clone()
    };
    let mut irc = rv_linked(&conn).await;
    // A line alice typed waits for its turn: automatic lines (key answers) wait behind it, and
    // look again every quarter of a second.
    typing.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let t0 = std::time::Instant::now();
    // bob asks; the answer ("setup") waits.
    let line = format!(":bob!u@b.example PRIVMSG alice :\x01CRYPTIRC 1 Q {ID} PQ F1\x01");
    dispatch_line(&state, user, NET_A, &conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    // alice presses Turn on a moment later, before the answer went out.
    tokio::time::sleep_until((t0 + std::time::Duration::from_millis(625)).into()).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let mut basis = crate::preferences::SocketBasis::default();
    crate::handle_command(ClientMessage::E2EEncryptRequestAnswer { conn_id: NET_A.into(), nick: "bob".into(), accept: true, ignored: false, req: None },
        user, &state, &tx, CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
    let mut notified = false;
    while let Ok(ev) = rx.try_recv() {
        if let crate::ServerEvent::E2EEncryptRequestResult { notified: n, .. } = ev { notified = n; }
    }
    assert!(notified, "the prompt was answered and bob's CryptIRC is to be told");
    // The typed line went out: the automatic lines may go now (whichever looks first).
    tokio::time::sleep_until((t0 + std::time::Duration::from_millis(1060)).into()).await;
    typing.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    let mut got = Vec::new();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(6);
    while std::time::Instant::now() < until && got.len() < 2 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        got.extend(rv_sent(&mut irc).into_iter().filter(|l| l.starts_with("NOTICE bob ")));
    }
    let status = format!("NOTICE bob :\x01CRYPTIRC 1 S {ID} setup\x01");
    let ready = format!("NOTICE bob :\x01CRYPTIRC 1 R {ID}\x01");
    assert_eq!(got, vec![status, ready], "the \"ready\" leaves after the answer it follows (bob's CryptIRC drops a ready for a request it has no answer for)");
    let _ = std::fs::remove_dir_all(&tmp);
}
