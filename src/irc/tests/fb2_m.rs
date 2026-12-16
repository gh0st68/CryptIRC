//! Second Fable audit, area 5 (key requests): FB2-5-1, FB2-5-5, FB2-5-6 and FB2-5-7
//! reproduced with real IRC lines and real WebSocket commands. Every test here uses only what
//! existed before the fix, so the same file run against the release candidate before it fails
//! on the assertion that states the finding.

use super::*;
use crate::{ClientMessage, CommandSource, ServerEvent};

/// The account asked for its keys (bob on this network) and another account of this server
/// (mallory) on the same IRC network.
const NET_V: &str = "7b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
const NET_M: &str = "7b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4e";
const ID: &str = "00112233445566778899aabbccddeeff";

/// A published bundle with `n` one-time prekeys; "Encrypt private messages" `on` or off.
async fn publish(state: &crate::AppState, user: &str, n: u32, on: bool) {
    let base = std::path::Path::new(&state.data_dir).join("e2e").join(user);
    std::fs::create_dir_all(base.join("otpk")).unwrap();
    let bundle = crate::e2e::KeyBundle {
        identity_sign_key: "sig".into(), identity_dh_key: "dh".into(),
        signed_prekey: crate::e2e::SignedPrekey { key_id: 1, public_key: "spk".into(), signature: "s".into() },
        one_time_prekeys: vec![], pq_prekey: None,
    };
    std::fs::write(base.join("bundle.json"), serde_json::to_string(&bundle).unwrap()).unwrap();
    for i in 0..n {
        let key = crate::e2e::OneTimePrekey { key_id: i, public_key: format!("opk{i}") };
        std::fs::write(base.join("otpk").join(format!("{i}.json")), serde_json::to_string(&key).unwrap()).unwrap();
    }
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(on), asked: Some(true), ..Default::default() }).await.unwrap();
}

/// One account (`user`, nick `nick` on NET_V), its IRC link, PM protection `protect`.
async fn account(user: &str, nick: &str, protect: bool) -> (crate::AppState, Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, if protect { r3s_protect(24) } else { r3s_on() }).await;
    let conn = r3s_conn(&state, user, NET_V);
    {
        let mut c = conn.lock().await;
        c.nick = nick.into();
        c.dial_endpoint = Some(("irc.example.net".into(), 6697));
        c.e2e_bridge.pacer.learn("ergo-v2.14.0");
    }
    let irc = rv_linked(&conn).await;
    (state, conn, irc, tmp)
}

/// A second account of the same server, as `mallory` on the same IRC network.
async fn other_account(state: &crate::AppState, user: &str) -> (Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>) {
    state.crypto.unlock(user, "correct horse battery staple").await.unwrap();
    let conn = r3s_conn(state, user, NET_M);
    {
        let mut c = conn.lock().await;
        c.nick = "mallory".into();
        c.dial_endpoint = Some(("irc.example.net".into(), 6697));
        c.e2e_bridge.pacer.learn("ergo-v2.14.0");
    }
    let irc = rv_linked(&conn).await;
    (conn, irc)
}

/// `user`'s page asks for bob's keys (e2e_fetch_bundle, as static/e2e.js sends it; `conn_id`
/// None: a page older than 0.5.47). What its socket was told.
async fn fetch_bob(state: &crate::AppState, user: &str, conn_id: Option<&str>, req: Option<&str>) -> Vec<ServerEvent> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let mut basis = crate::preferences::SocketBasis::default();
    crate::handle_command(ClientMessage::E2EFetchBundle { username: "bob".into(), conn_id: conn_id.map(Into::into), req: req.map(Into::into), wait_for_peer: true },
        user, state, &tx, CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() { out.push(ev); }
    out
}
fn got_keys(events: &[ServerEvent]) -> bool { events.iter().any(|e| matches!(e, ServerEvent::E2EBundle { .. })) }
fn told_setup(events: &[ServerEvent]) -> bool { events.iter().any(|e| matches!(e, ServerEvent::E2EBundleMissing { reason, .. } if *reason == "peer-setup")) }

/// A key request (CTCP) from `nick` reaches `conn`; the NOTICE lines answered to them within `wait` ms.
async fn ask(state: &crate::AppState, user: &str, conn: &Arc<Mutex<IrcConnection>>, irc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>,
             nick: &str, host: &str, n: u32, wait: u64) -> Vec<String> {
    let (conn_id, me) = { let c = conn.lock().await; (c.conn_id.clone(), c.nick.clone()) };
    let line = format!(":{nick}!u@{host} PRIVMSG {me} :\x01CRYPTIRC 1 Q {n:032x} PQ F1\x01");
    dispatch_line(state, user, &conn_id, conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    let mut got = Vec::new();
    let until = std::time::Instant::now() + std::time::Duration::from_millis(wait);
    while std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        got.extend(rv_sent(irc).into_iter().filter(|l| l.starts_with(&format!("NOTICE {nick} "))));
        if !got.is_empty() { break; }
    }
    got
}
fn status_lines(events: &[ServerEvent], needle: &str) -> Vec<String> {
    r4_messages(events).into_iter().map(|(_, text)| text).filter(|t| t.contains(needle)).collect()
}

/// FB2-5-1: with PM protection on, another account of the same CryptIRC server got the keys of
/// someone it never talked to (or at once "encryption is off"), by nick or by account name,
/// without any IRC traffic and without the user being told. A key request over IRC from the
/// same person gets nothing at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_5_1_pm_protection_also_holds_for_accounts_on_this_server() {
    let (victim, attacker) = ("fb251-victim", "fb251-mallory");
    let (state, _conn, _irc, tmp) = account(victim, "bob", true).await;
    publish(&state, victim, 5, true).await;
    let (_mconn, mut mirc) = other_account(&state, attacker).await;
    let events = fetch_bob(&state, attacker, Some(NET_M), Some(ID)).await;
    assert!(!got_keys(&events), "a stranger to bob's PM protection gets no keys over this server: {events:?}");
    // Handled like a request for an IRC user: a key request over IRC (which bob's CryptIRC,
    // this same server, leaves unanswered under PM protection).
    assert!(rv_sent(&mut mirc).iter().any(|l| l.starts_with(&format!("PRIVMSG bob :\x01CRYPTIRC 1 Q {ID} "))));
    // An older page (no network): by nick on any network, or by account name.
    let events = fetch_bob(&state, attacker, None, None).await;
    assert!(!got_keys(&events), "nor by the request form of pages older than 0.5.47: {events:?}");
    // Someone bob knows (a saved chat with mallory on this network) is served as before.
    state.e2e_store.store_session(victim, &format!("@{NET_V}:mallory"), "e2e3.session").await.unwrap();
    assert!(got_keys(&fetch_bob(&state, attacker, Some(NET_M), Some("00112233445566778899aabbccddeef0")).await), "a contact still gets the keys");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-5-1: the same with encryption kept off: the stranger was told "encryption is off" at
/// once (and bob shown a prompt), which a key request over IRC never gets under PM protection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_5_1_no_encryption_off_answer_for_a_stranger_on_this_server() {
    let (victim, attacker) = ("fb251off-victim", "fb251off-mallory");
    let (state, _conn, _irc, tmp) = account(victim, "bob", true).await;
    publish(&state, victim, 5, false).await;
    let (_mconn, _mirc) = other_account(&state, attacker).await;
    let mut seen = state.user_subscribe(victim);
    let events = fetch_bob(&state, attacker, Some(NET_M), Some(ID)).await;
    assert!(!told_setup(&events), "no \"encryption is off\" answer: {events:?}");
    assert!(!r4_events(&mut seen).iter().any(|e| matches!(e, ServerEvent::E2EEncryptRequest { .. })), "and no prompt for bob");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-5-1: a Signal message from another account of this server to someone who keeps
/// encryption off came back at once as "they keep encryption off", with their identity keys.
/// Under PM protection a stranger is not told that either: the line goes out as to any IRC user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_5_1_no_encryption_off_shortcut_for_a_stranger_on_this_server() {
    let (victim, attacker) = ("fb251plain-victim", "fb251plain-mallory");
    let (state, _conn, _irc, tmp) = account(victim, "bob", true).await;
    publish(&state, victim, 5, false).await;
    let (_mconn, _mirc) = other_account(&state, attacker).await;
    assert!(state.resolve_e2e_peer("bob", attacker, NET_M).await.unwrap().is_some(), "bob is an account of this server");
    let mut seen = state.user_subscribe(attacker);
    let (tx, _rx) = tokio::sync::mpsc::channel(64);
    let mut basis = crate::preferences::SocketBasis::default();
    let send = |n: u64| ClientMessage::Send { conn_id: NET_M.into(), raw: format!("PRIVMSG bob :{}", r3s_signal(n, None)), e2e_identity_revision: None,
        e2e_plain_revision: None, e2e_lookup_timeout: None, e2e_clear_ok: false, client_id: None };
    crate::handle_command(send(1), attacker, &state, &tx, CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
    let events = r4_events(&mut seen);
    assert!(!events.iter().any(|e| matches!(e, ServerEvent::E2EPeerPlain { .. })), "{events:?}");
    // A saved session with mallory keeps that chat encrypted whatever bob's auto-encrypt says:
    // not "keeps encryption off".
    state.e2e_store.store_session(victim, &format!("@{NET_V}:mallory"), "e2e3.session").await.unwrap();
    crate::handle_command(send(2), attacker, &state, &tx, CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
    assert!(!r4_events(&mut seen).iter().any(|e| matches!(e, ServerEvent::E2EPeerPlain { .. })), "a saved session is accepted");
    // A contact bob turned encryption off for (/encrypt off) is still told (their page then sends normally).
    state.e2e_store.update_dm_policy(victim, crate::e2e::DmPolicyChange { off_add: vec![format!("@{NET_V}:mallory")], ..Default::default() }).await.unwrap();
    crate::handle_command(send(3), attacker, &state, &tx, CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
    assert!(r4_events(&mut seen).iter().any(|e| matches!(e, ServerEvent::E2EPeerPlain { .. })), "a contact is told as before");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-5-1 / FBL-5-5: with PM protection off, the keys go to anyone who asks, but the user is
/// told when a stranger got them; on the same-server path they were not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_5_1_the_user_is_told_when_an_account_of_this_server_got_their_keys() {
    let (victim, attacker) = ("fb251hint-victim", "fb251hint-mallory");
    let (state, _conn, _irc, tmp) = account(victim, "bob", false).await;
    publish(&state, victim, 5, true).await;
    let (_mconn, _mirc) = other_account(&state, attacker).await;
    let mut seen = state.user_subscribe(victim);
    assert!(got_keys(&fetch_bob(&state, attacker, Some(NET_M), Some(ID)).await), "keys are sent, as before");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let told = status_lines(&r4_events(&mut seen), "asked for your encryption keys");
    assert_eq!(told.len(), 1, "one line in the status window");
    assert!(told[0].contains("mallory") && told[0].contains("PM protection"), "{}", told[0]);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-5-5: under PM protection, people the user wrote to are answered; after a restart of the
/// web process that is known only from the conversation's history, and the looks into it were
/// one budget of six a minute for every requester. Six fresh nicks from one host used it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_5_5_a_flood_of_fresh_nicks_does_not_hide_people_the_user_wrote_to() {
    let user = "fb255";
    let (state, conn, mut irc, tmp) = account(user, "me", true).await;
    publish(&state, user, 5, true).await;
    // carol: the user wrote to her before this web process started (in the history only).
    crate::irc::log_line(&state, user, NET_V, "carol", chrono::Utc::now().timestamp() - 3600, "me", "see you tomorrow", "privmsg").await;
    for i in 0..6 {
        let line = format!(":ghost{i}!u@flood.example PRIVMSG me :\x01CRYPTIRC 1 Q {:032x} PQ F1\x01", 100 + i);
        dispatch_line(&state, user, NET_V, &conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    }
    assert!(rv_sent(&mut irc).iter().all(|l| !l.starts_with("NOTICE ghost")), "the strangers get nothing");
    assert!(!ask(&state, user, &conn, &mut irc, "carol", "carol.example", 7, 6000).await.is_empty(), "carol, whom the user wrote to, is answered");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-5-6: the account's AI bot answered a stranger's private message; its reply was logged
/// like a line the user wrote, so the stranger counted as "someone you wrote to" and PM
/// protection answered their key request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_5_6_a_bot_reply_does_not_make_a_stranger_someone_the_user_wrote_to() {
    let user = "fb256";
    let (state, conn, mut irc, tmp) = account(user, "me", true).await;
    publish(&state, user, 5, true).await;
    let acct = crate::bots::AcctTicket::take(&state, user);
    let ct = crate::bots::ConnTicket::take(NET_V, &conn).await;
    crate::bots::bot_say(&state, &acct, &ct, "stranger", "AI: hello, the owner is away").await;
    assert!(rv_sent(&mut irc).iter().any(|l| l.starts_with("PRIVMSG stranger :AI: hello")), "the bot replied");
    assert!(state.logger.read_logs(user, NET_V, "stranger", 10).await.unwrap().iter().any(|l| l.from == "me" && l.kind == "privmsg"), "and it is in the history as before");
    assert!(ask(&state, user, &conn, &mut irc, "stranger", "s.example", 8, 2500).await.is_empty(), "the stranger still gets no answer");
    let _ = std::fs::remove_dir_all(&tmp);
}

fn tag_ago(secs: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::seconds(secs)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// FB2-5-7: with the IRC server's clock three minutes behind this host's, every key request
/// and every answer was consumed and ignored, without a word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fb2_5_7_a_wrong_server_clock_does_not_switch_the_key_exchange_off() {
    let user = "fb257";
    let (state, conn, mut irc, tmp) = account(user, "me", false).await;
    publish(&state, user, 5, true).await;
    let mut seen = state.user_subscribe(user);
    // Someone's key request, live, stamped by a server whose clock is 3 minutes behind.
    let line = format!("@time={} :alice!u@a.example PRIVMSG me :\x01CRYPTIRC 1 Q {ID} PQ F1\x01", tag_ago(180));
    dispatch_line(&state, user, NET_V, &conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    let mut answer = Vec::new();
    for _ in 0..120 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        answer.extend(rv_sent(&mut irc).into_iter().filter(|l| l.starts_with("NOTICE alice ")));
        if !answer.is_empty() { break; }
    }
    assert!(!answer.is_empty(), "the request is answered");
    // The answer to our own request, stamped the same way.
    let other = "ffeeddccbbaa99887766554433221100";
    assert_eq!(crate::e2e_bridge::request(&state, user, conn.clone(), "dave", other, true).await, Ok(true));
    let json = r#"{"identity_sign_key":"sig","identity_dh_key":"dh","signed_prekey":{"key_id":1,"public_key":"spk","signature":"s"}}"#;
    let hash = { use base64::Engine; let mut h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(<sha2::Sha256 as sha2::Digest>::digest(json.as_bytes())); h.truncate(16); h };
    let line = format!("@time={} :dave!u@d.example NOTICE me :\x01CRYPTIRC 1 K {other} 1/1 {hash} {json}\x01", tag_ago(180));
    dispatch_line(&state, user, NET_V, &conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let events = r4_events(&mut seen);
    assert!(events.iter().any(|e| matches!(e, ServerEvent::E2EBundle { username, .. } if username == "dave")), "the answer to our request is used");
    let _ = std::fs::remove_dir_all(&tmp);
}
