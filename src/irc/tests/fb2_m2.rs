//! Second Fable audit, area 5, round 2 (after the independent review of the first fix): the
//! same-server answers that still told a stranger account "this nick is an account of this
//! server", the history-look share of same-server accounts, the settle window by irc-core's
//! receive time, and copies of the bot's replies. The first two tests are the reviewer's
//! (review2/M, `review_m.rs`), turned round to assert the fixed behaviour. Every test here
//! uses only what existed before this round, so the same file run against the tree before it
//! fails on the assertion that states the problem.

use super::*;
use crate::{ClientMessage, CommandSource, ServerEvent};

const NET_V: &str = "7b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
const NET_M: &str = "7b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4e";
/// Another IRC server (the attacker's own), and a second account's connection to it.
const NET_B: &str = "7b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c50";
const NET_C: &str = "7b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c51";
const ID: &str = "00112233445566778899aabbccddeeff";
const ID2: &str = "00112233445566778899aabbccddeef1";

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

/// A connection of `user` to `host` as `nick` (registered unless `registered` is false).
async fn link(state: &crate::AppState, user: &str, id: &str, host: &str, nick: &str, registered: bool) -> Arc<Mutex<IrcConnection>> {
    let conn = r3s_conn(state, user, id);
    let mut c = conn.lock().await;
    c.nick = nick.into();
    c.dial_endpoint = Some((host.into(), 6697));
    c.registered = registered;
    c.e2e_bridge.pacer.learn("ergo-v2.14.0");
    drop(c);
    conn
}

/// bob (`victim`, PM protection on or off, encryption on) and a stranger account (`attacker`,
/// as mallory on the same IRC network; its connection registered or not).
async fn setup(victim: &str, attacker: &str, protect: bool, attacker_registered: bool) -> (crate::AppState, std::path::PathBuf, Arc<Mutex<IrcConnection>>) {
    let (state, _, tmp) = r3s_setup(victim, if protect { r3s_protect(24) } else { r3s_on() }).await;
    link(&state, victim, NET_V, "irc.example.net", "bob", true).await;
    publish(&state, victim, 5, true).await;
    state.crypto.unlock(attacker, "correct horse battery staple").await.unwrap();
    let mconn = link(&state, attacker, NET_M, "irc.example.net", "mallory", attacker_registered).await;
    (state, tmp, mconn)
}

async fn run(state: &crate::AppState, user: &str, msg: ClientMessage) -> Vec<ServerEvent> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let mut basis = crate::preferences::SocketBasis::default();
    crate::handle_command(msg, user, state, &tx,
        CommandSource::WebSocket { outdated_browser: false, supports_history_sync: true, preferences_basis: &mut basis, browser: true }).await;
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() { out.push(ev); }
    out
}
fn reason(events: &[ServerEvent]) -> Option<&'static str> {
    events.iter().find_map(|e| match e { ServerEvent::E2EBundleMissing { reason, .. } => Some(*reason), _ => None })
}
/// The error text, with the nick asked for written as NICK.
fn error(events: &[ServerEvent], nick: &str) -> Option<String> {
    events.iter().find_map(|e| match e { ServerEvent::Error { message } => Some(message.replace(nick, "NICK")), _ => None })
}
fn fetch(nick: &str, conn_id: Option<&str>, req: Option<&str>) -> ClientMessage {
    ClientMessage::E2EFetchBundle { username: nick.into(), conn_id: conn_id.map(Into::into), req: req.map(Into::into), wait_for_peer: true }
}

/// Reviewer's test 1, turned round. The PM check was skipped when the caller's own connection
/// had no nick yet, and the "reconnecting" answer that followed existed only for accounts of
/// this server: a stranger account learned that `bob` on this network is a live CryptIRC
/// account here. Now one answer for every nick, PM protection on or off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_an_unregistered_caller_gets_one_answer_for_every_nick() {
    for protect in [true, false] {
        let (victim, attacker) = (format!("m2a-victim-{protect}"), format!("m2a-mallory-{protect}"));
        let (state, tmp, _mconn) = setup(&victim, &attacker, protect, false).await;
        let bob = run(&state, &attacker, fetch("bob", Some(NET_M), Some(ID))).await;
        let nobody = run(&state, &attacker, fetch("nobody", Some(NET_M), Some(ID2))).await;
        assert_eq!(reason(&bob), reason(&nobody), "an account of this server is told apart from anyone else (protect {protect})");
        assert_eq!(reason(&bob), Some("reconnecting"), "the caller is still connecting");
        // Without a request id the same holds for the error text.
        let bob = run(&state, &attacker, fetch("bob", Some(NET_M), None)).await;
        let nobody = run(&state, &attacker, fetch("nobody", Some(NET_M), None)).await;
        assert_eq!(error(&bob, "bob"), error(&nobody, "nobody"), "protect {protect}");
        assert!(error(&bob, "bob").is_some_and(|e| e.contains("Still connecting")), "{bob:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

/// Reviewer's test 2, turned round. e2e_check_plain_reply answered `settings: None` exactly
/// when the target nick was a live account of this server. A stranger to bob's PM protection
/// now gets the answer anyone on IRC gets; someone bob knows still gets None (no clear reply
/// to an account of this server: it encrypts by itself), and so does every nick while the
/// caller's connection is not on IRC.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_check_plain_reply_tells_a_stranger_nothing() {
    let (victim, attacker) = ("m2b-victim", "m2b-mallory");
    let (state, tmp, mconn) = setup(victim, attacker, true, true).await;
    let ask = |t: &str| ClientMessage::E2ECheckPlainReply { conn_id: NET_M.into(), target: t.into(), req: uuid::Uuid::new_v4().to_string(), cold: false };
    let settings = |ev: &[ServerEvent]| ev.iter().find_map(|e| match e { ServerEvent::E2EPlainReplyChecked { settings, .. } => Some(settings.is_some()), _ => None });
    let bob = run(&state, attacker, ask("bob")).await;
    let nobody = run(&state, attacker, ask("nobody")).await;
    assert_eq!(settings(&bob), settings(&nobody), "an account of this server is told apart from anyone else");
    assert_eq!(settings(&nobody), Some(true));
    // Someone bob knows (bob wrote to mallory): no clear reply to bob, as before.
    crate::e2e_bridge::note_talked(victim, NET_V, "mallory");
    assert_eq!(settings(&run(&state, attacker, ask("bob")).await), Some(false), "a contact is still kept from replying in clear");
    // While mallory's connection is not on IRC: the same answer for every nick.
    mconn.lock().await.registered = false;
    assert_eq!(settings(&run(&state, attacker, ask("bob")).await), settings(&run(&state, attacker, ask("nobody")).await));
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The request form without a network (pages older than 0.5.47; anyone can send it by hand):
/// "ambiguous on this server" existed only when accounts of this server held the nick (here:
/// bob, and the attacker's second account as bob on its own IRC server).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_requests_without_a_network_get_one_answer() {
    let (victim, attacker) = ("m2c-victim", "m2c-mallory");
    let (state, tmp, _mconn) = setup(victim, attacker, true, true).await;
    // A second account of the attacker holds the nick bob on another IRC server.
    state.crypto.unlock("m2c-mallory2", "correct horse battery staple").await.unwrap();
    link(&state, "m2c-mallory2", NET_C, "other.example.org", "bob", true).await;
    let bob = run(&state, attacker, fetch("bob", None, None)).await;
    let nobody = run(&state, attacker, fetch("nobody", None, None)).await;
    assert_eq!(error(&bob, "bob"), error(&nobody, "nobody"), "held by two accounts here, or by nobody");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// The same form: the request budget was used only for nicks that were not refused, so once
/// requests for nobody had used it up, the next answer told "PM-protected account" from
/// "anyone else".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_requests_without_a_network_share_one_budget() {
    let (victim, attacker) = ("m2c2-victim", "m2c2-mallory");
    let (state, tmp, _mconn) = setup(victim, attacker, true, true).await;
    let mut last = None;
    for _ in 0..12 { last = error(&run(&state, attacker, fetch("nobody", None, None)).await, "nobody"); }
    assert!(last.as_deref().is_some_and(|e| e.contains("Too many")), "{last:?}");
    let bob = error(&run(&state, attacker, fetch("bob", None, None)).await, "bob");
    assert_eq!(bob, last, "a refused request is answered like any other");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// e2e_relay_x3dh: no answer reaches the sender, and the browser only keeps a relayed header
/// for the line over IRC. But a request without a network compared the holders on all of the
/// sender's networks: "belongs to different users" told mallory (her second account holding
/// bob on her own IRC server) that bob on the shared network is an account of this server.
/// Now an account whose PM protection treats the sender as a stranger is no holder, and gets
/// no relayed header; someone it knows still does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_relay_tells_a_stranger_nothing() {
    let (victim, attacker) = ("m2d-victim", "m2d-mallory");
    let (state, tmp, _mconn) = setup(victim, attacker, true, true).await;
    publish(&state, attacker, 1, true).await;
    std::fs::write(std::path::Path::new(&state.data_dir).join("e2e").join(attacker).join("identity.enc"), "e2e3.identity").unwrap();
    link(&state, attacker, NET_B, "other.example.org", "mallory", true).await;
    state.crypto.unlock("m2d-mallory2", "correct horse battery staple").await.unwrap();
    link(&state, "m2d-mallory2", NET_C, "other.example.org", "bob", true).await;
    let mut bob_sees = state.user_subscribe(victim);
    let relay = |conn_id: Option<&str>| ClientMessage::E2ERelayX3DH { target_nick: "bob".into(),
        header: serde_json::json!({ "sender_ik": "dh", "sender_sign_ik": "sig" }), conn_id: conn_id.map(Into::into), e2e_identity_revision: None };
    let events = run(&state, attacker, relay(None)).await;
    assert!(error(&events, "bob").is_none(), "no answer that depends on who holds bob: {events:?}");
    let events = run(&state, attacker, relay(Some(NET_M))).await;
    assert!(error(&events, "bob").is_none(), "{events:?}");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let headers = |ev: Vec<ServerEvent>| ev.iter().filter(|e| matches!(e, ServerEvent::E2EX3DHHeader { .. })).count();
    assert_eq!(headers(r4_events(&mut bob_sees)), 0, "a stranger's header is not pushed into bob's browser");
    // Someone bob knows: relayed as before.
    crate::e2e_bridge::note_talked(victim, NET_V, "mallory");
    run(&state, attacker, relay(Some(NET_M))).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(headers(r4_events(&mut bob_sees)), 1, "a contact's header is relayed");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Review item 4: each account of this server was its own requester host for the looks into
/// the history (two a minute each, sixteen for all): eight throwaway accounts used up the
/// minute, and carol, whom the user wrote to (known from the history only), was refused over
/// IRC. Now all accounts of this server together have one host's share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_accounts_of_this_server_do_not_use_up_the_history_looks() {
    let victim = "m2e-victim";
    let (state, _, tmp) = r3s_setup(victim, r3s_protect(24)).await;
    let conn = link(&state, victim, NET_V, "irc.example.net", "bob", true).await;
    let mut irc = rv_linked(&conn).await;
    publish(&state, victim, 5, true).await;
    crate::irc::log_line(&state, victim, NET_V, "carol", chrono::Utc::now().timestamp() - 3600, "bob", "see you tomorrow", "privmsg").await;
    for i in 0..8u32 {
        let user = format!("m2e-thrown{i}");
        state.crypto.unlock(&user, "correct horse battery staple").await.unwrap();
        for j in 0..2u32 {
            let id = format!("7b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b{:04x}", i * 2 + j);
            link(&state, &user, &id, "irc.example.net", &format!("thrown{i}x{j}"), true).await;
            let req = format!("{:032x}", 0x500 + i * 2 + j);
            run(&state, &user, fetch("bob", Some(&id), Some(&req))).await;
        }
    }
    let _ = rv_sent(&mut irc);
    let line = format!(":carol!u@carol.example PRIVMSG bob :\x01CRYPTIRC 1 Q {ID} PQ F1\x01");
    dispatch_line(&state, victim, NET_V, &conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    let mut answer = Vec::new();
    for _ in 0..120 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        answer.extend(rv_sent(&mut irc).into_iter().filter(|l| l.starts_with("NOTICE carol ")));
        if !answer.is_empty() { break; }
    }
    assert!(!answer.is_empty(), "carol, whom the user wrote to, is answered");
    let _ = std::fs::remove_dir_all(&tmp);
}

fn tag_at(unix: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(unix, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Review item 5: the two minutes after a live 001 were measured on this process's clock when
/// it got to each line, not when irc-core read it. Lines irc-core read 140 s apart (the 001,
/// then a key request from a server whose clock is 5 minutes behind) but that this process
/// works through together were taken as playback: the request was dropped. (The reviewer's
/// direction, a playback this process gets to late, is the same clock: now judged by
/// irc-core's receive time too.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_the_settle_window_is_timed_by_irc_core() {
    let user = "m2f";
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    let conn = link(&state, user, NET_V, "irc.example.net", "me", true).await;
    let mut irc = rv_linked(&conn).await;
    publish(&state, user, 5, true).await;
    let now = chrono::Utc::now().timestamp();
    let feed = |line: String, recv: i64| { let (state, conn) = (state.clone(), conn.clone()); async move {
        dispatch_line(&state, user, NET_V, &conn, &line, false, false, recv).await.unwrap();
    } };
    feed(":irc.example.net 001 me :Welcome".into(), now - 200).await;
    // Read by irc-core one second after the 001: a played-back request, dropped.
    feed(format!("@time={} :old!u@o.example PRIVMSG me :\x01CRYPTIRC 1 Q {ID2} PQ F1\x01", tag_at(now - 3600)), now - 199).await;
    // Read 140 s after the 001: past the window, an old time means the clocks differ.
    feed(format!("@time={} :alice!u@a.example PRIVMSG me :\x01CRYPTIRC 1 Q {ID} PQ F1\x01", tag_at(now - 360)), now - 60).await;
    let mut sent = Vec::new();
    for _ in 0..120 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        sent.extend(rv_sent(&mut irc));
        if sent.iter().any(|l| l.starts_with("NOTICE alice ")) { break; }
    }
    assert!(sent.iter().any(|l| l.starts_with("NOTICE alice ")), "the request irc-core read after the window is answered");
    assert!(!sent.iter().any(|l| l.starts_with("NOTICE old ")), "the one it read right after the 001 is not");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Review item 3: the mark of a bot reply was on the copy the bot logs only. The same line
/// coming back from IRC (a bouncer's self-message or playback) was logged again unmarked, and
/// the stranger counted as "someone the user wrote to" again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2_a_bot_reply_coming_back_from_irc_is_still_the_bot() {
    let user = "m2g";
    let (state, _, tmp) = r3s_setup(user, r3s_protect(24)).await;
    let conn = link(&state, user, NET_V, "irc.example.net", "me", true).await;
    let mut irc = rv_linked(&conn).await;
    publish(&state, user, 5, true).await;
    let acct = crate::bots::AcctTicket::take(&state, user);
    let ct = crate::bots::ConnTicket::take(NET_V, &conn).await;
    crate::bots::bot_say(&state, &acct, &ct, "stranger", "AI: hello, the owner is away").await;
    assert!(rv_sent(&mut irc).iter().any(|l| l.starts_with("PRIVMSG stranger :AI: hello")), "the bot replied");
    // The bouncer hands our own line back.
    let copy = ":me!u@me.example PRIVMSG stranger :AI: hello, the owner is away".to_string();
    dispatch_line(&state, user, NET_V, &conn, &copy, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    let lines = state.logger.read_logs(user, NET_V, "stranger", 10).await.unwrap();
    assert_eq!(lines.iter().filter(|l| l.from == "me" && l.kind == "privmsg").count(), 2, "the copy is in the history: {lines:?}");
    let line = format!(":stranger!u@s.example PRIVMSG me :\x01CRYPTIRC 1 Q {ID} PQ F1\x01");
    dispatch_line(&state, user, NET_V, &conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert!(!rv_sent(&mut irc).iter().any(|l| l.starts_with("NOTICE stranger ")), "the stranger still gets no answer");
    // A line the user wrote does count.
    crate::irc::log_line(&state, user, NET_V, "stranger", chrono::Utc::now().timestamp(), "me", "hi, I am back", "privmsg").await;
    assert!(state.logger.has_user_line(user, NET_V, "stranger", 200).await);
    let _ = std::fs::remove_dir_all(&tmp);
}
