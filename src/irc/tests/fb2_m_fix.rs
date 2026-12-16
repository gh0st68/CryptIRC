//! Second Fable audit, area 5: what only exists with the fix (the replay rule kept for key
//! requests, the clock notice, the same-server rules for allow-listed people and the routes
//! without a network).

use super::*;
use crate::ServerEvent;

const NET_V: &str = "8c2d3e4f-5061-4b7c-9d8e-0f1a2b3c4d5e";

async fn account(user: &str, nick: &str, prefs: crate::notifications::NotifPrefsPatch) -> (crate::AppState, Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, prefs).await;
    let conn = r3s_conn(&state, user, NET_V);
    {
        let mut c = conn.lock().await;
        c.nick = nick.into();
        c.dial_endpoint = Some(("irc.example.net".into(), 6697));
        c.e2e_bridge.pacer.learn("ergo-v2.14.0");
    }
    let irc = rv_linked(&conn).await;
    let base = std::path::Path::new(&state.data_dir).join("e2e").join(user);
    std::fs::create_dir_all(base.join("otpk")).unwrap();
    let bundle = crate::e2e::KeyBundle {
        identity_sign_key: "sig".into(), identity_dh_key: "dh".into(),
        signed_prekey: crate::e2e::SignedPrekey { key_id: 1, public_key: "spk".into(), signature: "s".into() },
        one_time_prekeys: vec![], pq_prekey: None,
    };
    std::fs::write(base.join("bundle.json"), serde_json::to_string(&bundle).unwrap()).unwrap();
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(true), asked: Some(true), ..Default::default() }).await.unwrap();
    (state, conn, irc, tmp)
}
fn tag_ago(secs: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::seconds(secs)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
async fn answered(irc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, nick: &str, wait: u64) -> bool {
    let until = std::time::Instant::now() + std::time::Duration::from_millis(wait);
    while std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if rv_sent(irc).iter().any(|l| l.starts_with(&format!("NOTICE {nick} "))) { return true; }
    }
    false
}
fn clock_lines(events: &[ServerEvent]) -> usize {
    r4_messages(events).iter().filter(|(_, text)| text.starts_with("🕒") && text.contains("clock")).count()
}

/// FB2-5-7: the time check stays where it protects something. Right after a live registration
/// (a bouncer plays back what it kept), a key request with an old time is not answered; one
/// with a current time is. Later an old time means the clocks differ: the request is answered
/// and the user told once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_request_played_back_at_connect_is_still_not_answered() {
    let user = "fb257fix";
    let (state, conn, mut irc, tmp) = account(user, "me", r3s_on()).await;
    let mut seen = state.user_subscribe(user);
    r3s_feed(&state, user, &conn, &[":irc.example.net 001 me :Welcome".to_string()]).await;
    let _ = rv_sent(&mut irc);
    let req = |nick: &str, n: u32, tag: String| format!("@time={tag} :{nick}!u@{nick}.example PRIVMSG me :\x01CRYPTIRC 1 Q {n:032x} PQ F1\x01");
    r3s_feed(&state, user, &conn, &[req("oldtimer", 1, tag_ago(3600))]).await;
    assert!(!answered(&mut irc, "oldtimer", 2000).await, "an hour-old request played back at connect gets nothing");
    r3s_feed(&state, user, &conn, &[req("fresh", 2, tag_ago(2))]).await;
    assert!(answered(&mut irc, "fresh", 6000).await, "a current one is answered");
    assert_eq!(clock_lines(&r4_events(&mut seen)), 0, "nothing said about clocks in that window");
    // An IRC session this web process attached to (no live 001 seen): an old time is a clock
    // difference. Answered, and the user is told once a day per network.
    crate::e2e_bridge::forget_answers_for_test(&mut *conn.lock().await);
    conn.lock().await.reset_irc_session();
    { let mut c = conn.lock().await; c.connected = true; c.registered = true; }
    r3s_feed(&state, user, &conn, &[req("skewed", 3, tag_ago(300))]).await;
    assert!(answered(&mut irc, "skewed", 6000).await, "answered");
    crate::e2e_bridge::forget_answers_for_test(&mut *conn.lock().await);
    r3s_feed(&state, user, &conn, &[req("skewed2", 4, tag_ago(300))]).await;
    assert!(answered(&mut irc, "skewed2", 6000).await);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let events = r4_events(&mut seen);
    assert_eq!(clock_lines(&events), 1, "one line, not one per request");
    let text = r4_messages(&events).into_iter().map(|(_, t)| t).find(|t| t.starts_with("🕒")).unwrap();
    assert!(text.contains("about 5 minute"), "{text}");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FB2-5-1: people on the allow list, and people the user wrote to, are served over this
/// server as over IRC; the HTTP route and older pages (no network, no nick) are refused while
/// PM protection is on anywhere, and served while it is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_server_requests_follow_the_irc_rule() {
    let (victim, attacker) = ("fb251fix-victim", "fb251fix-mallory");
    let prefs = crate::notifications::NotifPrefsPatch {
        pm_protect: Some(crate::notifications::PmProtect { enabled: true, cooldown_hours: 24, deliver_first: true, allow: vec!["Friend".into()], off: false }),
        ..r3s_on()
    };
    let (state, _conn, _irc, tmp) = account(victim, "bob", prefs).await;
    let local = |nick: &'static str| { let state = state.clone(); async move {
        crate::e2e_bridge::local_request_known(&state, victim, NET_V, nick, &format!("local:{attacker}")).await } };
    assert_eq!(local("mallory").await, None, "a stranger is refused");
    assert_eq!(local("friend").await, Some(true), "the allow list is served, as a known contact");
    crate::irc::log_own_line(&state, victim, NET_V, "carol", chrono::Utc::now().timestamp(), "bob", "hi carol", "privmsg").await;
    assert_eq!(local("carol").await, Some(true), "someone the user wrote to is served");
    assert_eq!(crate::e2e_bridge::local_request_known(&state, victim, "", "", "").await, None, "no network: refused while PM protection is on");
    // A network of its own with protection off does not make "nobody known" safe elsewhere.
    let (state2, _c2, _i2, tmp2) = account("fb251fix-off", "bob", r3s_on()).await;
    assert_eq!(crate::e2e_bridge::local_request_known(&state2, "fb251fix-off", "", "", "").await, Some(false), "protection off: served, as a stranger");
    assert_eq!(crate::e2e_bridge::local_request_known(&state2, "fb251fix-off", NET_V, "mallory", "local:x").await, Some(false));
    // The HTTP route asks that question before it takes a one-time prekey.
    let src = include_str!("../../main.rs");
    let route = &src[src.find(concat!("async fn route_e2e_get_", "bundle(")).unwrap()..];
    let route = &route[..route.find("\n}\n").unwrap()];
    let gate = route.find("e2e_bridge::local_request_known(&state, &safe, \"\", \"\", \"\")").expect("the route checks PM protection");
    assert!(gate < route.find("fetch_bundle(").unwrap());
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_dir_all(&tmp2);
}
