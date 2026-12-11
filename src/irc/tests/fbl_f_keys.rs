//! FBL-5-2 … FBL-5-5 and FBL-5-7: the audit's failures in the key exchange over IRC,
//! reproduced with real IRC lines. Every test here uses only what existed before the fix,
//! so the same file run against 0.5.49 fails on the assertion that states the finding.

use super::*;
use crate::ServerEvent;

const NET: &str = "5f0d1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5c";
const ID: &str = "0123456789abcdef0123456789abcdef";

fn key(nick: &str) -> String { format!("@{NET}:{nick}") }

/// An account with one registered connection whose lines reach `irc` (as irc-core would get them).
async fn setup(user: &str) -> (crate::AppState, Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    let conn = r3s_conn(&state, user, NET);
    conn.lock().await.e2e_bridge.pacer.learn("ergo-v2.14.0");
    let irc = rv_linked(&conn).await;
    (state, conn, irc, tmp)
}

/// FBL-5-7: every PRIVMSG / NOTICE starting with the CTCP name was consumed, for any target:
/// text for a channel written that way was never shown or logged for CryptIRC users.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_5_7_only_key_exchange_lines_for_this_user_are_consumed() {
    let user = "fbl57";
    let (state, conn, _irc, tmp) = setup(user).await;
    let mut rx = state.user_subscribe(user);
    let seen = |events: &[ServerEvent]| events.iter().filter(|e| matches!(e, ServerEvent::IrcMessage { .. } | ServerEvent::CtcpRequest { .. })).count();
    // To a channel: handled like any other CTCP there (reported to the user), not swallowed.
    r3s_feed(&state, user, &conn, &[":mallory!u@host.example PRIVMSG #chan :\x01CRYPTIRC hidden text for the channel".to_string()]).await;
    let events = r4_events(&mut rx);
    assert!(events.iter().any(|e| matches!(e, ServerEvent::CtcpRequest { from, command, .. } if from == "mallory" && command == "CRYPTIRC")), "{events:?}");
    r3s_feed(&state, user, &conn, &[format!(":mallory!u@host.example PRIVMSG #chan :\x01CRYPTIRC 1 Q {ID} PQ\x01"),
        ":mallory!u@host.example NOTICE #chan :\x01CRYPTIRC also hidden\x01".to_string(),
        ":mallory!u@host.example PRIVMSG me :\x01CRYPTIRC not a key request\x01".to_string()]).await;
    assert_eq!(seen(&r4_events(&mut rx)), 3, "each is handled like any other line");
    // A real key request to this user is still consumed (and answered: this account has no keys yet).
    r3s_feed(&state, user, &conn, &[format!(":alice!u@host.example PRIVMSG me :\x01CRYPTIRC 1 Q {ID} PQ\x01")]).await;
    assert_eq!(seen(&r4_events(&mut rx)), 0);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A key request from `nick`; the lines sent to them within `wait` ms.
async fn ask(state: &crate::AppState, user: &str, conn: &Arc<Mutex<IrcConnection>>, irc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>,
             nick: &str, host: &str, n: u32, wait: u64) -> Vec<String> {
    let line = format!(":{nick}!u@{host} PRIVMSG me :\x01CRYPTIRC 1 Q {n:032x} PQ\x01");
    dispatch_line(state, user, NET, conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
    let mut got = Vec::new();
    let until = std::time::Instant::now() + std::time::Duration::from_millis(wait);
    while std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        got.extend(rv_sent(irc));
        if !got.is_empty() { break; }
    }
    got.into_iter().filter(|l| l.starts_with(&format!("NOTICE {nick} "))).collect()
}

/// FBL-5-3: PM protection is on in the account's settings, the vault is locked, push is off
/// and nothing recorded the setting yet: "unknown" counted as "off", so a stranger's key
/// request was answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_5_3_unknown_pm_protection_leaves_a_strangers_key_request_unanswered() {
    let user = "fbl53";
    let (state, conn, mut irc, tmp) = setup(user).await;
    state.notifier.update_prefs(user, crate::notifications::NotifPrefsPatch { enabled: Some(false), ..Default::default() }, || true).await.unwrap();
    // The settings exist but can't be read (as with a locked vault), and no pmguard record exists.
    let path = crate::user_secret_path(&state, user, crate::UserSecretSlot::Preferences).with_extension("json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "sealed").unwrap();
    assert!(crate::preferences::load(&state, user).await.is_err());
    assert!(ask(&state, user, &conn, &mut irc, "stranger", "s.example", 1, 2500).await.is_empty(), "a stranger gets no answer while the setting is unknown");
    // Someone the account knows is still answered.
    state.e2e_store.store_session(user, &key("friend"), "e2e3.session").await.unwrap();
    assert_eq!(ask(&state, user, &conn, &mut irc, "friend", "f.example", 2, 6000).await.len(), 1);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FBL-5-2: three nicks on a contact's host use up that host's "wants to encrypt" prompts;
/// the contact's own request then showed nothing for a day.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_5_2_other_nicks_on_a_contacts_host_cannot_use_up_the_contacts_prompt() {
    let user = "fbl52";
    let (state, conn, mut irc, tmp) = setup(user).await;
    let mut rx = state.user_subscribe(user);
    for nick in ["evil1", "evil2", "evil3"] {
        let _ = crate::e2e_bridge::record_prompt(&state, user, NET, nick, nick.to_string(), "irc:shared.example",
            crate::e2e_bridge::PromptNotify::Ctcp { id: ID.into() });
    }
    // carol, whom the user writes to, reaches IRC through the same host.
    crate::irc::log_own_line(&state, user, NET, "carol", chrono::Utc::now().timestamp(), "me", "hi carol", "privmsg").await;
    let _ = r4_events(&mut rx);
    let answer = ask(&state, user, &conn, &mut irc, "carol", "shared.example", 7, 6000).await;
    assert!(answer.len() == 1 && answer[0].ends_with("setup\x01"), "{answer:?}");
    let prompted = r4_events(&mut rx).iter().any(|e| matches!(e, ServerEvent::E2EEncryptRequest { nick, .. } if nick == "carol"));
    assert!(prompted, "the contact's request is shown: Turn on / Not now");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A published bundle with `n` one-time prekeys, and automatic encryption on.
async fn publish(state: &crate::AppState, user: &str, n: u32) {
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
    state.e2e_store.update_dm_policy(user, crate::e2e::DmPolicyChange { enabled: Some(true), asked: Some(true), ..Default::default() }).await.unwrap();
}

/// FBL-5-4: four IRC hosts use up the ten one-time prekeys a day that all requesters over
/// IRC share; a contact restarting a chat that day then got none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_5_4_strangers_cannot_use_up_a_contacts_one_time_prekey() {
    let user = "fbl54";
    let (state, conn, mut irc, tmp) = setup(user).await;
    publish(&state, user, 20).await;
    // Ten requests from other IRC hosts (four hosts over a few minutes do the same: 3 + 3 + 3 + 1).
    let mut taken = 0;
    while state.e2e_store.fetch_bundle(user, &format!("@irc:host{taken}.example")).await.unwrap().one_time_prekey.is_some() { taken += 1; }
    assert_eq!(taken, 10, "the shared IRC budget is used up");
    let left = state.e2e_store.otpk_count(user).await;
    // bob has an encrypted chat with this account and restarts it.
    state.e2e_store.store_session(user, &key("bob"), "e2e3.session").await.unwrap();
    assert!(!ask(&state, user, &conn, &mut irc, "bob", "bobs.example", 3, 6000).await.is_empty());
    assert_eq!(state.e2e_store.otpk_count(user).await, left - 1, "the contact's bundle carries a one-time prekey");
    let _ = std::fs::remove_dir_all(&tmp);
}

/// FBL-5-5: anyone's key request is answered by itself (encryption on, PM protection off)
/// with the account-wide identity keys, and nothing told the user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fbl_5_5_the_user_is_told_when_someone_unknown_was_sent_their_keys() {
    let user = "fbl55";
    let (state, conn, mut irc, tmp) = setup(user).await;
    publish(&state, user, 5).await;
    let mut rx = state.user_subscribe(user);
    assert!(!ask(&state, user, &conn, &mut irc, "prober", "p.example", 4, 6000).await.is_empty(), "keys are sent, as before");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let told: Vec<String> = r4_messages(&r4_events(&mut rx)).into_iter().map(|(_, text)| text).filter(|t| t.contains("asked for your encryption keys")).collect();
    assert_eq!(told.len(), 1, "one line in the status window");
    assert!(told[0].contains("prober") && told[0].contains("PM protection") && told[0].contains("same on all your networks"), "{}", told[0]);
    let _ = std::fs::remove_dir_all(&tmp);
}
