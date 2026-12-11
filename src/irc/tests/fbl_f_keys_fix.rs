//! FBL-5-2: what only exists with the fix (what became of a request to encrypt a chat).

use super::*;

const NET: &str = "6a1e2b3c-4d5e-4f60-8a9b-1c2d3e4f5a6c";
const ID: &str = "fedcba9876543210fedcba9876543210";

async fn setup(user: &str) -> (crate::AppState, Arc<Mutex<IrcConnection>>, tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, std::path::PathBuf) {
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    let conn = r3s_conn(&state, user, NET);
    conn.lock().await.e2e_bridge.pacer.learn("ergo-v2.14.0");
    let irc = rv_linked(&conn).await;
    (state, conn, irc, tmp)
}

/// FBL-5-2: when the caps leave no room for a prompt, the requester is told "busy" (their
/// CryptIRC says: try again later), not "setup" (which it reads as "they were asked").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_requester_is_not_told_they_were_asked_when_no_prompt_could_be_shown() {
    let user = "fblf-prompt";
    let (state, conn, mut irc, tmp) = setup(user).await;
    let mut n = 0u32;
    let mut ask = |nick: &'static str, host: &'static str| { n += 1; (nick, format!(":{nick}!u@{host} PRIVMSG me :\x01CRYPTIRC 1 Q {n:032x} PQ\x01")) };
    async fn answer(state: &crate::AppState, user: &str, conn: &Arc<Mutex<IrcConnection>>, irc: &mut tokio::sync::mpsc::UnboundedReceiver<cryptirc::ipc::IpcMessage>, (nick, line): (&str, String)) -> Vec<String> {
        crate::e2e_bridge::forget_answers_for_test(&mut *conn.lock().await);
        dispatch_line(state, user, NET, conn, &line, false, false, chrono::Utc::now().timestamp()).await.unwrap();
        let mut got = Vec::new();
        for _ in 0..120 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            got.extend(rv_sent(irc));
            if !got.is_empty() { break; }
        }
        got.into_iter().filter(|l| l.starts_with(&format!("NOTICE {nick} "))).collect()
    }
    // Three strangers on one host: asked. The fourth: not asked, and told so.
    for nick in ["s1", "s2", "s3"] {
        let got = answer(&state, user, &conn, &mut irc, ask(nick, "shared.example")).await;
        assert!(got.len() == 1 && got[0].ends_with("setup\x01"), "{got:?}");
    }
    let got = answer(&state, user, &conn, &mut irc, ask("s4", "shared.example")).await;
    assert!(got.len() == 1 && got[0].ends_with("busy\x01"), "{got:?}");
    assert!(crate::e2e_bridge::open_prompts(user).iter().all(|(_, nick)| nick != "s4"));
    // "Not now" for s1: their next request is answered "setup" (they were asked, and declined).
    assert!(crate::e2e_bridge::take_prompt(user, NET, "s1", false, false).is_some());
    let got = answer(&state, user, &conn, &mut irc, ask("s1", "shared.example")).await;
    assert!(got.len() == 1 && got[0].ends_with("setup\x01"), "{got:?}");
    assert_eq!(crate::e2e_bridge::record_prompt(&state, user, NET, "s2", "s2".into(), "irc:shared.example", crate::e2e_bridge::PromptNotify::Ctcp { id: ID.into() }),
        crate::e2e_bridge::PromptOutcome::Open);
    let _ = std::fs::remove_dir_all(&tmp);
}
