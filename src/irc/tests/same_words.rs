//! "The same words were sent again later. React to the newer message." on a message said once
//! (seen on a phone). The browser reacts by the message's IRC msgid when it knows
//! it, and by its CryptIRC text reference when it does not (it forgot the msgid, or the line
//! arrived while the vault was locked). The server knew the msgid and compared the two names as
//! strings, so it took the one message for two and refused. A real repeat is still refused.

use super::*;

const NET: &str = "5d6e7f80-91a2-4b3c-8d4e-5f60718293a4";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_said_once_is_never_refused_as_said_again() {
    let user = "same-words";
    let (state, _, tmp) = r3s_setup(user, r3s_on()).await;
    state.auth.register(user, "", "TestOnly-Password-91!", None, false).await.unwrap();
    let conn = r3s_conn(&state, user, NET);
    let mut irc = rv_linked(&conn).await;
    let now = chrono::Utc::now();
    let at = |minutes: i64| (now - chrono::Duration::minutes(minutes)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let feed = |line: String| { let (state, conn) = (&state, &conn); async move {
        dispatch_line(state, user, NET, conn, &line, false, false, now.timestamp()).await.unwrap();
    } };
    let words = "sure, on it";
    feed(format!("@msgid=M1;time={} :peggy!u@h PRIVMSG #chat :{words}", at(5))).await;
    // Its msgid is stored for this conversation (as on a live server, before anyone reacts).
    for _ in 0..200 {
        if state.logger.reaction_anchors(user, NET, "#chat").await.values().any(|(r, _)| r == "M1") { break; }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let text_ref = crate::reactions::text_reference("peggy", "privmsg", words);
    let react = |reference: &str| crate::reactions::ReactionSend::Plain {
        reference: reference.into(), emoji: "👍".into(), remove: false, text: Some(words.into()), author: Some("peggy".into()),
    };
    let send = |reference: String| { let state = &state; let reaction = react(&reference); async move {
        crate::reactions::send(state, user, NET, "#chat", uuid::Uuid::new_v4().to_string(), reaction, false,
            crate::plain_guard::SendFrom::Browser).await
    } };
    let quoted = format!("peggy's \"{words}\"");

    // The browser names it by its text reference: the same message, sent.
    assert_eq!(send(text_ref.clone()).await, Ok(()), "the message said once, by its text reference");
    assert!(rv_sent(&mut irc).iter().any(|line| line.starts_with("PRIVMSG #chat :\x01ACTION ") && line.contains(&quoted)));
    // By its msgid: sent too.
    let take_back = crate::reactions::ReactionSend::Plain {
        reference: "M1".into(), emoji: "👍".into(), remove: true, text: Some(words.into()), author: Some("peggy".into()),
    };
    assert_eq!(crate::reactions::send(&state, user, NET, "#chat", uuid::Uuid::new_v4().to_string(), take_back, false,
        crate::plain_guard::SendFrom::Browser).await, Ok(()), "by its msgid");
    assert_eq!(rv_sent(&mut irc).len(), 1);

    // peggy says it again: a reaction to the first one would land on the second for everyone
    // else, so the first one (by its msgid) is refused.
    feed(format!("@msgid=M2;time={} :peggy!u@h PRIVMSG #chat :{words}", at(1))).await;
    assert_eq!(send("M1".into()).await, Err("The same words were sent again later. React to the newer message."));
    assert_eq!(send("M2".into()).await, Ok(()), "the newer one");
    // Other words with the same first 60 characters are another message, also by text reference.
    let long = |end: &str| format!("{} {end}", "the quick brown fox jumps over the lazy dog again and again".repeat(2));
    feed(format!("@msgid=M3;time={} :peggy!u@h PRIVMSG #chat :{}", at(1), long("first"))).await;
    feed(format!("@msgid=M4;time={} :peggy!u@h PRIVMSG #chat :{}", at(0), long("second"))).await;
    let older = crate::reactions::ReactionSend::Plain {
        reference: crate::reactions::text_reference("peggy", "privmsg", &long("first")), emoji: "👍".into(), remove: false,
        text: Some(long("first")), author: Some("peggy".into()),
    };
    assert_eq!(crate::reactions::send(&state, user, NET, "#chat", uuid::Uuid::new_v4().to_string(), older, false,
        crate::plain_guard::SendFrom::Browser).await, Err("The same words were sent again later. React to the newer message."));
    let _ = std::fs::remove_dir_all(&tmp);
}
