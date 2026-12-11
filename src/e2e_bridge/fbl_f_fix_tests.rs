//! The key-exchange budgets and filters after the FBL-5 fixes (uses names the fix added).

use super::*;

const ID: &str = "0123456789abcdef0123456789abcdef";

fn stranger(b: &mut Bridge, host: &str, nick: &str, now: Instant) -> KeyAnswer {
    let answer = b.admit_ctcp(host, nick, false, false, now, || false);
    answer
}

/// FBL-5-1: one host's share of the new conversations with strangers, and what stays as it was.
#[test]
fn a_host_gets_a_share_of_the_new_conversations_not_all_of_them() {
    let t0 = Instant::now();
    let at = |s: u64| t0 + Duration::from_secs(s);
    let mut b = Bridge::default();
    // Three new nicks from one host, each past the gap: answered. The fourth is not, for ten minutes.
    for i in 0..NEW_TARGETS_PER_HOST as u64 { assert_eq!(stranger(&mut b, "one.example", &format!("n{i}"), at(i * 31)), KeyAnswer::Serve); }
    assert_eq!(stranger(&mut b, "one.example", "n9", at(200)), KeyAnswer::Drop, "the host's share is used up");
    assert_eq!(stranger(&mut b, "one.example", "n0", at(201)), KeyAnswer::Serve, "a nick already answered is no new conversation");
    assert_eq!(stranger(&mut b, "two.example", "other", at(202)), KeyAnswer::Serve, "another host is not affected");
    assert_eq!(b.admit_ctcp("one.example", "friend", true, false, at(203), || false), KeyAnswer::Serve, "nor is someone the account knows on that host");
    assert_eq!(stranger(&mut b, "one.example", "n9", at(31 * 2 + ANSWER_TARGET_WINDOW.as_secs() + 1)), KeyAnswer::Serve, "and the share comes back");
    // The gap between new conversations with strangers still holds for everyone together
    // (it protects the user's own new chats on the IRC server): two hosts, one slot.
    let mut b = Bridge::default();
    assert_eq!(stranger(&mut b, "a.example", "a", t0), KeyAnswer::Serve);
    assert_eq!(stranger(&mut b, "b.example", "b", at(5)), KeyAnswer::Drop);
    assert_eq!(stranger(&mut b, "b.example", "b", t0 + NEW_TARGET_GAP), KeyAnswer::Serve);
    // A request dropped for the host's share costs nothing and closes nothing.
    let mut b = Bridge::default();
    for i in 0..3u64 { stranger(&mut b, "one.example", &format!("n{i}"), at(i * 31)); }
    let before = (b.answer_targets.len(), b.stranger_starts.len(), b.replies.len());
    for i in 0..50u64 { assert_eq!(stranger(&mut b, "one.example", &format!("x{i}"), at(100 + i)), KeyAnswer::Drop); }
    assert_eq!((b.answer_targets.len(), b.stranger_starts.len(), b.replies.len()), before);
    assert_eq!(stranger(&mut b, "two.example", "other", at(151)), KeyAnswer::Serve);
}

/// FBL-5-2: a contact's prompt is counted on its own, with a reserve beyond the caps that
/// strangers can fill; `record_prompt` says when nobody was asked.
#[test]
fn a_contacts_prompt_has_its_own_budget() {
    let prompt = |nick: &str, host: &str| EncryptPrompt { conn_id: "n1".into(), nick: nick.into(), folded: nick.to_lowercase(), host: host.into(),
        notify: PromptNotify::Ctcp { id: ID.into() }, at: Instant::now() };
    let contact = |nick: &str| format!("{PROMPT_CONTACT}irc:shared.example!{nick}");
    let mut book = PromptBook::default();
    for nick in ["evil1", "evil2", "evil3"] { assert!(book.add(prompt(nick, "irc:shared.example"))); }
    assert!(!book.add(prompt("evil4", "irc:shared.example")), "strangers on one host: three a day, as before");
    assert!(book.add(prompt("carol", &contact("carol"))), "a contact on that host is still shown");
    assert!(book.add(prompt("dave", &contact("dave"))), "and another one");
    // Strangers from many hosts fill the open list and the day: contacts still get through, up to the reserve.
    let mut book = PromptBook::default();
    let strangers = (0..40).filter(|i| book.add(prompt(&format!("s{i}"), &format!("irc:h{i}.example")))).count();
    assert_eq!(strangers, PROMPTS_OPEN_MAX);
    let contacts = (0..40).filter(|i| book.add(prompt(&format!("c{i}"), &contact(&format!("c{i}"))))).count();
    assert_eq!(contacts, PROMPTS_CONTACT_RESERVE);
    // Still one prompt per chat, and "Not now" silences a contact's chat as well.
    let mut book = PromptBook::default();
    assert!(book.add(prompt("carol", &contact("carol"))) && !book.add(prompt("carol", &contact("carol"))));
    assert!(book.take("n1", "carol", false, false).is_some());
    assert!(!book.add(prompt("carol", &contact("carol"))));
}

/// FBL-5-5: the hint is shown once per nick a day and a few times an hour at most.
#[test]
fn the_keys_hint_is_rate_limited() {
    let mut b = Bridge::default();
    let now = Instant::now();
    assert!(b.key_hint_due("prober", now));
    assert!(!b.key_hint_due("prober", now + Duration::from_secs(600)), "once per nick");
    let more = (0..20).filter(|i| b.key_hint_due(&format!("p{i}"), now + Duration::from_secs(*i))).count();
    assert_eq!(more, KEY_HINTS_PER_HOUR - 1, "a few an hour in all");
    assert!(b.key_hint_due("later", now + KEY_HINT_WINDOW + Duration::from_secs(30)));
}

/// FBL-5-7: what counts as a key-exchange line for this user.
#[test]
fn only_well_formed_key_exchange_lines_between_two_people_are_consumed() {
    let c = crate::irc::IrcConnection::for_test("c-57", "Me", "irc.example.net", 6697);
    let request = format!("\x01CRYPTIRC 1 Q {ID} PQ F1\x01");
    let chunk = format!("\x01CRYPTIRC 1 K {ID} 1/3 0123456789abcdef data\x01");
    let status = format!("\x01CRYPTIRC 1 S {ID} setup\x01");
    let ready = format!("\x01CRYPTIRC 1 R {ID}\x01");
    let later = format!("\x01CRYPTIRC 2 X {ID} something new\x01");
    // To us, in the right kind of line.
    assert!(swallows_ctcp(&c, "alice", "me", &request, false, false));
    for answer in [&chunk, &status, &ready] { assert!(swallows_ctcp(&c, "alice", "ME", answer, true, false), "{answer:?}"); }
    assert!(swallows_ctcp(&c, "alice", "me", &later, false, false) && swallows_ctcp(&c, "alice", "me", &later, true, false), "a later format version");
    assert!(swallows_ctcp(&c, "alice", "me", "\x01ERRMSG CRYPTIRC 1 Q :Unknown CTCP\x01", true, false));
    // Our own request to someone, echoed back by the IRC server.
    assert!(swallows_ctcp(&c, "me", "alice", &request, false, false));
    // Not for a channel, not between two other people, not the wrong kind of line.
    for target in ["#chan", "@#chan", "&local"] { assert!(!swallows_ctcp(&c, "alice", target, &request, false, false), "{target}"); }
    assert!(!swallows_ctcp(&c, "me", "#chan", &request, false, false), "our own line to a channel is a channel line");
    assert!(!swallows_ctcp(&c, "alice", "bob", &request, false, false));
    assert!(!swallows_ctcp(&c, "alice", "me", &request, true, false) && !swallows_ctcp(&c, "alice", "me", &status, false, false));
    assert!(!swallows_ctcp(&c, "alice", "me", "\x01ERRMSG CRYPTIRC 1 Q :Unknown CTCP\x01", false, false));
    // Not free text behind the name.
    for text in ["\x01CRYPTIRC anything at all\x01", "\x01CRYPTIRC\x01", &request[..request.len() - 1], "\x01CRYPTIRC 1 Q short PQ\x01",
                 &format!("\x01CRYPTIRC 22 hello-there {ID}\x01"), &format!("\x01CRYPTIRC 2 X {ID} caf\u{e9}\x01"), "\x01"] {
        assert!(!swallows_ctcp(&c, "alice", "me", text, false, false) && !swallows_ctcp(&c, "alice", "me", text, true, false), "{text:?}");
    }
    assert!(is_ctcp_line("\x01CRYPTIRC anything at all\x01"), "still recognised as the CTCP name (the caller asks both)");
}

/// FBL-5-3: no record of the PM protection setting while it can't be read counts as "on".
#[test]
fn unknown_pm_protection_counts_as_on() {
    let unknown = pm_state_unknown();
    assert!(pm_protect_refuses(std::slice::from_ref(&unknown), "any-network", "stranger", false));
    assert!(!pm_protect_refuses(std::slice::from_ref(&unknown), "any-network", "friend", true), "someone the account knows is answered");
    // The push copy's allow list still lets its people through.
    let mut push = crate::notifications::NotifPrefs::default();
    push.pm_protect.allow = vec!["pal".into()];
    assert!(!pm_protect_refuses(&[push.clone(), unknown.clone()], "any-network", "Pal", false));
    assert!(pm_protect_refuses(&[push, unknown], "any-network", "stranger", false));
    // The record is written whenever the settings are readable: at every unlock too.
    let main = include_str!("../main.rs");
    let unlock = &main[main.find("ClientMessage::UnlockVault {").unwrap()..];
    let unlock = &unlock[..unlock.find("ClientMessage::LockVault").unwrap()];
    assert!(unlock.contains(concat!("e2e_bridge::pm_", "copies(&state, username)")));
}
