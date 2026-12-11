//! Second Fable audit, area 5: the history-look budget per requester host (FB2-5-5) and the
//! time after a live registration in which old key requests are still dropped (FB2-5-7).

use super::*;

/// FB2-5-5: one requester host may use two looks into the history a minute; the others keep
/// theirs (16 a minute for everyone, which only bounds the work).
#[test]
fn one_host_cannot_use_up_the_history_looks() {
    let (user, conn) = ("fb255-book", "c-fb255");
    let now = Instant::now();
    for i in 0..TALK_PROBES_PER_HOST { assert_eq!(talk_book_says(user, conn, &format!("ghost{i}"), "flood.example", now), None); }
    for i in 0..20 { assert_eq!(talk_book_says(user, conn, &format!("ghost-more{i}"), "flood.example", now), Some(false), "that host's looks are used up"); }
    assert_eq!(talk_book_says(user, conn, "carol", "carol.example", now), None, "someone else still gets a look");
    for i in 0..TALK_PROBES_PER_MIN - TALK_PROBES_PER_HOST - 1 {
        assert_eq!(talk_book_says(user, conn, &format!("p{i}"), &format!("h{i}.example"), now), None);
    }
    assert_eq!(talk_book_says(user, conn, "late", "late.example", now), Some(false), "all hosts together: TALK_PROBES_PER_MIN");
    assert_eq!(talk_book_says(user, conn, "late", "late.example", now + Duration::from_secs(61)), None);
}

/// FB2-5-7: old key requests are dropped only in the time after a live registration.
#[test]
fn old_key_requests_are_dropped_only_right_after_registering() {
    let mut bridge = Bridge::default();
    // (Round 2: both times are when irc-core read the line, not when this process got to it.)
    let now = chrono::Utc::now().timestamp();
    assert!(bridge.settled(now), "attached to a session that was already running");
    bridge.live_since = Some(now);
    assert!(!bridge.settled(now + 60));
    assert!(bridge.settled(now + CTCP_SETTLE.as_secs() as i64));
}

/// Round 2 (review item 6): the once-a-day memory of clock notices was full at 4096
/// (user, connection) entries and then showed nothing to anyone for a day. Now the oldest
/// entry gives way.
#[test]
fn many_accounts_cannot_hide_the_clock_notice_from_others() {
    let mut shown = HashMap::new();
    let now = Instant::now();
    for i in 0..CLOCK_NOTICES_MAX { assert!(clock_notice_due(&mut shown, format!("u{i}"), now + Duration::from_millis(i as u64))); }
    assert!(!clock_notice_due(&mut shown, "u7".into(), now + Duration::from_secs(10)), "once a day each");
    assert!(clock_notice_due(&mut shown, "carol".into(), now + Duration::from_secs(10)), "full: a new one is still told");
    assert_eq!(shown.len(), CLOCK_NOTICES_MAX);
    assert!(!shown.contains_key("u0"), "the oldest gave way");
    assert!(clock_notice_due(&mut shown, "u7".into(), now + CLOCK_NOTICE_GAP + Duration::from_secs(1)), "a day later again");
}
