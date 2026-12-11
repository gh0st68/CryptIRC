//! FBL-5-1, reproduced with what existed before the fix (this file also runs against 0.5.49,
//! where it fails).

use super::*;

/// FBL-5-1: answers to requesters the account doesn't know may start one new conversation
/// per 30 seconds, and that one slot was shared by everyone and keyed by nick only. One IRC
/// user, on one connection, who asks again under a new nick as soon as the gate opens, took
/// every slot: everybody else's first key request was dropped without an answer, and their
/// CryptIRC told them the user "may not use CryptIRC".
#[test]
fn fbl_5_1_one_host_rotating_nicks_cannot_keep_other_strangers_out() {
    let mut bridge = Bridge::default();
    let start = Instant::now();
    let mut rotation = 0u32;
    let (mut attacker_answers, mut others_asked, mut others_answered) = (0, 0, 0);
    for second in 0..600u64 {
        let now = start + Duration::from_secs(second);
        // The attacker asks every second under its current nick and takes a new one as soon
        // as it was answered (a nick change every 30 s is within every network's limits).
        let nick = format!("ghost{rotation}");
        let fresh = !bridge.answer_targets.iter().any(|(n, _, _)| n == &nick);
        if fresh && bridge.admit_ctcp("attacker.example", &nick, false, true, now, || false) != KeyAnswer::Drop {
            attacker_answers += 1;
            bridge.release_keys_slot("attacker.example", &nick);
            rotation += 1;
        }
        // Someone else's first request, about every minute and a half, each from their own host.
        if second >= 100 && second % 97 == 3 {
            others_asked += 1;
            let nick = format!("person{second}");
            let answer = bridge.admit_ctcp(&format!("home{second}.example"), &nick, false, true, now, || false);
            if answer != KeyAnswer::Drop { others_answered += 1; bridge.release_keys_slot(&format!("home{second}.example"), &nick); }
        }
    }
    assert!(others_asked >= 5 && attacker_answers >= 1);
    assert_eq!(others_answered, others_asked, "every other requester is answered ({attacker_answers} answers went to the rotating host)");
}
