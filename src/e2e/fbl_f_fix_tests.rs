//! The one-time prekey budgets after FBL-1-5 and FBL-5-4 (uses names the fix added).

use super::*;
use super::fbl_f_tests::plant_bundle;

fn tmpdir() -> String {
    let d = std::env::temp_dir().join(format!("cryptirc-fbl-f-otpk-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d.to_string_lossy().into_owned()
}
fn next_minute(store: &E2EStore) { store.otpk_pair_rate.clear(); store.otpk_consume_rate.clear(); }
async fn takes(store: &E2EStore, requester: &str) -> bool {
    store.fetch_bundle("victim", requester).await.unwrap().one_time_prekey.is_some()
}

/// FBL-1-5: the daily budget is per requesting account and per target: one account cannot
/// take more, and what it took does not count against anyone else or against another target.
#[tokio::test]
async fn an_accounts_daily_budget_is_its_own() {
    let dir = tmpdir();
    let store = E2EStore::new(&dir);
    plant_bundle(&dir, "victim", 40);
    plant_bundle(&dir, "other", 5);
    let mut mallory = 0;
    for _ in 0..12 { if takes(&store, "mallory").await { mallory += 1; } next_minute(&store); }
    assert_eq!(mallory, OTPK_DAILY_MAX_PER_REQUESTER as usize);
    assert!(store.fetch_bundle("other", "mallory").await.unwrap().one_time_prekey.is_some(), "another target has its own count");
    // Twenty other accounts each still get theirs: accounts share no daily cap, so one
    // account (or a few) can never use up what the others get.
    let mut others = 0;
    for i in 0..20 { if takes(&store, &format!("user{i}")).await { others += 1; } next_minute(&store); }
    assert_eq!(others, 20);
    // The window ends: served again. (Not checked on a machine that has been up for less than a day.)
    if let Some(yesterday) = Instant::now().checked_sub(OTPK_BRIDGE_WINDOW + Duration::from_secs(1)) {
        for mut entry in store.otpk_daily_pair_rate.iter_mut() { entry.value_mut().0 = yesterday; }
        assert!(takes(&store, "mallory").await);
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// FBL-5-4: requesters the account knows have a reserve that strangers cannot touch, per
/// (nick, host); once it is used up they share the IRC budget like everyone else, so IRC as
/// a whole can never take more than budget + reserve a day.
#[tokio::test]
async fn a_known_contact_has_a_reserve_strangers_cannot_use_up() {
    let dir = tmpdir();
    let store = E2EStore::new(&dir);
    plant_bundle(&dir, "victim", 40);
    let known = |nick: &str, host: &str| format!("{OTPK_IRC_KNOWN_PREFIX}{nick}!{host}");
    // Strangers use up the shared budget (ten hosts, one each).
    let mut strangers = 0;
    for i in 0..15 { if takes(&store, &format!("@irc:s{i}.example")).await { strangers += 1; } }
    assert_eq!(strangers, OTPK_BRIDGE_MAX_PER_TARGET_WINDOW as usize);
    // Two contacts behind one host (a shared CryptIRC server, hosts may contain '/').
    assert!(takes(&store, &known("bob", "user/shared")).await && takes(&store, &known("carol", "user/shared")).await);
    next_minute(&store);
    // One contact: at most the per-requester daily budget from the reserve.
    let mut bob = 1;
    for _ in 0..6 { if takes(&store, &known("bob", "user/shared")).await { bob += 1; } next_minute(&store); }
    assert_eq!(bob, OTPK_DAILY_MAX_PER_REQUESTER as usize);
    // The reserve itself is bounded; past it a contact is on the (used up) shared budget.
    let mut reserve = bob + 1;
    for i in 0..10 { if takes(&store, &known(&format!("friend{i}"), "f.example")).await { reserve += 1; } next_minute(&store); }
    assert_eq!(reserve, OTPK_KNOWN_RESERVE_PER_TARGET_WINDOW as usize);
    assert_eq!(store.otpk_count("victim").await, 40 - (OTPK_BRIDGE_MAX_PER_TARGET_WINDOW + OTPK_KNOWN_RESERVE_PER_TARGET_WINDOW) as usize);
    assert!(OTPK_BRIDGE_MAX_PER_TARGET_WINDOW + OTPK_KNOWN_RESERVE_PER_TARGET_WINDOW < 20, "IRC alone never empties a real pool of about 20");
    // With the shared budget free again, a contact past the reserve draws on its host's share of it.
    let dir2 = tmpdir();
    let store = E2EStore::new(&dir2);
    plant_bundle(&dir2, "victim", 40);
    for i in 0..OTPK_KNOWN_RESERVE_PER_TARGET_WINDOW { assert!(takes(&store, &known(&format!("k{i}"), "k.example")).await); next_minute(&store); }
    assert!(takes(&store, &known("late", "user/late")).await, "the shared budget");
    assert_eq!(store.otpk_daily_pair_rate.get(&("victim".to_string(), "@irc:user/late".to_string())).map(|e| e.1), Some(1));
    for dir in [dir, dir2] { let _ = std::fs::remove_dir_all(dir); }
}
