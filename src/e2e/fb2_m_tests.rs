//! FB2-5-2, reproduced with what existed before the fix (this file also runs against the tree
//! before it, where it fails).

use super::*;

/// FB2-5-2: "another account on the same CryptIRC server can take at most three of your
/// one-time keys a day" counted the requester by the text of its route: over the WebSocket
/// the account's name, over GET /e2e/bundle `@http:` and its name. One account took three on
/// each.
#[tokio::test]
async fn fb2_5_2_one_account_is_one_requester_on_every_route() {
    let dir = std::env::temp_dir().join(format!("cryptirc-fb2-m-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.to_string_lossy().into_owned();
    let store = E2EStore::new(&dir);
    super::fbl_f_tests::plant_bundle(&dir, "victim", 20);
    let mut taken = 0;
    // A day of it: each minute the per-minute windows start again.
    for _minute in 0..10 {
        for requester in ["mallory", "@http:mallory"] {
            for _ in 0..2 {
                if store.fetch_bundle("victim", requester).await.unwrap().one_time_prekey.is_some() { taken += 1; }
            }
        }
        store.otpk_pair_rate.clear();
        store.otpk_consume_rate.clear();
    }
    assert_eq!(taken, 3, "one account, over the WebSocket and the HTTP route together");
    // Other accounts and IRC hosts keep their own budgets.
    assert!(store.fetch_bundle("victim", "alice").await.unwrap().one_time_prekey.is_some());
    assert!(store.fetch_bundle("victim", "@http:carol").await.unwrap().one_time_prekey.is_some());
    assert!(store.fetch_bundle("victim", "@irc:host.example").await.unwrap().one_time_prekey.is_some());
    let _ = std::fs::remove_dir_all(dir);
}
