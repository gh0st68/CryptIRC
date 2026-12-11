//! FBL-1-5, reproduced with what existed before the fix (this file also runs against 0.5.49,
//! where it fails).

use super::*;

fn tmpdir() -> String {
    let d = std::env::temp_dir().join(format!("cryptirc-fbl-f-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d.to_string_lossy().into_owned()
}

/// A published bundle and `n` one-time prekeys for `user`.
pub(super) fn plant_bundle(dir: &str, user: &str, n: u32) {
    let base = std::path::Path::new(dir).join("e2e").join(user);
    std::fs::create_dir_all(base.join("otpk")).unwrap();
    let bundle = KeyBundle {
        identity_sign_key: "sig".into(), identity_dh_key: "dh".into(),
        signed_prekey: SignedPrekey { key_id: 1, public_key: "spk".into(), signature: "s".into() },
        one_time_prekeys: vec![], pq_prekey: None,
    };
    std::fs::write(base.join("bundle.json"), serde_json::to_string(&bundle).unwrap()).unwrap();
    for i in 0..n {
        let key = OneTimePrekey { key_id: i, public_key: format!("opk{i}") };
        std::fs::write(base.join("otpk").join(format!("{i}.json")), serde_json::to_string(&key).unwrap()).unwrap();
    }
}

/// FBL-1-5: another account on this server asks for the victim's bundle over the WebSocket
/// twice a minute. Only the per-minute budgets applied to it, so the victim's pool of 20
/// was empty after ten minutes and every real first contact got no one-time prekey until
/// the victim came back online.
#[tokio::test]
async fn fbl_1_5_one_account_cannot_drain_an_offline_users_one_time_prekeys() {
    let dir = tmpdir();
    let store = E2EStore::new(&dir);
    plant_bundle(&dir, "victim", 20);
    // Ten minutes: each minute the per-minute windows start again.
    for _minute in 0..10 {
        for _ in 0..2 { assert!(store.fetch_bundle("victim", "mallory").await.is_some(), "always a bundle, with or without a one-time prekey"); }
        store.otpk_pair_rate.clear();
        store.otpk_consume_rate.clear();
    }
    let left = store.otpk_count("victim").await;
    assert!(left >= 15, "one account took {} of 20 one-time prekeys in ten minutes", 20 - left);
    // The next real first contacts still get one each.
    for who in ["alice", "bob", "carol"] {
        assert!(store.fetch_bundle("victim", who).await.unwrap().one_time_prekey.is_some(), "{who}");
    }
    let _ = std::fs::remove_dir_all(dir);
}
