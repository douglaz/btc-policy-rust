//! `retire plan` and the check of a successor, from sealed folders alone.

use super::*;
use crate::submit::tests::Desk;
use policy_crypto::rev5::Key;
use serde_json::{json, Value};

/// A vault without coins that shares no key with another one. The keys of Recovery are the same in every test vault.
pub(crate) fn fresh() -> Desk {
    Desk::with(&[], &|spec| {
        let keys = [(); 3].map(|()| hex::encode(Key::generate().unwrap().public_key()));
        spec["recovery_pubkeys"] = json!(keys);
    })
}

#[test]
fn a_plan_states_the_limits_and_a_successor_is_no_weaker_and_shares_no_key() {
    let (old, next) = (Desk::new(&[]), fresh());
    let (folder, record) = (next.path("vault/sealed"), old.path("record"));
    let args = ["retire", "plan", "--balance", "250000001", "--successor", &folder, "--record", &record];
    let (status, out, err) = old.run(&args, "", ("", ""));
    assert_eq!(status, 0, "{err}");
    // 50000000 sat for each spend, 100000000 in 172800 s.
    assert!(out.contains("250000001 sat needs 6 spend(s) or more in 3 window(s) or more, so 345600 s (4 d "), "{out}");
    assert!(out.contains("No way moves the whole vault and leaves it in use. With fewer than 2 guardians"), "{out}");
    assert!(out.contains("None of its 11 keys belongs to this vault. The keys of its Hot wallet 0 and "), "{out}");
    // The lock of 30375 units of 512 s.
    assert!(out.contains("wait 15552000 s (180 d "), "{out}");
    let text = std::fs::read_to_string(&record).unwrap();
    let kept: Value = serde_json::from_str(&text).unwrap();
    assert!(out.contains(kept["routes"].as_str().unwrap()) && kept["balance"] == 250_000_001);
    let ids = [&kept["predecessor"], &kept["successor"]].map(|vault| vault["wallet_id"].as_str().unwrap());
    assert_eq!(ids, [&old.live.manifest.wallet_id, &next.live.manifest.wallet_id]);
    assert!(old.asked("getblockchaininfo") == 0 && old.seen.lock().unwrap().is_empty());
    let (status, _, err) = old.run(&args, "", ("", ""));
    assert!(status == 1 && err.contains("exists already"), "{err}");
    assert_eq!(std::fs::read_to_string(&record).unwrap(), text);
    assert_eq!(old.run(&["retire", "plan", "--balance", "x"], "", ("", "")).0, 2);

    let refused = |reason: &str, change: &dyn Fn(&mut Live)| {
        let mut live = Live::read(Path::new(&old.path("vault/sealed"))).unwrap();
        change(&mut live);
        let found = successor(&live, Path::new(&folder)).unwrap_err();
        assert!(found.contains(reason), "{found}");
    };
    let new = &next.live;
    refused("another network", &|old| old.manifest.network = "signet".into());
    refused("this vault itself", &|old| old.manifest.wallet_id = new.manifest.wallet_id.clone());
    refused("its recovery timelock is ", &|old| old.checked.vault.recovery_lock += 1);
    refused("it is a 2-of-3 vault, and this one is 2-of-4", &|old| old.manifest.n = 4);
    refused("it is a 2-of-3 vault, and this one is 3-of-3", &|old| old.manifest.t = 3);
    let same = |old: &mut Live| old.checked.vault.script.user_pubkey = new.checked.vault.script.user_pubkey;
    refused("its user key is the user key of this vault", &same);
    refused("its coordinator key is the coordinator key", &|old| old.checked.coordinator = new.checked.coordinator);
    // A key counts as used whatever it was used for.
    let moved = |old: &mut Live| old.checked.vault.recovery_keys[2] = new.checked.channel_keys[1];
    refused("its channel key of guardian 1 is the recovery key 2 of this vault", &moved);
    refused("its recovery key 0 is the signing key of guardian 0", &|old| {
        old.checked.signing_keys[0] = new.checked.vault.recovery_keys[0];
    });
    // So does a key of a wallet, at the last index as at the first. Index 1 is the last one here.
    let hot = wallets(new).unwrap().remove(0).keys;
    assert_eq!(hot.len(), 2);
    refused("its Hot wallet 0 key is the user key of this vault", &|old| old.checked.vault.script.user_pubkey = hot[1]);
    let user = format!("wpkh({})", hex::encode(new.checked.vault.script.user_pubkey));
    refused("its user key is the Hot wallet 0 key of this vault", &|old| {
        old.manifest.hot_allowlist = vec![user.clone()];
    });
    refused("its escape wallet key is the Hot wallet 0 key of this vault", &|old| {
        old.manifest.hot_allowlist = vec![new.manifest.escape_descriptor.clone()];
        old.manifest.escape_descriptor = format!("wpkh({})", hex::encode(Key::generate().unwrap().public_key()));
    });

    // Two Hot wallets of a vault can share a key. Both stay, unless the key is the vault's own as well.
    let twin = |spec: &mut Value| {
        let first = spec["hot_allowlist"][0].as_str().unwrap().to_owned();
        spec["hot_allowlist"] = json!([first.replacen("wpkh", "pkh", 1), first]);
    };
    let mut two = Desk::with(&[], &twin);
    let after = Desk::with(&[], &|spec| {
        twin(spec);
        spec["recovery_pubkeys"] = json!([(); 3].map(|()| hex::encode(Key::generate().unwrap().public_key())));
    });
    let after = after.path("vault/sealed");
    let (_, check) = successor(&two.live, Path::new(&after)).unwrap();
    assert!(check.contains("The keys of its Hot wallet 0 and Hot wallet 1 and escape wallet"), "{check}");
    two.live.checked.vault.script.user_pubkey = hot[1];
    let found = successor(&two.live, Path::new(&after)).unwrap_err();
    assert!(found.contains("its Hot wallet 0 key is the user key of this vault"), "{found}");

    // An empty Hot allowlist leaves one way (`POL-17`).
    let cold = Desk::with(&[], &|spec| spec["hot_allowlist"] = json!([]));
    let (status, out, err) = cold.run(&["retire", "plan", "--balance", "5"], "", ("", ""));
    assert_eq!(status, 0, "{err}");
    assert!(out.contains("No Hot spend exists in this vault") && !out.contains("spend(s)"), "{out}");
    let (_, check) = successor(&cold.live, Path::new(&folder)).unwrap();
    assert!(check.contains("The keys of its escape wallet are not compared"), "{check}");
}
