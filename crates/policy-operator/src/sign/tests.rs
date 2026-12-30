//! `test-sign` on what `spend plan` writes and on a Recovery over the same coins.

use crate::recover::tests::{decode, unsigned};
use crate::submit::tests::Desk;
use policy_btc::address::script_of;
use policy_btc::recovery::{Funds, Price};
use policy_btc::rev5::display_prev;
use policy_btc::signer::{Group, Stage};
use policy_crypto::rev5::Key;
use serde_json::json;
use std::rc::Rc;

fn test_sign(desk: &Desk, key: &str, files: &[&str]) -> (u8, String, String) {
    let paths: Vec<_> = files.iter().map(|file| desk.path(file)).collect();
    let key = desk.path(key);
    let mut args = vec!["test-sign", "--key", &key];
    args.extend(paths.iter().flat_map(|path| ["--psbt", path]));
    desk.run(&args, "", ("", ""))
}

fn key_file(desk: &Desk, name: &str, key: &Key) {
    let digits = hex::encode(key.secret_bytes());
    crate::rev5::create_file(&desk.folder.join(name), &(digits + "\n")).unwrap();
}

#[test]
fn a_group_is_signed_as_a_whole_after_it_was_shown() {
    let cold: Vec<_> = (0..3).map(|_| Key::generate().unwrap()).collect();
    let points: Vec<_> = cold.iter().map(|key| hex::encode(key.public_key())).collect();
    let desk = Desk::with(&[(400_000, 280), (700_000, 280)], &|spec| spec["recovery_pubkeys"] = json!(points));
    key_file(&desk, "user", &desk.user);
    let names = cold.iter().zip(["cold-0", "cold-1", "cold-2"]);
    names.for_each(|(key, name)| key_file(&desk, name, key));
    let (status, shown, err) = desk.plan("900000", "plan");
    assert_eq!(status, 0, "{err}");
    let display = shown.split("what this display").next().unwrap();
    let pair = ["plan/hot.psbt", "plan/escape.psbt"];
    let read = |file: &str| std::fs::read(desk.path(file)).unwrap();
    let before = pair.map(read);

    // What is refused is refused before the key is looked for, and no refusal changes a file.
    for (key, files, says, seen) in [
        ("absent", &pair[..1], "refresh", false),
        ("absent", &["plan/hot.psbt", "plan/hot.psbt"], "escape-destination transaction: ", false),
        ("absent", &pair, "the test key ", true),
        ("cold-0", &pair, "not this vault's user key", true),
    ] {
        let (status, out, err) = test_sign(&desk, key, files);
        assert_eq!((status, !out.is_empty()), (1, seen), "{err}");
        assert!(err.contains(says), "{says}: {err}");
        assert_eq!(pair.map(read), before);
    }
    // In either order.
    let (status, out, err) = test_sign(&desk, "user", &[pair[1], pair[0]]);
    assert_eq!((status, out), (0, format!("{display}signed 2 file(s)\n")), "{err}");
    let [hot, escape] = pair.map(read);
    Group::spend(&hot, &escape, &desk.live.policy(), Stage::Signed).unwrap();
    let hot = decode(&desk.path(pair[0]));
    assert!(hot.inputs.iter().all(|input| input.non_witness_utxo.is_some()));
    assert_eq!(std::fs::read_dir(desk.path("plan")).unwrap().count(), 3, "a file is left over");

    // A Recovery of the same coins takes two of the recovery keys, one after the other.
    let coins = unsigned(&hot).inputs.into_iter().zip(hot.inputs).map(|(input, given)| Funds {
        point: format!("{}:{}", display_prev(&input), input.prev_vout),
        amount: given.witness_utxo.unwrap().amount,
        parent: Rc::new(given.non_witness_utxo.unwrap()),
    });
    let vault = &desk.live.checked.vault;
    let to = script_of(crate::recover::tests::TO, "regtest").unwrap();
    let coins: Vec<_> = coins.collect();
    let (artifact, ..) = vault.compose_recovery(&coins, &to, Price::Rate(2), &[]).unwrap();
    std::fs::write(desk.path("cold.psbt"), artifact.to_base64()).unwrap();
    let (status, _, err) = test_sign(&desk, "user", &["cold.psbt"]);
    assert!(status == 1 && err.contains("not one of this vault's recovery keys"), "{err}");
    for key in ["cold-2", "cold-0"] {
        vault.finalize_recovery(&read("cold.psbt")).unwrap_err();
        let (status, out, err) = test_sign(&desk, key, &["cold.psbt"]);
        assert_eq!(status, 0, "{err}");
        assert!(out.contains("\nrecovery transaction: ") && out.contains(crate::recover::tests::TO), "{out}");
    }
    vault.finalize_recovery(&read("cold.psbt")).unwrap();
}
