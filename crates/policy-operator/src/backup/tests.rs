//! `backup challenge` and the two proofs of `backup verify`. `tests/ceremony.rs` damages the files of the set.

use super::*;
use crate::delivery::Clock;
use crate::recover::tests::{decode, unsigned, TO};
use crate::submit::tests::{account, Desk};
use policy_btc::address::script_of;
use policy_btc::psbt::PsbtV0;
use policy_btc::recovery::{Funds, Price};
use policy_btc::tx::{BitcoinTx, TxInput};
use policy_ffi::TxOut;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::time::Duration;

const NOW: u32 = 1_800_000_000;

fn desk() -> Desk {
    let desk = Desk::build(&[], Some(["a1a1a1a1", "b2b2b2b2", "c3c3c3c3", "d4d4d4d4"].map(account)), &|_| ());
    for (index, key) in desk.cold.iter().enumerate() {
        create_file(&desk.folder.join(format!("cold-{index}")), &hex::encode(key.secret_bytes())).unwrap();
    }
    desk
}

fn challenge(desk: &Desk, name: &str) -> PsbtV0 {
    let (status, out, err) = desk.run(&["backup", "challenge", "--out", &desk.path(name)], "", ("", ""));
    assert_eq!((status, err.as_str()), (0, ""), "{out}");
    decode(&desk.path(name))
}

fn sign(desk: &Desk, key: usize, file: &str) -> (u8, String, String) {
    let (key, file) = (desk.path(&format!("cold-{key}")), desk.path(file));
    desk.run(&["test-sign", "--key", &key, "--psbt", &file], "", ("", ""))
}

fn verify(desk: &Desk, more: &[&str]) -> (u8, String) {
    let sealed = desk.path("vault/sealed");
    let (status, out, err) = desk.run(&[&["backup", "verify", &sealed], more].concat(), "", ("", ""));
    assert_eq!(status == 1, !err.is_empty(), "{out}{err}");
    (status, out + &err)
}

/// Bitcoin Core with an escape wallet that has these answers, for each address in turn.
fn wallet(desk: &Desk, private: bool, owns: [bool; 2]) {
    let scripts = desk.live.checked.escape.iter().map(hex::encode);
    let mut rows: Vec<_> = scripts.zip(owns).map(|(script, own)| json!({"ismine": own, "scriptPubKey": script})).collect();
    *desk.fault.lock().unwrap() = Box::new(move |method| {
        let result = match method {
            "getwalletinfo" => json!({"private_keys_enabled": private}),
            "getaddressinfo" => rows.remove(0),
            other => panic!("{other}"),
        };
        Some(json!({"result": result}))
    });
}

#[test]
fn a_backup_is_verified_only_when_every_part_was_proved() {
    let desk = desk();
    let vault = &desk.live.checked.vault;
    let first = challenge(&desk, "proof");
    let (tx, input) = (unsigned(&first), &first.inputs[0]);
    assert_eq!((tx.inputs.len(), tx.inputs[0].sequence, tx.locktime), (1, vault.recovery_lock, NOW));
    assert_ne!(tx.inputs[0].prev_txid_le, unsigned(&challenge(&desk, "other")).inputs[0].prev_txid_le);
    assert_eq!(tx.outputs[0].script_pubkey, vault.script.script_pubkey);
    assert!(input.non_witness_utxo.is_none() && input.witness_script.as_ref() == Some(&vault.script.witness_script));
    let named: BTreeSet<_> = input.derivations.keys().map(|key| key.to_vec()).collect();
    assert_eq!(named, desk.cold.iter().map(|key| key.public_key().to_vec()).collect());

    let (path, cookie) = (desk.path("proof"), desk.path("cookie"));
    let proof = ["--cold-proof", &path[..]];
    let escape = ["--escape-wallet", "cold storage", "--core", &desk.core, "--core-auth", &cookie];
    let both = [&proof[..], &escape].concat();
    let refused = |more: &[&str], says: &str| {
        let (status, text) = verify(&desk, more);
        assert!(status == 1 && text.contains(says) && text.contains("Fix: "), "{says}: {text}");
    };
    let passes = |more: &[&str], complete: bool| {
        let (status, text) = verify(&desk, more);
        assert_eq!(status, if complete { 0 } else { 3 }, "{text}");
        assert_eq!((text.contains("backup: verified"), text.contains("NOT CHECKED")), (complete, !complete), "{text}");
    };
    passes(&[], false);
    refused(&proof, "0 of the vault's three recovery keys");
    for (key, says) in [(2, Some("1 of the vault's three recovery keys")), (0, None)] {
        let (status, out, err) = sign(&desk, key, "proof");
        assert!(status == 0 && out.contains("\nbackup challenge, whose input"), "{out}{err}");
        says.into_iter().for_each(|says| refused(&proof, says));
    }
    passes(&proof, false);
    wallet(&desk, true, [true; 2]);
    passes(&escape, false);
    wallet(&desk, true, [true; 2]);
    passes(&both, true);
    wallet(&desk, false, [true; 2]);
    refused(&both, "it holds no private keys");
    wallet(&desk, true, [true, false]);
    refused(&both, "it does not own the escape address bcrt1");

    // A day old, and older. Then from a clock that is ahead.
    desk.clock.sleep(Duration::from_secs(DAY));
    passes(&proof, false);
    desk.clock.sleep(Duration::from_secs(1));
    refused(&proof, "the challenge is 86401 s old");
    passes(&[&proof[..], &["--max-age-secs", "86401"]].concat(), false);
    for (ahead, says) in [(AHEAD, "0 of the vault's three"), (AHEAD + 1, "from the future")] {
        desk.clock.reset();
        desk.clock.sleep(Duration::from_secs(ahead));
        let name = format!("ahead-{ahead}");
        challenge(&desk, &name);
        desk.clock.reset();
        refused(&["--cold-proof", &desk.path(&name)], says);
    }
    for (args, says) in [
        (&["--max-age-secs", "5"][..], "--max-age-secs goes with"),
        (&["--max-age-secs", "0", "--cold-proof", "x"], "at least 1"),
        (&escape[..2], "--core is missing"),
        (&escape[2..], "go with --escape-wallet"),
        (&["--expect-generation", "AB"], "is a manifest_hash"),
    ] {
        let (status, _, err) = desk.run(&[&["backup", "verify", "x"], args].concat(), "", ("", ""));
        assert!(status == 2 && err.contains(says), "{err}");
    }
}

/// `OPR-73`: a holder signs a challenge because it can move no coin, so nothing that could pass for one.
#[test]
fn what_could_move_a_coin_is_no_challenge() {
    let desk = desk();
    let vault = &desk.live.checked.vault;
    let made = challenge(&desk, "made");
    let write = |name: &str, psbt: &PsbtV0| std::fs::write(desk.path(name), psbt.to_base64()).unwrap();
    let changed = |change: &dyn Fn(&mut BitcoinTx)| {
        let mut tx = unsigned(&made);
        change(&mut tx);
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        psbt.inputs[0] = made.inputs[0].clone();
        psbt
    };
    // The coin that a challenge states, if it were real, with the transaction that makes it.
    let output = made.inputs[0].witness_utxo.clone().unwrap();
    let seed = TxInput::from_display_txid_hex(&"07".repeat(32), 0, 0).unwrap();
    let parent = BitcoinTx::new_v2(vec![seed], vec![output], 0);
    let nonce = hex::decode(parent.txid_display_hex()).unwrap().try_into().unwrap();
    let (mut real, _) = vault.challenge(nonce, NOW, &[]).unwrap();
    real.inputs[0].non_witness_utxo = Some(parent.serialize_wire());
    let mut amount = made.clone();
    amount.inputs[0].witness_utxo.as_mut().unwrap().amount += 1;
    let elsewhere = script_of(TO, "regtest").unwrap();
    for (name, psbt, says) in [
        ("payee", changed(&|tx| tx.outputs[0].script_pubkey = elsewhere.clone()), "not a backup challenge of this vault"),
        ("more", changed(&|tx| tx.outputs[0].amount += 1), "not a backup challenge of this vault"),
        ("vout", changed(&|tx| tx.inputs[0].prev_vout = 1), "not a backup challenge of this vault"),
        ("amount", amount, "another amount"),
        ("real", real, "spends no coin"),
    ] {
        write(name, &psbt);
        let (status, _, err) = sign(&desk, 0, name);
        assert!(status == 1 && err.contains(says), "{name}: {err}");
        let (status, text) = verify(&desk, &["--cold-proof", &desk.path(name)]);
        assert!(status == 1 && text.contains(says) && text.contains("Fix: "), "{name}: {text}");
    }
    // A Recovery with two signatures proves the keys as well, and a broadcast would take it.
    let coin = TxOut {
        amount: 100_000,
        script_pubkey: vault.script.script_pubkey.clone(),
    };
    let parent = BitcoinTx::new_v2(parent.inputs, vec![coin], 0);
    let funds = Funds {
        point: format!("{}:0", parent.txid_display_hex()),
        amount: 100_000,
        parent: Rc::new(parent.serialize_wire()),
    };
    let (recovery, ..) = vault.compose_recovery(&[funds], &elsewhere, Price::Rate(2), &[]).unwrap();
    write("recovery", &recovery);
    (0..2).for_each(|key| assert_eq!(sign(&desk, key, "recovery").0, 0));
    vault.finalize_recovery(&std::fs::read(desk.path("recovery")).unwrap()).unwrap();
    let (status, text) = verify(&desk, &["--cold-proof", &desk.path("recovery")]);
    assert!(status == 1 && text.contains("not a backup challenge of this vault"), "{text}");
}
