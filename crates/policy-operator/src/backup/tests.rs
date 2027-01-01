//! `backup challenge` and the two proofs of `backup verify`. `tests/setup.rs` damages the files of the set.

use super::*;
use crate::delivery::Clock;
use crate::recover::tests::{decode, unsigned, TO};
use crate::submit::tests::{account, Desk};
use policy_btc::address::script_of;
use policy_btc::descriptor::base58check_encode;
use policy_btc::psbt::PsbtV0;
use policy_btc::recovery::{Funds, Price};
use policy_btc::tx::{BitcoinTx, TxInput};
use policy_crypto::rev5::{child_mac, Key};
use policy_ffi::TxOut;
use serde_json::json;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::time::Duration;

const NOW: u32 = 1_800_000_000;

/// An escape key as a descriptor names it, with the private keys of its first two children.
fn escape_key(fingerprint: &str) -> (String, [Key; 2]) {
    let (parent, chain) = (Key::generate().unwrap(), random::<32>().unwrap());
    let head = [4, 53, 135, 207, 1, 7, 7, 7, 7, 128, 0, 0, 48];
    let text = base58check_encode(&[&head[..], &chain, &parent.public_key()].concat());
    let child = |index| parent.child(&chain, |chain, point, _| child_mac(chain, point, index)).unwrap().unwrap().0;
    (format!("[{fingerprint}/48']{text}/*"), [0, 1].map(child))
}

/// A vault and the private keys of its three escape keys. `body` is the escape script with `A`, `B` and `C` for them.
fn desk_with(body: &str) -> (Desk, Vec<[Key; 2]>) {
    let (texts, keys): (Vec<_>, Vec<_>) = ["e1e1e1e1", "e2e2e2e2", "e3e3e3e3"].map(escape_key).into_iter().unzip();
    let named = body.chars().map(|letter| match letter {
        'A'..='C' => texts[letter as usize - 'A' as usize].clone(),
        other => other.to_string(),
    });
    let script: String = named.collect();
    let accounts = Some(["a1a1a1a1", "b2b2b2b2", "c3c3c3c3", "d4d4d4d4"].map(account));
    let desk = Desk::build(&[], accounts, &|spec| spec["escape_descriptor"] = json!(script));
    for (index, key) in desk.cold.iter().enumerate() {
        create_file(&desk.folder.join(format!("cold-{index}")), &hex::encode(key.secret_bytes())).unwrap();
    }
    (desk, keys)
}

const LOCKED: &str = "wsh(and_v(v:multi(2,A,B,C),older(2016)))";

fn desk() -> Desk {
    desk_with(LOCKED).0
}

/// Signs an escape challenge with the keys of these places, as their devices would.
fn sign_escape(psbt: &mut PsbtV0, keys: &[[Key; 2]], places: &[usize]) {
    let tx = unsigned(psbt);
    let input = &mut psbt.inputs[0];
    let (script, amount) = (input.witness_script.clone().unwrap(), input.witness_utxo.as_ref().unwrap().amount);
    let digest = tx.bip143_sighash(0, &script, amount, 1).unwrap();
    for place in places {
        let key = keys[*place].iter().find(|key| input.derivations.contains_key(&key.public_key()[..])).unwrap();
        let signature = [key.sign(&digest).unwrap(), vec![1]].concat();
        input.partial_sigs.insert(key.public_key(), signature);
    }
}

fn escape_challenge(desk: &Desk, name: &str) -> PsbtV0 {
    let (out, second) = (desk.path(&format!("{name}-cold")), desk.path(name));
    let (status, out, err) = desk.run(&["backup", "challenge", "--out", &out, "--escape-out", &second], "", ("", ""));
    assert!(status == 0 && err.is_empty() && out.contains("--escape-proof"), "{out}{err}");
    let challenge = decode(&second);
    assert!(out.contains(&unsigned(&challenge).txid_display_hex()));
    challenge
}

fn save(desk: &Desk, name: &str, psbt: &PsbtV0) {
    std::fs::write(desk.path(name), psbt.to_base64()).unwrap();
}

fn challenge(desk: &Desk, name: &str) -> PsbtV0 {
    let (status, out, err) = desk.run(&["backup", "challenge", "--out", &desk.path(name)], "", ("", ""));
    assert_eq!((status, err.as_str()), (0, ""), "{out}");
    let challenge = decode(&desk.path(name));
    assert!(out.contains(&unsigned(&challenge).txid_display_hex()));
    challenge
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

#[test]
fn a_backup_is_verified_only_when_every_part_was_proved() {
    let (desk, keys) = desk_with(LOCKED);
    let vault = &desk.live.checked.vault;
    let first = challenge(&desk, "proof");
    let (tx, input) = (unsigned(&first), &first.inputs[0]);
    assert_eq!((tx.inputs.len(), tx.inputs[0].sequence, tx.locktime), (1, vault.recovery_lock, NOW));
    assert_ne!(tx.inputs[0].prev_txid_le, unsigned(&challenge(&desk, "other")).inputs[0].prev_txid_le);
    assert_eq!(tx.outputs[0].script_pubkey, vault.script.script_pubkey);
    assert!(input.non_witness_utxo.is_none() && input.witness_script.as_ref() == Some(&vault.script.witness_script));
    let named: BTreeSet<_> = input.derivations.keys().map(|key| key.to_vec()).collect();
    assert_eq!(named, desk.cold.iter().map(|key| key.public_key().to_vec()).collect());

    let (path, second) = (desk.path("proof"), desk.path("escape"));
    let mut signed = escape_challenge(&desk, "escape");
    let proof = ["--cold-proof", &path[..]];
    let escape = ["--escape-proof", &second[..]];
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
    refused(&both, "no key of the escape wallet signed");
    sign_escape(&mut signed, &keys, &[0]);
    save(&desk, "escape", &signed);
    refused(&both, "e1e1e1e1 of the escape wallet signed");
    sign_escape(&mut signed, &keys, &[2]);
    save(&desk, "escape", &signed);
    passes(&escape, false);
    passes(&both, true);
    let mut cold = decode(&path);
    cold.inputs[0].witness_script = None;
    signed.inputs[0].witness_script = None;
    save(&desk, "proof", &cold);
    save(&desk, "escape", &signed);
    let (status, verified) = verify(&desk, &both);
    assert_eq!(status, 0, "{verified}");
    assert!(verified.contains("the escape keys e1e1e1e1 and e3e3e3e3 signed"));
    assert!(verified.contains(&format!("cold proof {}", unsigned(&cold).txid_display_hex())));
    assert!(verified.contains(&format!("escape proof {}", unsigned(&signed).txid_display_hex())));

    // A day old, and older. Then from a clock that is ahead.
    desk.clock.sleep(Duration::from_secs(DAY));
    passes(&both, true);
    desk.clock.sleep(Duration::from_secs(1));
    refused(&proof, "the challenge is 86401 s old");
    refused(&escape, "the challenge is 86401 s old");
    passes(&[&both[..], &["--max-age-secs", "86401"]].concat(), true);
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
        (&["--escape-wallet", "x"], "unknown argument"),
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

/// `OPR-92`: an escape challenge is one transaction alone, its keys are those of the sealed descriptor, and only keys
/// that can spend together are enough.
#[test]
fn escape_keys_prove_that_they_can_spend_and_move_nothing() {
    let (desk, keys) = desk_with(LOCKED);
    let descriptor = &desk.live.manifest.escape_descriptor;
    let wallet = EscapeWallet::read(descriptor, false, 1).unwrap().unwrap();
    // The first digits of the transaction id pick the address, and both indexes are in the sealed set.
    let scripts: Vec<_> = [0, 1, 0x0100_0000u32].map(|pick| {
        let nonce = [&pick.to_be_bytes()[..], &[7; 28]].concat().try_into().unwrap();
        let psbt = wallet.challenge(nonce, NOW).unwrap();
        let (tx, input) = (unsigned(&psbt), &psbt.inputs[0]);
        assert_eq!(hex::encode(tx.inputs[0].prev_txid_le.iter().rev().copied().collect::<Vec<_>>()), hex::encode(nonce));
        assert_eq!((tx.version, tx.inputs[0].sequence, tx.locktime, tx.outputs[0].amount), (2, 2016, NOW, 546));
        assert_eq!(input.witness_utxo.as_ref().map(|coin| coin.amount), Some(1_000));
        assert!(input.non_witness_utxo.is_none() && input.sighash_type == Some(1) && input.derivations.len() == 3);
        for (fingerprint, pair) in ["e1e1e1e1", "e2e2e2e2", "e3e3e3e3"].iter().zip(&keys) {
            let index = pick % 2;
            let field = input.derivations.get(&pair[index as usize].public_key()[..]).unwrap();
            assert_eq!(hex::encode(field), format!("{fingerprint}30000080{}", hex::encode(index.to_le_bytes())));
        }
        tx.outputs[0].script_pubkey.clone()
    }).into();
    assert!(scripts[0] != scripts[1] && scripts[0] == scripts[2]);
    assert!(scripts.iter().all(|script| desk.live.checked.escape.contains(script)));

    let made = escape_challenge(&desk, "made");
    let check = |psbt: &PsbtV0| wallet.prove(psbt.to_base64().as_bytes());
    for (places, enough) in [(&[0, 1][..], true), (&[0, 2], true), (&[1, 2], true), (&[0, 1, 2], true), (&[1], false)] {
        let mut signed = made.clone();
        sign_escape(&mut signed, &keys, places);
        let proof = check(&signed).unwrap();
        assert_eq!((proof.signers.len(), proof.enough, proof.made), (places.len(), enough, u64::from(NOW)));
    }
    let mut signed = made.clone();
    sign_escape(&mut signed, &keys, &[0, 1]);
    // A signature of another key, and one over another transaction, prove nothing.
    let mut stranger = made.clone();
    let digest = [9; 32];
    for pair in &keys[..2] {
        let key = pair.iter().find(|key| made.inputs[0].derivations.contains_key(&key.public_key()[..])).unwrap();
        stranger.inputs[0].partial_sigs.insert(key.public_key(), [key.sign(&digest).unwrap(), vec![1]].concat());
    }
    let outside = Key::generate().unwrap();
    stranger.inputs[0].partial_sigs.insert(outside.public_key(), [outside.sign(&digest).unwrap(), vec![1]].concat());
    assert!(check(&stranger).unwrap().signers.is_empty());

    let changed = |change: &dyn Fn(&mut BitcoinTx)| {
        let mut tx = unsigned(&signed);
        change(&mut tx);
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        psbt.inputs[0] = signed.inputs[0].clone();
        psbt
    };
    let input = |change: &dyn Fn(&mut policy_btc::psbt::PsbtInput)| {
        let mut psbt = signed.clone();
        change(&mut psbt.inputs[0]);
        psbt
    };
    for (psbt, says) in [
        (changed(&|tx| tx.outputs[0].script_pubkey = script_of(TO, "regtest").unwrap()), "not an escape challenge of this vault"),
        (changed(&|tx| tx.outputs[0].amount += 1), "not an escape challenge of this vault"),
        (changed(&|tx| tx.inputs[0].sequence = 1), "not an escape challenge of this vault"),
        (changed(&|tx| tx.inputs[0].prev_vout = 1), "not an escape challenge of this vault"),
        (input(&|input| input.witness_utxo.as_mut().unwrap().amount += 1), "another coin"),
        (input(&|input| input.witness_script.as_mut().unwrap().push(0x51)), "its witness script"),
        (input(&|input| input.non_witness_utxo = Some(vec![])), ""),
    ] {
        let refusal = check(&psbt).err().unwrap();
        assert!(refusal.contains(says), "{says}: {refusal}");
    }
    let (other, _) = desk_with(LOCKED);
    save(&other, "foreign", &signed);
    let (status, text) = verify(&other, &["--escape-proof", &other.path("foreign")]);
    assert!(status == 1 && text.contains("not an escape challenge of this vault") && text.contains("Fix: "), "{text}");
}

/// Keys are counted under the descriptor's own conditions and not as a number.
#[test]
fn an_escape_proof_follows_the_descriptor() {
    let shapes = [
        ("wsh(or_i(and_v(v:multi(2,A,B,C),older(2016)),and_v(v:pk(A),older(52560))))", 52_560, vec![0], true),
        ("wsh(or_i(and_v(v:multi(2,A,B,C),older(2016)),and_v(v:pk(A),older(52560))))", 52_560, vec![1], false),
        ("wsh(and_v(v:pk(A),and_v(v:pk(B),pk(C))))", u32::MAX - 1, vec![0, 1], false),
        ("wsh(sortedmulti(2,A,B,C))", u32::MAX - 1, vec![1, 2], true),
        ("wsh(or_i(and_v(v:multi(2,A,B,C),older(2016)),older(52560)))", 52_560, vec![], false),
    ];
    for (shape, sequence, places, enough) in shapes {
        let (desk, keys) = desk_with(shape);
        let mut psbt = escape_challenge(&desk, "escape");
        assert_eq!(unsigned(&psbt).inputs[0].sequence, sequence);
        sign_escape(&mut psbt, &keys, &places);
        save(&desk, "escape", &psbt);
        let (status, text) = verify(&desk, &["--escape-proof", &desk.path("escape")]);
        assert_eq!(status, if enough { 3 } else { 1 }, "{shape}: {text}");
    }
    let (desk, _) = desk_with("wpkh(A)");
    let (status, _, err) = desk.run(
        &["backup", "challenge", "--out", &desk.path("cold"), "--escape-out", &desk.path("escape")],
        "",
        ("", ""),
    );
    assert!(status == 1 && err.contains("is not wsh") && !desk.folder.join("cold").exists(), "{err}");
    assert!(verify(&desk, &[]).1.contains("no challenge exists for it"));
    let one = desk.path("one");
    let (status, _, err) = desk.run(&["backup", "challenge", "--out", &one, "--escape-out", &one], "", ("", ""));
    assert!(status == 2 && err.contains("name one file") && !desk.folder.join("one").exists(), "{err}");
}
