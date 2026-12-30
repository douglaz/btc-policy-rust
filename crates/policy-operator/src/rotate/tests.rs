//! `rotate` with a scripted Bitcoin Core and guardians that listen on this machine.

use super::*;
use crate::retire::tests::fresh;
use crate::submit::tests::{accept, coin, Desk};
use policy_btc::tx::BitcoinTx;
use serde_json::{json, Value};

/// The chain has these coins from now on, and this is the transaction that made them, if it is a new one.
fn chain(desk: &Desk, coins: &[Value], raw: Option<String>) {
    let mut scan = scan(desk);
    scan["unspents"] = json!(coins);
    *desk.fault.lock().unwrap() = Box::new(move |method| match method {
        "scantxoutset" => Some(json!({"result": scan})),
        "getrawtransaction" => raw.as_ref().map(|raw| json!({"result": raw})),
        _ => None,
    });
}

/// What the scripted Bitcoin Core answers when nothing is changed.
fn scan(desk: &Desk) -> Value {
    *desk.fault.lock().unwrap() = Box::new(|_| None);
    let (address, cookie) = (desk.core.parse().unwrap(), desk.path("cookie"));
    let client = policy_btc::BitcoinRpcClient::with_cookie_file(address, cookie);
    client.call("scantxoutset", json!(["start", []])).unwrap()
}

fn run(desk: &Desk, record: &str, args: &[&str], typed: &str) -> (u8, String, String) {
    let record = desk.path(record);
    desk.run(&[&["rotate"], args, &["--record", &record]].concat(), typed, ("", ""))
}

fn steps(desk: &Desk, record: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(desk.path(record)).unwrap();
    text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}

#[test]
fn a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled() {
    let desk = Desk::new(&[400_000, 700_000, 900_000]);
    let all = scan(&desk)["unspents"].as_array().unwrap().clone();
    let [journal, audit, key, pair, hot, escape] =
        ["journal", "audit", "key", "pair", "pair/hot.psbt", "pair/escape.psbt"].map(|name| desk.path(name));
    let sweep = |record: &str, journal: &str| {
        let args = ["sweep", "--hot", &hot, "--escape", &escape, "--key", &key, "--journal", journal];
        let times = ["--valid-secs", "600", "--watch-grace-secs", "4000"];
        run(&desk, record, &[&args[..], &times].concat(), "SPEND\nanother pin\n")
    };
    // The third coin comes later.
    chain(&desk, &all[..2], None);
    let (status, out, err) = run(&desk, "audit", &["plan", "--trigger", "compromise", "--sweep", &pair], "");
    assert_eq!(status, 0, "{err}");
    assert!(out.contains("First the sweep") && out.contains("It names every coin"), "{out}");
    let [paid, swept]: [BitcoinTx; 2] = ["pair/hot.psbt", "pair/escape.psbt"].map(|file| desk.sign(file));
    let (status, _, err) = sweep("none", &journal);
    assert!(status == 1 && err.contains("--record cannot be read"), "{err}");
    let (status, _, err) = sweep("audit", &audit);
    assert!(status == 1 && err.contains("name the same file"), "{err}");
    assert_eq!(desk.seen.lock().unwrap().len(), 0);

    // A guardian accepts only what the record has already.
    let (live, file) = (Live::read(Path::new(&desk.path("vault/sealed"))).unwrap(), audit.clone());
    desk.guardians(move |_, request| {
        let written = std::fs::read_to_string(&file).unwrap().contains("\"step\":\"sweep\"");
        written.then(|| accept(&Desk::id(&live, request))).flatten()
    });
    desk.coins(vec![Value::Null, coin(&swept.outputs[0])]);
    let (status, out, err) = sweep("audit", &journal);
    assert_eq!(status, 0, "{err}");
    assert!(out.starts_with("THIS SWEEP ENDS THE VAULT ") && out.contains("no other way moves the whole vault"), "{out}");
    assert!(out.contains("It moves 2 coin(s) of 1100000 sat") && out.contains("to the sealed escape wallet"), "{out}");
    let looked = desk.calls.lock().unwrap().last().unwrap().clone();
    assert_eq!(looked, ("gettxout".into(), json!([swept.txid_display_hex(), 0, true])));

    let watched = PathBuf::from(format!("{journal}.{}.watch", &desk.live.manifest.manifest_hash[..16]));
    std::fs::write(&watched, "kept").unwrap();
    let complete = |record: &str, more: &[&str]| {
        run(&desk, record, &[&["complete", "--journal", &journal], more].concat(), "")
    };
    let stays = |reason: &str, (status, _, err): (u8, String, String)| {
        assert!(status == 1 && err.contains(reason), "{err}");
        assert!(watched.exists() && steps(&desk, "audit").len() == 2);
    };
    stays("name that record with --journal", run(&desk, "audit", &["complete"], ""));
    chain(&desk, &all, None);
    stays("2 coin(s) of the last sweep are not spent", complete("audit", &[]));
    chain(&desk, &all[1..], None);
    stays("1 coin(s) of the last sweep are not spent", complete("audit", &[]));
    // The payment of the pair took the same coins, and the vault goes on.
    let mut change = all[0].clone();
    change["txid"] = json!(paid.txid_display_hex());
    change["vout"] = json!(1);
    change["amount"] = json!(paid.outputs[1].amount as f64 / 1e8);
    chain(&desk, &[change], Some(hex::encode(paid.serialize_wire())));
    stays("that was the first PIN", complete("audit", &[]));
    chain(&desk, &all[2..], None);
    let place = Place::new(Path::new(&journal), &desk.live.checked.hash, 3);
    let held = place.lock().unwrap();
    stays("another watch holds it", complete("audit", &[]));
    drop(held);

    // A later deposit holds nothing up.
    let (status, out, err) = complete("audit", &[]);
    assert_eq!(status, 0, "{err}");
    assert!(!watched.exists() && out.contains("CANNOT FIND a watch on another machine"), "{out}");
    assert!(out.contains("only Recovery moves them") && out.contains("Make it, then run this again"), "{out}");
    let last = steps(&desk, "audit").pop().unwrap();
    assert_eq!((&last["escape_txid"], &last["watch_file_deleted"]), (&json!(swept.txid_display_hex()), &json!(true)));
    assert_eq!((last["swept"].as_array().unwrap().len(), last["left"].as_object().unwrap().len()), (2, 1));
    assert_eq!(last["burned"].as_object().unwrap().len(), 11);

    // `freeze` or `spend submit` sent it: the authorization record names its coins.
    let id = steps(&desk, "journal")[0]["commitment_id"].as_str().unwrap().to_owned();
    assert_eq!(run(&desk, "second", &["plan", "--trigger", "duress"], "").0, 0);
    let (status, _, err) = complete("second", &[]);
    assert!(status == 1 && err.contains("--request names none"), "{err}");
    let own = std::fs::read_to_string(&journal).unwrap();
    std::fs::write(&journal, own.replace(&desk.live.manifest.wallet_id, &"0".repeat(64))).unwrap();
    let (status, _, err) = complete("second", &["--request", &id]);
    assert!(status == 1 && err.contains("no Spend of this vault"), "{err}");
    std::fs::write(&journal, own).unwrap();
    assert_eq!(complete("second", &["--request", &id]).0, 0);
}

#[test]
fn a_routine_rotation_waits_for_its_successor_and_keeps_the_watch() {
    let (desk, next) = (Desk::new(&[400_000]), fresh());
    let (successor, journal) = (next.path("vault/sealed"), desk.path("journal"));
    let plan = ["plan", "--trigger", "patch"];
    let (status, _, err) = run(&desk, "audit", &plan, "");
    assert!(status == 1 && err.contains("needs the next vault before any coin moves"), "{err}");
    assert!(!Path::new(&desk.path("audit")).exists());
    let (status, out, err) = run(&desk, "audit", &[&plan[..], &["--successor", &successor]].concat(), "");
    assert_eq!(status, 0, "{err}");
    assert!(out.contains("The next vault is there") && out.contains("wrote no sweep"), "{out}");

    let watched = PathBuf::from(format!("{journal}.{}.watch", &desk.live.manifest.manifest_hash[..16]));
    std::fs::write(&watched, "kept").unwrap();
    let complete = ["complete", "--journal", &journal];
    let (status, _, err) = run(&desk, "audit", &complete, "");
    assert!(status == 1 && err.contains("the vault still holds 1 coin(s)"), "{err}");
    chain(&desk, &[], None);
    let (status, out, err) = run(&desk, "audit", &complete, "");
    assert!(status == 0 && watched.exists() && out.contains("goes on for as long as"), "{out}{err}");
    let last = steps(&desk, "audit").pop().unwrap();
    assert_eq!(last["successor"]["wallet_id"], json!(next.live.manifest.wallet_id));
    assert_eq!((&last["escape_txid"], &last["watch_file_deleted"]), (&Value::Null, &json!(false)));

    std::fs::copy(desk.path("audit"), next.path("audit")).unwrap();
    let (status, _, err) = run(&next, "audit", &["complete"], "");
    assert!(status == 1 && err.contains("no `rotate plan` of this vault"), "{err}");
    assert_eq!(run(&desk, "audit", &["plan", "--trigger", "whim"], "").0, 2);
    assert_eq!(run(&desk, "audit", &["complete", "--request", "00"], "").0, 2);
}
