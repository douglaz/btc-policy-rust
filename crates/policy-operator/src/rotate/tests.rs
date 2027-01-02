//! `rotate` with a scripted Bitcoin Core and guardians that listen on this machine.

use super::*;
use crate::retire::tests::fresh;
use crate::recover::tests::{decode, unsigned, TIP};
use crate::rev5::create_file;
use crate::submit::tests::{accept, coin, Desk};
use policy_btc::psbt::Derivations;
use policy_btc::tx::BitcoinTx;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The chain has these coins from now on, and this is the transaction that made them, if it is a new one. If an
/// output is named, it is confirmed, and Bitcoin Core shows every other one as unconfirmed. No block since a sweep has any transaction.
fn chain(desk: &Desk, coins: &[Value], raw: Option<String>, shown: &str) {
    mined(desk, coins, raw, shown, vec![(0, vec![])]);
}

/// The same with the blocks from the tip down, each with its median time past and its transactions. Those below
/// them are pruned, and their headers are left. A search asks for blocks only after it found no output.
fn mined(desk: &Desk, coins: &[Value], raw: Option<String>, shown: &str, blocks: Vec<(u64, Vec<String>)>) {
    let mut scan = scan(desk);
    scan["unspents"] = json!(coins);
    let (calls, shown) = (Arc::clone(&desk.calls), shown.to_owned());
    *desk.fault.lock().unwrap() = Box::new(move |method| match method {
        "scantxoutset" => Some(json!({"result": scan})),
        "getblockheader" | "getrawtransaction" if searches(&calls.lock().unwrap()) => {
            let asked = calls.lock().unwrap().last().unwrap().1.clone();
            let hash = asked[if method == "getblockheader" { 0 } else { 2 }].as_str().unwrap();
            let height = u64::from_str_radix(hash, 16).unwrap();
            let found = blocks.get((TIP - height) as usize);
            if method == "getblockheader" {
                let time = found.or(blocks.last()).map_or(0, |block| block.0);
                return Some(json!({"result": {"hash": hash, "height": height, "confirmations": TIP + 1 - height,
                    "mediantime": time, "previousblockhash": format!("{:064x}", height - 1)}}));
            }
            assert_eq!(asked[1], false);
            let Some((_, held)) = found else {
                return Some(json!({"error": {"code": -1, "message": "Block not available"}}));
            };
            Some(match held.iter().find(|raw| read_txid(&json!(raw)).as_deref() == asked[0].as_str()) {
                Some(raw) => json!({"result": raw}),
                None => json!({"error": {"code": -5, "message": "No such transaction found in the provided block"}}),
            })
        }
        "getrawtransaction" => raw.as_ref().map(|raw| json!({"result": raw})),
        "gettxout" if !shown.is_empty() => {
            let asked = calls.lock().unwrap().last().unwrap().1.clone();
            let found = shown == format!("{}:{}", asked[0].as_str().unwrap(), asked[1]) && asked[2] == true;
            Some(json!({"result": {"confirmations": u8::from(found)}}))
        }
        _ => None,
    });
}

/// Whether the last calls are those of a search: every output of an Escape, and then blocks. A plan looks for fewer.
fn searches(calls: &[(String, Value)]) -> bool {
    let own = ["gettxout", "getblockheader", "getrawtransaction"];
    let last = calls.iter().rev().map(|(method, _)| method).take_while(|method| own.contains(&method.as_str()));
    last.filter(|method| *method == "gettxout").count() >= OUTPUTS as usize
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

/// Bitcoin Core's name of a coin in its scan.
fn point(coin: &Value) -> String {
    format!("{}:{}", coin["txid"].as_str().unwrap(), coin["vout"])
}

#[test]
fn a_compromise_sweeps_first_and_deletes_only_what_the_chain_has_settled() {
    // With the dust limit of the first Hot destination the payment and its fee are above the budget.
    let desk = Desk::with(&[400_000, 700_000, 900_000].map(|amount| (amount, TIP - 20)), &|spec| {
        let hot = spec["hot_allowlist"][0].as_str().unwrap().to_owned();
        spec["hot_allowlist"] = json!([hot.replacen("wpkh", "pkh", 1), hot]);
        spec["policy"]["hot_max_per_tx"] = json!(1_600);
    });
    let all = scan(&desk)["unspents"].as_array().unwrap().clone();
    let [journal, audit, key, pair, hot, escape] =
        ["journal", "audit", "key", "pair", "pair/hot.psbt", "pair/escape.psbt"].map(|name| desk.path(name));
    let sweep = |record: &str, journal: &str| {
        let args = ["sweep", "--hot", &hot, "--escape", &escape, "--key", &key, "--journal", journal];
        let times = ["--valid-secs", "600", "--watch-grace-secs", "4000"];
        run(&desk, record, &[&args[..], &times].concat(), "SPEND\nanother pin\n")
    };
    let plan = |record: &str| run(&desk, record, &["plan", "--trigger", "compromise", "--sweep", &pair], "");
    // The record takes the place of nothing else.
    create_file(Path::new(&journal), "").unwrap();
    let watch = format!("journal.{}.watch", &desk.live.manifest.manifest_hash[..16]);
    let names = ["journal", &watch, &format!("{watch}.lock"), "pair/audit"];
    let reasons = ["has no step", "file of the watch", "file of the watch", "inside it"];
    for (name, reason) in names.into_iter().zip(reasons) {
        let (status, _, err) = plan(name);
        assert!(status == 1 && err.contains(reason), "{name}: {err}");
    }
    assert!(std::fs::read(&journal).unwrap().is_empty() && !Path::new(&pair).exists());

    // The third coin comes after the plan.
    chain(&desk, &all[..2], None, "");
    // A folder that cannot be written leaves the plan, and the same command with a new one goes on from there.
    let taken = desk.path("taken");
    let folder = taken.clone();
    *desk.step.lock().unwrap() = Box::new(move || drop(std::fs::create_dir(&folder)));
    let (status, out, err) = run(&desk, "audit", &["plan", "--trigger", "compromise", "--sweep", &taken], "");
    assert!(status == 1 && err.contains("The plan is in --record. Use nothing that is in the folder"), "{out}{err}");
    assert_eq!(steps(&desk, "audit").len(), 1);
    *desk.step.lock().unwrap() = Box::new(|| ());
    let (status, out, err) = plan("audit");
    assert_eq!(status, 0, "{err}");
    assert!(out.contains("First the sweep") && out.contains("It names every coin"), "{out}");
    // This Escape pays the vault as well, and first.
    let mut psbt = decode(&escape);
    let mut tx = unsigned(&psbt);
    tx.outputs.insert(0, tx.outputs[0].clone());
    tx.outputs[0].script_pubkey = desk.live.checked.vault.script.script_pubkey.clone();
    (tx.outputs[0].amount, tx.outputs[1].amount) = (10_000, tx.outputs[1].amount - 10_000);
    psbt.unsigned_tx_bytes = tx.serialize_legacy();
    psbt.outputs.push(Derivations::new());
    std::fs::write(&escape, psbt.to_base64()).unwrap();
    let [paid, swept]: [BitcoinTx; 2] = ["pair/hot.psbt", "pair/escape.psbt"].map(|file| desk.sign(file));
    let (status, _, err) = sweep("none", &journal);
    assert!(status == 1 && err.contains("--record cannot be read"), "{err}");
    let (status, _, err) = sweep("audit", &audit);
    assert!(status == 1 && err.contains("name the same file"), "{err}");
    assert_eq!(desk.seen.lock().unwrap().len(), 0);

    let (live, file) = (Live::read(Path::new(&desk.path("vault/sealed"))).unwrap(), audit.clone());
    let written = Arc::new(Mutex::new(Vec::new()));
    let told = Arc::clone(&written);
    desk.guardians(move |_, request| {
        told.lock().unwrap().push(std::fs::read_to_string(&file).unwrap().contains("\"step\":\"sweep\""));
        accept(&Desk::id(&live, request))
    });
    desk.coins(vec![Value::Null, coin(&swept.outputs[1])]);
    let (status, out, err) = sweep("audit", &journal);
    assert_eq!(status, 0, "{err}");
    let written = written.lock().unwrap();
    assert!(!written.is_empty() && written.iter().all(|written| *written), "{written:?}");
    assert!(out.starts_with("THIS SWEEP ENDS THE VAULT ") && out.contains("no other way moves the whole vault"), "{out}");
    assert!(out.contains("It moves 2 coin(s) of 1100000 sat") && out.contains("to the sealed escape wallet"), "{out}");
    assert!(out.contains(&format!("spent one of them already:\n  {} 900000 sat", point(&all[2]))), "{out}");
    let looked = desk.calls.lock().unwrap().last().unwrap().clone();
    assert_eq!(looked, ("gettxout".into(), json!([swept.txid_display_hex(), 1, true])));

    let watched = PathBuf::from(desk.path(&watch));
    std::fs::write(&watched, "kept").unwrap();
    let complete = |record: &str, more: &[&str]| {
        run(&desk, record, &[&["complete", "--journal", &journal], more].concat(), "")
    };
    let stays = |reason: &str, (status, _, err): (u8, String, String)| {
        assert!(status == 1 && err.contains(reason), "{err}");
        assert!(watched.exists() && steps(&desk, "audit").iter().all(|step| step["step"] != "complete"));
    };
    stays("name that record with --journal", run(&desk, "audit", &["complete"], ""));
    stays("does not exist", run(&desk, "audit", &["complete", "--journal", &desk.path("wrong")], ""));
    stays("name the same file", run(&desk, "audit", &["complete", "--journal", &audit], ""));
    chain(&desk, &all, None, "");
    stays("2 coin(s) of the last sweep are not spent", complete("audit", &[]));
    chain(&desk, &all[1..], None, "");
    stays("1 coin(s) of the last sweep are not spent", complete("audit", &[]));
    // The payment of the pair took the same coins, and the vault goes on.
    let mut change = all[0].clone();
    change["txid"] = json!(paid.txid_display_hex());
    change["vout"] = json!(1);
    change["amount"] = json!(paid.outputs[1].amount as f64 / 1e8);
    chain(&desk, &[change], Some(hex::encode(paid.serialize_wire())), "");
    stays("so nothing was swept. THE VAULT CAN STILL BE OPEN", complete("audit", &[]));
    // So it does when that change is spent. Its block is the last one that the walk has to read.
    let [paid, sweeping] = [&paid, &swept].map(|tx| hex::encode(tx.serialize_wire()));
    let escaped = swept.txid_display_hex();
    let sent = steps(&desk, "audit")[2]["time"].as_u64().unwrap();
    let back = |first: &str, second: &str| {
        let block = |time, raw: &str| (time, vec!["00".into(), raw.to_owned()]);
        vec![block(sent + 9, first), block(sent - 86_400, ""), block(sent - 86_401, second)]
    };
    mined(&desk, &all[2..], None, "", back("", &paid));
    let open = complete("audit", &[]);
    assert!(!open.2.contains("run this again"), "{}", open.2);
    assert!(open.2.contains(&format!("reading the confirmed blocks back from height {TIP} ")), "{}", open.2);
    stays("so nothing was swept. THE VAULT CAN STILL BE OPEN", open);

    // An earlier sweep of the record counts only by its Escape.
    let shown = format!("{}:1", swept.txid_display_hex());
    let mut later = steps(&desk, "audit")[2].clone();
    later["coins"] = json!({point(&all[2]): 900_000});
    later["escape_txid"] = json!("00".repeat(32));
    std::fs::copy(&audit, desk.path("two")).unwrap();
    record::append(Path::new(&desk.path("two")), &later).unwrap();
    chain(&desk, &all[2..], None, "");
    stays("1 coin(s) of the last sweep are not spent", complete("two", &[]));
    std::fs::copy(desk.path("two"), desk.path("spent")).unwrap();
    chain(&desk, &all[2..], None, &shown);
    assert_eq!(complete("two", &[]).0, 0);
    assert_eq!(steps(&desk, "two").pop().unwrap()["escape_txid"], json!(escaped));
    // Its output can be spent already, and then a block has it. Without the blocks, what an earlier run saw counts.
    let ends = [format!("Its Escape {escaped} is confirmed"), format!("An earlier run saw its Escape {escaped} confirmed")];
    for (blocks, end) in [back("", &sweeping), vec![]].into_iter().zip(&ends) {
        std::fs::write(&watched, "kept").unwrap();
        mined(&desk, &all[2..], None, "", blocks);
        let (status, out, err) = complete("spent", &[]);
        assert!(status == 0 && out.contains(end), "{out}{err}");
    }
    std::fs::write(&watched, "kept").unwrap();

    // `complete` would delete a record with this name. Nobody confirms this sweep, so that it always ends.
    std::fs::rename(&watched, desk.path("aside")).unwrap();
    std::fs::copy(&audit, &watched).unwrap();
    let args = ["sweep", "--hot", &hot, "--escape", &escape, "--key", &key, "--journal", &journal];
    let unsaid = run(&desk, &watch, &[&args[..], &["--valid-secs", "600", "--watch-grace-secs", "4000"]].concat(), "");
    for (status, _, err) in [unsaid, complete(&watch, &[])] {
        assert!(status == 1 && watched.exists() && err.contains("the name of a file of the watch"), "{err}");
    }
    std::fs::rename(desk.path("aside"), &watched).unwrap();

    let place = Place::new(Path::new(&journal), &desk.live.checked.hash, 3);
    let held = place.lock().unwrap();
    stays("another watch holds it", complete("audit", &[]));
    drop(held);

    // A later deposit holds nothing up, and no watch starts before the end. An Escape can have more outputs than coins.
    chain(&desk, &all[2..], None, &format!("{escaped}:9"));
    let free = Arc::new(Mutex::new(false));
    let tried = Arc::clone(&free);
    *desk.step.lock().unwrap() = Box::new(move || *tried.lock().unwrap() = place.lock().is_ok());
    let (status, out, err) = complete("audit", &[]);
    assert_eq!(status, 0, "{err}");
    assert!(!*free.lock().unwrap());
    *desk.step.lock().unwrap() = Box::new(|| ());
    assert!(!watched.exists() && out.contains("CANNOT FIND a watch on another machine"), "{out}");
    assert!(out.contains(&format!("Its Escape {} is confirmed", swept.txid_display_hex())), "{out}");
    assert!(out.contains("only Recovery moves them"), "{out}");
    assert!(out.contains("IS NOT COMPLETE") && out.ends_with("run this again with --successor.\n"), "{out}");
    let last = steps(&desk, "audit").pop().unwrap();
    assert_eq!((&last["escape_txid"], &last["watch_file_deleted"]), (&json!(swept.txid_display_hex()), &json!(true)));
    assert_eq!((last["swept"].as_array().unwrap().len(), last["left"].as_object().unwrap().len()), (2, 1));
    let count = |name: &str| last["wallets"][name].as_array().unwrap().len();
    assert_eq!((last["burned"].as_object().unwrap().len(), count("Hot wallet 0"), count("escape wallet")), (11, 1, 3));

    // A reorganisation can undo what an earlier run saw. The payment took its place, or neither of them did.
    mined(&desk, &all[2..], None, "", vec![(sent + 9, vec!["00".into(), paid.clone()])]);
    let (status, _, err) = complete("audit", &[]);
    assert!(status == 1 && err.contains("so nothing was swept. THE VAULT CAN STILL BE OPEN"), "{err}");
    // The payment can be the one of another pair. It undoes what was seen only if the two pairs share a coin.
    let lines = steps(&desk, "audit");
    let (first, end) = (&lines[2], lines.iter().find(|step| step["step"] == "complete").unwrap());
    let mut own = first.clone();
    own["payment_txid"] = json!("11".repeat(32));
    for (name, coins, code) in [("shared", first["coins"].clone(), 1), ("apart", later["coins"].clone(), 0)] {
        let mut other = first.clone();
        (other["escape_txid"], other["coins"]) = (json!("00".repeat(32)), coins);
        let order = if code == 1 { [&own, &other] } else { [&other, &own] };
        for step in [&lines[0], order[0], order[1], end] {
            record::append(Path::new(&desk.path(name)), step).unwrap();
        }
        mined(&desk, &[], None, "", vec![(sent + 9, vec!["00".into(), paid.clone()])]);
        std::fs::write(&watched, "kept").unwrap();
        let (status, out, err) = complete(name, &[]);
        let told = if code == 1 { err.contains("so nothing was swept") } else { out.contains(&ends[1]) };
        assert!(status == code && told, "{name}: {out}{err}");
        std::fs::remove_file(&watched).ok();
    }
    chain(&desk, &all[2..], None, "");
    let (status, _, err) = complete("audit", &[]);
    assert!(status == 1 && err.contains("THE CHAIN DOES NOT SHOW THE ESCAPE"), "{err}");

    // `freeze` or `spend submit` sent it: the authorization record names its coins.
    let id = steps(&desk, "journal")[0]["commitment_id"].as_str().unwrap().to_owned();
    assert_eq!(run(&desk, "second", &["plan", "--trigger", "duress"], "").0, 0);
    let (status, _, err) = complete("second", &[]);
    assert!(status == 1 && err.contains("--request names none") && !err.contains("run this again"), "{err}");
    // Recovery can have emptied the vault. No sweep is no moment to delete anything.
    chain(&desk, &[], None, "");
    std::fs::write(&watched, "kept").unwrap();
    let (status, _, err) = complete("second", &[]);
    assert!(status == 1 && err.contains("nothing was deleted") && err.contains("--request names none"), "{err}");
    std::fs::remove_file(&watched).unwrap();
    let own = std::fs::read_to_string(&journal).unwrap();
    std::fs::write(&journal, own.replace(&desk.live.manifest.wallet_id, &"0".repeat(64))).unwrap();
    let (status, _, err) = complete("second", &["--request", &id]);
    assert!(status == 1 && err.contains("no Spend of this vault"), "{err}");
    std::fs::write(&journal, own).unwrap();
    // This record never saw the coins, so they can be unconfirmed ones. Then a refused run sees them.
    std::fs::write(&watched, "kept").unwrap();
    chain(&desk, &all[2..], None, "another");
    let (status, _, err) = complete("second", &["--request", &id]);
    assert!(status == 1 && watched.exists() && err.contains("2 coin(s) of the last sweep were never seen"), "{err}");
    assert!(err.contains("no block since the sweep has the Escape") && err.contains("run this again later"), "{err}");
    assert!(err.contains("can no longer confirm, begin again with rotate plan"), "{err}");
    for name in ["third", "fourth"] {
        std::fs::copy(desk.path("second"), desk.path(name)).unwrap();
    }
    // What a pruned block could have is not called missing, and no later run with this Bitcoin Core finds it.
    let pruned = || vec![(sent, vec![])];
    mined(&desk, &all[2..], None, "", pruned());
    let (status, _, err) = complete("second", &["--request", &id]);
    assert!(status == 1 && watched.exists() && err.contains("Whether the chain has the Escape is unknown"), "{err}");
    assert!(err.contains("still has the blocks") && !err.contains("run this again"), "{err}");
    mined(&desk, &all[2..], None, "", back(&sweeping, ""));
    assert_eq!(complete("fourth", &["--request", &id]).0, 0);
    std::fs::write(&watched, "kept").unwrap();
    chain(&desk, &all, None, "");
    assert_eq!(complete("second", &["--request", &id]).0, 1);
    chain(&desk, &all[2..], None, "");
    let (status, out, err) = complete("second", &["--request", &id]);
    // The deletion stands, and nobody may take this end for a success.
    assert!(status == 1 && out.is_empty() && !watched.exists() && err.contains("Deleted what the watch kept"), "{out}{err}");
    assert!(err.contains("THE CHAIN DOES NOT SHOW THE ESCAPE") && err.contains("No block since the sweep"), "{err}");
    assert!(err.contains("before you end the watch for good") && err.contains("What is yours to do"), "{err}");
    let last = steps(&desk, "second").pop().unwrap();
    assert_eq!((&last["escape_txid"], &last["watch_file_deleted"]), (&Value::Null, &json!(true)));
    mined(&desk, &all[2..], None, "", pruned());
    let (status, out, err) = complete("second", &["--request", &id]);
    assert!(status == 1 && out.is_empty() && err.contains("IS UNKNOWN") && !err.contains("DOES NOT SHOW"), "{out}{err}");
    // No watch file was there, and nothing says that one was deleted.
    chain(&desk, &all[2..], None, &shown);
    let (status, out, err) = complete("third", &["--request", &id]);
    assert!(status == 0 && out.contains("NO FILE OF A WATCH WAS BESIDE --journal") && !out.contains("Deleted"), "{out}{err}");
    assert_eq!(steps(&desk, "third").pop().unwrap()["watch_file_deleted"], json!(false));
    // A watch that was killed in its first write left only this.
    std::fs::write(desk.path(&format!("{watch}.new")), "kept").unwrap();
    assert!(complete("third", &["--request", &id]).1.contains("Deleted what the watch kept"));
}

#[test]
fn a_routine_rotation_waits_for_its_successor_and_keeps_the_watch() {
    let (desk, next) = (Desk::new(&[400_000]), fresh());
    let (successor, journal) = (next.path("vault/sealed"), desk.path("journal"));
    let plan = ["plan", "--trigger", "full-history"];
    let (status, _, err) = run(&desk, "audit", &plan, "");
    assert!(status == 1 && err.contains("needs the next vault before any coin moves"), "{err}");
    assert!(!Path::new(&desk.path("audit")).exists());
    let (status, out, err) = run(&desk, "audit", &[&plan[..], &["--successor", &successor]].concat(), "");
    assert_eq!(status, 0, "{err}");
    assert!(out.contains("The next vault is there") && out.contains("wrote no sweep"), "{out}");

    let watched = PathBuf::from(format!("{journal}.{}.watch", &desk.live.manifest.manifest_hash[..16]));
    std::fs::write(&watched, "kept").unwrap();
    create_file(Path::new(&journal), "").unwrap();
    let complete = ["complete", "--journal", &journal];
    let (status, _, err) = run(&desk, "audit", &complete, "");
    assert!(status == 1 && err.contains("the vault still holds 1 coin(s)"), "{err}");
    chain(&desk, &[], None, "");
    let (status, out, err) = run(&desk, "audit", &complete, "");
    assert!(status == 0 && watched.exists() && out.contains("goes on for as long as"), "{out}{err}");
    assert!(out.contains("did not look whether the next vault holds coins"), "{out}");
    let last = steps(&desk, "audit").pop().unwrap();
    assert_eq!(last["successor"]["wallet_id"], json!(next.live.manifest.wallet_id));
    assert_eq!((&last["escape_txid"], &last["watch_file_deleted"]), (&Value::Null, &json!(false)));

    std::fs::copy(desk.path("audit"), next.path("audit")).unwrap();
    let (status, _, err) = run(&next, "audit", &["complete"], "");
    assert!(status == 1 && err.contains("no `rotate plan` of this vault"), "{err}");
    assert_eq!(run(&desk, "audit", &["plan", "--trigger", "whim"], "").0, 2);
    assert_eq!(run(&desk, "audit", &["complete", "--request", "00"], "").0, 2);
}

/// `POL-17`: a vault without a Hot wallet has no Hot spend, and so no Escape.
#[test]
fn a_vault_without_a_hot_wallet_has_a_plan_and_no_sweep() {
    let desk = Desk::with(&[(400_000, 200)], &|spec| spec["hot_allowlist"] = json!([]));
    let (plan, sweep) = (["plan", "--trigger", "compromise"], desk.path("sweep"));
    let (status, _, err) = run(&desk, "audit", &[&plan[..], &["--sweep", &sweep]].concat(), "");
    assert!(status == 1 && err.contains("no sweep can be composed. Nothing was written"), "{err}");
    let (status, out, err) = run(&desk, "audit", &plan, "");
    assert_eq!(status, 0, "{err}");
    let none = "NO SWEEP CAN BE COMPOSED NOW: the Hot allowlist is empty";
    assert!(out.contains(none) && !out.contains("First the sweep"), "{out}");
    assert!(out.contains("One way leads out") && out.contains("Move each coin with recover"), "{out}");
    assert_eq!(steps(&desk, "audit")[0]["coins"].as_object().unwrap().len(), 1);
    let next = fresh();
    let later = ["plan", "--trigger", "patch", "--successor", &next.path("vault/sealed")];
    let (status, out, err) = run(&desk, "audit", &later, "");
    assert!(status == 0 && out.contains("The next vault is there. Recovery moves each coin once"), "{out}{err}");
}

/// `OPR-76`. The help of `recover` has its own test.
#[test]
fn every_incident_command_cites_the_coercion_order() {
    let desk = Desk::new(&[]);
    for command in ["freeze", "rotate", "retire", "escape-wallet"] {
        let (status, out, err) = desk.run(&[command, "--help"], "", ("", ""));
        assert!(status == 0 && out.ends_with(COERCED), "{command}: {err}");
    }
    let order = ["cut the power of the coordinator", "Do nothing while you may still be captive", "/healthz"];
    let places = order.map(|step| COERCED.find(step).expect(step));
    assert!(places.is_sorted(), "{places:?}");
}
