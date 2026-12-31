//! `refresh plan` and `refresh submit` with a scripted Bitcoin Core and guardians that listen on loopback.

use crate::delivery::{Clock, NO_DELIVERY};
use crate::recover::tests::TIP;
use crate::submit::tests::{accept, coin, Desk};
use crate::submit::Live;
use policy_btc::tx::BitcoinTx;
use policy_fed::rev5::wire::Request;
use serde_json::{json, Value};
use std::path::Path;

/// A coin may be refreshed after 20 blocks, and its lock lasts 60. Each block takes 512 seconds.
fn desk(coins: &[(u64, u64)]) -> Desk {
    Desk::with(coins, &|spec| {
        spec["policy"]["refresh_min_interval_secs"] = json!(10 * 512);
        spec["recovery_timelock"] = json!(0x0040_0000 + 60);
    })
}

fn plan(desk: &Desk) -> (u8, String, String) {
    desk.run(&["refresh", "plan", "--out", &desk.path("out")], "", ("", ""))
}

/// Submit these signed batches, each for a minute, with the output closed where `closes` says so.
fn submit(desk: &Desk, batches: &[&str], closes: (&str, &str)) -> (u8, String, String) {
    let paths: Vec<_> = batches.iter().map(|batch| desk.path(&format!("out/{batch}/refresh.psbt"))).collect();
    let (key, journal) = (desk.path("key"), desk.path("journal"));
    let mut args = vec!["refresh", "submit", "--key", &key, "--journal", &journal];
    args.extend(["--valid-secs", "60", "--watch-grace-secs", "4000"]);
    args.extend(paths.iter().flat_map(|path| ["--psbt", path]));
    desk.run(&args, "", closes)
}

/// The two floors of Bitcoin Core's mempool from now on, in satoshis for 1,000 vB.
fn floors(desk: &Desk, relay: u64, least: u64) {
    let pool = json!({"incrementalrelayfee": relay as f64 / 1e8, "mempoolminfee": least as f64 / 1e8});
    *desk.fault.lock().unwrap() =
        Box::new(move |method| (method == "getmempoolinfo").then(|| json!({"result": pool})));
}

fn accepting(desk: &Desk) {
    let live = Live::read(&desk.folder.join("vault/sealed")).unwrap();
    desk.guardians(move |_, request| accept(&Desk::id(&live, request)));
}

#[test]
fn the_oldest_coins_go_first_and_each_batch_waits_for_the_one_before() {
    // A stranger's dust is the oldest, and the last two coins are one block too young.
    let mut coins = vec![(600, TIP - 55); 24];
    coins.extend([(100_000, TIP - 20); 25]);
    coins.extend([(100_000, TIP - 19); 2]);
    let desk = desk(&coins);
    let (status, out, err) = plan(&desk);
    assert_eq!(status, 0, "{err}");
    // The lock of the dust counts from the block before it, and 56 of its 60 blocks have passed.
    let aside = "24 coin(s), 14400 sat, earliest maturity: median time past 155648, in ";
    assert!(out.contains("batch-1 is set aside, ") && out.contains(aside), "{out}");
    assert!(out.contains("batch-2/refresh.psbt\nvault ") && out.contains(", 24 input(s)\n"), "{out}");
    assert!(out.contains("batch-3/refresh.psbt\nvault ") && out.contains(", 1 input(s)\n"), "{out}");
    assert!(out.contains("\n2 coin(s) held back\n"), "{out}");
    assert!(err.contains("WARNING: batch-1 has a coin that is past 5/6"), "{err}");
    assert!(!Path::new(&desk.path("out/batch-1")).exists());
    let request = std::fs::read_to_string(desk.path("out/batch-3/request.json")).unwrap();
    let request: Value = serde_json::from_str(&request).unwrap();
    let artifact = std::fs::read_to_string(desk.path("out/batch-3/refresh.psbt")).unwrap();
    assert_eq!(request["refresh"]["wallet_id"], desk.live.manifest.wallet_id);
    assert_eq!(request["refresh"]["refresh"], artifact.trim_end());

    let batches = ["batch-2", "batch-3"];
    // The small one stands in front where none gets to the second, because a signature takes a while.
    let turned = ["batch-3", "batch-2"];
    // An unsigned batch goes nowhere, and neither does the one after it.
    let (status, _, err) = submit(&desk, &turned, ("", ""));
    assert_eq!(status, 1);
    assert!(err.contains("batch 1 of 2: locally refused: ") && err.ends_with("batch 2 of 2: unsent\n"), "{err}");
    let signed: Vec<BitcoinTx> =
        batches.iter().map(|batch| desk.sign(&format!("out/{batch}/refresh.psbt"))).collect();
    accepting(&desk);
    // Accepted is not observed.
    desk.coins(vec![Value::Null]);
    let (status, out, err) = submit(&desk, &turned, ("", ""));
    assert_eq!(status, 1);
    assert!(err.contains("batch 1 of 2: inconclusive: ") && err.ends_with("batch 2 of 2: unsent\n"), "{err}");
    assert!(!out.contains("observed") && !err.contains(NO_DELIVERY), "{out}{err}");
    assert_eq!(desk.seen.lock().unwrap().len(), 1);
    desk.guardians(|_, _| Some(refusal("REFRESH_TOO_SOON")));
    let (status, _, err) = submit(&desk, &turned, ("", ""));
    assert_eq!((status, desk.seen.lock().unwrap().len()), (1, 3), "{err}");
    assert!(err.contains("batch 1 of 2: refused: ") && err.ends_with("batch 2 of 2: unsent\n"), "{err}");
    std::fs::remove_file(desk.path("journal")).unwrap();

    accepting(&desk);
    let outputs: Vec<_> = signed.iter().map(|tx| coin(&tx.outputs[0])).collect();
    desk.coins(vec![Value::Null, outputs[0].clone(), outputs[1].clone()]);
    let start = desk.clock.wall();
    let (status, out, err) = submit(&desk, &batches, ("", ""));
    assert_eq!(status, 0, "{err}");
    for number in 1..=2 {
        assert!(out.contains(&format!("batch {number} of 2: observed: ")), "{out}");
    }
    let seen = desk.seen.lock().unwrap();
    let sent: Vec<_> = seen.iter().map(|seen| Request::parse(&seen.body).unwrap()).collect();
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().all(|request| request.escape().is_none()));
    // The second one was authorized after the watch of the first.
    assert_eq!(sent[0].expiry(), start + 60);
    assert!(sent[1].expiry() > sent[0].expiry());
    let journal = std::fs::read_to_string(desk.path("journal")).unwrap();
    let lines: Vec<Value> = journal.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(lines.len(), 2);
    for ((line, request), tx) in lines.iter().zip(&sent).zip(&signed) {
        assert_eq!(line["commitment_id"], Desk::id(&desk.live, request));
        assert_eq!(line["txids"], json!([tx.txid_display_hex()]));
        assert!(line.get("outpoints_v1").is_none());
    }
    drop(seen);
    // A lost report ends no watch, and it makes the exit status 1.
    desk.coins(vec![outputs[1].clone()]);
    let (status, _, _) = submit(&desk, &["batch-3"], ("observed", ""));
    assert_eq!((status, desk.asked("gettxout")), (1, 1));
}

fn refusal(code: &str) -> String {
    let body = json!({"refusal": {"code": code}}).to_string();
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

#[test]
fn a_plan_without_a_batch_writes_nothing() {
    for (coins, status, says) in [
        (&[(100_000, TIP - 19)][..], 0, "nothing is eligible for a refresh: 1 coin(s) held back\n"),
        (&[(600, TIP - 20)], 1, "batch-1 is set aside, "),
    ] {
        let desk = desk(coins);
        floors(&desk, 1_000, 1_000_000);
        let (given, out, err) = plan(&desk);
        assert_eq!(given, status, "{err}");
        assert!(out.contains(says), "{out}");
        assert!(!err.contains("WARNING"), "{err}");
        assert!(!Path::new(&desk.path("out")).exists());
    }
    // One coin with a spend in the mempool refuses the others too.
    let desk = desk(&[(100_000, TIP - 20), (100_000, TIP - 20)]);
    let mut reads = 0;
    *desk.fault.lock().unwrap() = Box::new(move |method| {
        reads += usize::from(method == "gettxout");
        match method {
            "gettxout" if reads == 1 => Some(json!({"result": null})),
            // Only a payment looks for the spend.
            "gettxspendingprevout" => Some(json!({"error": {"code": -32601, "message": ""}})),
            _ => None,
        }
    });
    let (status, out, err) = plan(&desk);
    assert_eq!((status, out.as_str()), (1, ""));
    assert!(err.contains("vault coin unavailable. ") && err.contains("Nothing was written"), "{err}");
    assert!(!Path::new(&desk.path("out")).exists());
}

#[test]
fn a_plan_says_that_there_is_no_estimate_and_takes_no_other_failure_for_that() {
    let desk = desk(&[(400_000, TIP - 20)]);
    // Above the sealed maximum of 100 sat/vB each floor is a warning, and the batch is written.
    for (relay, least, warns) in [(1_000, 100_000, false), (1_000, 100_001, true), (100_001, 1_000, true)] {
        floors(&desk, relay, least);
        let (status, _, err) = plan(&desk);
        assert_eq!(status, 0, "{err}");
        let warned = err.contains("refresh_max_feerate 100 sat/vB is below this Bitcoin Core's floor of 101 sat/vB")
            && err.contains("this backend may take no batch of the plan until the floor falls");
        assert_eq!((warned, err.contains("refresh_max_feerate")), (warns, warns), "{err}");
        std::fs::remove_dir_all(desk.path("out")).unwrap();
    }
    for (reply, taken) in [
        (json!({"result": {"feerate": 0.00002001, "blocks": 6}}), true),
        (json!({"result": {"errors": ["CHOSEN"], "blocks": 2}}), true),
        (json!({"result": {"blocks": 2}}), false),
        (json!({"result": {"errors": [], "blocks": 2}}), false),
        (json!({"result": {"errors": [false], "blocks": 2}}), false),
        (json!({"result": {"errors": ["CHOSEN"], "feerate": null}}), false),
        (json!({"error": {"code": -32603, "message": "CHOSEN"}}), false),
        (json!({"error": {"code": -32601, "message": "CHOSEN"}}), false),
    ] {
        let given = reply.clone();
        *desk.fault.lock().unwrap() =
            Box::new(move |method| (method == "estimatesmartfee").then(|| given.clone()));
        for (folder, plan) in [("out", plan(&desk)), ("pay", desk.plan("100000", "pay"))] {
            let (status, _, err) = plan;
            assert_eq!(status, u8::from(!taken), "{reply}: {err}");
            let without = taken && reply["result"].get("feerate").is_none();
            assert_eq!(err.matches("has no fee estimate now").count(), usize::from(without), "{err}");
            assert_eq!(err.contains("Bitcoin Core failed at estimatesmartfee: "), !taken, "{err}");
            assert!(!err.contains("CHOSEN"), "{err}");
            assert_eq!(Path::new(&desk.path(folder)).exists(), taken);
            let _ = std::fs::remove_dir_all(desk.folder.join(folder));
        }
    }
}
