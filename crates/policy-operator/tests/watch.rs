//! `watch` with a chain backend, as a real process (`OPR-50`).

use policy_ffi::PolicyConfig;
use policy_operator::{seal_ceremony, CeremonySpec};
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// A chain of one block. Its scan answers at once or never.
fn backend(scan_answers: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut line, mut length) = (String::new(), 0);
                while reader.read_line(&mut line).unwrap() > 2 {
                    if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = size.trim().parse().unwrap();
                    }
                    line.clear();
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let ask: Value = serde_json::from_slice(&body).unwrap();
                let tip = "07".repeat(32);
                let result = match ask["method"].as_str().unwrap() {
                    "getblockchaininfo" => json!({"chain": "regtest", "blocks": 7,
                        "bestblockhash": tip, "initialblockdownload": false}),
                    "getbestblockhash" | "getblockhash" => json!(tip),
                    "scantxoutset" if scan_answers => json!({"success": true, "height": 7,
                        "bestblock": tip, "unspents": [
                            {"txid": "11".repeat(32), "vout": 0, "height": 3, "amount": 0.5},
                            {"txid": "22".repeat(32), "vout": 1, "height": 7, "amount": 0.25}]}),
                    "scantxoutset" => loop {
                        thread::sleep(Duration::from_secs(1));
                    },
                    other => panic!("unexpected call {other}"),
                };
                let reply = json!({"result": result, "error": null}).to_string();
                let size = reply.len();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n{reply}"
                );
            });
        }
    });
    address
}

#[test]
fn watch_reads_the_coins_and_an_interrupted_scan_says_what_it_leaves() {
    let key = |byte: u8| format!("02{}", hex::encode([byte; 32]));
    let sealed = seal_ceremony(&CeremonySpec {
        network: "regtest".into(),
        threshold: 2,
        user_pubkey_hex: key(1),
        guardian_pubkeys_hex: vec![key(2), key(3), key(4)],
        recovery_csv_blocks: 144,
        policy: PolicyConfig {
            hot_max_tx: 50_000,
            hot_max_window: 100_000,
            hot_window_secs: 3_600,
            max_fee_sats: 5_000,
            hold_secs: 600,
            duress_delay_secs: 3_600,
            dust_relay_fee: 3_000,
        },
    });
    let folder = std::env::temp_dir().join(format!("operator-watch-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    let (backup, cookie) = (folder.join("backup.json"), folder.join("cookie"));
    let text = serde_json::to_string(&sealed.unwrap().descriptor_backup()).unwrap();
    std::fs::write(&backup, text).unwrap();
    std::fs::write(&cookie, "user:pass").unwrap();
    let watch = |address: String| {
        Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
            .args(["watch", "0", "127.0.0.1:1"])
            .arg(&backup)
            .arg(address)
            .arg(&cookie)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };

    let output = watch(backend(true)).wait_with_output().unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        (&report["utxo_count"], &report["total_vault_sats"]),
        (&json!(2), &json!(75_000_000))
    );
    assert_eq!(output.status.code(), Some(0));
    // Coins that could not be read are no success, however healthy the guardians are.
    let output = watch("127.0.0.1:1".into()).wait_with_output().unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        (&report["utxo_count"], output.status.code()),
        (&Value::Null, Some(1))
    );

    let mut child = watch(backend(false));
    let mut errors = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("scanning") {
        line.clear();
        assert!(
            errors.read_line(&mut line).unwrap() > 0,
            "the scan was not reported"
        );
    }
    kill_process(Pid::from_child(&child), Signal::INT).unwrap();
    let output = child.wait_with_output().unwrap();
    let mut rest = String::new();
    errors.read_to_string(&mut rest).unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    assert_eq!((output.status.code(), output.stdout.len()), (Some(1), 0));
    assert!(
        rest.contains("may still be finishing this program's full scan"),
        "{rest}"
    );
}
