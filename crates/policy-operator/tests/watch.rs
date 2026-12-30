//! `watch` with a chain backend, as a real process (`OPR-50`).

use policy_btc::rev5::{vault_descriptor, Vault};
use policy_crypto::rev5::Key;
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// A chain of one block. Its scan answers at once or never.
fn backend(scan_answers: bool, script: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let script = script.to_owned();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let script = script.clone();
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
                            {"txid": "11".repeat(32), "vout": 0, "height": 3, "amount": 0.5,
                                "scriptPubKey": script},
                            {"txid": "22".repeat(32), "vout": 1, "height": 7, "amount": 0.25,
                                "scriptPubKey": script}]}),
                    "scantxoutset" => loop {
                        thread::sleep(Duration::from_secs(1));
                    },
                    other => panic!("unexpected call {other}"),
                };
                let reply = json!({"result": result, "error": null, "id": ask["id"]}).to_string();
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
    let mut keys: Vec<_> = (0..7)
        .map(|_| hex::encode(Key::generate().unwrap().public_key()))
        .collect();
    keys[1..4].sort();
    let descriptor =
        vault_descriptor(&keys[0], 2, &keys[1..4], 0x0040_0004, &keys[4..]).unwrap();
    let script = Vault::parse(&descriptor).unwrap().script.script_pubkey;
    let script = hex::encode(script);
    let folder = std::env::temp_dir().join(format!("operator-watch-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    let (backup, cookie) = (folder.join("backup.json"), folder.join("cookie"));
    let text = json!({"vault_descriptor": descriptor, "network": "regtest"}).to_string();
    std::fs::write(&backup, text).unwrap();
    std::fs::write(&cookie, "user:pass").unwrap();
    std::fs::set_permissions(&cookie, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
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

    let output = watch(backend(true, &script)).wait_with_output().unwrap();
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

    let mut child = watch(backend(false, &script));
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
