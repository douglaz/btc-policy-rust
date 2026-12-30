//! A command that scans the chain, as a real process that is interrupted (`OPR-50`, `OPR-82`).

use policy_btc::rev5::vault_descriptor;
use policy_crypto::rev5::Key;
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// A chain of one block, whose scan never answers.
fn backend() -> String {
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

/// Nobody may read standard error any more, and the command still ends.
#[test]
fn an_interrupted_scan_ends_and_says_what_it_leaves() {
    let mut keys: Vec<_> = (0..7)
        .map(|_| hex::encode(Key::generate().unwrap().public_key()))
        .collect();
    keys[1..4].sort();
    let descriptor =
        vault_descriptor(&keys[0], 2, &keys[1..4], 0x0040_0004, &keys[4..]).unwrap();
    let folder = std::env::temp_dir().join(format!("operator-interrupt-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    let (backup, cookie) = (folder.join("backup.json"), folder.join("cookie"));
    let text = json!({"vault_descriptor": descriptor, "network": "regtest"}).to_string();
    std::fs::write(&backup, text).unwrap();
    std::fs::write(&cookie, "user:pass").unwrap();
    std::fs::set_permissions(&cookie, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    for heard in [true, false] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
            .args(["balance", "--core", &backend(), "--backup"])
            .arg(&backup)
            .arg("--core-auth")
            .arg(&cookie)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut errors = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("scanning") {
            line.clear();
            assert!(
                errors.read_line(&mut line).unwrap() > 0,
                "the scan was not reported"
            );
        }
        let errors = heard.then_some(errors);
        kill_process(Pid::from_child(&child), Signal::INT).unwrap();
        let ended = (0..600).any(|_| {
            thread::sleep(Duration::from_millis(50));
            child.try_wait().unwrap().is_some()
        });
        if !ended {
            child.kill().unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert_eq!((output.status.code(), output.stdout.len()), (Some(1), 0), "heard: {heard}");
        let mut rest = String::new();
        if let Some(mut errors) = errors {
            errors.read_to_string(&mut rest).unwrap();
            assert!(rest.contains("may still be finishing this program's full scan"), "{rest}");
        }
    }
    std::fs::remove_dir_all(&folder).unwrap();
}
