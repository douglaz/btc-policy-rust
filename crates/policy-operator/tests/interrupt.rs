//! A command that scans the chain, as a real process that is interrupted (`OPR-50`, `OPR-82`).

use policy_btc::rev5::{vault_descriptor, Vault};
use policy_btc::tx::{BitcoinTx, TxInput};
use policy_crypto::rev5::Key;
use policy_fed::rev5::Manifest;
use policy_ffi::TxOut;
use policy_operator::rev5::{assemble, seal};
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// A chain of 7 blocks, whose scan does not answer while it is `silent`, and then finds the output of `coin`.
fn backend(silent: Arc<AtomicBool>, coin: Option<BitcoinTx>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (coin, silent) = (coin.clone(), Arc::clone(&silent));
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
                let block = |height: u64| format!("{height:064x}");
                let (tip, asked) = (block(7), &ask["params"][0]);
                let result = match ask["method"].as_str().unwrap() {
                    "getblockchaininfo" => json!({"chain": "regtest", "blocks": 7,
                        "bestblockhash": tip, "initialblockdownload": false}),
                    "getbestblockhash" => json!(tip),
                    "getblockhash" => json!(block(asked.as_u64().unwrap())),
                    "getblockheader" => {
                        let height = u64::from_str_radix(asked.as_str().unwrap(), 16).unwrap();
                        json!({"hash": asked, "height": height, "confirmations": 8 - height,
                            "mediantime": height, "previousblockhash": block(height - 1)})
                    }
                    "scantxoutset" if asked == "status" => json!({"progress": 1}),
                    "scantxoutset" => {
                        while silent.load(Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(50));
                        }
                        let coin = coin.unwrap();
                        let output = &coin.outputs[0];
                        json!({"success": true, "height": 7, "bestblock": tip, "unspents": [{
                            "txid": coin.txid_display_hex(), "vout": 0, "height": 5,
                            "amount": output.amount as f64 / 1e8, "scriptPubKey": hex::encode(&output.script_pubkey)}]})
                    }
                    "getrawtransaction" => json!(hex::encode(coin.unwrap().serialize_wire())),
                    "gettxout" => {
                        let output = &coin.as_ref().unwrap().outputs[0];
                        json!({"bestblock": tip, "confirmations": 3, "value": output.amount as f64 / 1e8,
                            "scriptPubKey": {"hex": hex::encode(&output.script_pubkey)}, "coinbase": false})
                    }
                    "estimatesmartfee" => json!({"feerate": 0.00002, "blocks": 6}),
                    "getmempoolinfo" => json!({"incrementalrelayfee": 0.000001, "mempoolminfee": 0.00001}),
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
            .args(["balance", "--core", &backend(Arc::new(AtomicBool::new(true)), None), "--backup"])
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

/// The scan of `rotate sweep` ends as that of any command. Once it has ended the signal ends the command by itself, so
/// that nobody takes a word of the command for a statement about its request (`OPR-51`).
#[test]
fn a_sweep_is_interrupted_with_a_word_until_its_scan_has_ended() {
    let folder = std::env::temp_dir().join(format!("operator-sweep-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    let path = |name: &str| folder.join(name).to_str().unwrap().to_owned();
    let secret = |name: &str, text: &str| {
        std::fs::write(path(name), text).unwrap();
        std::fs::set_permissions(path(name), PermissionsExt::from_mode(0o600)).unwrap();
    };
    let point = |key: &Key| hex::encode(key.public_key());
    let [user, coordinator] = [(); 2].map(|()| Key::generate().unwrap());
    secret("user", &hex::encode(user.secret_bytes()));
    secret("key", &hex::encode(coordinator.secret_bytes()));
    secret("cookie", "user:pass");
    let mut members = [(); 3].map(|()| Key::generate().unwrap());
    members.sort_by_key(Key::public_key);
    let mut spec: Value = serde_json::from_str(include_str!("data/ceremony.json")).unwrap();
    spec.as_object_mut().unwrap().remove("escape_operator");
    spec["network"] = json!("regtest");
    spec["user_pubkey"] = json!(point(&user));
    spec["coordinator_auth_pubkey"] = json!(point(&coordinator));
    spec["read_auth"] = json!(false);
    spec["policy"]["max_derivation_index"] = json!(1);
    spec["guardians"] = (9001..).zip(&members).map(|(port, key)| {
        json!({"signing_pubkey": point(key), "channel_pubkey": point(&key.channel_key().unwrap()),
            "endpoints": [format!("127.0.0.1:{port}")], "chain_backend": "127.0.0.1:18443"})
    }).collect();
    std::fs::write(path("input"), spec.to_string()).unwrap();
    let vault = folder.join("vault");
    assemble(Path::new(&path("input")), &vault, false, |_| Ok(())).unwrap();
    let manifest = std::fs::read_to_string(vault.join("manifest.json")).unwrap();
    let manifest: Manifest = serde_json::from_str(&manifest).unwrap();
    for (node, key) in manifest.nodes.iter().zip(&members) {
        let signature = key.sign(&manifest.endorsement_digest(node).unwrap()).unwrap();
        std::fs::write(vault.join(format!("endorsement-{}.txt", node.node_id)), hex::encode(signature)).unwrap();
    }
    seal(&vault, false).unwrap();
    let mut input = TxInput::from_display_txid_hex(&"01".repeat(32), 0, 0).unwrap();
    input.witness = vec![vec![1; 40]];
    let output = TxOut {
        amount: 400_000,
        script_pubkey: Vault::parse(&manifest.vault_descriptor).unwrap().script.script_pubkey,
    };

    let silent = Arc::new(AtomicBool::new(false));
    let core = backend(Arc::clone(&silent), Some(BitcoinTx::new_v2(vec![input], vec![output], 0)));
    let sealed = path("vault/sealed");
    let command = |words: [&str; 2], more: &[(&str, &str)]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"));
        command.args(words.iter().filter(|word| !word.is_empty())).args(["--sealed", &sealed]);
        for (name, value) in more {
            command.args([name, value]);
        }
        command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped());
        command
    };
    let (cookie, record, pair) = (path("cookie"), path("record"), path("pair"));
    let [hot, escape] = ["pair/hot.psbt", "pair/escape.psbt"].map(path);
    let (user, key, journal) = (path("user"), path("key"), path("journal"));
    let chain = [("--core", &core[..]), ("--core-auth", &cookie), ("--record", &record)];
    let plan = [&chain[..], &[("--trigger", "compromise"), ("--sweep", &pair)]].concat();
    for mut command in [
        command(["rotate", "plan"], &plan),
        command(["test-sign", ""], &[("--key", &user), ("--psbt", &hot), ("--psbt", &escape)]),
    ] {
        let output = command.output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
    let own = [("--hot", &hot[..]), ("--escape", &escape), ("--key", &key), ("--journal", &journal)];
    let times = [("--valid-secs", "600"), ("--watch-grace-secs", "4000")];
    let sweep = [&chain[..], &own, &times].concat();
    for (until, ended, scans) in [("scanning", (Some(1), None), true), ("Type SPEND", (None, Some(2)), false)] {
        silent.store(scans, Ordering::SeqCst);
        let mut child = command(["rotate", "sweep"], &sweep).spawn().unwrap();
        let (mut errors, mut text) = (child.stderr.take().unwrap(), String::new());
        while !text.contains(until) {
            let mut byte = [0];
            assert_eq!(errors.read(&mut byte).unwrap(), 1, "{text}");
            text.push(byte[0].into());
        }
        kill_process(Pid::from_child(&child), Signal::INT).unwrap();
        // Its input stays open, so that only the signal ends it.
        let input = child.stdin.take();
        let status = child.wait().unwrap();
        drop(input);
        errors.read_to_string(&mut text).unwrap();
        assert_eq!((status.code(), status.signal()), ended, "{text}");
        assert_eq!(text.contains("nothing was written or sent"), scans, "{text}");
        assert_eq!(text.contains("may still be finishing this program's full scan"), scans, "{text}");
    }
    std::fs::remove_dir_all(&folder).unwrap();
}
