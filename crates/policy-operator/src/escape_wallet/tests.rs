//! The escape wallet's commands with a scripted Bitcoin Core and the guardians' own end of the session.

use super::*;
use crate::delivery::Monotonic;
use crate::rev5::create_file;
use crate::submit::tests::{account, Desk};
use policy_fed::rev5::operator::Delivery;
use policy_fed::rev5::tls::Transport;
use rustls::{ClientConfig, ClientConnection};
use std::io::{BufRead, BufReader};
use std::os::fd::AsFd;
use std::sync::mpsc::Receiver;

const CREDENTIAL: [u8; 32] = [0x5a; 32];
const SEED: [u8; 32] = [7; 32];
/// What the witness of the scripted wallet weighs.
const WITNESS: usize = 107;
const NAMED: &str = "escape-wallet.example:9100";

/// A vault whose templates provision the escape wallet at this endpoint.
fn desk(endpoint: &str) -> Desk {
    let mut table = json!({"recipient": 7, "endpoint": endpoint});
    if endpoint == NAMED {
        table["tls_pubkey_hex"] = json!(hex::encode(tls::public_key(&SEED).unwrap()));
    }
    let desk = Desk::with(&[], &|spec| spec["escape_operator"] = table.clone());
    for (name, secret) in [("credential", CREDENTIAL), ("seed", SEED), ("other", [1; 32])] {
        create_secret(&desk.folder.join(name), &secret).unwrap();
    }
    create_file(&desk.folder.join("short"), &"5a".repeat(31)).unwrap();
    desk
}

/// Each write to the command's output.
struct Lines(mpsc::Sender<String>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let gone = |_| std::io::ErrorKind::BrokenPipe;
        self.0.send(String::from_utf8_lossy(bytes).into()).map_err(gone)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run the command in a thread. Returns its lines, and its status with what it said on standard error.
fn start(desk: &Desk, more: &[&str]) -> (Receiver<String>, std::thread::JoinHandle<(u8, String)>) {
    let (sealed, cookie, credential) = (desk.path("vault/sealed"), desk.path("cookie"), desk.path("credential"));
    let mut args = vec!["serve", "--sealed", &sealed, "--core", &desk.core, "--core-auth", &cookie];
    for (name, value) in [
        ("--credential", credential.as_str()),
        ("--wallet", "cold storage"),
        ("--package-feerate", "10"),
        ("--max-child-fee", "9000"),
        ("--listen", "127.0.0.1:0"),
    ] {
        if !more.contains(&name) {
            args.extend([name, value]);
        }
    }
    args.extend(more);
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let (tell, lines) = mpsc::channel();
    let running = std::thread::spawn(move || {
        let (input, _keys) = std::io::pipe().unwrap();
        let mut err = Vec::new();
        let mut io = Io {
            input: input.as_fd(),
            out: &mut Lines(tell),
            err: &mut err,
            at: &|_| (),
            clock: &Monotonic,
        };
        let status = escape_wallet(&args, &mut io);
        (status, String::from_utf8(err).unwrap())
    });
    (lines, running)
}

/// The next event, without its time.
fn event(lines: &Receiver<String>) -> Value {
    let line = lines.recv_timeout(Duration::from_secs(30)).unwrap();
    let mut event: Value = serde_json::from_str(line.strip_suffix('\n').unwrap()).unwrap();
    assert!(event.as_object_mut().unwrap().remove("at").unwrap().is_u64());
    event
}

fn serving(desk: &Desk, more: &[&str]) -> (SocketAddr, Receiver<String>, std::thread::JoinHandle<(u8, String)>) {
    let (lines, running) = start(desk, more);
    let first = event(&lines);
    assert_eq!((&first["event"], &first["recipient"]), (&json!("serving"), &json!(7)));
    (first["endpoint"].as_str().unwrap().parse().unwrap(), lines, running)
}

/// The link that a guardian has to this escape wallet.
fn link(desk: &Desk) -> OperatorLink {
    desk.live.operator(&Zeroizing::new(CREDENTIAL)).unwrap()
}

/// An Escape of one input that pays these outputs, and the export of it.
fn escape(outputs: &[(u64, &[u8])], fee: u64) -> (String, Parent) {
    let mut input = TxInput::from_display_txid_hex(&"c1".repeat(32), 0, 0xffff_fffd).unwrap();
    input.witness = vec![vec![9; 300]];
    let outputs = outputs.iter().map(|(amount, script)| TxOut {
        amount: *amount,
        script_pubkey: script.to_vec(),
    });
    let tx = BitcoinTx::new_v2(vec![input], outputs.collect(), 0);
    let raw = tx.serialize_wire();
    let parent = Parent {
        vsize: Signed::read(&raw).unwrap().vsize(),
        fee,
        outputs: vec![(0, tx.outputs[0].amount)],
        hex: hex::encode(raw),
    };
    (tx.txid_display_hex(), parent)
}

fn post(stream: &mut dyn Stream, path: &str, body: &[u8]) -> Option<(u16, Vec<u8>)> {
    let head = format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.write_all(head.as_bytes()).ok()?;
    stream.write_all(body).ok()?;
    stream.flush().ok()?;
    let (mut reader, mut head) = (BufReader::new(stream), String::new());
    while !head.ends_with("\r\n\r\n") {
        (reader.read_line(&mut head).ok()? > 0).then_some(())?;
    }
    let size = head.split_once("Content-Length: ")?.1.lines().next()?.parse().ok()?;
    let mut body = vec![0; size];
    reader.read_exact(&mut body).ok()?;
    Some((head.split(' ').nth(1)?.parse().ok()?, body))
}

/// A guardian's whole exchange, as `policy-node` has it.
fn export(stream: &mut dyn Stream, desk: &Desk, link: &OperatorLink, (txid, parent): &(String, Parent)) -> Option<Delivery> {
    let mut session = Session::new(link, &desk.live.manifest.wallet_id, txid).unwrap();
    let (status, reply) = post(stream, "/session", &session.request())?;
    session.open(status, &reply).then_some(())?;
    Some(session.delivery(post(stream, "/export", &session.export(parent))))
}

/// A Bitcoin Core with this mempool floor in satoshis for 1,000 vB, and with an empty mempool. Its wallet signs each
/// child, and `bends` can change each of its answers.
fn core(desk: &Desk, floor: u64, bends: impl Fn(&str, &mut Value) + Send + 'static) {
    let calls = Arc::clone(&desk.calls);
    calls.lock().unwrap().clear();
    *desk.fault.lock().unwrap() = Box::new(move |method| {
        let calls = calls.lock().unwrap();
        let params = calls.last().unwrap().1.clone();
        let id = |raw: &Value| Signed::read(&hex::decode(raw.as_str().unwrap()).unwrap()).unwrap();
        let mut result = match method {
            "getwalletinfo" => json!({}),
            "getmempoolinfo" => json!({"mempoolminfee": floor as f64 / 1e8, "minrelaytxfee": 0.000001}),
            "getnetworkinfo" => json!({"incrementalfee": 0.000001}),
            "getmempoolentry" => {
                let mut sent = calls.iter().filter(|(method, _)| method == "submitpackage");
                if !sent.any(|(_, sent)| id(&sent[0][1]).txid == params[0].as_str().unwrap()) {
                    return Some(json!({"error": {"code": -5, "message": "Transaction not in mempool"}}));
                }
                json!({})
            }
            "signrawtransactionwithwallet" => {
                let raw = hex::decode(params[0].as_str().unwrap()).unwrap();
                let mut tx = BitcoinTx::deserialize_unsigned(&raw).unwrap();
                tx.inputs.iter_mut().for_each(|input| input.witness = vec![vec![5; WITNESS - 2]]);
                json!({"complete": true, "hex": hex::encode(tx.serialize_wire())})
            }
            "submitpackage" => {
                let rows = params[0].as_array().unwrap().iter().map(id);
                let rows = rows.map(|tx| (tx.wtxid, json!({"txid": tx.txid})));
                json!({"package_msg": "success", "tx-results": rows.collect::<serde_json::Map<_, _>>()})
            }
            other => panic!("{other}"),
        };
        bends(method, &mut result);
        Some(json!({"result": result}))
    });
}

/// The children that were submitted so far, each with its fee.
fn children(desk: &Desk, coins: u64) -> Vec<(Signed, u64)> {
    let calls = desk.calls.lock().unwrap();
    let sent = calls.iter().filter(|(method, _)| method == "submitpackage");
    sent.map(|(_, params)| {
        assert_eq!(params[1], 0, "no bound on the child's own rate");
        let child = Signed::read(&hex::decode(params[0][1].as_str().unwrap()).unwrap()).unwrap();
        let fee = coins - child.outputs[0].amount;
        (child, fee)
    })
    .collect()
}

#[test]
fn a_child_pays_for_the_escape_and_is_made_once() {
    let desk = desk("127.0.0.1:9100");
    core(&desk, 100, |_, _| ());
    let (address, lines, running) = serving(&desk, &["--connections", "11"]);
    let link = link(&desk);
    let script = desk.live.checked.escape.first().unwrap();
    let paid = escape(&[(50_000, script)], 100);
    let ask = || export(&mut TcpStream::connect(address).unwrap(), &desk, &link, &paid);

    // A caller that only looks, and one that stalls, hold up nobody.
    let stalled = TcpStream::connect(address).unwrap();
    let mut looks = TcpStream::connect(address).unwrap();
    let session = Session::new(&link, &desk.live.manifest.wallet_id, &paid.0).unwrap();
    assert_eq!(post(&mut looks, "/session", &session.request()).unwrap().0, 200);

    assert_eq!(ask(), Some(Delivery::Delivered));
    let sent = children(&desk, 50_000);
    let [(child, fee)] = &sent[..] else { panic!("{}", sent.len()) };
    // 10 sat/vB for both, of which the Escape has paid 100 sat.
    assert_eq!(*fee, 10 * (paid.1.vsize + child.vsize()) - 100);
    assert_eq!((&child.spent[..], &child.outputs[0].script_pubkey), (&[format!("{}:0", paid.0)][..], script));
    let told = json!({"event": "package", "parent": paid.0, "child": child.txid, "receipt": true});
    assert_eq!(event(&lines), told);

    // The next guardian exports the same Escape, and then the floor of Bitcoin Core has risen.
    let signed = |desk: &Desk| desk.calls.lock().unwrap().iter().filter(|(name, _)| name.starts_with("sign")).count();
    let before = signed(&desk);
    assert_eq!(ask(), Some(Delivery::Delivered));
    assert_eq!((signed(&desk), event(&lines)), (before, told));
    core(&desk, 12_001, |_, _| ());
    assert_eq!(ask(), Some(Delivery::Delivered));
    let (child, fee) = &children(&desk, 50_000)[0];
    assert_eq!(*fee, 13 * (paid.1.vsize + child.vsize()) - 100);
    assert_eq!(event(&lines)["child"], json!(child.txid));

    // Each export names one output, and each child spends all that the Escape pays the wallet. Returns the fee of
    // each child so far, with what it owes for itself and for the Escape at 10 sat/vB.
    let all: Vec<_> = desk.live.checked.escape.iter().take(2).collect();
    let pays = |first| escape(&[(first, all[0]), (7, b"else"), (80_000 - first, all[1])], 0);
    let ask = |(txid, mut parent): (String, Parent), fee: u64, vout: usize| {
        let amount = Signed::read(&hex::decode(&parent.hex).unwrap()).unwrap().outputs[vout].amount;
        (parent.fee, parent.outputs) = (fee, vec![(vout, amount)]);
        let paid = (txid, parent);
        assert_eq!(export(&mut TcpStream::connect(address).unwrap(), &desk, &link, &paid), Some(Delivery::Delivered));
        let sent = children(&desk, 80_000);
        assert_eq!(event(&lines)["child"], json!(sent.last().unwrap().0.txid));
        assert!(sent.iter().all(|(child, _)| child.spent == [0, 2].map(|vout| format!("{}:{vout}", paid.0))));
        sent.iter().map(|(child, fee)| (*fee, 10 * child.vsize(), 10 * paid.1.vsize)).collect::<Vec<_>>()
    };
    // A guardian overstates the fee, and this Bitcoin Core does not tell it. The next export gets a child that pays.
    core(&desk, 100, |_, _| ());
    let sent = ask(pays(50_000), 100_000, 0);
    assert!(matches!(sent[..], [(fee, own, _)] if fee == own), "{sent:?}");
    let sent = ask(pays(50_000), 100, 2);
    assert!(matches!(sent[1..], [(fee, own, parent)] if fee == own + parent - 100), "{sent:?}");
    // Where Bitcoin Core tells it, that same export pays before its receipt. For one satoshi more, too, the second
    // child pays for its own relay, or it would replace nothing.
    core(&desk, 100, |method, result| {
        if method == "submitpackage" {
            let rows = result["tx-results"].as_object_mut().unwrap();
            rows.values_mut().for_each(|row| row["fees"] = json!({"base": 0.000001}));
        }
    });
    let sent = ask(pays(50_001), 101, 0);
    let [(first, own, parent), (second, ..)] = sent[..] else { panic!("{sent:?}") };
    assert_eq!((first, second), (own + parent - 101, first + own.div_ceil(100)));
    assert_eq!(ask(pays(50_001), 100_000, 0).len(), 3, "the true fee is known, so the child stays");
    // After a restart of Bitcoin Core the earlier child is gone, and the next one pays for no replacement.
    core(&desk, 100, |_, _| ());
    ask(pays(50_002), 101, 0);
    core(&desk, 100, |_, _| ());
    let sent = ask(pays(50_002), 100, 0);
    assert!(matches!(sent[..], [(fee, own, parent)] if fee == own + parent - 100), "{sent:?}");

    drop((stalled, looks));
    let mut ends = [event(&lines), event(&lines)];
    ends.sort_by_key(Value::to_string);
    assert_eq!(ends, [json!({"event": "refused", "reason": "not a session request"}), json!({"event": "session", "exported": false})]);
    assert_eq!(running.join().unwrap(), (0, String::new()));
}

/// Each of these gets no receipt, and nothing but the last two reaches `submitpackage`.
#[test]
fn an_escape_that_cannot_be_packaged_is_unavailable() {
    let desk = desk("127.0.0.1:9100");
    core(&desk, 100, |_, _| ());
    let (address, lines, running) = serving(&desk, &["--max-child-fee", "5000", "--connections", "17"]);
    let link = link(&desk);
    let script = desk.live.checked.escape.first().unwrap().as_slice();
    let good = || escape(&[(50_000, script), (7, b"else")], 100);
    let fails = |export_of: &(String, Parent), known: bool, reason: &str| {
        let mut stream = TcpStream::connect(address).unwrap();
        assert_eq!(export(&mut stream, &desk, &link, export_of), Some(Delivery::Refused), "{reason}");
        let event = event(&lines);
        assert_eq!((&event["event"], event["parent"] == export_of.0), (&json!("unavailable"), known), "{event}");
        assert!(event["reason"].as_str().unwrap().contains(reason), "{event}");
    };
    let (other, _) = escape(&[(50_001, script)], 100);
    fails(&(other, good().1), false, "not the parent of the session");
    type Change<'a> = &'a dyn Fn(&mut Parent);
    let cases: [(Change<'_>, &str); 6] = [
        (&|parent| parent.vsize -= 1, "the stated size"),
        (&|parent| parent.outputs[0].1 += 1, "a named output is not the parent's"),
        (&|parent| parent.outputs[0].0 = 2, "a named output is not the parent's"),
        (&|parent| parent.outputs = vec![(1, 7)], "does not pay the escape wallet"),
        (&|parent| parent.outputs.push((0, 50_000)), "named twice"),
        (&|parent| parent.outputs.clear(), "names no output"),
    ];
    for (change, reason) in cases {
        let (txid, mut parent) = good();
        change(&mut parent);
        fails(&(txid, parent), true, reason);
    }
    fails(&escape(&[(1_000, script)], 100), true, "cannot pay for a child");
    fails(&escape(&[(2_900, script)], 100), true, "less than the dust limit");
    core(&desk, 30_000, |_, _| ());
    fails(&good(), true, "above --max-child-fee 5000");
    core(&desk, 100, |method, result| {
        if method.starts_with("sign") {
            result["complete"] = json!(false);
        }
    });
    fails(&good(), true, "the wallet cannot sign");
    core(&desk, 100, |method, result| {
        if method.starts_with("sign") {
            let raw = hex::decode(result["hex"].as_str().unwrap()).unwrap();
            let at = raw.len() - 4 - WITNESS - 22;
            result["hex"] = json!(hex::encode([&raw[..at - 3], &[raw[at - 3] ^ 1], &raw[at - 2..]].concat()));
        }
    });
    fails(&good(), true, "the wallet changed the child");
    assert_eq!(children(&desk, 50_000).len(), 0);

    // One word on the whole package is not enough, and neither is a word on one of the two.
    for (row, says) in [(0, "did not take the"), (1, "did not take the"), (2, "did not take the package")] {
        core(&desk, 100, move |method, result| {
            if method != "submitpackage" {
                return;
            }
            if row == 2 {
                result["package_msg"] = json!("SAID BY CORE");
                return;
            }
            let rows = result["tx-results"].as_object_mut().unwrap();
            let name = rows.keys().nth(row).unwrap().clone();
            match row {
                0 => rows[&name]["error"] = json!("SAID BY CORE"),
                _ => drop(rows.remove(&name)),
            }
        });
        fails(&good(), true, says);
    }

    // A caller without the credential, and one that is no guardian at all. Nothing that they sent is shown.
    let stranger = OperatorLink {
        credential: Zeroizing::new([1; 32]),
        ..self::link(&desk)
    };
    let mut stream = TcpStream::connect(address).unwrap();
    let mut session = Session::new(&stranger, &desk.live.manifest.wallet_id, "a1b2").unwrap();
    assert_eq!(post(&mut stream, "/session", &session.request()).unwrap().0, 401);
    assert_eq!(event(&lines)["reason"], "a session for another vault or recipient, or a malformed one");
    let (txid, parent) = good();
    session = Session::new(&stranger, &desk.live.manifest.wallet_id, &txid).unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    let (status, reply) = post(&mut stream, "/session", &session.request()).unwrap();
    assert!(!session.open(status, &reply));
    assert_eq!(post(&mut stream, "/export", &session.export(&parent)).unwrap().0, 401);
    assert_eq!(event(&lines), json!({"event": "refused", "reason": "an export without a proof over its session"}));
    assert_eq!(running.join().unwrap(), (0, String::new()));
}

/// On a network the wallet shows the pinned key, and takes nobody but a guardian of this vault.
#[test]
fn a_routable_escape_wallet_and_its_guardians_prove_themselves() {
    let desk = desk(NAMED);
    core(&desk, 100, |_, _| ());
    let seed = desk.path("seed");
    let (address, lines, running) = serving(&desk, &["--tls-seed", &seed, "--connections", "1"]);
    let (link, checked) = (link(&desk), &desk.live.checked);
    let paid = escape(&[(50_000, checked.escape.first().unwrap())], 100);
    let dial = |config: Arc<ClientConfig>| {
        let session = ClientConnection::new(config, address.ip().into()).unwrap();
        let mut stream = StreamOwned::new(session, TcpStream::connect(address).unwrap());
        export(&mut stream, &desk, &link, &paid)
    };
    let guardian = |hash, key: &policy_crypto::rev5::Key, pinned| {
        Transport::new(hash, key, &[], pinned).unwrap().operator.unwrap()
    };
    let own = &desk.channels[2];
    let stranger = policy_crypto::rev5::Key::generate().unwrap();
    for config in [guardian(checked.hash, &stranger, link.tls_key), guardian([1; 32], own, link.tls_key)] {
        assert_eq!(dial(config), None);
        assert_eq!(event(&lines)["reason"], "the caller did not prove to be a guardian of this vault");
    }
    // A guardian that pins another key breaks off by itself.
    assert_eq!(dial(guardian(checked.hash, own, Some(tls::public_key(&[1; 32]).unwrap()))), None);
    assert_eq!(event(&lines)["event"], "refused");
    assert_eq!(dial(guardian(checked.hash, own, link.tls_key)), Some(Delivery::Delivered));
    assert_eq!(event(&lines)["event"], "package");
    assert_eq!(running.join().unwrap(), (0, String::new()));
}

#[test]
fn an_escape_wallet_that_cannot_serve_does_not_start() {
    let refuses = |desk: &Desk, more: &[&str], status: u8, says: &str| {
        let (lines, running) = start(desk, more);
        let (ended, err) = running.join().unwrap();
        assert!(ended == status && err.contains(says) && lines.try_recv().is_err(), "{says}: {err}");
    };
    let plain = desk("127.0.0.1:9100");
    core(&plain, 100, |_, _| ());
    refuses(&plain, &["--credential", &plain.path("short")], 1, "is not 32 bytes in hexadecimal");
    refuses(&plain, &["--listen", "0.0.0.0:0"], 1, "must be an address of this machine alone");
    refuses(&plain, &["--max-child-fee", "0"], 2, "at least 1");
    refuses(&plain, &["--listen", "localhost:1"], 2, "--listen is IP:PORT");
    let network = desk(NAMED);
    core(&network, 100, |_, _| ());
    refuses(&network, &[], 1, "needs --tls-seed");
    refuses(&network, &["--tls-seed", &network.path("other")], 1, "does not give the key");
    let bare = Desk::new(&[]);
    create_secret(&bare.folder.join("credential"), &CREDENTIAL).unwrap();
    refuses(&bare, &[], 1, "configuration.toml provisions no escape operator");
    let key = hex::encode(policy_crypto::rev5::Key::generate().unwrap().public_key());
    for (script, locked) in [
        ("and_v(v:pk(K),older(5))", true),
        ("or_i(and_v(v:pk(K),after(5)),and_v(v:pkh(K),older(9)))", true),
        ("or_i(pk(K),and_v(v:pkh(K),older(9)))", false),
    ] {
        let descriptor = format!("wsh({})", script.replace('K', &key));
        assert_eq!(always_locked(&descriptor, false), Ok(locked), "{script}");
    }
    let locked = Desk::with(&[], &|spec| {
        spec["escape_operator"] = json!({"recipient": 7, "endpoint": "127.0.0.1:9100"});
        let (account, _) = account("a1a1a1a1");
        spec["escape_descriptor"] = json!(format!("wsh(and_v(v:pk({account}/0/*),older(5)))"));
    });
    create_secret(&locked.folder.join("credential"), &CREDENTIAL).unwrap();
    refuses(&locked, &[], 1, "needs a time lock");
}

#[test]
fn init_makes_two_secrets_and_never_writes_over_one() {
    let desk = Desk::new(&[]);
    let out = desk.path("wallet");
    let run = |args: &[&str]| {
        let (input, _keys) = std::io::pipe().unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut io = Io {
            input: input.as_fd(),
            out: &mut out,
            err: &mut err,
            at: &|_| (),
            clock: &Monotonic,
        };
        let args: Vec<_> = args.iter().map(OsString::from).collect();
        let status = escape_wallet(&args, &mut io);
        (status, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    };
    let (status, shown, err) = run(&["init", "--out", &out]);
    assert_eq!((status, err.as_str()), (0, ""));
    let read = |name: &str| secret("it", &Path::new(&out).join(name)).unwrap();
    let (credential, seed) = (read("credential.hex"), read("tls-seed.hex"));
    assert_ne!(credential, seed);
    assert!(shown.starts_with(&format!("tls_pubkey_hex {}\n", hex::encode(tls::public_key(&seed).unwrap()))), "{shown}");
    assert!(![&credential, &seed].iter().any(|secret| shown.contains(&hex::encode(secret.as_slice()))));
    let (status, shown, _) = run(&["init", "--out", &out]);
    assert_eq!((status, shown.as_str()), (1, ""));
    assert_eq!(read("credential.hex"), credential);
}
