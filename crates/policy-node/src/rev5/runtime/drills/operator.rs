//! The Operator's program against five guardians and a real Bitcoin Core (`OPR-42` to `OPR-54`,
//! `OPR-65`, `OPR-66`, `OPR-90`).

use super::*;
use policy_btc::address::address_of;
use policy_operator::backup::backup;
use policy_operator::delivery::{Clock, Monotonic};
use policy_operator::escape_wallet::escape_wallet;
use policy_operator::refresh::refresh;
use policy_operator::retire::retire;
use policy_operator::rotate::rotate;
use policy_operator::sign::test_sign;
use policy_operator::spend::{freeze, spend};
use policy_operator::status::{pending, status};
use policy_operator::submit::Io;
use policy_operator::watch::watch;
use std::ffi::OsString;
use std::os::fd::AsFd;

/// The real clocks, with short pauses between two looks. Once `over` is set, every deadline is past.
struct Hasty<'a>(&'a AtomicBool);

impl Clock for Hasty<'_> {
    fn now(&self) -> Instant {
        let over = self.0.load(Ordering::SeqCst);
        Instant::now() + Duration::from_secs(if over { 100_000 } else { 0 })
    }

    fn sleep(&self, time: Duration) {
        thread::sleep(time.min(Duration::from_millis(200)));
    }
}

/// The real clocks. In the long pause after each poll of a watch, the next thing happens to the federation.
struct Between<F>(AtomicU64, F);

const PAUSE: &str = "1000";

impl<F: Fn(u64) + Sync> Clock for Between<F> {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, time: Duration) {
        match time.as_secs() {
            1000 => (self.1)(self.0.fetch_add(1, Ordering::SeqCst)),
            _ => thread::sleep(time),
        }
    }
}

/// The receiving descriptor of a new wallet in Bitcoin Core.
fn receiving(core: &Core, wallet: &str) -> String {
    core.call("", "createwallet", json!([wallet]));
    let held = core.call(wallet, "listdescriptors", json!([]))["descriptors"].take();
    let own = |row: &&Value| row["internal"] == false && row["desc"].as_str().unwrap().starts_with("wpkh(");
    let own = held.as_array().unwrap().iter().find(own).unwrap()["desc"].as_str().unwrap();
    own.split('#').next().unwrap().into()
}

struct Office {
    core: Core,
    federation: Federation,
    /// The coins that the vault began with.
    coins: Vec<(String, u32)>,
}

impl Office {
    /// Five guardians of which `live` run, and a vault with these confirmed coins.
    fn open(live: usize, coins: &[f64]) -> Option<Self> {
        Self::open_at(RELAY_FEE, live, coins)
    }

    /// The same where Bitcoin Core relays nothing below this fee.
    fn open_at(relay_fee: f64, live: usize, coins: &[f64]) -> Option<Self> {
        Self::open_for(relay_fee, live, coins, &|core| receiving(core, "escape"))
    }

    /// The same with the escape wallet of this descriptor.
    fn open_for(relay_fee: f64, live: usize, coins: &[f64], escape: &dyn Fn(&Core) -> String) -> Option<Self> {
        let core = live_core_at(relay_fee)?;
        core.mine(101);
        ESCAPE.replace(Some(json!(escape(&core))));
        GUARDIANS.set(5);
        let federation = Federation::prepared(core.address.parse().unwrap(), live, 20);
        // So that one of them can stop listening and start again while its old connections end.
        for (_, listener, _) in &federation.members {
            socket2::SockRef::from(listener).set_reuse_address(true).unwrap();
        }
        federation.serve();
        let coins = coins.iter().map(|amount| core.fund(&federation.vault.script_pubkey, *amount)).collect();
        core.mine(12);
        federation.until_ready(30);
        let office = Self { core, federation, coins };
        let private = |name: &str, text: &str| {
            let path = office.path(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        private("cookie", &format!("{CORE_USER}:{CORE_PASSWORD}"));
        private("credential", &hex::encode([0x5a; 32]));
        private("key", &hex::encode(office.federation.coordinator.secret_bytes()));
        for (index, key) in office.federation.cold.iter().enumerate() {
            private(&format!("cold-{index}"), &hex::encode(key.secret_bytes()));
        }
        Some(office)
    }

    fn path(&self, name: &str) -> String {
        self.federation._folder.0.join(name).to_str().unwrap().into()
    }

    /// Run one command as its user does. Returns its status and both streams.
    fn run(&self, args: &[&str], typed: &str, over: &AtomicBool) -> (u8, String, String) {
        self.run_at(args, typed, &Hasty(over))
    }

    fn run_at(&self, args: &[&str], typed: &str, clock: &dyn Clock) -> (u8, String, String) {
        let [sealed, cookie, key, journal] =
            ["assembly/sealed", "cookie", "key", "journal"].map(|name| self.path(name));
        let mut args = args.to_vec();
        if args[1..].first() != Some(&"verify") {
            args.extend(["--sealed", &sealed]);
        }
        if ["status", "pending", "watch"].contains(&args[0]) {
            args.extend(["--journal", &journal]);
        } else if !["backup", "test-sign", "retire"].contains(&args[0]) {
            args.extend(["--core", &self.core.address, "--core-auth", &cookie]);
        }
        if args[0] == "freeze" || ["submit", "sweep"].contains(&args[1]) {
            args.extend(["--key", &key]);
        }
        if args[0] == "freeze" || ["submit", "sweep", "complete"].contains(&args[1]) {
            args.extend(["--journal", &journal]);
        }
        let given: Vec<OsString> = args[1..].iter().map(OsString::from).collect();
        let (input, mut keys) = std::io::pipe().unwrap();
        keys.write_all(typed.as_bytes()).unwrap();
        drop(keys);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut io = Io {
            input: input.as_fd(),
            out: &mut out,
            err: &mut err,
            at: &|_| (),
            clock,
        };
        let status = match args[0] {
            "freeze" => freeze(&given, &mut io),
            "backup" => backup(&given, &mut io),
            "test-sign" => test_sign(&given, &mut io),
            "refresh" => refresh(&given, &mut io),
            "retire" => retire(&given, &mut io),
            "rotate" => rotate(&given, &mut io),
            "status" => status(&given, &mut io),
            "pending" => pending(&given, &mut io),
            "watch" => watch(&given, &mut io),
            _ => spend(&given, &mut io),
        };
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (status, text(out), text(err))
    }

    /// The user's signer on one file.
    fn sign(&self, file: &str) -> String {
        let text = std::fs::read_to_string(self.path(file)).unwrap();
        let mut psbt = PsbtV0::deserialize(&STANDARD.decode(text.trim()).unwrap()).unwrap();
        let tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).unwrap();
        let Federation { user, vault, .. } = &self.federation;
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            let amount = input.witness_utxo.as_ref().unwrap().amount;
            let digest = tx.bip143_sighash(index as u32, &vault.witness_script, amount, 1);
            let mut signature = user.sign(&digest.unwrap()).unwrap();
            signature.push(1);
            input.partial_sigs.insert(user.public_key(), signature);
        }
        std::fs::write(self.path(file), STANDARD.encode(psbt.serialize())).unwrap();
        tx.txid_display_hex()
    }

    /// Plan and sign a payment. Returns what the plan showed, and the txids of the payment and its Escape.
    fn plan(&self, name: &str, amount: &str) -> (String, String, String) {
        let to = address_of(&self.federation.hot, "regtest").unwrap();
        let out = self.path(name);
        let args = ["spend", "plan", "--destination", &to, "--amount", amount, "--out", &out];
        let (status, shown, err) = self.run(&args, "", &AtomicBool::new(false));
        assert_eq!(status, 0, "{err}");
        let sign = |member: &str| self.sign(&format!("{name}/{member}.psbt"));
        (shown, sign("hot"), sign("escape"))
    }

    fn submit(&self, name: &str, more: &[&str], over: &AtomicBool) -> (u8, String, String) {
        let [hot, escape] = ["hot", "escape"].map(|member| self.path(&format!("{name}/{member}.psbt")));
        let args = ["spend", "submit", "--hot", &hot, "--escape", &escape, "--valid-secs", "100"];
        let args = [&args[..], &["--watch-grace-secs", "80"], more].concat();
        self.run(&args, &format!("SPEND\n{NORMAL_PIN}\n"), over)
    }

    fn pool(&self) -> Vec<String> {
        serde_json::from_value(self.core.call("", "getrawmempool", json!([]))).unwrap()
    }
}

/// The change of the first payment is not confirmed when the second one spends it.
#[test]
fn live_bitcoind_the_operator_spends_and_spends_the_unconfirmed_change() {
    let Some(office) = Office::open(5, &[0.1]) else { return };
    let running = AtomicBool::new(false);
    let (shown, first, _) = office.plan("one", "2000000");
    assert!(!shown.contains("One pending parent only"), "{shown}");
    let (status, out, err) = office.submit("one", &[], &running);
    assert_eq!(status, 0, "{out}{err}");
    assert!(err.contains("node 0 accepted the request"), "{err}");
    assert_eq!(office.pool(), [first.clone()]);

    let (shown, second, _) = office.plan("two", "3000000");
    assert!(shown.contains("One pending parent only"), "{shown}");
    let (status, out, err) = office.submit("two", &["--node", "3"], &running);
    assert_eq!(status, 0, "{out}{err}");
    assert!(err.contains("node 3 accepted the request"), "{err}");
    let entry = office.core.call("", "getmempoolentry", json!([second]));
    assert_eq!(entry["depends"], json!([first]));
    office.core.mine(1);
    assert!(office.pool().is_empty());
}

/// The last guardian is down at first. Later something at its address takes a request, gives it to
/// another guardian and loses the answer.
#[test]
fn live_bitcoind_the_operator_watches_after_a_lost_answer() {
    let Some(office) = Office::open(4, &[0.1, 0.1]) else { return };
    let running = AtomicBool::new(false);
    let last = ["--node", "4"];
    let (_, first, _) = office.plan("one", "2000000");
    let (status, out, err) = office.submit("one", &last, &running);
    assert_eq!(status, 0, "{out}{err}");
    assert!(err.contains("node 4: no connection") && err.contains("node 0 accepted"), "{err}");
    assert_eq!(office.pool(), [first]);
    office.core.mine(1);
    office.federation.until_settled();
    office.federation.until_ready(20);

    let ports = &office.federation.ports;
    let (address, other) = (("127.0.0.1", ports[4]), ports[0]);
    let relay = TcpListener::bind(address).unwrap();
    let relay = thread::spawn(move || {
        // The other guardians still look for the one that was here.
        relay.incoming().flatten().find_map(|stream| {
            let (mut reader, mut line) = (BufReader::new(stream), String::new());
            reader.read_line(&mut line).ok()?;
            let body = line.starts_with("POST /sign ").then(|| read_body(&mut reader))??;
            http(other, "POST", "/sign", &body, 10)
        })
    });
    let (_, second, _) = office.plan("two", "2100000");
    let (status, out, err) = office.submit("two", &last, &running);
    let ruling = relay.join().unwrap().unwrap();
    assert!(ruling["accepted"].is_object(), "{ruling}");
    assert_eq!(status, 0, "{out}{err}");
    assert!(err.contains("node 4: no usable answer"), "{err}");
    assert!(err.contains("node 0: refusal NONCE_REPLAYED"), "{err}");
    assert_eq!(office.pool(), [second]);
    assert_eq!(std::fs::read_to_string(office.path("journal")).unwrap().lines().count(), 2);
}

/// A second PIN stops a payment that the first one started. The payment is held for 29 seconds, and
/// Lockdown comes 3 seconds after the freeze.
#[test]
fn live_bitcoind_the_operator_freezes_a_payment() {
    HOLD_LONGER.set(25);
    let Some(office) = Office::open(5, &[0.1]) else { return };
    let port = office.federation.ports[0];
    let (_, _, escape) = office.plan("pair", "2000000");
    let (saved, over) = (office.path("saved"), AtomicBool::new(false));
    thread::scope(|scope| {
        let submitted = scope.spawn(|| office.submit("pair", &["--save", &saved], &over));
        until(20, "an accepted payment", || {
            let reply = http(port, "GET", "/pending", b"", 1)?;
            (reply["pending"].as_array()?.len() == 1).then_some(())
        });
        let frozen = scope.spawn(|| {
            let args = ["freeze", "--request", &saved, "--watch-grace-secs", "80"];
            office.run(&args, &format!("SPEND\n{DURESS_PIN}\n"), &over)
        });
        until(60, "the Escape", || (office.pool() == [escape.clone()]).then_some(()));
        over.store(true, Ordering::SeqCst);
        for command in [submitted, frozen] {
            let (status, out, err) = command.join().unwrap();
            assert_eq!(status, 1, "{out}{err}");
            assert!(err.contains("accepted the request") && err.contains("inconclusive: "), "{err}");
        }
    });
    assert!((0..5).all(|member| office.federation.health(member).locked_down));
}

/// 25 coins of the vault in two batches, the second after the first was seen, and then nothing that is
/// old enough.
#[test]
fn live_bitcoind_the_operator_refreshes_the_vault() {
    let Some(office) = Office::open(5, &[0.01; 25]) else { return };
    let running = AtomicBool::new(false);
    let out = office.path("out");
    let (status, shown, err) = office.run(&["refresh", "plan", "--out", &out], "", &running);
    assert_eq!(status, 0, "{err}");
    assert!(shown.contains(", 24 input(s)\n") && shown.contains(", 1 input(s)\n"), "{shown}");
    let names = ["out/batch-1/refresh.psbt", "out/batch-2/refresh.psbt"];
    let mut sent: Vec<String> = names.iter().map(|name| office.sign(name)).collect();
    let [one, two] = names.map(|name| office.path(name));
    let args = ["refresh", "submit", "--psbt", &one, "--psbt", &two, "--valid-secs", "100"];
    let (status, out, err) = office.run(&[&args[..], &["--watch-grace-secs", "80"]].concat(), "", &running);
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("batch 1 of 2: observed: ") && out.contains("batch 2 of 2: observed: "), "{out}");
    let mut pool = office.pool();
    (pool.sort(), sent.sort());
    assert_eq!(pool, sent);
    assert_eq!(std::fs::read_to_string(office.path("journal")).unwrap().lines().count(), 2);

    // The new coins have the age of one block.
    office.core.mine(1);
    let again = office.path("again");
    let (status, shown, err) = office.run(&["refresh", "plan", "--out", &again], "", &running);
    assert_eq!((status, shown.as_str()), (0, "nothing is eligible for a refresh: 2 coin(s) held back\n"), "{err}");
    assert!(!PathBuf::from(again).exists());
}

/// A guardian goes away and comes back, someone else sends a payment, and a second PIN locks the vault down.
/// One watch tells all of it, and `status` and `pending` show it.
#[test]
fn live_bitcoind_the_operator_watches_the_guardians() {
    HOLD_LONGER.set(25);
    let Some(office) = Office::open(5, &[0.1]) else { return };
    let private = std::fs::Permissions::from_mode(0o600);
    std::fs::File::create(office.path("journal")).unwrap().set_permissions(private).unwrap();
    let look = |command: &str| office.run(&[command], "", &AtomicBool::new(false));
    let federation = &office.federation;
    let coin = (office.coins[0].0.as_str(), office.coins[0].1, 10_000_000);
    until(30, "every vault wallet", || {
        (0..5).all(|member| federation.health(member).vault_wallet_serving).then_some(())
    });
    let gone = socket2::SockRef::from(&federation.members[3].1);
    let clock = Between(AtomicU64::new(0), |poll| match poll {
        0 => {
            let (status, out, err) = look("status");
            assert_eq!((status, err.as_str()), (0, ""), "{out}");
            gone.shutdown(std::net::Shutdown::Both).unwrap();
        }
        1 => {
            let (status, out, _) = look("status");
            assert!(status == 3 && out.contains("\nnode 3: UNREACHABLE\n"), "{out}");
            gone.listen(128).unwrap();
        }
        // The user's key and the first PIN, used somewhere else.
        2 => {
            federation.submit(coin, NORMAL_PIN);
            for port in &federation.ports {
                until(20, "the payment at every guardian", || {
                    let reply = http(*port, "GET", "/pending", b"", 1)?;
                    (reply["pending"].as_array()?.len() == 1).then_some(())
                });
            }
            let (status, out, _) = look("pending");
            assert_eq!(status, 0);
            let agreed = "unrecognized 1: agreed across all 5 guardians. UNRECOGNIZED: not in the record\n";
            assert!(out.contains(agreed) && out.contains("freeze the vault with the second PIN"), "{out}");
        }
        3 => {
            federation.submit(coin, DURESS_PIN);
            until(30, "Lockdown", || (0..5).all(|member| federation.health(member).locked_down).then_some(()));
        }
        poll => panic!("poll {poll}"),
    });
    let (status, out, err) = office.run_at(&["watch", "--interval", PAUSE, "--count", "5"], "", &clock);
    assert_eq!((status, err.as_str()), (3, ""), "{out}");
    let polls: Vec<_> = out.split_inclusive("alarms hold\n").collect();
    let told = |poll: usize| -> Vec<String> {
        let lines = polls[poll].lines().filter_map(|line| serde_json::from_str::<Value>(line).ok());
        let text = |line: &Value| ["state", "class", "key"].map(|name| line[name].as_str().unwrap().to_owned()).join(" ");
        lines.map(|line| text(&line)).collect()
    };
    let every = |what: &str| (0..5).map(|node| format!("{what} {node}")).collect::<Vec<_>>();
    assert_eq!(told(0), [""; 0]);
    let lost = ["QUORUM_LOSSES_REDUCED federation", "GUARDIAN_UNREACHABLE_OR_STALE 3"];
    assert_eq!(told(1), lost.map(|what| format!("raised {what}")));
    assert_eq!(told(2), lost.map(|what| format!("cleared {what}")));
    assert_eq!(told(3), every("raised UNREQUESTED_PENDING_COMMITMENT"));
    let locked = every("raised LOCKED_DOWN");
    assert!(locked.iter().all(|line| told(4).contains(line)), "{out}");
}

/// `OPR-92` and `OPS-24`: two holders sign the challenge, two of the three escape keys sign theirs, each in a wallet of
/// its own, and the backup is verified. A broadcast refuses the signed challenge, whose input the chain does not know.
#[test]
fn live_bitcoind_the_operator_proves_a_backup() {
    let places = ["escape-0", "escape-1", "escape-2"];
    let locked = |core: &Core| {
        let keys = places.map(|place| receiving(core, place).replace("wpkh(", "").replace(')', ""));
        format!("wsh(and_v(v:multi(2,{}),older(2016)))", keys.join(","))
    };
    let Some(office) = Office::open_for(RELAY_FEE, 1, &[], &locked) else { return };
    let run = |args: &[&str]| office.run(args, "", &AtomicBool::new(false));
    let (sealed, file, second) = (office.path("assembly/sealed"), office.path("challenge"), office.path("second"));
    let (status, _, err) = run(&["backup", "challenge", "--out", &file, "--escape-out", &second]);
    assert_eq!(status, 0, "{err}");
    for key in ["cold-2", "cold-0"] {
        let (status, _, err) = run(&["test-sign", "--key", &office.path(key), "--psbt", &file]);
        assert_eq!(status, 0, "{err}");
    }
    let core = &office.core;
    let sign_and_verify = |place: &str| {
        let psbt = std::fs::read_to_string(&second).unwrap();
        let signed = core.call(place, "walletprocesspsbt", json!([psbt.trim(), true, "ALL", true, false]));
        std::fs::write(&second, signed["psbt"].as_str().unwrap()).unwrap();
        run(&["backup", "verify", &sealed, "--cold-proof", &file, "--escape-proof", &second])
    };
    let (status, _, err) = sign_and_verify(places[2]);
    assert!(status == 1 && err.contains("that is not enough to spend from it"), "{err}");
    let (status, out, err) = sign_and_verify(places[0]);
    assert!(status == 0 && out.ends_with("\nbackup: verified\n"), "{out}{err}");

    let text = std::fs::read_to_string(&file).unwrap();
    let psbt = PsbtV0::deserialize(&STANDARD.decode(text.trim()).unwrap()).unwrap();
    let mut tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).unwrap();
    let signature = |key: usize| psbt.inputs[0].partial_sigs[&office.federation.cold[key].public_key()].clone();
    let script = office.federation.vault.witness_script.clone();
    tx.inputs[0].witness = vec![vec![], signature(0), signature(2), vec![], script];
    // Past its lock time, so that nothing but the coin is missing.
    core.call("", "setmocktime", json!([u64::from(tx.locktime) + 7_200]));
    core.mine(12);
    let verdict = core.call("", "testmempoolaccept", json!([[hex::encode(tx.serialize_wire())]]));
    assert_eq!(verdict[0]["reject-reason"], "missing-inputs", "{verdict}");
}

/// Each write to the output of a command that runs in another thread.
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

/// `OPR-86` and `DUR-37`: fees rose, and an Escape that Bitcoin Core refuses by itself reaches the escape wallet,
/// which pays for it.
#[test]
fn live_bitcoind_an_escape_below_the_floor_gets_a_child() {
    let endpoint = format!("127.0.0.1:{}", free_ports(1)[0]);
    OPERATOR.replace(Some(json!({"recipient": 7, "endpoint": endpoint})));
    let Some(office) = Office::open_at(0.0002, 5, &[0.1]) else { return };
    let [sealed, cookie, credential] = ["assembly/sealed", "cookie", "credential"].map(|name| office.path(name));
    let args = [
        "serve", "--sealed", &sealed, "--credential", &credential, "--core", &office.core.address, "--core-auth",
        &cookie, "--wallet", "escape", "--package-feerate", "5", "--max-child-fee", "50000",
    ];
    let args: Vec<_> = args.iter().map(OsString::from).collect();
    let (tell, lines) = mpsc::channel();
    // It waits for the next guardian until this test ends.
    thread::spawn(move || {
        let (input, _keys) = std::io::pipe().unwrap();
        let mut io = Io {
            input: input.as_fd(),
            out: &mut Lines(tell),
            err: &mut std::io::stderr(),
            at: &|_| (),
            clock: &Monotonic,
        };
        escape_wallet(&args, &mut io)
    });
    let event = |name: &str| {
        let events = std::iter::from_fn(|| lines.recv_timeout(Duration::from_secs(60)).ok());
        let mut events = events.map(|line| serde_json::from_str::<Value>(&line).unwrap());
        events.find(|event| event["event"] == name).unwrap()
    };
    event("serving");
    let coin = (office.coins[0].0.as_str(), office.coins[0].1, 10_000_000);
    let (reply, escape) = office.federation.spend(coin, DURESS_PIN, 2 * HOT_FEE, 100);
    assert!(reply["accepted"].is_object(), "{reply}");
    let package = event("package");
    assert_eq!((&package["parent"], &package["receipt"]), (&json!(escape), &json!(true)));
    let child = package["child"].as_str().unwrap();
    let entry = office.core.call("", "getmempoolentry", json!([child]));
    assert_eq!(entry["depends"], json!([escape]));
    // The floor of Bitcoin Core, and not the lower rate that the command was given.
    let (size, fees) = (entry["ancestorsize"].as_u64().unwrap(), entry["fees"]["ancestor"].as_f64().unwrap());
    let rate = fees * 1e8 / size as f64;
    assert!((20.0..20.1).contains(&rate), "{rate}");
    office.core.mine(1);
    assert!(office.pool().is_empty());
    let kept = office.core.call("escape", "getbalances", json!([]))["mine"]["trusted"].as_f64().unwrap();
    assert!(kept > 0.0999, "{kept}");
}

/// `OPS-59`: a vault of five guardians, one of them dead, is swept after a compromise and retired. The audit record
/// alone tells what moved.
#[test]
fn live_bitcoind_the_operator_retires_a_vault() {
    let Some(office) = Office::open(4, &[0.1, 0.05]) else { return };
    let (core, over) = (&office.core, AtomicBool::new(false));
    let private = std::fs::Permissions::from_mode(0o600);
    std::fs::File::create(office.path("journal")).unwrap().set_permissions(private).unwrap();
    let [record, sweep] = ["audit", "sweep"].map(|name| office.path(name));
    let run = |args: &[&str], typed: &str| {
        office.run(&[&["rotate"], args, &["--record", &record]].concat(), typed, &over)
    };
    let (status, out, err) = office.run(&["retire", "plan", "--balance", "15000000"], "", &over);
    assert!(status == 0 && out.contains("3-of-5 vault"), "{out}{err}");
    let (status, out, err) = run(&["plan", "--trigger", "compromise", "--sweep", &sweep], "");
    assert!(status == 0 && out.contains("It names every coin"), "{out}{err}");
    let payment = office.sign("sweep/hot.psbt");
    let escape = office.sign("sweep/escape.psbt");

    let kept = || {
        let names = std::fs::read_dir(&office.federation._folder.0).unwrap();
        names.filter(|entry| entry.as_ref().unwrap().file_name().to_str().unwrap().ends_with(".watch")).count()
    };
    let (status, out, err) = office.run(&["watch", "--once"], "", &over);
    assert_eq!((status, kept()), (3, 1), "{out}{err}");
    let [hot, sent] = ["hot", "escape"].map(|member| office.path(&format!("sweep/{member}.psbt")));
    let args = ["sweep", "--hot", &hot, "--escape", &sent, "--valid-secs", "100", "--watch-grace-secs", "80"];
    let (status, out, err) = run(&args, &format!("SPEND\n{DURESS_PIN}\n"));
    assert!(status == 0 && out.contains("to the sealed escape wallet"), "{out}{err}");
    assert_eq!(office.pool(), [escape.clone()]);
    until(30, "Lockdown", || (0..4).all(|member| office.federation.health(member).locked_down).then_some(()));

    // In the mempool nothing is spent yet.
    let (status, _, err) = run(&["complete"], "");
    assert!(status == 1 && err.contains("2 coin(s) of the last sweep are not spent"), "{err}");
    assert_eq!(kept(), 1);
    let (late, vout) = core.fund(&office.federation.vault.script_pubkey, 0.02);
    core.mine(1);
    let (status, out, err) = run(&["complete"], "");
    assert!(status == 0 && out.contains("only Recovery moves them"), "{out}{err}");
    assert_eq!(kept(), 0);

    let text = std::fs::read_to_string(&record).unwrap();
    let steps: Vec<Value> = text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let names: Vec<_> = steps.iter().map(|step| step["step"].as_str().unwrap()).collect();
    assert_eq!(names, ["plan", "sweep", "look", "look", "complete"]);
    let coins: Vec<_> = [10_000_000, 5_000_000].into_iter().zip(&office.coins).collect();
    let coins: Value = coins.iter().map(|(amount, (txid, vout))| (format!("{txid}:{vout}"), json!(amount))).collect();
    assert!([&steps[0]["coins"], &steps[1]["coins"], &steps[1]["vault"], &steps[2]["coins"]].iter().all(|kept| **kept == coins));
    assert_eq!((&steps[1]["payment_txid"], &steps[4]["escape_txid"]), (&json!(payment), &json!(escape)));
    assert_eq!(steps[4]["left"], json!({format!("{late}:{vout}"): 2_000_000}));
    let arrived = core.call("escape", "getbalances", json!([]))["mine"]["trusted"].as_f64().unwrap();
    assert!((0.149..0.15).contains(&arrived), "{arrived}");

    // The escape wallet spends it on. A record that never saw the coins finds the Escape in its block.
    core.call("escape", "sendall", json!([[core.call("escape", "getnewaddress", json!([]))]]));
    core.mine(1);
    let journal = std::fs::read_to_string(office.path("journal")).unwrap();
    let sent: Value = serde_json::from_str(journal.lines().last().unwrap()).unwrap();
    let late = office.path("late");
    let run = |args: &[&str]| office.run(&[&["rotate"], args, &["--record", &late]].concat(), "", &over);
    assert_eq!(run(&["plan", "--trigger", "duress"]).0, 0);
    let (status, out, err) = run(&["complete", "--request", sent["commitment_id"].as_str().unwrap()]);
    assert!(status == 0 && out.contains(&format!("Its Escape {escape} is confirmed")), "{out}{err}");
    assert!(err.contains("reading the confirmed blocks back"), "{err}");
}
