//! The Operator's program against five guardians and a real Bitcoin Core (`OPR-42` to `OPR-54`,
//! `OPR-65`, `OPR-90`).

use super::*;
use policy_btc::address::address_of;
use policy_operator::delivery::Clock;
use policy_operator::refresh::refresh;
use policy_operator::spend::{freeze, spend};
use policy_operator::submit::Io;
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

struct Office {
    core: Core,
    federation: Federation,
}

impl Office {
    /// Five guardians of which `live` run, and a vault with these confirmed coins.
    fn open(live: usize, coins: &[f64]) -> Option<Self> {
        let core = live_core()?;
        core.mine(101);
        GUARDIANS.set(5);
        let federation = Federation::prepared(core.address.parse().unwrap(), live, 20);
        federation.serve();
        for amount in coins {
            core.fund(&federation.vault.script_pubkey, *amount);
        }
        core.mine(12);
        federation.until_ready(30);
        let office = Self { core, federation };
        let private = |name: &str, text: &str| {
            let path = office.path(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        private("cookie", &format!("{CORE_USER}:{CORE_PASSWORD}"));
        private("key", &hex::encode(office.federation.coordinator.secret_bytes()));
        Some(office)
    }

    fn path(&self, name: &str) -> String {
        self.federation._folder.0.join(name).to_str().unwrap().into()
    }

    /// Run one command as its user does. Returns its status and both streams.
    fn run(&self, args: &[&str], typed: &str, over: &AtomicBool) -> (u8, String, String) {
        let [sealed, cookie, key, journal] =
            ["assembly/sealed", "cookie", "key", "journal"].map(|name| self.path(name));
        let mut args = args.to_vec();
        args.extend(["--sealed", &sealed, "--core", &self.core.address, "--core-auth", &cookie]);
        if args[0] == "freeze" || args[1] == "submit" {
            args.extend(["--key", &key, "--journal", &journal]);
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
            clock: &Hasty(over),
        };
        let status = match args[0] {
            "freeze" => freeze(&given, &mut io),
            "refresh" => refresh(&given, &mut io),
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
