//! Recovery on a live Bitcoin Core with every guardian gone (`OPR-72` to `OPR-76`), and the deposit
//! address and the coins of that vault (`OPR-56`, `OPR-58`). Bitcoin Core
//! signs for the holders, so that a program with another author reads each artifact. Set
//! `BTC_POLICY_REGTEST_BITCOIND=1` to run it, and `BTC_POLICY_LEAN_OPERATOR` to the published
//! Operator of the reference implementation to pass artifacts between the two programs.

#[path = "../../policy-node/tests/free_ports/mod.rs"]
mod free_ports;

use free_ports::free_ports;
use base64::{engine::general_purpose::STANDARD, Engine};
use policy_btc::address::script_of;
use policy_btc::descriptor::base58check_encode;
use policy_btc::psbt::PsbtV0;
use policy_btc::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use policy_btc::BitcoinRpcClient;
use policy_crypto::rev5::{random, Key};
use policy_fed::rev5::Manifest;
use policy_ffi::TxOut;
use policy_operator::rev5::{assemble, seal};
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Four units of 512 seconds.
const LOCK: u32 = 0x0040_0004;

struct Desk {
    folder: PathBuf,
    core: Child,
    address: String,
    /// The guardians' addresses. Nothing may ever ask one of them.
    guardians: Vec<TcpListener>,
    recovery: Vec<Key>,
    descriptor: String,
    vault: String,
    to: String,
    time: u64,
}

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = self.core.kill();
        let _ = self.core.wait();
        let _ = fs::remove_dir_all(&self.folder);
    }
}

fn hex_key(key: &Key) -> String {
    hex::encode(key.public_key())
}

fn extended() -> String {
    let point = Key::generate().unwrap().public_key();
    let head = [&[4, 53, 135, 207][..], &[0; 9]].concat();
    base58check_encode(&[&head[..], &random::<32>().unwrap(), &point].concat())
}

/// A set that was sealed for guardians which are gone.
fn sealed(folder: &Path, guardians: &[TcpListener], recovery: &[Key]) -> PathBuf {
    let stranger = || hex_key(&Key::generate().unwrap());
    let mut members: Vec<_> = (0..3).map(|_| Key::generate().unwrap()).collect();
    members.sort_by_key(hex_key);
    let nodes = members.iter().zip(guardians).map(|(key, listener)| {
        json!({"signing_pubkey": hex_key(key), "channel_pubkey": hex_key(&key.channel_key().unwrap()),
            "endpoints": [listener.local_addr().unwrap().to_string()],
            "chain_backend": "127.0.0.1:18443"})
    });
    let spec = json!({
        "network": "regtest", "user_pubkey": stranger(), "coordinator_auth_pubkey": stranger(),
        "recovery_pubkeys": recovery.iter().map(hex_key).collect::<Vec<_>>(),
        "recovery_timelock": LOCK,
        "escape_descriptor": format!("wsh(multi(2,[11111111]{}/*,[22222222]{}/*))", extended(), extended()),
        "hot_allowlist": [format!("wpkh([33333333]{}/*)", extended())],
        "guardians": nodes.collect::<Vec<_>>(),
        "policy": {
            "max_msg_bytes": 1_048_576, "hot_max_per_tx": 100, "hot_max_per_window": 200,
            "hot_window_secs": 3600, "max_derivation_index": 2, "escape_feerate_floor": 1,
            "escape_coverage_pct": 95, "policy_version": 1, "refresh_min_interval_secs": 3600,
            "refresh_max_feerate": 100, "hold_secs": 15, "max_commitment_age_secs": 600,
            "duress_delay_secs": 1,
        },
    });
    let (input, out) = (folder.join("input.json"), folder.join("vault"));
    fs::write(&input, spec.to_string()).unwrap();
    assemble(&input, &out, false, |_| Ok(())).unwrap();
    let manifest = fs::read_to_string(out.join("manifest.json")).unwrap();
    let manifest: Manifest = serde_json::from_str(&manifest).unwrap();
    for (node, key) in manifest.nodes.iter().zip(&members) {
        let digest = manifest.endorsement_digest(node).unwrap();
        let signature = hex::encode(key.sign(&digest).unwrap());
        fs::write(out.join(format!("endorsement-{}.txt", node.node_id)), signature + "\n").unwrap();
    }
    seal(&out, false).unwrap();
    out.join("sealed")
}

impl Desk {
    fn new(switch: &str) -> Option<Self> {
        std::env::var(switch).ok()?;
        let folder = std::env::temp_dir().join(format!("rd-{}", hex::encode(random::<8>().unwrap())));
        fs::create_dir(&folder).unwrap();
        fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
        let listen = || TcpListener::bind("127.0.0.1:0").unwrap();
        let guardians: Vec<_> = (0..3).map(|_| listen()).collect();
        let recovery: Vec<_> = (0..3).map(|_| Key::generate().unwrap()).collect();
        let set = sealed(&folder, &guardians, &recovery);
        let address = format!("127.0.0.1:{}", free_ports(1)[0]);
        // No transaction index and no password of its own: what an operator's own node has.
        let core = Command::new(std::env::var("BITCOIND_BIN").unwrap_or("bitcoind".into()))
            .args(["-regtest", "-server", "-listen=0", "-fallbackfee=0.0001"])
            .arg(format!("-rpcport={}", address.rsplit(':').next().unwrap()))
            .arg(format!("-datadir={}", folder.display()))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut desk = Self {
            descriptor: fs::read_to_string(set.join("descriptor.txt")).unwrap().trim().into(),
            folder,
            core,
            address,
            guardians,
            recovery,
            vault: String::new(),
            to: String::new(),
            time: 0,
        };
        let end = Instant::now() + Duration::from_secs(60);
        while desk.rpc().call("getblockchaininfo", json!([])).is_err() {
            assert!(Instant::now() < end, "Bitcoin Core does not answer");
            std::thread::sleep(Duration::from_millis(100));
        }
        desk.call("createwallet", json!(["miner"]));
        desk.vault = text(&desk.call("deriveaddresses", json!([desk.descriptor]))[0]);
        desk.to = text(&desk.call("getnewaddress", json!([])));
        // The wallet ignores blocks from before its own creation.
        desk.time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        desk.pass(0, 101);
        Some(desk)
    }

    fn rpc(&self) -> BitcoinRpcClient {
        let cookie = fs::read_to_string(self.cookie()).unwrap_or(":".into());
        let (user, password) = cookie.split_once(':').unwrap();
        BitcoinRpcClient::with_credentials(&self.address, user, password, None)
    }

    fn cookie(&self) -> PathBuf {
        self.folder.join("regtest/.cookie")
    }

    #[track_caller]
    fn call(&self, method: &str, params: Value) -> Value {
        self.rpc().call(method, params).unwrap()
    }

    /// Let this much chain time pass, then mine.
    fn pass(&mut self, secs: u64, blocks: u32) {
        self.time += secs + 3600;
        self.call("setmocktime", json!([self.time]));
        let miner = self.call("getnewaddress", json!([]));
        self.call("generatetoaddress", json!([blocks, miner]));
    }

    /// Confirm one deposit of a tenth of a coin, and return its outpoint.
    fn deposit(&mut self) -> String {
        let txid = text(&self.call("sendtoaddress", json!([self.vault, 0.1])));
        self.pass(0, 1);
        let coins = self.call("scantxoutset", json!(["start", [format!("addr({})", self.vault)]]));
        let mut coins = coins["unspents"].as_array().unwrap().iter();
        let coin = coins.find(|coin| coin["txid"] == *txid).unwrap();
        format!("{txid}:{}", coin["vout"])
    }

    fn path(&self, name: &str) -> String {
        self.folder.join(name).to_str().unwrap().into()
    }

    /// Run a Recovery command of either program with the arguments that both of them take.
    fn recover(&self, program: &str, source: &str, command: &str, own: &[&str]) -> Output {
        self.command(program, source, command, own).output().unwrap()
    }

    fn command(&self, program: &str, source: &str, command: &str, own: &[&str]) -> Command {
        let set = match source {
            "--backup" => self.path("vault/sealed/descriptor-backup.json"),
            _ => self.path("vault/sealed"),
        };
        let mut run = Command::new(program);
        run.args(["recover", command, source, &set, "--core", &self.address])
            .args(["--core-auth", self.cookie().to_str().unwrap()])
            .args(own)
            .env_remove("LEAN_ABORT_ON_PANIC");
        run
    }

    /// The coins that `balance` lists. Each deposit is a tenth of a coin.
    fn holds(&self, source: &str, coins: usize) {
        let recover = self.command(env!("CARGO_BIN_EXE_btc-policy-operator-rs"), source, "", &[]);
        let output = Command::new(recover.get_program())
            .arg("balance")
            .args(recover.get_args().skip(2))
            .output();
        let total = format!("total: {} sat in {coins} coin(s)", 10_000_000 * coins);
        passes(&output.unwrap(), &total);
    }

    /// The same where no file can grow, as on a full disk.
    fn rust_without_space(&self, source: &str, command: &str, own: &[&str]) -> Output {
        let run = self.command(env!("CARGO_BIN_EXE_btc-policy-operator-rs"), source, command, own);
        let limited = Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$0\" \"$@\""])
            .arg(run.get_program())
            .args(run.get_args())
            .output();
        limited.unwrap()
    }

    fn rust(&self, source: &str, command: &str, own: &[&str]) -> Output {
        self.recover(env!("CARGO_BIN_EXE_btc-policy-operator-rs"), source, command, own)
    }

    /// Bitcoin Core signs for these holders. It gets the vault's descriptor with their private keys.
    fn sign(&self, plan: &str, signed: &str, holders: &[usize]) {
        let mut psbt = fs::read_to_string(self.path(plan)).unwrap().trim().to_owned();
        for key in holders.iter().map(|holder| &self.recovery[*holder]) {
            let secret = base58check_encode(&[&[239], &key.secret_bytes()[..], &[1]].concat());
            let descriptor = self.descriptor.split('#').next().unwrap();
            let descriptor = descriptor.replace(&hex_key(key), &secret);
            let reply = json!([psbt, [descriptor], "ALL", false, false]);
            psbt = text(&self.call("descriptorprocesspsbt", reply)["psbt"]);
        }
        fs::write(self.path(signed), psbt).unwrap();
    }

    fn psbt(&self, name: &str) -> PsbtV0 {
        let text = fs::read_to_string(self.path(name)).unwrap();
        PsbtV0::deserialize(&STANDARD.decode(text.trim()).unwrap()).unwrap()
    }

    fn pool(&self) -> Vec<String> {
        let pool = self.call("getrawmempool", json!([]));
        pool.as_array().unwrap().iter().map(text).collect()
    }

    /// Mine, and check that the one transaction of the pool paid the address and is confirmed.
    fn confirm(&mut self, inputs: usize) {
        let [txid] = &self.pool()[..] else {
            panic!("one transaction is in the pool")
        };
        self.pass(0, 1);
        let paid = self.call("gettxout", json!([txid, 0]));
        assert_eq!((&paid["confirmations"], &paid["scriptPubKey"]["address"]), (&json!(1), &json!(self.to)));
        let value = paid["value"].as_f64().unwrap();
        let held = 0.1 * inputs as f64;
        assert!(value < held && value > held - 0.0002, "{value} of {held}");
    }

    fn nobody_asked_a_guardian(&self) {
        for guardian in &self.guardians {
            guardian.set_nonblocking(true).unwrap();
            assert_eq!(guardian.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        }
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap().into()
}

#[track_caller]
fn passes(output: &Output, says: &str) {
    let (out, err) = (String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    println!("{out}{err}");
    assert!(output.status.code() == Some(0) && out.contains(says), "{says}");
}

#[track_caller]
fn refuses(output: &Output, says: &str) {
    let err = String::from_utf8_lossy(&output.stderr);
    println!("{err}");
    assert!(output.status.code() == Some(1) && err.contains(says), "{says}");
}

#[test]
fn live_bitcoind_a_vault_is_recovered_with_every_guardian_gone() {
    let Some(mut desk) = Desk::new("BTC_POLICY_REGTEST_BITCOIND") else {
        return;
    };
    // `vault` is what Bitcoin Core derives from the sealed descriptor.
    let receive = Command::new(env!("CARGO_BIN_EXE_btc-policy-operator-rs"))
        .args(["receive", "--sealed", &desk.path("vault/sealed")])
        .output()
        .unwrap();
    assert!(receive.status.success());
    assert_eq!(String::from_utf8(receive.stdout).unwrap(), format!("{}\n", desk.vault));
    desk.holds("--sealed", 0);
    let (first, _) = (desk.deposit(), desk.deposit());
    desk.holds("--sealed", 2);
    let to = desk.to.clone();
    let paths = ["early", "one", "one-signed", "one-final", "one-sent"].map(|name| desk.path(name));
    let [early, one, one_signed, one_final, one_sent] = &paths;

    // Before maturity nothing is written.
    let output = desk.rust("--backup", "plan", &["--to", &to, "--out", early]);
    refuses(&output, "2 of the 2 coins to spend are immature");
    assert!(!Path::new(early).exists());

    // Later a young third coin stops the whole Recovery, and one chosen old coin goes alone, from
    // the backup file only.
    desk.pass(4 * 512, 11);
    desk.deposit();
    let output = desk.rust("--backup", "plan", &["--to", &to, "--out", early]);
    refuses(&output, "1 of the 3 coins to spend are immature");
    let own = ["--to", &to, "--out", one, "--coin", &first];
    refuses(&desk.rust_without_space("--backup", "plan", &own), "The unfinished file was removed");
    passes(&desk.rust("--backup", "plan", &own), "wrote the unsigned PSBT");
    desk.sign("one", "one-signed", &[2, 0]);
    let own = ["--psbt", one_signed, "--out", one_final];
    passes(&desk.rust("--backup", "finalize", &own), "Nothing was sent");
    assert!(desk.pool().is_empty());

    altered_artifacts_are_refused(&mut desk);

    let own = ["--psbt", one_signed, "--out", one_sent, "--broadcast", "yes"];
    passes(&desk.rust("--backup", "finalize", &own), "sent:");
    // The spend is only in the mempool.
    desk.holds("--backup", 3);
    assert_eq!(fs::read(one_final).unwrap(), fs::read(one_sent).unwrap());
    // The answer was lost, and the owner asks again: before the transaction is confirmed, also with the
    // signatures of another pair, and after.
    let again = ["pooled", "mined", "one-other"].map(|name| desk.path(name));
    desk.sign("one", "one-other", &[1, 2]);
    let own = ["--psbt", &again[2], "--broadcast", "yes", "--out", &again[0]];
    passes(&desk.rust("--backup", "finalize", &own), "sent already");
    let own = ["--psbt", one_signed, "--broadcast", "yes", "--out"];
    desk.confirm(1);
    desk.holds("--backup", 2);
    passes(&desk.rust("--backup", "finalize", &[&own[..], &[&again[1]]].concat()), "confirmed already, 1 ");
    assert_eq!(fs::read(one_final).unwrap(), fs::read(&again[1]).unwrap());

    // The rest leaves from the sealed set, and then the vault is empty.
    desk.pass(4 * 512, 11);
    let [rest, signed, sent] = ["rest", "rest-signed", "rest-sent"].map(|name| desk.path(name));
    let own = ["--to", &to, "--out", &rest];
    passes(&desk.rust("--sealed", "plan", &own), "2 input(s)");
    desk.sign("rest", "rest-signed", &[1, 2]);
    let own = ["--psbt", &signed, "--out", &sent, "--broadcast", "yes"];
    passes(&desk.rust("--sealed", "finalize", &own), "sent:");
    // A higher fee replaces it. Then it is not sent, before and after the other one is confirmed.
    let [more, signed_more, sent_more] = ["more", "more-signed", "more-sent"].map(|name| desk.path(name));
    let own = ["--to", &to, "--fee", "9000", "--out", &more];
    passes(&desk.rust("--sealed", "plan", &own), "2 input(s)");
    desk.sign("more", "more-signed", &[1, 2]);
    let own = ["--psbt", &signed_more, "--out", &sent_more, "--broadcast", "yes"];
    passes(&desk.rust("--sealed", "finalize", &own), "sent:");
    let [first, second] = ["replaced-1", "replaced-2"].map(|name| desk.path(name));
    let own = ["--psbt", &signed, "--broadcast", "yes", "--out"];
    let output = desk.rust("--sealed", "finalize", &[&own[..], &[&first]].concat());
    refuses(&output, "an unconfirmed transaction spends one of these coins already");
    desk.confirm(2);
    let output = desk.rust("--sealed", "finalize", &[&own[..], &[&second]].concat());
    refuses(&output, "input 0 is not an unspent confirmed coin of this vault");
    let output = desk.rust("--backup", "plan", &["--to", &to, "--out", early]);
    refuses(&output, "the vault holds no confirmed coin");
    assert!(output.stdout.starts_with(b"tip: height "), "an empty vault still reports the tip");
    desk.nobody_asked_a_guardian();
}

/// Anybody can pay the vault. The report still comes, and the refusal gives the arguments that move
/// what can move.
#[test]
fn live_bitcoind_a_vault_that_a_stranger_filled_with_dust_is_recovered() {
    let Some(mut desk) = Desk::new("BTC_POLICY_REGTEST_BITCOIND") else {
        return;
    };
    let old = desk.deposit();
    desk.pass(4 * 512, 11);
    // One transaction with 1,250 outputs. Counted once for each coin it passes 64 MiB.
    let unspent = desk.call("listunspent", json!([1, 9_999_999, [], true, {"minimumAmount": 1}]));
    let vout = unspent[0]["vout"].as_u64().unwrap() as u32;
    let input = TxInput::from_display_txid_hex(unspent[0]["txid"].as_str().unwrap(), vout, u32::MAX);
    let dust = TxOut {
        amount: 330,
        script_pubkey: script_of(&desk.vault, "regtest").unwrap(),
    };
    let held = (unspent[0]["amount"].as_f64().unwrap() * 1e8).round() as u64;
    let change = TxOut {
        amount: held - 1_250 * dust.amount - 100_000,
        script_pubkey: script_of(&desk.to, "regtest").unwrap(),
    };
    let outputs = [vec![change], vec![dust; 1_250]].concat();
    let raw = BitcoinTx::new_v2(vec![input.unwrap()], outputs, 0).serialize_legacy();
    let signed = desk.call("signrawtransactionwithwallet", json!([hex::encode(raw)]));
    desk.call("sendrawtransaction", json!([signed["hex"]]));
    desk.pass(0, 1);

    let to = desk.to.clone();
    let [plan, signed, sent] = ["dust", "dust-signed", "dust-sent"].map(|name| desk.path(name));
    let own = ["--to", &to, "--out", &plan];
    let output = desk.rust("--backup", "plan", &own);
    refuses(&output, "1250 of the 1251 coins to spend are immature");
    let report = String::from_utf8(output.stdout.clone()).unwrap();
    assert!(report.starts_with("tip: height ") && report.matches("\ncoin ").count() == 1_251);
    let paste = pasted(&output);
    assert_eq!(paste, ["--coin", &old]);
    let paste: Vec<_> = paste.iter().map(String::as_str).collect();
    let output = desk.rust("--backup", "plan", &[&own[..], &paste].concat());
    passes(&output, "1 sat/vB, its mempool's floor only, because it has no estimate");
    desk.sign("dust", "dust-signed", &[0, 1]);
    let own = ["--psbt", &signed, "--out", &sent, "--broadcast", "yes"];
    passes(&desk.rust("--backup", "finalize", &own), "sent:");
    desk.confirm(1);

    // Mature dust passes the limits of one Recovery. No coin is measured alone against a whole fee, so a
    // set of any fee takes dust along until the limits or the mempool's floor.
    let next = desk.deposit();
    desk.pass(4 * 512, 11);
    let many = desk.path("many");
    let own = ["--to", &to, "--out", &many];
    for fee in ["2000", "1000000"] {
        let output = desk.rust("--backup", "plan", &[&own[..], &["--fee", fee]].concat());
        refuses(&output, "a Recovery of 1251 coins can take");
        let paste = pasted(&output);
        assert!(paste[1] == next && paste.len() > 40);
        let again = desk.path(&format!("many-{fee}"));
        let paste: Vec<_> = paste.iter().map(String::as_str).collect();
        let own = [&["--to", &to, "--out", &again, "--fee", fee][..], &paste].concat();
        let planned = desk.rust("--backup", "plan", &own);
        passes(&planned, &format!("{} input(s)", paste.len() / 2));
        assert!(!String::from_utf8_lossy(&planned.stderr).contains("below the floor"));
    }
    // What the refusal names at one sat/vB is much dust, and within the limits.
    let output = desk.rust("--backup", "plan", &own);
    refuses(&output, "a Recovery of 1251 coins can take");
    let paste = pasted(&output);
    assert_eq!(paste[1], next);
    let paste: Vec<_> = paste.iter().map(String::as_str).collect();
    let says = format!("{} input(s)", paste.len() / 2);
    assert!(paste.len() > 1_000);
    passes(&desk.rust("--backup", "plan", &[&own[..], &paste].concat()), &says);
}

/// The arguments that a refusal ends with.
fn pasted(output: &Output) -> Vec<String> {
    let err = String::from_utf8_lossy(&output.stderr);
    err.lines().last().unwrap().split(' ').map(str::to_owned).collect()
}

fn altered_artifacts_are_refused(desk: &mut Desk) {
    // A transaction whose output 0 pays the miner and not the vault.
    let foreign = desk.call("getblock", json!([desk.call("getblockhash", json!([1])), 0]));
    let foreign = hex::decode(text(&foreign)).unwrap()[81..].to_vec();
    let foreign_id = desk.call("getblock", json!([desk.call("getblockhash", json!([1]))]));
    let foreign_id = text(&foreign_id["tx"][0]);
    let alter = |name: &str, change: &dyn Fn(&mut BitcoinTx, &mut PsbtV0)| {
        let mut psbt = desk.psbt(name);
        let mut tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).unwrap();
        change(&mut tx, &mut psbt);
        psbt.unsigned_tx_bytes = tx.serialize_legacy();
        fs::write(desk.path("altered"), psbt.to_base64()).unwrap();
    };
    let refused = |reason: &str| {
        let (altered, out) = (desk.path("altered"), desk.path("altered-final"));
        let own = ["--psbt", &altered, "--out", &out, "--broadcast", "yes"];
        refuses(&desk.rust("--backup", "finalize", &own), reason);
        assert!(!Path::new(&out).exists() && desk.pool().is_empty(), "{reason}");
    };
    let two = "0 valid recovery signatures of 2 present";
    alter("one-signed", &|tx, _| tx.outputs[0].script_pubkey[4] ^= 1);
    refused(two);
    alter("one-signed", &|tx, _| tx.outputs[0].amount -= 100_000);
    refused(two);
    alter("one-signed", &|tx, _| tx.inputs[0].sequence -= 1);
    refused("its sequence is not the lock of this vault");
    alter("one-signed", &|tx, psbt| {
        let input = TxInput::from_display_txid_hex(&foreign_id, 0, LOCK).unwrap();
        tx.inputs.push(input);
        let mut given = psbt.inputs[0].clone();
        given.non_witness_utxo = Some(foreign.clone());
        given.witness_utxo = Some(TxOut { amount: 5_000_000_000, ..given.witness_utxo.unwrap() });
        psbt.inputs.push(given);
    });
    refused("input 1: its coin is not a coin of this vault");
    alter("one-signed", &|_, psbt| {
        let signature = psbt.inputs[0].partial_sigs.values_mut().next().unwrap();
        signature[20] ^= 1;
    });
    refused("1 valid recovery signatures of 2 present");
    desk.sign("one", "alone", &[1]);
    alter("alone", &|_, _| ());
    refused("1 valid recovery signatures of 1 present");
}

/// One Recovery of each program goes through the other, and neither file is changed on the way.
#[test]
fn live_bitcoind_the_reference_operator_and_this_one_finish_each_others_recovery() {
    let Some(mut desk) = Desk::new("BTC_POLICY_LEAN_OPERATOR") else {
        return;
    };
    let lean = std::env::var("BTC_POLICY_LEAN_OPERATOR").unwrap();
    let to = desk.to.clone();
    let keys = [0, 1, 2].map(|holder: usize| {
        let path = desk.path(&format!("holder-{holder}"));
        fs::write(&path, hex::encode(&desk.recovery[holder].secret_bytes()[..])).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        path
    });
    let sign = |desk: &Desk, psbt: &str, holders: [usize; 2]| {
        for holder in holders {
            let run = Command::new(&lean)
                .args(["test-sign", "--sealed", &desk.path("vault/sealed")])
                .args(["--key", &keys[holder], "--psbt", psbt])
                .output();
            passes(&run.unwrap(), "signed");
        }
    };

    desk.deposit();
    desk.deposit();
    desk.pass(4 * 512, 11);
    let [ours, sent] = ["ours", "ours-sent"].map(|name| desk.path(name));
    passes(&desk.rust("--backup", "plan", &["--to", &to, "--out", &ours]), "2 input(s)");
    sign(&desk, &ours, [2, 0]);
    let own = ["--psbt", &ours, "--out", &sent, "--broadcast", "yes"];
    passes(&desk.recover(&lean, "--sealed", "finalize", &own), "broadcast");
    desk.confirm(2);

    desk.deposit();
    desk.deposit();
    desk.pass(4 * 512, 11);
    let [theirs, sent] = ["theirs", "theirs-sent"].map(|name| desk.path(name));
    let own = ["--to", &to, "--fee", "2000", "--out", &theirs];
    passes(&desk.recover(&lean, "--sealed", "plan", &own), "2 input(s)");
    let psbt = desk.psbt("theirs");
    assert_eq!(psbt.inputs[0].sighash_type, Some(SIGHASH_ALL));
    assert!(psbt.inputs.iter().all(|input| input.non_witness_utxo.is_some()));
    sign(&desk, &theirs, [1, 2]);
    let own = ["--psbt", &theirs, "--out", &sent, "--broadcast", "yes"];
    passes(&desk.rust("--sealed", "finalize", &own), "sent:");
    desk.confirm(2);
    desk.nobody_asked_a_guardian();
}
