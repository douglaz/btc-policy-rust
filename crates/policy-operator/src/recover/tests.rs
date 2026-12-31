//! The commands on a scripted backend. Its chain has the median time past `512 * height`, so a lock
//! of 4 units lasts exactly four blocks. The live drill is in `tests/recover.rs`.

use super::*;
use policy_btc::chain::Anchor;
use policy_btc::inventory::{created_output, Coin, Proof};
use policy_btc::psbt::PsbtV0;
use policy_btc::rev5::vault_descriptor;
use policy_btc::tx::{BitcoinTx, TxInput};
use policy_crypto::rev5::{random, Key};
use policy_ffi::TxOut;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, OnceLock};

pub(crate) const TIP: u64 = 300;
pub(crate) const TO: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

pub(crate) struct Deposit {
    pub(crate) parent: BitcoinTx,
    pub(crate) vout: u32,
    pub(crate) height: u64,
}

impl Deposit {
    fn point(&self) -> String {
        format!("{}:{}", self.parent.txid_display_hex(), self.vout)
    }

    fn amount(&self) -> u64 {
        self.parent.outputs[self.vout as usize].amount
    }
}

struct Desk {
    folder: PathBuf,
    keys: Vec<Key>,
    vault: Vault,
    descriptor: String,
    deposits: Arc<Vec<Deposit>>,
    core: String,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    fault: Arc<Mutex<Fault>>,
}

/// Another reply to a call, or none. An empty one closes the connection.
pub(crate) type Fault = Box<dyn FnMut(&str) -> Option<Value> + Send>;

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn block(height: u64) -> String {
    format!("{height:064x}")
}

impl Desk {
    /// A vault with coins at these heights. The first transaction makes two of them.
    fn new(heights: &[u64]) -> Self {
        let mut keys: Vec<_> = (0..7).map(|_| Key::generate().unwrap()).collect();
        keys[1..4].sort_by_key(|key| key.public_key());
        let hex_keys: Vec<_> = keys
            .iter()
            .map(|key| hex::encode(key.public_key()))
            .collect();
        let descriptor =
            vault_descriptor(&hex_keys[0], 2, &hex_keys[1..4], 0x0040_0004, &hex_keys[4..]);
        let descriptor = descriptor.unwrap();
        let vault = Vault::parse_cold(&descriptor).unwrap();
        let mut deposits = Vec::new();
        for (index, height) in heights.iter().enumerate() {
            let vouts: &[u32] = if index == 0 { &[0, 2] } else { &[0] };
            for vout in vouts {
                let parent = funding(index as u8 + 1, &vault);
                deposits.push(Deposit {
                    parent,
                    vout: *vout,
                    height: *height,
                });
            }
        }
        let folder = std::env::temp_dir().join(format!("rec-{}", hex::encode(random::<8>().unwrap())));
        std::fs::create_dir(&folder).unwrap();
        create_file(&folder.join("cookie"), login()).unwrap();
        let (deposits, calls) = (Arc::new(deposits), Arc::default());
        let none: Fault = Box::new(|_| None);
        let fault = Arc::new(Mutex::new(none));
        let script = hex::encode(&vault.script.script_pubkey);
        let core = serve(Arc::clone(&deposits), script, Arc::clone(&calls), Arc::clone(&fault));
        let desk = Self {
            folder,
            keys,
            vault,
            descriptor,
            deposits,
            core,
            calls,
            fault,
        };
        desk.backup("regtest");
        desk
    }

    fn backup(&self, network: &str) {
        let text = json!({"vault_descriptor": self.descriptor, "network": network});
        std::fs::write(self.folder.join("backup.json"), text.to_string()).unwrap();
    }

    fn path(&self, name: &str) -> String {
        self.folder.join(name).to_str().unwrap().into()
    }

    /// Run one command with the shared arguments. Returns its status and both streams.
    fn run(&self, command: &str, own: &[&str]) -> (u8, String, String) {
        self.calls.lock().unwrap().clear();
        let (backup, cookie) = (self.path("backup.json"), self.path("cookie"));
        let shared = ["--backup", &backup, "--core", &self.core, "--core-auth", &cookie];
        run_all(&[&[command], &shared[..], own].concat())
    }

    /// Let the backend answer one method with these replies in turn, and then as before.
    fn answers(&self, method: &'static str, replies: Vec<Value>) {
        let mut replies = replies.into_iter();
        *self.fault.lock().unwrap() =
            Box::new(move |called| if called == method { replies.next() } else { None });
    }

    fn called(&self, method: &str) -> Vec<Value> {
        let calls = self.calls.lock().unwrap();
        let calls = calls.iter().filter(|(name, _)| name == method);
        calls.map(|(_, params)| params.clone()).collect()
    }

    /// Plan a Recovery of all mature coins, and read the artifact as a holder does.
    fn planned(&self) -> PsbtV0 {
        let out = self.path("plan");
        let _ = std::fs::remove_file(&out);
        let old = self.deposits.iter().filter(|coin| coin.height + 3 <= TIP);
        let old: Vec<_> = old.map(Deposit::point).collect();
        let mut own = vec!["--to", TO, "--out", &out];
        old.iter().for_each(|point| own.extend(["--coin", point]));
        let (status, _, errors) = self.run("plan", &own);
        assert_eq!(status, 0, "{errors}");
        decode(&out)
    }

    fn sign(&self, psbt: &mut PsbtV0, holders: &[usize]) {
        let tx = unsigned(psbt);
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            let amount = input.witness_utxo.as_ref().unwrap().amount;
            let script = &self.vault.script.witness_script;
            let digest = tx.bip143_sighash(index as u32, script, amount, 1).unwrap();
            for key in holders.iter().map(|holder| &self.keys[4 + holder]) {
                let mut signature = key.sign(&digest).unwrap();
                signature.push(1);
                input.partial_sigs.insert(key.public_key(), signature);
            }
        }
    }

    fn finalize(&self, psbt: &PsbtV0, more: &[&str]) -> (u8, String, String) {
        let (signed, out) = (self.path("signed"), self.path("final"));
        std::fs::write(&signed, psbt.to_base64()).unwrap();
        let _ = std::fs::remove_file(&out);
        let own = ["--psbt", &signed, "--out", &out];
        self.run("finalize", &[&own[..], more].concat())
    }
}

pub(crate) fn run_all(args: &[&str]) -> (u8, String, String) {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = run(&args, &mut out, &mut err, &|_| ());
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (status, text(out), text(err))
}

fn funding(salt: u8, vault: &Vault) -> BitcoinTx {
    let mut input = TxInput::from_display_txid_hex(&hex::encode([salt; 32]), 0, 0).unwrap();
    input.witness = vec![vec![salt; 40]];
    let pay = |amount, script: &[u8]| TxOut {
        amount,
        script_pubkey: script.to_vec(),
    };
    let own = &vault.script.script_pubkey;
    let change = pay(7_000, &script_of(TO, "regtest").unwrap());
    let outputs = vec![pay(50_000 + u64::from(salt), own), change, pay(90_000, own)];
    BitcoinTx::new_v2(vec![input], outputs, 0)
}

pub(crate) fn decode(path: &str) -> PsbtV0 {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let text = std::fs::read_to_string(path).unwrap();
    PsbtV0::deserialize(&STANDARD.decode(text.trim()).unwrap()).unwrap()
}

/// The transaction of a one-payment artifact, read field by field.
pub(crate) fn unsigned(psbt: &PsbtV0) -> BitcoinTx {
    BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).unwrap()
}

/// What the scripted backend asks of a caller, new in each run of the tests. Ports are used again, so a
/// program that another test process started can call here and must neither count nor get an answer.
pub(crate) fn login() -> &'static str {
    static LOGIN: OnceLock<String> = OnceLock::new();
    LOGIN.get_or_init(|| format!("user:{}", hex::encode(random::<8>().unwrap())))
}

pub(crate) fn serve(
    deposits: Arc<Vec<Deposit>>,
    script: String,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    fault: Arc<Mutex<Fault>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let own = {
        use base64::{engine::general_purpose::STANDARD, Engine};
        format!("Authorization: Basic {}", STANDARD.encode(login()))
    };
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut line, mut length, mut known) = (String::new(), 0, false);
            while reader.read_line(&mut line).is_ok_and(|size| size > 2) {
                known |= line.trim_end() == own;
                if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = size.trim().parse().unwrap();
                }
                line.clear();
            }
            if !known {
                continue;
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let ask: Value = serde_json::from_slice(&body).unwrap();
            let (method, params) = (ask["method"].as_str().unwrap(), &ask["params"]);
            calls.lock().unwrap().push((method.into(), params.clone()));
            let fault = (*fault.lock().unwrap())(method);
            if fault == Some(Value::Null) {
                continue;
            }
            let mut reply =
                fault.unwrap_or_else(|| json!({"result": answer(&deposits, &script, method, params)}));
            reply["id"] = ask["id"].clone();
            let reply = reply.to_string();
            let size = reply.len();
            // In one write: the end of a reply in parts would wait for the reader's acknowledgement.
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n{reply}");
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    address
}

fn answer(deposits: &[Deposit], script: &str, method: &str, params: &Value) -> Value {
    match method {
        "getblockchaininfo" => json!({"chain": "regtest", "blocks": TIP,
            "bestblockhash": block(TIP), "initialblockdownload": false}),
        "getbestblockhash" => json!(block(TIP)),
        "getblockhash" => json!(block(params[0].as_u64().unwrap())),
        "getblockheader" => {
            let height = u64::from_str_radix(params[0].as_str().unwrap(), 16).unwrap();
            json!({"hash": block(height), "height": height, "confirmations": TIP + 1 - height,
                "mediantime": 512 * height, "previousblockhash": block(height - 1)})
        }
        "scantxoutset" => {
            let coins = deposits.iter().map(|coin| {
                json!({"txid": coin.parent.txid_display_hex(), "vout": coin.vout,
                    "height": coin.height, "amount": coin.amount() as f64 / 1e8,
                    "scriptPubKey": script})
            });
            json!({"success": true, "height": TIP, "bestblock": block(TIP),
                "unspents": coins.collect::<Vec<_>>()})
        }
        "getrawtransaction" => {
            let mut coins = deposits.iter();
            let coin = coins.find(|coin| coin.parent.txid_display_hex() == params[0]);
            json!(hex::encode(coin.unwrap().parent.serialize_wire()))
        }
        "estimatesmartfee" => json!({"feerate": 0.00002001, "blocks": 6}),
        "getmempoolinfo" => json!({"incrementalrelayfee": 0.000001, "mempoolminfee": 0.00001}),
        "testmempoolaccept" => json!([{"txid": txid(&params[0][0]), "allowed": true}]),
        "gettxout" => {
            let own = |coin: &&Deposit| params[0] == coin.parent.txid_display_hex() && params[1] == coin.vout;
            deposits.iter().find(own).map_or(Value::Null, |coin| {
                json!({"bestblock": block(TIP), "confirmations": TIP + 1 - coin.height,
                    "value": coin.amount() as f64 / 1e8, "scriptPubKey": {"hex": script}, "coinbase": false})
            })
        }
        "sendrawtransaction" => json!(txid(&params[0])),
        other => panic!("unexpected call {other}"),
    }
}

/// The id of a final transaction, from its bytes without the witness.
fn txid(raw: &Value) -> String {
    let raw = hex::decode(raw.as_str().unwrap()).unwrap();
    policy_btc::inventory::transaction_id(&raw).unwrap()
}

#[test]
fn a_plan_spends_only_mature_coins() {
    // The lock counts from the block before the coin's: 297 matures at this tip and 298 does not.
    let desk = Desk::new(&[200, 297, 298]);
    let out = desk.path("plan");
    let (status, report, errors) = desk.run("plan", &["--to", TO, "--out", &out]);
    assert_eq!(status, 1);
    assert!(errors.contains("1 of the 4 coins to spend are immature"), "{errors}");
    assert!(errors.contains("512 s"), "{errors}");
    assert!(!Path::new(&out).exists());
    let young = desk.deposits[3].point();
    assert!(!errors.contains(&young[..64]), "a refusal does not name a coin that cannot move");
    let line = report.lines().find(|line| line.contains(&young)).unwrap();
    assert!(line.contains(&format!("due at median time past {}", 512 * 301)), "{line}");
    let first = format!("earliest maturity: median time past {}, reached", 512 * 203);
    assert!(report.contains(&first), "{report}");

    let points: Vec<_> = desk.deposits[..3].iter().map(Deposit::point).collect();
    // The refusal ends with the coins that can move, the largest first. They are pasted as they are.
    let last = errors.lines().last().unwrap();
    assert_eq!(last, format!("--coin {} --coin {} --coin {}", points[1], points[2], points[0]));
    let own: Vec<_> = ["--to", TO, "--out", &out].into_iter().chain(last.split(' ')).collect();
    let (status, report, errors) = desk.run("plan", &own);
    assert_eq!(status, 0, "{errors}");
    assert!(report.contains("3 input(s)"), "{report}");
    let psbt = decode(&out);
    let tx = unsigned(&psbt);
    let spent: Vec<_> = tx
        .inputs
        .iter()
        .map(|input| format!("{}:{}", policy_btc::rev5::display_prev(input), input.prev_vout))
        .collect();
    let mut sorted = points.clone();
    sorted.sort();
    assert_eq!(spent, sorted);
    assert_eq!((tx.version, tx.locktime, tx.outputs.len()), (2, 0, 1));
    assert!(tx.inputs.iter().all(|input| input.sequence == 0x0040_0004));
    assert_eq!(tx.outputs[0].script_pubkey, script_of(TO, "regtest").unwrap());
    for (point, input) in spent.iter().zip(&psbt.inputs) {
        let (txid, vout) = split_outpoint(point).unwrap();
        let parent = input.non_witness_utxo.as_ref().unwrap();
        let (coin, _) = created_output(parent, txid, vout).unwrap();
        assert_eq!(input.witness_utxo.as_ref(), Some(&coin));
    }

    // A used path, a coin of nobody and an address of another network.
    let stranger = format!("{}:0", "ab".repeat(32));
    let other = desk.path("other");
    let foreign = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    for (own, reason) in [
        (["--to", TO, "--out", &out, "--coin", &points[0]], "exists already"),
        (["--to", TO, "--out", &other, "--coin", &stranger], "not an unspent confirmed coin"),
        (["--to", foreign, "--out", &other, "--coin", &points[0]], "not a regtest address"),
    ] {
        let (status, _, errors) = desk.run("plan", &own);
        assert_eq!(status, 1);
        assert!(errors.contains(reason), "{errors}");
    }
    assert!(!Path::new(&other).exists());
}

#[test]
fn the_fee_is_shown_with_its_rate_and_its_share_of_the_coins() {
    let desk = Desk::new(&[200]);
    let held: u64 = desk.deposits.iter().map(Deposit::amount).sum();
    let out = desk.path("plan");
    let plan = |fee: &[&str]| {
        let _ = std::fs::remove_file(&out);
        desk.run("plan", &[&["--to", TO, "--out", &out], fee].concat())
    };
    let paid = || held - unsigned(&decode(&out)).outputs[0].amount;
    let line = |report: &str| {
        let mut lines = report.lines().map(str::to_owned);
        lines.find(|line| line.starts_with("  fee ")).unwrap()
    };

    // The estimate of 2,001 sat/kvB rounds up to 3 sat/vB, for two signatures of 73 bytes an input.
    let (status, report, errors) = plan(&[]);
    assert_eq!(status, 0, "{errors}");
    let script = desk.vault.script.witness_script.len();
    let legacy = unsigned(&decode(&out)).serialize_legacy().len();
    let size = (4 * legacy + 2 + 2 * (1 + 1 + 2 * 73 + 1 + 3 + script) + 3) as u64 / 4;
    assert_eq!(paid(), 3 * size);
    let shown = format!("fee {} sat: 3.00 sat/vB for at most {size} vB, 0.70 % of", 3 * size);
    assert!(line(&report).contains(&shown), "{report}");
    assert!(report.contains("3 sat/vB, its six-block estimate"), "{report}");
    assert!(!errors.contains("warning"), "{errors}");

    // A whole fee is paid as it is, and only an odd one gets a warning.
    let (status, report, errors) = plan(&["--fee", "100"]);
    assert_eq!((status, paid()), (0, 100), "{errors}");
    assert!(report.contains("Bitcoin Core asks for 3 sat/vB now"), "{report}");
    assert!(errors.contains("below the floor") && !errors.contains("a tenth"), "{errors}");
    let (status, report, errors) = plan(&["--fee", "20000"]);
    assert_eq!((status, paid()), (0, 20_000), "{errors}");
    assert!(errors.contains("a tenth") && !errors.contains("below the floor"), "{errors}");
    let mut psbt = decode(&out);
    desk.sign(&mut psbt, &[0, 1]);
    let (status, again, errors) = desk.finalize(&psbt, &[]);
    assert_eq!((status, line(&again)), (0, line(&report)));
    assert!(errors.contains("a tenth"), "{errors}");

    let points: Vec<_> = desk.deposits.iter().map(Deposit::point).collect();
    let fee = (held - 293).to_string();
    let (status, _, errors) = plan(&["--fee", &fee, "--coin", &points[0], "--coin", &points[1]]);
    assert!(status == 1 && errors.contains("too little") && errors.contains("--fee"), "{errors}");
}

#[test]
fn another_chain_is_refused_before_any_other_read() {
    let desk = Desk::new(&[200]);
    let mut psbt = desk.planned();
    desk.sign(&mut psbt, &[0, 1]);
    for network in ["signet", "bitcoin"] {
        desk.backup(network);
        let out = desk.path("other");
        let to = if network == "signet" {
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        } else {
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        };
        let plan = desk.run("plan", &["--to", to, "--out", &out]);
        assert_eq!(desk.calls.lock().unwrap().len(), 1);
        let finalize = desk.finalize(&psbt, &["--broadcast", "yes"]);
        assert_eq!(desk.calls.lock().unwrap().len(), 1);
        for (status, _, errors) in [plan, finalize] {
            assert_eq!(status, 1);
            assert!(errors.contains("follows another network"), "{errors}");
        }
    }
    for network in ["testnet", "main", ""] {
        desk.backup(network);
        let (status, _, errors) = desk.finalize(&psbt, &[]);
        assert_eq!((status, desk.calls.lock().unwrap().len()), (1, 0));
        assert!(errors.contains("not bitcoin, signet or regtest"), "{errors}");
    }
}

#[test]
fn finalize_sends_only_when_it_is_told_to() {
    let desk = Desk::new(&[200, 297]);
    let mut psbt = desk.planned();
    desk.sign(&mut psbt, &[2, 0]);
    // The witness has the signatures in the descriptor's order, whoever signed first.
    let signed = desk.vault.finalize_recovery(psbt.to_base64().as_bytes()).unwrap();
    let keys = &desk.vault.recovery_keys;
    for (input, given) in signed.tx.inputs.iter().zip(&psbt.inputs) {
        let [first, second] = [0, 2].map(|holder| given.partial_sigs[&keys[holder]].clone());
        let script = desk.vault.script.witness_script.clone();
        assert_eq!(input.witness, [vec![], first, second, vec![], script]);
    }
    let (status, report, errors) = desk.finalize(&psbt, &[]);
    assert_eq!(status, 0, "{errors}");
    assert!(report.contains(&format!("sat to {TO}")), "{report}");
    assert!(report.contains("Nothing was sent"), "{report}");
    let raw = std::fs::read_to_string(desk.path("final")).unwrap();
    let raw = raw.trim();
    assert_eq!(desk.called("testmempoolaccept"), [json!([[raw]])]);
    assert!(desk.called("sendrawtransaction").is_empty());

    let (status, report, errors) = desk.finalize(&psbt, &["--broadcast", "yes"]);
    assert_eq!(status, 0, "{errors}");
    assert!(report.contains("sent:"), "{report}");
    assert_eq!(desk.called("sendrawtransaction"), [json!([raw])]);
    let calls = desk.calls.lock().unwrap();
    let last: Vec<_> = calls.iter().rev().take(2).map(|call| &call.0[..]).collect();
    assert_eq!(last, ["sendrawtransaction", "testmempoolaccept"]);
}

#[test]
fn finalize_refuses_every_altered_artifact() {
    type Change = fn(&mut BitcoinTx, &mut PsbtV0);
    let desk = Desk::new(&[200, 297, 298]);
    let planned = desk.planned();
    // The change, whether the holders then sign what it made, and the reason of the refusal.
    let changes: [(Change, bool, &str); 16] = [
        (|tx, _| tx.outputs[0].script_pubkey[5] ^= 1, false, "0 valid recovery signatures of 2"),
        (|tx, _| tx.outputs[0].amount -= 1, false, "0 valid recovery signatures of 2"),
        (|tx, _| tx.inputs[0].sequence = 0x0040_0003, true, "sequence is not the lock"),
        (|tx, _| tx.inputs[0].sequence = u32::MAX, true, "sequence is not the lock"),
        (|tx, _| tx.version = 1, true, "version 2"),
        (|tx, _| tx.locktime = 1, true, "no lock time"),
        (|tx, _| tx.outputs.push(tx.outputs[0].clone()), true, "one payment"),
        (|tx, _| tx.outputs[0].amount = 293, true, "below its dust threshold"),
        (|tx, _| tx.outputs[0].amount = 1 << 40, true, "above what the coins hold"),
        (|tx, psbt| {
            // A coin of the vault that this chain does not hold.
            let mut parent = tx.clone();
            parent.outputs[0] = psbt.inputs[0].witness_utxo.clone().unwrap();
            tx.inputs[0] =
                TxInput::from_display_txid_hex(&parent.txid_display_hex(), 0, 0x0040_0004).unwrap();
            psbt.inputs[0].non_witness_utxo = Some(parent.serialize_wire());
        }, true, "input 0 is not an unspent confirmed coin"),
        (|tx, psbt| {
            // The output of the same transaction that pays somebody else.
            tx.inputs[0].prev_vout = 1;
            psbt.inputs[0].witness_utxo.as_mut().unwrap().amount = 7_000;
        }, true, "not a coin of this vault"),
        (|tx, psbt| {
            tx.inputs[1] = tx.inputs[0].clone();
            psbt.inputs[1] = psbt.inputs[0].clone();
        }, true, "the same coin"),
        (|_, psbt| psbt.inputs[0].witness_utxo.as_mut().unwrap().amount += 1, true, "stated amount"),
        (|_, psbt| psbt.inputs[1].non_witness_utxo = None, true, "input 1: the previous transaction is missing"),
        (|_, psbt| {
            let parent = psbt.inputs[1].non_witness_utxo.as_mut().unwrap();
            let last = parent.len() - 1;
            parent[last] ^= 1;
        }, true, "does not make this coin"),
        (|_, psbt| psbt.inputs[0].final_script_witness = Some(vec![]), true, "`finalize` set to false"),
    ];
    for (change, signed_after, reason) in changes {
        let mut psbt = planned.clone();
        if !signed_after {
            desk.sign(&mut psbt, &[0, 1]);
        }
        let mut tx = unsigned(&psbt);
        change(&mut tx, &mut psbt);
        psbt.unsigned_tx_bytes = tx.serialize_legacy();
        psbt.outputs = vec![Default::default(); tx.outputs.len()];
        if signed_after {
            desk.sign(&mut psbt, &[0, 1]);
        }
        refused(&desk, &psbt, reason);
    }

    // A coin of this vault that the network would still refuse.
    let mut young = planned.clone();
    let (mut tx, coin) = (unsigned(&young), &desk.deposits[3]);
    tx.inputs.truncate(1);
    young.inputs.truncate(1);
    tx.inputs[0] =
        TxInput::from_display_txid_hex(&coin.parent.txid_display_hex(), 0, 0x0040_0004).unwrap();
    tx.outputs[0].amount = 40_000;
    young.unsigned_tx_bytes = tx.serialize_legacy();
    young.inputs[0].non_witness_utxo = Some(coin.parent.serialize_wire());
    young.inputs[0].witness_utxo = Some(coin.parent.outputs[0].clone());
    desk.sign(&mut young, &[0, 1]);
    refused(&desk, &young, "1 of the 1 coins to spend are immature");

    // The signatures: one holder, a broken one, another sighash type, a key of another role.
    let mut one = planned.clone();
    desk.sign(&mut one, &[1]);
    refused(&desk, &one, "1 valid recovery signatures of 1");
    let mut two = planned.clone();
    desk.sign(&mut two, &[0, 1]);
    let holder = desk.keys[5].public_key();
    let break_one = |change: fn(&mut Vec<u8>)| {
        let mut psbt = two.clone();
        change(psbt.inputs[1].partial_sigs.get_mut(&holder).unwrap());
        psbt
    };
    refused(&desk, &break_one(|signature| signature[20] ^= 1), "input 1: 1 valid recovery signatures of 2");
    refused(&desk, &break_one(|signature| *signature.last_mut().unwrap() = 2), "input 1: 1 valid");
    refused(&desk, &break_one(|signature| *signature = high(signature)), "input 1: 1 valid");
    let mut user = two.clone();
    let signature = user.inputs[0].partial_sigs.remove(&holder).unwrap();
    user.inputs[0].partial_sigs.insert(desk.keys[0].public_key(), signature);
    refused(&desk, &user, "input 0: 1 valid recovery signatures of 1");
    assert_eq!(desk.finalize(&two, &[]).0, 0);
}

/// The same signature with the other S, which is as valid without the rule of low S.
fn high(signature: &[u8]) -> Vec<u8> {
    let order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    let (order, at) = (hex::decode(order).unwrap(), 4 + usize::from(signature[3]));
    let (r, s) = (&signature[2..at], &signature[at + 2..signature.len() - 1]);
    let (mut other, mut borrow) = (vec![0; 33], 0);
    for index in 1..=32 {
        let own = s.len().checked_sub(index).map_or(0, |place| i32::from(s[place]));
        let digit = i32::from(order[32 - index]) - own - borrow;
        borrow = i32::from(digit < 0);
        other[33 - index] = digit.rem_euclid(256) as u8;
    }
    [&[0x30, (r.len() + 35) as u8][..], r, &[2, 33], &other, &[1]].concat()
}

#[track_caller]
fn refused(desk: &Desk, psbt: &PsbtV0, reason: &str) {
    let (status, _, errors) = desk.finalize(psbt, &["--broadcast", "yes"]);
    assert!(status == 1 && errors.contains(reason), "{reason}: {errors}");
    assert!(!errors.contains("protocol"), "{errors}");
    assert!(!Path::new(&desk.path("final")).exists(), "{reason}");
    assert!(desk.called("sendrawtransaction").is_empty(), "{reason}");
}

#[test]
fn the_earliest_maturity_is_by_time_and_shows_the_blocks_of_a_coinbase_output() {
    // The height of each coin, and whether a coinbase made it. The locks end at 10,512 s, and one
    // second later for a coin below height 9.
    let report = |coins: &[(u64, bool)], time: u64| {
        let point = |index: usize| format!("{index:064}:0");
        let coins = || coins.iter().enumerate();
        let chain = Chain {
            inventory: Inventory {
                anchor: Anchor { height: TIP, hash: block(TIP) },
                coins: coins()
                    .map(|(index, coin)| (point(index), Coin { height: coin.0, amount: 1_000 }))
                    .collect(),
            },
            evidence: Evidence {
                time,
                proofs: coins()
                    .map(|(index, coin)| (point(index), Proof {
                        since: 10_000 + u64::from(coin.0 < 9),
                        mined: 10_000,
                        block: block(coin.0),
                        coinbase: coin.1,
                        size: 100,
                        digest: [0; 32],
                    }))
                    .collect(),
                parents: BTreeMap::new(),
            },
            lasts: 512,
        };
        chain.report(&BTreeSet::new(), None)
    };
    let summary = |coins: &[(u64, bool)], time: u64| report(coins, time).trim_end().to_owned();
    assert!(summary(&[(TIP - 98, true)], 10_512).ends_with("reached, but a coinbase output also needs 1 more blocks"));
    assert!(summary(&[(TIP - 99, true)], 10_512).ends_with(" 10512, reached"));
    assert!(summary(&[(8, false), (TIP - 98, true)], 10_513).ends_with(" 10512, reached, but a coinbase output also needs 1 more blocks"));
    assert!(summary(&[(TIP, true), (TIP, false)], 10_512).ends_with(" 10512, reached"));
    // The line of a coin has both waits, because the last line can speak of another coin.
    let both = report(&[(TIP, false), (TIP - 98, true)], 10_500);
    assert!(both.contains("1:0: 1000 sat, height 202, due at median time past 10512: matures in 12 s (0 d 0 h 0 min), but a coinbase output also needs 1 more blocks\n"), "{both}");
}

#[test]
fn a_refused_plan_names_a_set_that_passes_or_says_that_there_is_none() {
    // Two coins that are immature, and one of 50,002 sat.
    let desk = Desk::new(&[298, 200]);
    let old = desk.deposits[2].point();
    let out = desk.path("plan");
    let plan = |fee: &str, more: &[&str]| {
        let _ = std::fs::remove_file(&out);
        let (status, _, errors) =
            desk.run("plan", &[&["--to", TO, "--out", &out, "--fee", fee], more].concat());
        (status, errors)
    };
    // The coin is worth more than its input, and not more than the fee and a payment above dust.
    for (fee, sets) in [("49800", false), ("49700", true), ("1", true)] {
        let (status, errors) = plan(fee, &[]);
        assert!(status == 1 && errors.contains("2 of the 3 coins to spend are immature"), "{errors}");
        assert_eq!(errors.contains("There is no set of mature coins"), !sets, "{errors}");
        assert_eq!(errors.ends_with(&format!("arguments:\n--coin {old}\n")), sets, "{errors}");
        assert_eq!(errors.contains("would not relay it now"), fee == "1", "{errors}");
        assert_eq!(plan(fee, &["--coin", &old]).0, u8::from(!sets));
    }

    // No coin is measured alone against a whole fee: the smaller coin holds less than its share of this
    // one, and the larger cannot pay it alone (`OPR-72`).
    let desk = Desk::new(&[200, 298]);
    let out = desk.path("plan");
    let own = ["--to", TO, "--out", &out, "--fee", "120000"];
    let (large, small) = (desk.deposits[1].point(), desk.deposits[0].point());
    let paste = ["--coin", &large, "--coin", &small];
    let (_, _, errors) = desk.run("plan", &own);
    assert!(errors.ends_with(&format!("arguments:\n{}\n", paste.join(" "))), "{errors}");
    assert_eq!(desk.run("plan", &[&own[..], &paste].concat()).0, 0);
    let desk = Desk::new(&[200]);
    let own = ["--to", TO, "--out", &desk.path("both"), "--fee", "120000"];
    assert_eq!(desk.run("plan", &own).0, 0, "the whole vault pays it too");
    let own = ["--to", TO, "--out", &desk.path("none"), "--fee", "140000"];
    let (_, _, errors) = desk.run("plan", &own);
    assert!(errors.contains("too little") && errors.contains("There is no set"), "{errors}");

    let (_, _, errors) = Desk::new(&[298]).run("plan", &["--to", TO, "--out", &desk.path("young")]);
    assert!(errors.ends_with("No coin can move now. Wait\n"), "{errors}");
}

#[test]
fn a_strange_or_missing_fee_quote_stops_only_a_plan_that_needs_it() {
    let desk = Desk::new(&[200]);
    let refusal = json!({"error": {"code": -1, "message": "CHOSEN"}});
    let quotes = [json!("CHOSEN"), json!(7), json!(true), json!(["CHOSEN"]), json!({"feerate": "CHOSEN"})];
    let quotes = quotes.map(|quote| ("estimatesmartfee", json!({"result": quote})));
    for (index, (method, reply)) in [("getmempoolinfo", refusal)].into_iter().chain(quotes).enumerate() {
        for fee in [&[][..], &["--fee", "2000"]] {
            desk.answers(method, vec![reply.clone()]);
            let out = desk.path(&format!("plan-{index}"));
            let (status, report, errors) = desk.run("plan", &[&["--to", TO, "--out", &out], fee].concat());
            assert_eq!(status, u8::from(fee.is_empty()), "{errors}");
            assert_eq!(report.matches("\ncoin ").count(), 2, "{report}");
            assert_eq!(errors.contains("mempool are unknown"), !fee.is_empty(), "{errors}");
            assert_eq!(report.contains("  fee from --fee\n"), !fee.is_empty(), "{report}");
            assert!(!errors.contains("CHOSEN"), "{errors}");
        }
    }
}

#[test]
fn the_search_for_a_sent_recovery_costs_no_scan_and_takes_only_its_own_payment() {
    let desk = Desk::new(&[200]);
    let mut psbt = desk.planned();
    desk.sign(&mut psbt, &[0, 1]);
    let paid = unsigned(&psbt).outputs[0].clone();
    let coin = |amount: u64, blocks: u64| {
        json!({"result": {"confirmations": blocks, "value": amount as f64 / 1e8,
            "scriptPubKey": {"hex": hex::encode(&paid.script_pubkey)}}})
    };
    let refusal = json!({"error": {"code": -8, "message": "CHOSEN"}});
    let own = "Nothing was sent: that needs";
    for (replies, says, warns) in [
        // A lost connection, and then an answer.
        (vec![Value::Null, coin(paid.amount, 0)], "sent already", "asking again in 1 s"),
        (vec![coin(paid.amount, 3)], "confirmed already, 3 confirmation(s)", ""),
        (vec![refusal], own, "Going on without it"),
        (vec![json!({"result": "CHOSEN"})], own, ""),
        (vec![coin(paid.amount - 1, 0)], own, ""),
    ] {
        desk.answers("gettxout", replies);
        let (status, report, errors) = desk.finalize(&psbt, &[]);
        assert_eq!(status, 0, "{errors}");
        assert!(report.contains(says) && errors.contains(warns), "{says}: {report}{errors}");
        assert!(!errors.contains("CHOSEN"), "{errors}");
        assert_eq!(desk.called("testmempoolaccept").len(), usize::from(says == own));
        assert_eq!(desk.called("scantxoutset").len(), 1);
        let raw = std::fs::read_to_string(desk.path("final")).unwrap();
        assert_eq!(raw, format!("{}\n", raw.trim().to_ascii_lowercase()));
    }
}

#[test]
fn a_wrong_command_line_exits_2_and_help_exits_0_without_any_access() {
    let nowhere = ["--backup", "/nowhere", "--core", "127.0.0.1:1", "--core-auth", "/nowhere"];
    let with = |command: &'static str, own: &[&'static str]| {
        run_all(&[&[command], &nowhere[..], own].concat())
    };
    let coin = "abababababababababababababababababababababababababababababababab:0";
    let wrong = [
        run_all(&[]),
        run_all(&["now"]),
        run_all(&["plan"]),
        with("plan", &["--to", TO]),
        with("plan", &["--to", TO, "--out"]),
        with("plan", &["--to", TO, "--out", "a", "b"]),
        with("plan", &["--to", TO, "--out", "a", "--out", "b"]),
        with("plan", &["--to", TO, "--out", "a", "--sealed", "b"]),
        with("plan", &["--to", TO, "--out", "a", "--psbt", "b"]),
        with("plan", &["--to", TO, "--out", "a", "--coin", "ab:0"]),
        with("plan", &["--to", TO, "--out", "a", "--fee", "+1"]),
        with("finalize", &["--psbt", "a", "--out", "b", "--fee", "1"]),
        with("plan", &["--to", TO, "--out", "a", "--coin", coin, "--coin", coin]),
        with("finalize", &["--psbt", "a", "--out", "b", "--broadcast", "no"]),
        with("finalize", &["--psbt", "a", "--out", "b", "--broadcast", "YES"]),
        run_all(&["plan", "--backup", "a", "--core", "localhost:1", "--core-auth", "b", "--to", TO, "--out", "c"]),
    ];
    for (index, (status, out, err)) in wrong.iter().enumerate() {
        assert_eq!((*status, out.len()), (2, 0), "{index}: {err}");
        assert!(err.contains(USAGE), "{index}");
    }
    for args in [&["--help"][..], &["plan", "--help"], &["finalize", "--backup", "a", "--help"]] {
        let (status, out, err) = run_all(args);
        assert_eq!((status, err.len()), (0, 0));
        assert!(out.contains(USAGE) && out.contains("OPS-11") && out.contains("/healthz"));
    }
}

#[test]
fn a_cold_set_is_read_whatever_later_rule_it_breaks() {
    let desk = Desk::new(&[]);
    let read = |change: &dyn Fn(&mut Value, &mut Value), descriptor: &str| {
        let folder = desk.folder.join("sealed");
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir(&folder).unwrap();
        let lock = Vault::parse_cold(descriptor).unwrap().recovery_lock;
        let wallet = hex::encode(sha256(descriptor.as_bytes()));
        // Two guardians share a channel key, which the current revision refuses for a live vault.
        let node = json!({"channel_pubkey": "02"});
        let mut manifest = json!({"protocol_version": 5, "network": "regtest", "wallet_id": wallet,
            "vault_descriptor": descriptor, "recovery_timelock": lock, "nodes": [node, node]});
        let mut backup = json!({"vault_descriptor": descriptor, "network": "regtest"});
        change(&mut manifest, &mut backup);
        let write = |name: &str, text: String| std::fs::write(folder.join(name), text).unwrap();
        write("manifest.json", manifest.to_string());
        write("descriptor.txt", format!("{descriptor}\n"));
        write("wallet-id.txt", format!("{wallet}\n"));
        write("descriptor-backup.json", backup.to_string());
        Source::Sealed(folder).read()
    };
    let own = desk.descriptor.as_str();
    assert_eq!(read(&|_, _| (), own).unwrap().network, "regtest");
    let older = |manifest: &mut Value, _: &mut Value| *manifest = json!({"protocol_version": 4});
    read(&older, own).unwrap();
    // Revision 4 sealed a lock of zero units (`ADR-0030`).
    let keys: Vec<_> = desk.keys.iter().map(|key| hex::encode(key.public_key())).collect();
    let open = vault_descriptor(&keys[0], 2, &keys[1..4], 0x0040_0000, &keys[4..]).unwrap();
    assert_eq!(read(&older, &open).unwrap().vault.recovery_wait(), 0);
    assert!(Vault::parse(&open).is_err(), "no live vault has it");

    // A damaged backup file beside a manifest that says the same as descriptor.txt.
    let damaged = |_: &mut Value, backup: &mut Value| backup["more"] = json!(1);
    assert!(read(&damaged, own).unwrap().warning.contains("damaged"));
    assert!(read(&|_, _| (), own).unwrap().warning.is_empty());

    let changes: [fn(&mut Value, &mut Value); 8] = [
        |manifest, _| manifest["protocol_version"] = json!(3),
        |manifest, _| manifest["protocol_version"] = json!(6),
        |manifest, _| manifest["vault_descriptor"] = json!("wsh()"),
        |manifest, _| manifest["recovery_timelock"] = json!(0x0040_0005),
        |manifest, _| manifest["network"] = json!("signet"),
        |_, backup| backup["vault_descriptor"] = json!("wsh()"),
        |manifest, backup| {
            *manifest = json!({"protocol_version": 4});
            backup["more"] = json!(1);
        },
        |manifest, backup| {
            manifest["vault_descriptor"] = json!("wsh()");
            backup["more"] = json!(1);
        },
    ];
    for (index, change) in changes.iter().enumerate() {
        assert!(read(change, own).is_err(), "change {index}");
    }
}

/// `balance` of `funding`, on the reader and the report of `recover`.
#[test]
fn balance_lists_every_confirmed_coin_with_their_total() {
    let balance = |desk: &Desk| {
        let (backup, cookie) = (desk.path("backup.json"), desk.path("cookie"));
        let args = ["--backup", &backup, "--core", &desk.core, "--core-auth", &cookie];
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = args.map(OsString::from);
        let status = crate::funding::balance(&args, &mut out, &mut err, &|_| ());
        (status, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    };
    let desk = Desk::new(&[200, 298]);
    let (status, report, errors) = balance(&desk);
    assert_eq!(status, 0, "{errors}");
    assert!(report.starts_with(&format!("tip: height {TIP}, median time past {}\n", 512 * TIP)));
    for (coin, state) in desk.deposits.iter().zip(["mature", "mature", "matures in 512 s"]) {
        // The lock is four units from the block before the coin's.
        let due = 512 * (coin.height + 3);
        let line = format!(
            "coin {}: {} sat, height {}, due at median time past {due}: {state}",
            coin.point(), coin.amount(), coin.height
        );
        assert!(report.contains(&line), "{line}\n{report}");
    }
    let total = "confirmed-chain total: 190003 sat in 3 coin(s), not an amount available to spend\n";
    assert!(report.ends_with(total), "{report}");
    // No read that sees the mempool, and no fee quote.
    for method in ["gettxout", "estimatesmartfee", "getmempoolinfo"] {
        assert!(desk.called(method).is_empty(), "{method}");
    }

    // One coin is mature, and that is past both thresholds. A vault without coins has none.
    assert!(errors.contains("WARNING: a coin is past 5/6 of the vault's timelock"), "{errors}");
    let (status, report, errors) = balance(&Desk::new(&[]));
    assert!(status == 0 && !errors.contains("WARNING") && report.contains("confirmed-chain total: 0 sat in 0 coin(s)"), "{report}");
    // Another chain is no empty vault.
    desk.backup("signet");
    let (status, report, errors) = balance(&desk);
    assert_eq!((status, report.as_str()), (1, ""));
    assert!(errors.contains("another network than the vault"), "{errors}");
}
