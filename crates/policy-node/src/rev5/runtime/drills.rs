//! Whole guardians in one process, on a backend that can hold, drop and refuse single calls.

use super::*;
use crate::copies::copies;
use policy_btc::chain::SyncState;
use policy_btc::psbt::PsbtV0;
use policy_btc::tx::TxInput;
use policy_btc::vault_script::VaultScript;
use policy_crypto::rev5::{child_mac, Pins, GUARDIAN_CHAIN_CODE};
use policy_ffi::TxOut;
use policy_operator::rev5::{assemble, seal};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

#[path = "../../../tests/free_ports/mod.rs"]
mod free_ports;
mod operator;
mod wallet;

use free_ports::free_ports;

const LIMITS: Limits = Limits {
    sample: Duration::from_millis(100),
    stall: Duration::from_secs(2),
    retry: Duration::from_millis(100),
    retry_max: Duration::from_millis(400),
};
const HOLD: u64 = 4;
const DURESS: u64 = 3;
const SLACK: u64 = 60;

thread_local! {
    /// Added to the delays of the federations that this test prepares, and to its requests' expiry.
    static LONGER: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// Added to the hold of those federations alone.
    static HOLD_LONGER: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The escape descriptor of the next federation, for a wallet that the test holds.
    static ESCAPE: std::cell::RefCell<Option<Value>> = const { std::cell::RefCell::new(None) };
    /// The public table of an escape operator that every guardian of the next federation gets.
    static OPERATOR: std::cell::RefCell<Option<Value>> = const { std::cell::RefCell::new(None) };
    /// The guardians of the federations that this test prepares.
    static GUARDIANS: std::cell::Cell<u16> = const { std::cell::Cell::new(3) };
}
const HOT_FEE: u64 = 3000;
const ESCAPE_FEE: u64 = 2000;
const NORMAL_PIN: &str = "1111";
const DURESS_PIN: &str = "2222";

/// The vault coin that every scan of a scripted chain finds until a block spends it.
const COIN: Coin = (
    "1111111111111111111111111111111111111111111111111111111111111111",
    0,
    10_000_000,
);

/// Answers one call. It may block, and `None` drops the connection.
type Answer =
    dyn Fn(&str, &Value) -> Option<std::result::Result<Value, i64>> + std::marker::Send + Sync;

fn chain_info(blocks: u64, hash: &str) -> Value {
    json!({"chain": "regtest", "blocks": blocks, "bestblockhash": hash, "initialblockdownload": false})
}

fn backend(answer: Arc<Answer>) -> SocketAddr {
    backend_at(Arc::new(move |_, method, params| answer(method, params)))
}

/// `Answer` with the path of the call, which names a wallet.
type AnswerAt = dyn Fn(&str, &str, &Value) -> Option<std::result::Result<Value, i64>>
    + std::marker::Send
    + Sync;

fn backend_at(answer: Arc<AnswerAt>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let answer = Arc::clone(&answer);
            thread::spawn(move || answer_one(stream, &*answer));
        }
    });
    address
}

fn answer_one(mut stream: TcpStream, answer: &AnswerAt) -> Option<()> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut head = String::new();
    reader.read_line(&mut head).ok()?;
    let path = head.split(' ').nth(1)?.to_owned();
    let body = read_body(&mut reader)?;
    let ask: Value = serde_json::from_slice(&body).ok()?;
    let one = |ask: &Value| {
        let id = &ask["id"];
        let method = ask["method"].as_str()?;
        Some(match answer(&path, method, &ask["params"])? {
            // A start asks these first. A script that does not know them has a usable backend.
            Err(-5) if method == "getindexinfo" => {
                json!({"id": id, "result": {"txindex": {"synced": true}}, "error": null})
            }
            Err(-5) if method == "getnetworkinfo" => {
                json!({"id": id, "result": {"incrementalfee": 0.00001}, "error": null})
            }
            Ok(result) => json!({"id": id, "result": result, "error": null}),
            Err(code) => {
                json!({"id": id, "result": null, "error": {"code": code, "message": "refused"}})
            }
        })
    };
    let reply = match ask.as_array() {
        Some(rows) => Value::Array(rows.iter().rev().map(one).collect::<Option<_>>()?),
        None => one(&ask)?,
    }
    .to_string();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{reply}",
        reply.len()
    )
    .ok()
}

fn read_body(reader: &mut impl BufRead) -> Option<Vec<u8>> {
    let (mut line, mut length) = (String::new(), 0);
    while reader.read_line(&mut line).ok()? > 2 {
        if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = size.trim().parse().ok()?;
        }
        line.clear();
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(body)
}

/// One guardian call. A guardian that is stuck answers nothing within the second allowed here.
fn http(port: u16, method: &str, path: &str, body: &[u8], secs: u64) -> Option<Value> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(secs)))
        .ok()?;
    let head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(&[head.as_bytes(), body].concat()).ok()?;
    serde_json::from_slice(&read_body(&mut BufReader::new(stream))?).ok()
}

#[track_caller]
fn until<T>(secs: u64, what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(Instant::now() < end, "timed out: {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let name = format!("bpr-{name}-{}", hex::encode(random::<8>().unwrap()));
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Federation {
    ports: Vec<u16>,
    live: usize,
    members: Vec<(Arc<Runtime>, TcpListener, Workers)>,
    /// The test's own copies of the parent secrets that the guardians drew.
    parents: Vec<Key>,
    user: Key,
    /// The recovery keys.
    cold: [Key; 3],
    coordinator: Key,
    wallet: [u8; 32],
    vault: VaultScript,
    hot: Vec<u8>,
    escape: Vec<u8>,
    _folder: Folder,
}

/// A confirmed vault coin.
type Coin<'a> = (&'a str, u32, u64);

impl Federation {
    fn start(rpc: SocketAddr, live: usize) -> Self {
        let federation = Self::prepared(rpc, live, SLACK);
        federation.serve();
        federation
    }

    fn serve(&self) {
        for (runtime, listener, workers) in &self.members {
            workers.release(runtime);
            let (runtime, listener) = (Arc::clone(runtime), listener.try_clone().unwrap());
            thread::spawn(move || run(runtime, &listener));
        }
    }

    /// Run a regtest ceremony, 2-of-3 by default, and prepare the first `live` guardians.
    fn prepared(rpc: SocketAddr, live: usize, slack: u64) -> Self {
        Self::prepared_with(rpc, live, slack, |held, _, config| {
            prepare(held, config, false).unwrap()
        })
    }

    fn prepared_with(
        rpc: SocketAddr,
        live: usize,
        slack: u64,
        mut setup: impl FnMut(&Held, &Path, &Path) -> Ready,
    ) -> Self {
        let folder = Folder::new("federation");
        let (user, coordinator) = (Key::generate().unwrap(), Key::generate().unwrap());
        let mut parents = Vec::new();
        let mut held: Vec<_> = (0..GUARDIANS.get())
            .map(|_| {
                let parent = Key::generate().unwrap();
                parents.push(Key::from_hex(hex::encode(parent.secret_bytes()).as_bytes()).unwrap());
                let mut drawn = Some(parent);
                let (signing, channel, _) = Held::keys(|| Ok(drawn.take().unwrap())).unwrap();
                Held {
                    channel,
                    signing,
                    pins: Pins::enroll(NORMAL_PIN.as_bytes(), DURESS_PIN.as_bytes(), true).unwrap(),
                    allow_durable: true,
                    endorsed: None,
                }
            })
            .collect();
        held.sort_by_key(|held| held.signing.public_key());
        let ports = free_ports(GUARDIANS.get());
        let cold = [(); 3].map(|()| Key::generate().unwrap());
        let sample = include_str!("../../../../policy-operator/tests/data/ceremony.json");
        let mut spec: Value = serde_json::from_str(sample).unwrap();
        spec["network"] = json!("regtest");
        spec["guardians"] = held
            .iter()
            .zip(&ports)
            .map(|(held, port)| {
                json!({
                    "signing_pubkey": hex::encode(held.signing.public_key()),
                    "channel_pubkey": hex::encode(held.channel.public_key()),
                    "endpoints": [format!("127.0.0.1:{port}")],
                    "chain_backend": rpc.to_string(),
                })
            })
            .collect();
        spec["user_pubkey"] = json!(hex::encode(user.public_key()));
        spec["coordinator_auth_pubkey"] = json!(hex::encode(coordinator.public_key()));
        spec["recovery_pubkeys"] = json!(cold.each_ref().map(|key| hex::encode(key.public_key())));
        if let Some(descriptor) = ESCAPE.take() {
            spec["escape_descriptor"] = descriptor;
        }
        spec["read_auth"] = json!(false);
        spec["escape_operator"] = json!(OPERATOR.take());
        if spec["escape_operator"].is_null() {
            spec.as_object_mut().unwrap().remove("escape_operator");
        }
        for (name, value) in [
            ("max_derivation_index", 1),
            ("hold_secs", HOLD + LONGER.get() + HOLD_LONGER.get()),
            ("duress_delay_secs", DURESS + LONGER.get()),
            ("epsilon_secs", 0),
            ("combine_slack_secs", slack),
            ("delivery_horizon_secs", 1),
            ("escape_feerate_floor", 1),
            ("refresh_min_interval_secs", 1),
        ] {
            spec["policy"][name] = json!(value);
        }
        let (input, assembly) = (folder.0.join("ceremony.json"), folder.0.join("assembly"));
        std::fs::write(&input, spec.to_string()).unwrap();
        assemble(&input, &assembly, false, |_| Ok(())).unwrap();
        for (id, held) in held.iter_mut().enumerate() {
            let template =
                std::fs::read(assembly.join(format!("node-{id}.unsigned.toml"))).unwrap();
            let signature = held.endorse(&template, false).unwrap();
            std::fs::write(assembly.join(format!("endorsement-{id}.txt")), signature).unwrap();
        }
        seal(&assembly, false).unwrap();

        let (mut facts, mut members) = (None, Vec::new());
        for (id, held) in held.into_iter().enumerate().take(live) {
            let own = folder.0.join(format!("guardian-{id}"));
            std::fs::create_dir(&own).unwrap();
            let sealed = std::fs::read_to_string(assembly.join(format!("sealed/node-{id}.toml")));
            let config = own.join("node.toml");
            let hole = "REPLACE-ON-THE-GUARDIAN:base64-of-rpcuser:rpcpassword";
            let auth = STANDARD.encode(format!("{CORE_USER}:{CORE_PASSWORD}"));
            let text = sealed.unwrap().replace(hole, &auth);
            let text = text.replace(policy_fed::rev5::OPERATOR_PLACEHOLDER, &hex::encode([0x5a; 32]));
            std::fs::write(&config, text).unwrap();
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
            let mut ready = setup(&held, &own, &config);
            ready.claim().unwrap();
            ready.finish_claim().unwrap();
            ready.limits = LIMITS;
            facts.get_or_insert_with(|| {
                let checked = &ready.checked;
                let first = |set: &BTreeSet<Vec<u8>>| set.first().unwrap().clone();
                (
                    checked.wallet,
                    checked.vault.script.clone(),
                    first(&checked.hot),
                    first(&checked.escape),
                )
            });
            members.push(assembled(held, ready));
        }
        let (wallet, vault, hot, escape) = facts.unwrap();
        Self {
            ports,
            live,
            members,
            parents,
            user,
            cold,
            coordinator,
            wallet,
            vault,
            hot,
            escape,
            _folder: folder,
        }
    }

    /// Give the first guardian the table of an escape operator that listens here.
    fn provision_operator(&mut self, endpoint: SocketAddr) {
        let runtime = Arc::get_mut(&mut self.members[0].0).unwrap();
        runtime.operator = Some(Operator {
            link: OperatorLink {
                recipient: 7,
                endpoint: endpoint.to_string(),
                credential: Zeroizing::new([0x5a; 32]),
                tls_key: None,
            },
            tls: None,
        });
    }

    /// Pay a whole coin less the fee to one script. Returns the signed PSBT and its txid.
    fn psbt(&self, coin: Coin, script: &[u8], fee: u64) -> (String, String) {
        self.psbt_with(coin, script, fee, true)
    }

    /// The same. A PSBT that does not name its coin's value is signed over amount 0.
    fn psbt_with(&self, coin: Coin, script: &[u8], fee: u64, valued: bool) -> (String, String) {
        let input = TxInput::from_display_txid_hex(coin.0, coin.1, 0xffff_fffd).unwrap();
        let output = TxOut {
            amount: coin.2 - fee,
            script_pubkey: script.to_vec(),
        };
        let tx = BitcoinTx::new_v2(vec![input], vec![output], 0);
        let amount = if valued { coin.2 } else { 0 };
        let digest = tx.bip143_sighash(0, &self.vault.witness_script, amount, 1);
        let mut signature = self.user.sign(&digest.unwrap()).unwrap();
        signature.push(1);
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        psbt.inputs[0].witness_utxo = valued.then(|| TxOut {
            amount,
            script_pubkey: self.vault.script_pubkey.clone(),
        });
        let user = self.user.public_key();
        psbt.inputs[0].partial_sigs.insert(user, signature);
        (STANDARD.encode(psbt.serialize()), tx.txid_display_hex())
    }

    /// Submit a Hot spend of one coin with its Escape. Returns the Escape's txid.
    fn submit(&self, coin: Coin, pin: &str) -> String {
        self.submit_at(coin, pin).0
    }

    fn submit_at(&self, coin: Coin, pin: &str) -> (String, u64) {
        let (reply, txid) = self.ask(coin, pin);
        assert!(reply["accepted"].is_object(), "{reply}");
        (txid, reply["accepted"]["first_seen"].as_u64().unwrap())
    }

    /// The ruling on a Hot spend of one coin, and the txid of its Escape.
    fn ask(&self, coin: Coin, pin: &str) -> (Value, String) {
        self.spend(coin, pin, HOT_FEE, 100 + LONGER.get())
    }

    /// The ruling on a Hot spend that pays this fee and expires after so many seconds. The Escape
    /// of each fee is another transaction.
    fn spend(&self, coin: Coin, pin: &str, fee: u64, lives: u64) -> (Value, String) {
        let (spend, _) = self.psbt(coin, &self.hot, fee);
        let (escape, txid) = self.psbt(coin, &self.escape, ESCAPE_FEE + fee % HOT_FEE);
        let fields = json!({"spend": spend, "escape": escape, "pin": pin});
        (self.sign("spend", fields, lives), txid)
    }

    /// Submit a Refresh of one coin. Returns its txid.
    #[track_caller]
    fn refresh(&self, coin: Coin, fee: u64) -> String {
        let (refresh, txid) = self.psbt(coin, &self.vault.script_pubkey, fee);
        let reply = self.sign("refresh", json!({"refresh": refresh}), 100);
        assert!(reply["accepted"].is_object(), "{reply}");
        txid
    }

    fn sign(&self, kind: &str, fields: Value, lives: u64) -> Value {
        let body = self.request(kind, fields, wall() + lives);
        http(self.ports[0], "POST", "/sign", body.as_bytes(), 10).expect("a ruling")
    }

    /// The signed body of a request under a fresh nonce.
    fn request(&self, kind: &str, mut fields: Value, expiry: u64) -> String {
        fields["nonce"] = json!(hex::encode(random::<32>().unwrap()));
        fields["expiry"] = json!(expiry);
        fields["policy_version"] = json!(1);
        fields["coord_sig"] = json!("");
        let mut body = json!({kind: fields});
        let unsigned = Request::parse(body.to_string().as_bytes()).unwrap();
        let signature = self.coordinator.sign(&unsigned.digest(&self.wallet));
        body[kind]["coord_sig"] = json!(hex::encode(signature.unwrap()));
        body.to_string()
    }

    /// Wait until every guardian's row of this transaction passes a check.
    #[track_caller]
    fn until_row(&self, what: &str, txid: &str, check: impl Fn(&Candidate) -> bool) {
        for (runtime, ..) in &self.members {
            until(15, what, || {
                let state = runtime.state();
                let mut rows = state.candidates.values();
                rows.any(|row| row.spend.tx.txid_display_hex() == txid && check(row))
                    .then_some(())
            });
        }
    }

    #[track_caller]
    fn health(&self, member: usize) -> Health {
        let reply = http(self.ports[member], "GET", "/healthz", b"", 1);
        serde_json::from_value(reply.expect("/healthz answers at once")).unwrap()
    }

    fn sync(&self, member: usize) -> VaultChainSync {
        self.health(member).vault_chain_sync.unwrap()
    }

    /// Wait until no guardian counts a spend as pending any more.
    #[track_caller]
    fn until_settled(&self) {
        for port in &self.ports[..self.live] {
            until(15, "a settled spend", || {
                let reply = http(*port, "GET", "/pending", b"", 1)?;
                (reply["pending"] == json!([])).then_some(())
            });
        }
    }

    #[track_caller]
    fn until_ready(&self, secs: u64) {
        for member in 0..self.live {
            until(secs, "a cache at the tip", || {
                self.sync(member).automatic_escape_chain_ready.then_some(())
            });
        }
    }
}

/// A made-up chain whose blocks hold nothing, but for one spend. Every method is counted.
#[derive(Default)]
struct Script {
    tip: AtomicU64,
    scan_held: AtomicBool,
    /// Answer no `gettxout` while this is set.
    coins_held: AtomicBool,
    /// Drop the connection of so many `getblockhash` calls.
    drops: AtomicU64,
    calls: Mutex<HashMap<String, u64>>,
    /// The vault's script, and the txid of the transaction that comes next.
    vault: Mutex<String>,
    next: Mutex<String>,
    /// Never answer a broadcast.
    silent: AtomicBool,
    /// Whether the mempool holds that transaction, and whether the block at height 6 does.
    pooled: AtomicBool,
    mined: AtomicBool,
    /// Changes every block from height 6.
    fork: AtomicU64,
}

impl Script {
    /// Two guardians at the tip of this chain.
    fn federation(self: &Arc<Self>, slack: u64) -> Federation {
        let federation = self.prepared(slack);
        federation.serve();
        federation.until_ready(10);
        federation
    }

    fn prepared(self: &Arc<Self>, slack: u64) -> Federation {
        self.tip.store(5, Ordering::SeqCst);
        let fake = Arc::clone(self);
        let rpc = backend(Arc::new(move |method, params| fake.answer(method, params)));
        let federation = Federation::prepared(rpc, 2, slack);
        *self.vault.lock().unwrap() = hex::encode(&federation.vault.script_pubkey);
        federation
    }

    fn hash(&self, height: u64) -> String {
        let fork = self.fork.load(Ordering::SeqCst);
        format!("{:048x}{height:016x}", if height > 5 { fork } else { 0 })
    }

    /// Lose the transaction from the mempool. Returns the broadcasts so far.
    fn evict(&self) -> u64 {
        let sent = self.count("sendrawtransaction");
        assert!(self.pooled.swap(false, Ordering::SeqCst), "nothing to lose");
        sent
    }

    #[track_caller]
    fn until_sent_after(&self, sent: u64) {
        until(8, "a broadcast", || {
            (self.count("sendrawtransaction") > sent).then_some(())
        });
    }

    fn count(&self, method: &str) -> u64 {
        self.calls.lock().unwrap().get(method).copied().unwrap_or(0)
    }

    fn answer(&self, method: &str, params: &Value) -> Option<std::result::Result<Value, i64>> {
        let hash = |height: u64| self.hash(height);
        let mined = self.mined.load(Ordering::SeqCst);
        let spent = mined || self.pooled.load(Ordering::SeqCst);
        let next = self.next.lock().unwrap().clone();
        let ours = params[0] == json!(next);
        let tip = self.tip.load(Ordering::SeqCst);
        let start = params[0] == "start";
        let name = if start { "scan" } else { method };
        *self.calls.lock().unwrap().entry(name.into()).or_default() += 1;
        Some(Ok(match method {
            "getblockchaininfo" => chain_info(tip, &hash(tip)),
            "getblockhash" => {
                let left = |left: u64| left.checked_sub(1);
                if self
                    .drops
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, left)
                    .is_ok()
                {
                    return None;
                }
                match params[0].as_u64()? {
                    height if height <= tip => json!(hash(height)),
                    _ => return Some(Err(-8)),
                }
            }
            "getblock" => {
                let height = u64::from_str_radix(&params[0].as_str()?[48..], 16).ok()?;
                let script = json!({"scriptPubKey": {"hex": *self.vault.lock().unwrap()}});
                let spend = json!({"txid": next, "vout": [], "vin": [{"txid": COIN.0,
                    "vout": COIN.1, "prevout": script, "txinwitness": []}]});
                let held = Some(spend).filter(|_| mined && height == 6);
                json!({"hash": hash(height), "height": height,
                    "previousblockhash": height.checked_sub(1).map(hash), "confirmations": 1,
                    "tx": held.into_iter().collect::<Vec<_>>()})
            }
            "scantxoutset" if start => {
                while self.scan_held.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(20));
                }
                let coin = json!({"txid": COIN.0, "vout": COIN.1, "amount": 0.1, "height": 1});
                let coins = Some(coin).filter(|_| !mined);
                json!({"success": true, "height": tip, "bestblock": hash(tip),
                    "unspents": coins.into_iter().collect::<Vec<_>>()})
            }
            "scantxoutset" => json!({"progress": 40}),
            "gettxout" if self.coins_held.load(Ordering::SeqCst) => {
                while self.coins_held.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(20));
                }
                return self.answer(method, params);
            }
            "gettxout" if spent => Value::Null,
            "gettxout" => json!({"value": 0.1, "confirmations": 5, "coinbase": false,
                "scriptPubKey": {"hex": *self.vault.lock().unwrap()}}),
            "getbestblockhash" => json!(hash(tip)),
            "getrawmempool" => json!({"txids": [], "mempool_sequence": 1}),
            "getmempoolinfo" => json!({"mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}),
            "getmempoolentry" if ours && self.pooled.load(Ordering::SeqCst) => json!({}),
            "getrawtransaction" if ours && mined => json!({
                "txid": next, "confirmations": 1, "blockhash": hash(tip)
            }),
            "testmempoolaccept" => json!([{"txid": next, "allowed": !spent}]),
            "sendrawtransaction" => {
                while self.silent.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_secs(1));
                }
                self.pooled.store(true, Ordering::SeqCst);
                json!(next)
            }
            _ => return Some(Err(-5)),
        }))
    }
}

#[test]
fn a_silent_backend_holds_up_no_reader_and_no_request() {
    let script = Arc::new(Script::default());
    script.tip.store(5, Ordering::SeqCst);
    script.scan_held.store(true, Ordering::SeqCst);
    script.silent.store(true, Ordering::SeqCst);
    let fake = Arc::clone(&script);
    let rpc = backend(Arc::new(move |method, params| fake.answer(method, params)));
    let federation = Federation::start(rpc, 2);
    *script.vault.lock().unwrap() = hex::encode(&federation.vault.script_pubkey);
    let first = until(10, "a running scan", || {
        let health = federation.health(0);
        let sync = health.vault_chain_sync.clone().unwrap();
        (sync.percent == Some(40)).then_some(health)
    });
    let sync = first.vault_chain_sync.unwrap();
    assert_eq!(sync.state, SyncState::Scanning);
    assert!(
        !sync.automatic_escape_chain_ready && !first.vault_wallet_serving && !first.locked_down
    );
    assert!(first.last_deadline_tick.is_some());

    // The quorum hands over a Hot spend, and the backend never answers the broadcast.
    let txids = ["11".repeat(32), "22".repeat(32)];
    let coin = |index: usize| (txids[index].as_str(), 0, 10_000_000);
    let (_, hot) = federation.psbt(coin(0), &federation.hot, HOT_FEE);
    *script.next.lock().unwrap() = hot;
    federation.submit(coin(0), NORMAL_PIN);
    until(20, "a broadcast", || {
        (script.count("sendrawtransaction") > 0).then_some(())
    });
    federation.health(0);
    let pending = http(federation.ports[0], "GET", "/pending", b"", 1);
    assert!(pending.expect("/pending answers at once")["pending"].is_array());

    // Neither is a request. The overdue Hot spend moves the Lockdown deadline to now.
    federation.submit(coin(1), DURESS_PIN);
    until(2, "Lockdown", || {
        federation.health(0).locked_down.then_some(())
    });
    // The held scan was reported as stalled and never abandoned.
    assert_eq!(federation.sync(0).state, SyncState::Stalled);
    assert_eq!(script.count("scan"), 2, "one scan for each guardian");
}

#[test]
fn one_failed_read_discards_no_cache_and_no_deadline() {
    let script = Arc::new(Script::default());
    script.tip.store(5, Ordering::SeqCst);
    let fake = Arc::clone(&script);
    let rpc = backend(Arc::new(move |method, params| fake.answer(method, params)));
    let federation = Federation::start(rpc, 2);
    federation.until_ready(10);
    let submitted = wall();
    *script.vault.lock().unwrap() = hex::encode(&federation.vault.script_pubkey);
    federation.submit((&"11".repeat(32), 0, 10_000_000), DURESS_PIN);
    script.scan_held.store(true, Ordering::SeqCst);
    script.drops.store(1, Ordering::SeqCst);
    script.tip.store(75, Ordering::SeqCst);
    until(10, "a dropped read", || {
        (script.drops.load(Ordering::SeqCst) == 0).then_some(())
    });
    // No scan can finish any more, so only the walk from the kept cache reaches the new tip.
    federation.until_ready(10);
    until(DURESS + 2, "Lockdown", || {
        federation.health(0).locked_down.then_some(())
    });
    assert!(wall() >= submitted + DURESS);
}

/// `MAN-16`, `MAN-17`, `CNF-102`: guardians that have endorsed, started, relayed and signed hold each
/// key once, in locked pages, and nothing of the parent secret or of the first step's child. The relay to the guardian that is not there goes on, so a scan can meet the copy of a
/// signature that is being made, which is gone at the next.
#[test]
fn a_running_guardian_holds_its_keys_in_locked_memory_alone() {
    let script = Arc::new(Script::default());
    let federation = script.federation(SLACK);
    federation.submit(COIN, NORMAL_PIN);
    let (_, hot) = federation.psbt(COIN, &federation.hot, HOT_FEE);
    federation.until_row("its partials", &hot, |row| row.released);
    let alone = |key: &Key| {
        let secret = key.secret_bytes();
        until(20, "one locked copy of a key", || {
            (copies(secret) == [(secret.as_ptr() as usize, true)]).then_some(())
        });
    };
    for (runtime, ..) in &federation.members {
        alone(&runtime.held.signing);
        alone(&runtime.held.channel);
    }
    // The one copy of each of these is the test's own.
    for parent in &federation.parents {
        alone(parent);
        alone(&parent.child(&GUARDIAN_CHAIN_CODE, child_mac).unwrap().unwrap().0);
    }
}

/// `API-26`, `CNF-162`: a guardian with TLS whose callers have several loopback addresses. Member 1 has a
/// pinned address, and member 2 the one that its host name gives.
#[test]
fn a_share_of_the_connections_is_kept_for_the_other_members() {
    const PAUSE: Duration = Duration::from_secs(3);
    let script = Script::default();
    let rpc = backend(Arc::new(move |method, params| {
        script.answer(method, params)
    }));
    let mut federation = Federation::prepared(rpc, 3, SLACK);
    let port = federation.ports[0];
    let checked = &federation.members[0].0.checked;
    let transport = |channel: &Key| {
        tls::Transport::new(checked.hash, channel, &checked.channel_keys, None).unwrap()
    };
    let own = transport(&federation.members[0].0.held.channel);
    let members = [1, 2].map(|id: usize| transport(&federation.members[id].0.held.channel));
    let [first, second] = members.map(|member| Arc::clone(&member.peers[0]));
    let unbound = Arc::clone(&transport(&Key::generate().unwrap()).peers[0]);
    let runtime = Arc::get_mut(&mut federation.members[0].0).unwrap();
    runtime.network = Network::Routable {
        tls: own,
        arrivals: BTreeSet::from([(Ipv4Addr::LOCALHOST, port).into()]),
        bearer: None,
    };
    let named = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
    runtime.manifest.nodes[1].transport_endpoints = named(&["guardian.invalid:9", "127.0.0.2:9"]);
    runtime.manifest.nodes[2].transport_endpoints = named(&["localhost:9"]);
    runtime.places = routable_places(&runtime.manifest, 0);
    federation.serve();

    let arrive = |host: u8| {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        let from = SocketAddr::from(([127, 0, 0, host], 0));
        socket.bind(&from.into()).unwrap();
        socket.connect(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into()).unwrap();
        TcpStream::from(socket)
    };
    let secure = |host: u8, client: &Arc<ClientConfig>| {
        let address = Ipv4Addr::LOCALHOST.into();
        let mut stream = arrive(host);
        let mut session = ClientConnection::new(Arc::clone(client), address).unwrap();
        session.complete_io(&mut stream).ok()?;
        Some(StreamOwned::new(session, stream))
    };
    let relayed = |host: u8, client: &Arc<ClientConfig>| {
        let reply = http::post(&mut secure(host, client)?, "x", "/channel", false, b"{}", || {});
        reply.map(|(status, _)| status)
    };
    // How long the guardian keeps a caller that says nothing.
    let silent = |host: u8| {
        let (start, mut stream) = (Instant::now(), arrive(host));
        assert!(!stream.read(&mut [0; 1]).is_ok_and(|size| size > 0));
        start.elapsed()
    };

    // The five seconds run from the arrival, for a caller that starts no handshake and for one whose
    // handshake takes a part of them.
    thread::scope(|scope| {
        scope.spawn(|| assert!((NET_TIMEOUT - PAUSE..NET_TIMEOUT + PAUSE).contains(&silent(9))));
        let start = Instant::now();
        let mut stream = arrive(9);
        thread::sleep(PAUSE);
        let address = Ipv4Addr::LOCALHOST.into();
        let mut session = ClientConnection::new(Arc::clone(&unbound), address).unwrap();
        session.complete_io(&mut stream).unwrap();
        let mut stream = StreamOwned::new(session, stream);
        stream.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
        let mut reply = [0; 12];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"HTTP/1.1 408");
        assert!(start.elapsed() < NET_TIMEOUT + PAUSE);
    });

    let places = &federation.members[0].0.places;
    let hold = |host: u8| places.assign([127, 0, 0, host].into());
    // The guardian gives a place back a moment after its connection closed.
    let _crowd: Vec<_> = (0..96).map(|_| until(10, "a place", || hold(9))).collect();
    assert!(silent(9) < PAUSE, "an arrival without a place is closed at once");
    assert_eq!(relayed(9, &first), None);
    until(10, "the address of a member's host name", || hold(1).map(drop));
    assert_eq!((relayed(2, &first), relayed(1, &second)), (Some(400), Some(400)));
    // 32 places for two members are 16 for each.
    let whole = until(10, "the places of one member", || {
        let whole: Vec<_> = std::iter::from_fn(|| hold(2)).collect();
        (whole.len() >= 16).then_some(whole)
    });
    assert_eq!(whole.len(), 16);
    assert!(silent(2) < PAUSE);
    assert_eq!(relayed(1, &second), Some(400));
    // The address is a place and no authority.
    assert_eq!(relayed(1, &unbound), None);
}

thread_local! {
    static BEFORE_LATCH_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = Default::default();
}

pub(super) fn before_latch_write() {
    BEFORE_LATCH_WRITE.with(|hook| {
        if let Some(check) = hook.take() {
            check();
        }
    });
}

#[test]
fn lockdown_is_visible_before_its_attribute_is_written() {
    let script = Arc::new(Script::default());
    let fake = Arc::clone(&script);
    let federation =
        Federation::prepared(backend(Arc::new(move |m, p| fake.answer(m, p))), 3, SLACK);
    for (index, (runtime, ..)) in federation.members.iter().enumerate() {
        let now = wall();
        let admit = Command {
            nonce: "lockdown".into(),
            id: "hot".into(),
            escape: "escape".into(),
            key: "pair".into(),
            pin: 2,
            seen: now,
            expiry: now + 300,
            present: true,
            ..runtime.command("admit")
        };
        let mut state = runtime.state();
        accept(&mut state, &admit);
        let at = now + DURESS;
        let receipt = Command {
            kind: "receipt".into(),
            peer: Some((index as u16 + 1) % 3),
            now: if index == 1 { at } else { now },
            ..admit
        };
        let check = Arc::clone(runtime);
        let marker = state.generation.try_clone().unwrap();
        let before_write = move || {
            assert!(check.health().locked_down, "the latch must come first");
            let written = rustix::fs::fgetxattr_query(&marker, LOCKDOWN);
            assert_ne!(written, Ok(1), "latch must precede its attribute");
        };
        if index != 1 {
            assert!(!state.apply(&receipt, true).unwrap().locked_down);
            BEFORE_LATCH_WRITE.with(|hook| hook.replace(Some(Box::new(before_write))));
            let command = if index == 0 { "tick" } else { "release" };
            let command = Command {
                now: at,
                ..runtime.command(command)
            };
            let reply = state.apply(&command, true).unwrap();
            assert!(reply.locked_down);
            assert_eq!(reply.code, if index == 0 { "ok" } else { "unknown" });
            assert_eq!(
                rustix::fs::fgetxattr_query(&state.generation, LOCKDOWN),
                Ok(1)
            );
            assert!(
                state
                    .engine
                    .step(&runtime.command("tick"), false)
                    .unwrap()
                    .locked_down
            );
        } else {
            // The immediate Duress receipt latches and stays usable when its attribute fails.
            rustix::fs::fremovexattr(&state.generation, LOCKDOWN).unwrap();
            BEFORE_LATCH_WRITE.with(|hook| hook.replace(Some(Box::new(before_write))));
            assert!(state.apply(&receipt, true).unwrap().locked_down);
            assert!(state.unstored.is_some() && !runtime.poisoned());
        }
        assert!(runtime.health().locked_down);
        assert!(BEFORE_LATCH_WRITE.with(|hook| hook.take().is_none()));
    }
}

/// A panic elsewhere leaves the policy state unusable, so no deadline could latch any more.
#[test]
fn a_broken_policy_state_fails_closed() {
    let script = Script::default();
    let rpc = backend(Arc::new(move |method, params| {
        script.answer(method, params)
    }));
    let federation = Federation::prepared(rpc, 1, SLACK);
    let runtime = &federation.members[0].0;
    assert!(runtime.deadline_tick() && !runtime.health().locked_down);
    let broken = Arc::clone(runtime);
    let panicked = thread::spawn(move || {
        let _state = broken.state();
        panic!("planted");
    });
    assert!(panicked.join().is_err());
    assert!(runtime.deadline_tick() && runtime.health().locked_down);
    assert!(!runtime.deadline_tick(), "the heartbeat stops");
    let broken = runtime.state.lock().err().unwrap().into_inner();
    let stored = rustix::fs::fgetxattr_query(&broken.generation, LOCKDOWN);
    assert_eq!(stored, Ok(1));
    drop(broken);
    // No number of requests that meet the broken state uses up the places of the health report.
    federation.serve();
    for _ in 0..130 {
        assert!(http(federation.ports[0], "GET", "/events?since=0", b"", 5).is_none());
    }
    assert!(federation.health(0).locked_down);
}

thread_local! {
    static FAIL_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static IN_PREFLIGHT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LOSE_CLAIM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn before_thread(name: &str) -> Result<()> {
    if name == "release" && FAIL_THREAD.replace(false) {
        Err("scripted thread shortage".into())
    } else {
        Ok(())
    }
}

/// The panic of a worker between the arm hook and its backend.
pub(super) fn in_preflight() {
    assert!(!IN_PREFLIGHT.replace(false), "planted");
}

pub(super) fn before_claim(generation: &File) {
    if LOSE_CLAIM.replace(false) {
        use rustix::fs::{fsetxattr, XattrFlags};
        fsetxattr(generation, GENERATION, b"competitor", XattrFlags::CREATE).unwrap();
    }
}

#[test]
fn a_start_writes_nothing_beside_its_configuration() {
    let script = Script::default();
    let rpc = backend(Arc::new(move |m, p| script.answer(m, p)));
    Federation::prepared_with(rpc, 1, SLACK, |held, own, config| {
        LOSE_CLAIM.set(true);
        let ready = prepare(held, config, false).unwrap();
        assert_eq!(ready.claim().unwrap_err().0, 123);
        drop(ready);
        rustix::fs::removexattr(config, GENERATION).unwrap();
        rustix::fs::setxattr(config, LOCKDOWN, b"1", rustix::fs::XattrFlags::REPLACE).unwrap();
        let ready = prepare(held, config, false).unwrap();
        assert!(ready.state.locked.load(Ordering::Acquire));
        assert!(
            ready
                .state
                .engine
                .step(
                    &Command {
                        kind: "tick".into(),
                        ..Command::default()
                    },
                    false
                )
                .unwrap()
                .locked_down
        );
        assert_eq!(std::fs::read_dir(own).unwrap().count(), 1);
        ready
    });
}

#[test]
fn a_start_short_of_threads_can_be_repeated() {
    let script = Arc::new(Script::default());
    let fake = Arc::clone(&script);
    let rpc = backend(Arc::new(move |m, p| fake.answer(m, p)));
    let federation = Federation::prepared_with(rpc, 1, SLACK, |held, _, config| {
        FAIL_THREAD.set(true);
        let (status, reason) = prepare(held, config, false).err().unwrap();
        assert_eq!((status, reason.as_str()), (143, "scripted thread shortage"));
        assert_eq!(
            rustix::fs::getxattr_query(config, GENERATION),
            Err(rustix::io::Errno::NODATA),
            "the generation was used before all required threads existed"
        );
        let ready = prepare(held, config, false).unwrap();
        assert_eq!(
            script.count("getblockchaininfo"),
            1,
            "only MAN-36 preflight may call"
        );
        assert_eq!(script.count("scan"), 0);
        ready
    });
    federation.serve();
    federation.until_ready(10);
}

/// No failed `accept` ends a guardian. It goes on serving, and its duties go on.
#[test]
fn a_failing_listener_ends_no_guardian() {
    let script = Arc::new(Script::default());
    let federation = script.federation(SLACK);
    let (runtime, listener, _) = &federation.members[0];
    // Every `accept` that finds nobody waiting fails from now on. The open one ends first.
    listener.set_nonblocking(true).unwrap();
    federation.health(0);
    federation.submit(COIN, DURESS_PIN);
    script.tip.store(6, Ordering::SeqCst);
    until(DURESS + 5, "Lockdown and new coins", || {
        let current = runtime.vault_at(&script.hash(6)).is_some();
        (federation.health(0).locked_down && current).then_some(())
    });
}

fn check_escape_pass(extra_due: bool) {
    let visible = Arc::new(Mutex::new(BTreeSet::new()));
    let checked = Arc::new(Mutex::new(Vec::new()));
    let (shown, asked) = (Arc::clone(&visible), Arc::clone(&checked));
    let guardian = Arc::new(Mutex::new(std::sync::Weak::<Runtime>::new()));
    let taken = Arc::new(Mutex::new(Vec::new()));
    let (reader, counts) = (Arc::clone(&guardian), Arc::clone(&taken));
    let rpc = backend(Arc::new(move |method, params| {
        Some(match method {
            "getblockchaininfo" => Ok(chain_info(0, "")),
            "getmempoolentry" => {
                let id = params[0].as_str().unwrap().to_owned();
                asked.lock().unwrap().push(id.clone());
                if let Some(runtime) = reader.lock().unwrap().upgrade() {
                    let state = runtime.state();
                    let selected = state.escape_history.iter().filter(|(_, slot)| slot.selected);
                    counts.lock().unwrap().push(selected.count());
                }
                if shown.lock().unwrap().contains(&id) {
                    Ok(json!({}))
                } else {
                    Err(-5)
                }
            }
            _ => Err(-5),
        })
    }));
    let federation = Federation::prepared(rpc, 1, SLACK);
    let runtime = &federation.members[0].0;
    let now = wall() - DURESS;
    let mut state = runtime.state();
    let mut txids = Vec::new();
    for (index, id) in ["a", "b"].into_iter().enumerate() {
        let coin = (COIN.0, index as u32, COIN.2);
        let (psbt, txid) = federation.psbt(coin, &federation.escape, ESCAPE_FEE);
        if index == 1 {
            visible.lock().unwrap().insert(txid.clone());
        }
        txids.push(txid);
        let spend = Spend::decode(&psbt, &federation.vault).unwrap();
        let admit = Command {
            now,
            seen: now,
            expiry: now + 300,
            pin: 2,
            present: true,
            nonce: id.into(),
            key: id.into(),
            id: format!("hot-{id}"),
            escape: id.into(),
            ..runtime.command("admit")
        };
        accept(&mut state, &admit);
        if index == 1 || extra_due {
            let receipt = Command {
                kind: "receipt".into(),
                peer: Some(1),
                ..admit
            };
            assert_eq!(state.apply(&receipt, true).unwrap().code, "decided");
        }
        let candidate = Candidate::new(spend, now + 300, true, 0);
        let material = EscapeMaterial {
            spend: Arc::clone(&candidate.spend),
            selected: false,
            grounded: true,
        };
        state.escape_history.insert(id.into(), material);
        state.candidates.insert(id.into(), candidate);
    }
    drop(state);
    *guardian.lock().unwrap() = Arc::downgrade(runtime);
    let mut mempool = MempoolRead::default();
    let _ = runtime.release_pass(&mut mempool);
    assert!(
        runtime.state().candidates["b"].settled,
        "a due Escape must be reached"
    );
    // "b" is resident and only settles here. "a" is due only with its holder quorum.
    let selected = |id: &str| runtime.state().escape_history.get(id).unwrap().selected;
    assert_eq!((selected("a"), selected("b")), (extra_due, true));
    let first = taken.lock().unwrap().first().copied();
    assert_eq!(first, Some(1 + usize::from(extra_due)), "taken before the first read");
    if extra_due {
        checked.lock().unwrap().dedup();
        assert_eq!(*checked.lock().unwrap(), txids);
    } else {
        assert_eq!(checked.lock().unwrap().first(), txids.get(1));
        visible.lock().unwrap().insert(txids.remove(0));
        until(2, "a visible Escape that is no longer due settles", || {
            runtime.release_pass(&mut mempool).unwrap();
            let tick = runtime
                .state()
                .apply(&runtime.command("tick"), false)
                .unwrap();
            tick.pending.is_empty().then_some(())
        });
    }
}

#[test]
fn an_escape_that_is_not_due_cannot_delay_a_due_escape() {
    check_escape_pass(false);
}

#[test]
fn one_failed_escape_does_not_end_the_release_pass() {
    check_escape_pass(true);
}

/// Ordinary spends that a pass collected before Lockdown hold up no Escape after it.
#[test]
fn lockdown_ends_the_ordinary_release_work() {
    let locked = Arc::new(Mutex::new(None::<Arc<AtomicBool>>));
    let asked = Arc::new(AtomicU64::new(0));
    let (latch, count) = (Arc::clone(&locked), Arc::clone(&asked));
    let rpc = backend(Arc::new(move |method, _| {
        if method == "getmempoolentry" {
            count.fetch_add(1, Ordering::SeqCst);
            let latch = latch.lock().unwrap();
            latch.as_ref().unwrap().store(true, Ordering::Release);
        }
        Some(match method {
            "getblockchaininfo" => Ok(chain_info(0, "")),
            _ => Err(-5),
        })
    }));
    let federation = Federation::prepared(rpc, 1, SLACK);
    let runtime = &federation.members[0].0;
    *locked.lock().unwrap() = Some(Arc::clone(&runtime.locked));
    for index in 0..3 {
        let coin = (COIN.0, index, COIN.2);
        let (psbt, id) = federation.psbt(coin, &federation.hot, HOT_FEE);
        let spend = Spend::decode(&psbt, &federation.vault).unwrap();
        let candidate = Candidate::new(spend, wall() + 300, false, 0);
        runtime.state().candidates.insert(id, candidate);
    }
    let _ = runtime.release_pass(&mut MempoolRead::default());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// `DUR-7` and `STO-4`: a guardian that cannot store its Lockdown attribute is locked down in
/// memory, refuses new spends and still sends the Escape.
#[test]
fn a_lockdown_whose_attribute_cannot_be_stored_still_sends_the_escape() {
    let script = Arc::new(Script::default());
    let federation = script.federation(20);
    for (runtime, ..) in &federation.members {
        rustix::fs::fremovexattr(&runtime.state().generation, LOCKDOWN).unwrap();
    }
    *script.next.lock().unwrap() = federation.psbt(COIN, &federation.escape, ESCAPE_FEE).1;
    federation.submit(COIN, DURESS_PIN);
    until(DURESS + 2, "Lockdown", || {
        federation.health(0).locked_down.then_some(())
    });
    script.until_sent_after(0);
    let folder = std::fs::read_dir(federation._folder.0.join("guardian-0")).unwrap();
    assert_eq!(folder.count(), 1, "a decision was written to storage");
    let refused = federation.ask((&"11".repeat(32), 0, COIN.2), NORMAL_PIN).0;
    assert_eq!(refused["refusal"]["code"], "FRAUD_SUSPECTED", "{refused}");
    for (runtime, ..) in &federation.members {
        assert!(!runtime.poisoned() && runtime.health().locked_down);
    }
}

/// `DUR-20` and `DUR-31`: a clock that ran ahead can latch Lockdown before `T`. Until `T` nothing of
/// the Escape is signed or counted, and then the Escape leaves.
#[test]
fn an_early_lockdown_sends_no_escape_before_its_window() {
    LONGER.set(5);
    let script = Arc::new(Script::default());
    let federation = script.federation(SLACK);
    for (runtime, ..) in &federation.members {
        let ahead = wall() + 600;
        let accepted = Command {
            nonce: "ahead".into(),
            id: "ahead".into(),
            escape: "ahead-escape".into(),
            key: "ahead".into(),
            now: ahead,
            seen: ahead,
            expiry: ahead + 300,
            pin: 1,
            present: true,
            ..runtime.command("admit")
        };
        accept(&mut runtime.state(), &accepted);
    }
    let (_, escape) = federation.psbt(COIN, &federation.escape, ESCAPE_FEE);
    *script.next.lock().unwrap() = escape;
    let opens = wall() + DURESS + LONGER.get();
    federation.submit(COIN, DURESS_PIN);
    until(2, "Lockdown", || {
        let mut members = 0..federation.live;
        members
            .all(|member| federation.health(member).locked_down)
            .then_some(())
    });
    assert!(wall() < opens, "Lockdown came with the quorum");
    let begun = |runtime: &Runtime| {
        let state = runtime.state();
        let mut candidates = state.candidates.values();
        candidates.any(|candidate| candidate.is_escape && candidate.released)
            || state.escape_history.iter().any(|(_, slot)| slot.selected)
    };
    until(DURESS + LONGER.get() + 5, "a signed Escape", || {
        let begun = federation.members.iter().any(|(runtime, ..)| begun(runtime));
        assert!(!begun || wall() >= opens, "the Escape left before its window");
        begun.then_some(())
    });
    script.until_sent_after(0);
}

/// Fill a new pipe and put it behind standard output and standard error, as a terminal does that
/// was stopped or a log reader that hangs.
fn stall_output() -> std::io::PipeReader {
    use rustix::fs::{fcntl_setfl, OFlags};
    let (reader, mut writer) = std::io::pipe().unwrap();
    fcntl_setfl(&writer, OFlags::NONBLOCK).unwrap();
    for block in [4096, 1] {
        while writer.write(&vec![b'.'; block]).is_ok() {}
    }
    fcntl_setfl(&writer, OFlags::empty()).unwrap();
    rustix::stdio::dup2_stdout(&writer).unwrap();
    rustix::stdio::dup2_stderr(&writer).unwrap();
    reader
}

/// `DUR-7` and `STO-13`: nobody reads what the guardians print from their start on. Lockdown still
/// lands at `T`, the Escape reaches the backend, and a panic still fails closed. The drill runs in
/// its own process, because the output streams belong to the whole process.
#[test]
fn a_stalled_log_reader_stops_neither_lockdown_nor_the_escape() {
    const ALONE: &str = "BTC_POLICY_STALLED_LOG_DRILL";
    const DONE: i32 = 42;
    if std::env::var_os(ALONE).is_none() {
        let name =
            "rev5::runtime::drills::a_stalled_log_reader_stops_neither_lockdown_nor_the_escape";
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stderr);
        // A name that matches no test ends well too, without this drill.
        assert_eq!(run.status.code(), Some(DONE), "{said}");
        return;
    }
    let script = Arc::new(Script::default());
    let federation = script.prepared(SLACK);
    let mut shown = File::from(rustix::io::dup(std::io::stderr()).unwrap());
    let mut reader = stall_output();
    let mut late = reader.try_clone().unwrap();
    let step = Arc::new(Mutex::new("the start"));
    let at = Arc::clone(&step);
    thread::spawn(move || {
        // A stalled process cannot say what is wrong. Read what it printed so far.
        thread::sleep(Duration::from_secs(25));
        let _ = writeln!(shown, "stuck at {}", at.lock().unwrap());
        thread::spawn(move || std::io::copy(&mut late, &mut shown));
        thread::sleep(Duration::from_secs(1));
        std::process::exit(1);
    });
    log::take_panics();
    federation.serve();
    federation.until_ready(10);

    // An armed guardian refuses an expired spend, and has a line to print, before `T`.
    *step.lock().unwrap() = "the submission";
    *script.next.lock().unwrap() = federation.psbt(COIN, &federation.escape, ESCAPE_FEE).1;
    federation.submit(COIN, DURESS_PIN);
    let expire = |runtime: &Runtime, vout| {
        let (psbt, id) = federation.psbt((COIN.0, vout, COIN.2), &federation.hot, HOT_FEE);
        let spend = Spend::decode(&psbt, &federation.vault).unwrap();
        let expired = Candidate::new(spend, wall() - 1, false, 0);
        runtime.state().candidates.insert(id.clone(), expired);
        id
    };
    let ids = federation.members.iter();
    let id = ids.map(|(runtime, ..)| expire(runtime, 1)).last().unwrap();
    *step.lock().unwrap() = "Lockdown";
    until(DURESS + 2, "Lockdown", || {
        federation.health(0).locked_down.then_some(())
    });
    *step.lock().unwrap() = "the Escape";
    script.until_sent_after(0);

    *step.lock().unwrap() = "the panic";
    let broken = Arc::clone(&federation.members[0].0);
    let panicked = thread::spawn(move || {
        let _state = broken.state();
        panic!("planted");
    });
    assert!(panicked.join().is_err());
    until(3, "a poisoned guardian", || {
        federation.members[0].0.poisoned().then_some(())
    });

    // What waited comes out once somebody reads again, with the number of the lines that did not.
    *step.lock().unwrap() = "the waiting lines";
    for _ in 0..=log::WAITING {
        log::ERR.say("one more".into());
    }
    // A refusal that the full log drops is printed later.
    let runtime = &federation.members[1].0;
    let dropped = expire(runtime, 2);
    until(3, "a refusal", || {
        let refused = !runtime.state().candidates[&dropped].refusals.is_empty();
        refused.then_some(())
    });
    let late = format!("the release of {dropped} was refused");
    let mut seen = Vec::new();
    while !["lines were dropped", &late]
        .iter()
        .all(|line| String::from_utf8_lossy(&seen).contains(line))
    {
        let mut part = [0; 4096];
        let size = reader.read(&mut part).unwrap();
        seen.extend(&part[..size]);
    }
    let seen = String::from_utf8(seen).unwrap();
    assert!(seen.contains(&format!("the release of {id} was refused")));
    assert!(seen.contains("planted"));
    std::process::exit(DONE);
}

/// `SPN-39` and `DUR-31`: an Escape is never done inside its window. Each pass reads the network
/// again, so an eviction or a reorganization is answered with another broadcast.
#[test]
fn an_escape_that_the_network_loses_is_sent_again_inside_its_window() {
    const WINDOW: u64 = 20;
    let script = Arc::new(Script::default());
    let federation = script.federation(WINDOW);
    *script.next.lock().unwrap() = federation.psbt(COIN, &federation.escape, ESCAPE_FEE).1;
    federation.submit(COIN, DURESS_PIN);
    let closed = wall() + DURESS + WINDOW + 1;
    script.until_sent_after(0);
    federation.until_settled();
    script.until_sent_after(script.evict());

    script.mined.store(true, Ordering::SeqCst);
    script.tip.store(6, Ordering::SeqCst);
    let coins_at = |hash: String| {
        until(8, "coins at the new tip", || {
            let mut members = federation.members.iter();
            members
                .all(|(runtime, ..)| runtime.vault_at(&hash).is_some())
                .then_some(())
        });
    };
    coins_at(script.hash(6));
    let sent = script.evict();
    thread::sleep(3 * RETRY);
    assert_eq!(script.count("sendrawtransaction"), sent, "it is confirmed");
    let epoch = || federation.members[0].0.state().authority_epoch;
    let settled = epoch();
    thread::sleep(2 * RETRY);
    assert_eq!(epoch(), settled, "a confirmation is recorded once");
    script.fork.store(1, Ordering::SeqCst);
    script.mined.store(false, Ordering::SeqCst);
    script.until_sent_after(sent);
    assert!(wall() < closed, "too slow to tell");

    until(WINDOW + 5, "the end of the window", || {
        (wall() > closed).then_some(())
    });
    let sent = script.evict();
    thread::sleep(5 * RETRY);
    assert_eq!(script.count("sendrawtransaction"), sent, "it is closed");
    let events = http(federation.ports[0], "GET", "/events?since=0", b"", 1).unwrap();
    assert_eq!(events["alerts"], json!([]));
}

#[test]
fn a_hot_spend_that_the_network_loses_is_not_sent_again() {
    let script = Arc::new(Script::default());
    let federation = script.federation(SLACK);
    *script.next.lock().unwrap() = federation.psbt(COIN, &federation.hot, HOT_FEE).1;
    federation.submit(COIN, NORMAL_PIN);
    // `SPN-33`: a second spend of the coin is defeated by the first, and stays so.
    thread::sleep(2 * RETRY);
    let reply = federation.spend(COIN, NORMAL_PIN, HOT_FEE + 1, 100).0;
    assert!(reply["accepted"].is_object(), "{reply}");
    script.until_sent_after(0);
    federation.until_settled();
    {
        // The watchtower can settle the spend before its sender records the send.
        let (runtime, ..) = &federation.members[0];
        let mut state = runtime.state();
        let sent = script.next.lock().unwrap().clone();
        let mut rows = state.candidates.iter();
        let id = rows.find(|(_, row)| row.spend.tx.txid_display_hex() == sent);
        let (id, epoch) = (id.unwrap().0.clone(), state.authority_epoch);
        runtime.settle(&mut state, &id, "settle", false).unwrap();
        assert_eq!(state.authority_epoch, epoch);
        runtime.settle(&mut state, &id, "sent", false).unwrap();
        assert_eq!(state.authority_epoch, epoch + 1, "the send is recorded");
    }
    let (_, rival) = federation.psbt(COIN, &federation.hot, HOT_FEE + 1);
    federation.until_row("a report of the defeat", &rival, |row| {
        row.settled && !row.refusals.is_empty()
    });
    let sent = script.evict();
    thread::sleep(Duration::from_secs(HOLD) + 3 * RETRY);
    assert_eq!(script.count("sendrawtransaction"), sent);
}

/// `DUR-20`: with a long delay, an Escape's window can close hours after its commitment expired. A
/// decision after the cutoff can move it further, and only the policy core knows that.
#[test]
fn an_escape_is_kept_until_the_last_window_it_can_have() {
    LONGER.set(7200);
    let script = Script::default();
    let rpc = backend(Arc::new(move |method, params| {
        script.answer(method, params)
    }));
    let federation = Federation::prepared(rpc, 1, SLACK);
    let runtime = &federation.members[0].0;
    for (id, age) in [("kept", 7000), ("dropped", 7400)] {
        let (psbt, _) = federation.psbt(COIN, &federation.escape, ESCAPE_FEE);
        let spend = Spend::decode(&psbt, &federation.vault).unwrap();
        let candidate = Candidate::new(spend, wall() - age, true, 0);
        runtime.state().candidates.insert(id.into(), candidate);
    }
    let _ = runtime.release_pass(&mut MempoolRead::default());
    assert!(runtime.state().candidates.keys().eq(["kept"]));

    LONGER.set(0);
    let script = Arc::new(Script::default());
    let federation = script.prepared(SLACK);
    let runtime = &federation.members[0].0;
    due_escape_at(runtime, &federation, &script, ESCAPE_FEE);
    let mut state = runtime.state();
    state.candidates.get_mut("escape").unwrap().expires = wall() - 7400;
    drop(state);
    let _ = runtime.release_pass(&mut MempoolRead::default());
    assert!(runtime.state().candidates.contains_key("escape"));
}

/// Pass a transaction through the policy checks, which also derive what a guardian signs.
fn check(runtime: &Runtime, spend: &mut Spend, role: Role) {
    let coins: Vec<_> = spend
        .prevouts
        .iter()
        .map(|output| policy_btc::rev5::Coin {
            output: Some(output.clone()),
            age: None,
        })
        .collect();
    let rules = Rules {
        vault: &runtime.checked.vault.script,
        hot: &runtime.checked.hot,
        escape: &runtime.checked.escape,
    };
    let verdict = spend.check(role, &rules, &coins);
    assert!(
        verdict.early.is_none() && verdict.late.is_none(),
        "{verdict:?}"
    );
}

/// Start at the same authority boundary as an ordinary due pass, with a proved cache and one
/// eligible peer share. Leave the background workers parked so each scripted mutation has a
/// single, reproducible boundary.
fn due_escape(federation: &Federation, script: &Script) -> Arc<Spend> {
    let runtime = &federation.members[0].0;
    let spend = due_escape_at(runtime, federation, script, ESCAPE_FEE);
    let share = federation.members[1].0.held.signing.sign(&spend.digests[0]);
    let mut state = runtime.state();
    let row = state.candidates.get_mut("escape").unwrap();
    row.partials[0].insert(1, share.unwrap());
    spend
}

/// The same without a peer's share, at any guardian, for an Escape that pays this fee.
fn due_escape_at(
    runtime: &Runtime,
    federation: &Federation,
    script: &Script,
    fee: u64,
) -> Arc<Spend> {
    *script.vault.lock().unwrap() = hex::encode(&federation.vault.script_pubkey);
    let (psbt, txid) = federation.psbt(COIN, &federation.escape, fee);
    *script.next.lock().unwrap() = txid;
    let cache = Cache {
        anchor: Anchor {
            height: 5,
            hash: script.hash(5),
        },
        coins: BTreeMap::from([
            (format!("{}:0", COIN.0), COIN.2),
            (format!("{}:1", COIN.0), 1000),
        ]),
    };
    select_escape(runtime, federation, &psbt, cache)
}

/// Both steps of a Spend that the core accepts.
#[track_caller]
fn accept(state: &mut State, admit: &Command) {
    let arm = Command {
        kind: "arm".into(),
        ..admit.clone()
    };
    assert_eq!(state.apply(&arm, true).unwrap().code, "armed");
    assert_eq!(state.apply(admit, true).unwrap().code, "accepted");
}

/// Accept, open and select this Escape under the Duress PIN, then latch Lockdown.
fn select_escape(
    runtime: &Runtime,
    federation: &Federation,
    psbt: &str,
    cache: Cache,
) -> Arc<Spend> {
    let mut spend = Spend::decode(psbt, &federation.vault).unwrap();
    check(runtime, &mut spend, Role::Escape);
    let candidate = Candidate::new(spend, wall() + 300, true, 0);
    let spend = candidate.spend.clone();
    let now = wall() - DURESS - 3;
    let admit = Command {
        now,
        seen: now,
        expiry: now + 300,
        pin: 2,
        present: true,
        nonce: "nonce".into(),
        key: "pair".into(),
        id: "hot".into(),
        escape: "escape".into(),
        coins: outpoints(&spend),
        escape_coins: outpoints(&spend),
        ..runtime.command("admit")
    };
    let mut state = runtime.state();
    accept(&mut state, &admit);
    let peers = (0..runtime.manifest.nodes.len() as u16).filter(|peer| *peer != runtime.local);
    for peer in peers.take(usize::from(runtime.manifest.t) - 1) {
        let receipt = Command {
            kind: "receipt".into(),
            peer: Some(peer),
            ..admit.clone()
        };
        let counted = state.apply(&receipt, true).unwrap().code;
        assert!(["known", "decided"].contains(&counted.as_str()), "{counted}");
    }
    assert!(
        state
            .apply(&runtime.command("tick"), true)
            .unwrap()
            .locked_down
    );
    state.authorize(&candidate, Role::Escape);
    state.candidates.insert("escape".into(), candidate);
    *runtime.vault.lock().unwrap() = Some(Arc::new(cache));
    spend
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObservedCoin {
    Cached,
    Authorized,
    Target,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CoinChange {
    Missing,
    Amount,
    Script,
    Confirmation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Drift {
    None,
    ClosingCoin(ObservedCoin, CoinChange),
    HandoffCoin(ObservedCoin, CoinChange),
    HandoffEpoch,
    ReservationEpoch,
    RecoverCoin,
    HandoffTip,
    Tip,
    /// Another accepted Escape whose coin is already spent, and whether the core selected it.
    Retained(bool),
    /// A selected Escape that paid part of its coin back to the vault, and whether the chain had
    /// confirmed that coin.
    Change(bool),
}

fn scripted_view(unrelated: usize, drift: Drift) -> ([u64; 3], bool, bool) {
    let script = Arc::new(Script::default());
    script.tip.store(5, Ordering::SeqCst);
    let backend_state = Arc::clone(&script);
    let active = Arc::new(Mutex::new(std::sync::Weak::<Runtime>::new()));
    let weak = Arc::clone(&active);
    let authorized = Arc::new(Mutex::new(String::new()));
    let known = Arc::clone(&authorized);
    let paid_back = match drift {
        Drift::Change(_) => 300_000,
        _ => 2000,
    };
    let changed = AtomicBool::new(false);
    let reads = AtomicU64::new(0);
    let sequence = AtomicU64::new(0);
    let rpc = backend(Arc::new(move |method, params| {
        let answer = backend_state.answer(method, params);
        let epoch = || {
            weak.lock()
                .unwrap()
                .upgrade()
                .unwrap()
                .state()
                .authority_changed()
        };
        match method {
            "getrawmempool" => Some(Ok(json!({
                "txids": (0..unrelated).map(|n| format!("{n:064x}")).collect::<Vec<_>>(),
                "mempool_sequence": sequence.fetch_add(1, Ordering::SeqCst) * (unrelated > 0) as u64,
            }))),
            // The first answer of each collection, since this backend answers a batch backwards. A
            // view discovers its keys, then collects twice.
            "getrawtransaction" => {
                let read = reads.fetch_add(1, Ordering::SeqCst) + 1;
                if drift == Drift::ReservationEpoch && read == 3 {
                    epoch();
                }
                if matches!(drift, Drift::ClosingCoin(..)) {
                    changed.store(read % 3 == 0, Ordering::SeqCst);
                }
                if drift == Drift::RecoverCoin && read == 3 {
                    changed.store(true, Ordering::SeqCst);
                }
                if drift == Drift::Tip && read == 3 {
                    backend_state.tip.store(6, Ordering::SeqCst);
                }
                answer
            }
            "gettxout" => {
                let (source, amount, depth) =
                    if params[0].as_str() == Some(known.lock().unwrap().as_str()) {
                        (ObservedCoin::Authorized, paid_back as f64 / 1e8, 0)
                    } else if params[1] == 1 {
                        (ObservedCoin::Cached, 0.00001, 1)
                    } else {
                        (ObservedCoin::Target, 0.1, 5)
                    };
                let mut reply = json!({"value": amount, "confirmations": depth, "coinbase": false,
                    "scriptPubKey": {"hex": *backend_state.vault.lock().unwrap()}});
                if let Drift::ClosingCoin(coin, change) | Drift::HandoffCoin(coin, change) = drift {
                    if coin == source && changed.load(Ordering::SeqCst) {
                        match change {
                            CoinChange::Missing => reply = Value::Null,
                            CoinChange::Amount => reply["value"] = json!(amount + 0.00000001),
                            CoinChange::Script => reply["scriptPubKey"]["hex"] = json!("51"),
                            CoinChange::Confirmation => {
                                reply["confirmations"] = json!(u8::from(depth == 0))
                            }
                        }
                    }
                }
                if drift == Drift::RecoverCoin
                    && source == ObservedCoin::Cached
                    && changed.load(Ordering::SeqCst)
                {
                    reply = Value::Null;
                }
                Some(Ok(reply))
            }
            "testmempoolaccept" => {
                changed.store(true, Ordering::SeqCst);
                if drift == Drift::HandoffEpoch {
                    epoch();
                }
                if drift == Drift::HandoffTip {
                    backend_state.tip.store(6, Ordering::SeqCst);
                }
                answer
            }
            _ => answer,
        }
    }));
    let federation = Federation::prepared(rpc, 2, SLACK);
    let runtime = &federation.members[0].0;
    let spend = due_escape(&federation, &script);
    let coin = (COIN.0, 2, paid_back + 100);
    let (parent, txid) = federation.psbt(coin, &federation.vault.script_pubkey, 100);
    *authorized.lock().unwrap() = txid;
    let parent = Spend::decode(&parent, &federation.vault).unwrap();
    let parent = Candidate::new(parent, wall() + 300, false, 0);
    runtime.state().authorize(&parent, Role::Refresh);
    if let Drift::Retained(selected) = drift {
        let other = federation.psbt((COIN.0, 3, COIN.2), &federation.escape, ESCAPE_FEE);
        let spend = Arc::new(Spend::decode(&other.0, &federation.vault).unwrap());
        let mut state = runtime.state();
        let material = EscapeMaterial {
            spend,
            selected,
            grounded: true,
        };
        state.escape_history.insert("other".into(), material);
    }
    if let Drift::Change(grounded) = drift {
        let material = EscapeMaterial {
            spend: Arc::clone(&parent.spend),
            selected: true,
            grounded,
        };
        let mut state = runtime.state();
        state.escape_history.insert("other".into(), material);
    }
    *active.lock().unwrap() = Arc::downgrade(runtime);
    let _ = runtime.release_one("escape", &spend, true);
    assert_eq!(
        script.count("getrawmempool"),
        0,
        "a release queried unrelated residents"
    );
    // Only a coverage that falls short is told. The backend has refused nothing.
    let told = !runtime.state().candidates["escape"].refusals.is_empty();
    let short = matches!(drift, Drift::Retained(true) | Drift::Change(false));
    assert_eq!(told, short, "{drift:?}");
    let released = runtime.state().candidates["escape"].released;
    let sent = script.count("sendrawtransaction") == 1;
    (
        ["gettxout", "getmempoolentry", "getrawtransaction"].map(|method| script.count(method)),
        released,
        sent,
    )
}

#[test]
fn unrelated_residents_and_arrivals_do_not_change_the_escape_view() {
    let empty = scripted_view(0, Drift::None);
    assert!(empty.1 && empty.2);
    assert_eq!(scripted_view(4096, Drift::None), empty);
}

#[test]
fn a_selected_escape_stays_in_the_protected_value_after_its_coin_is_spent() {
    let (_, released, sent) = scripted_view(0, Drift::Retained(false));
    assert!(released && sent);
    let (_, released, sent) = scripted_view(0, Drift::Retained(true));
    assert!(!released && !sent);
    // What it paid back to the vault counts once, with its coin, if the value of that is known.
    for grounded in [true, false] {
        let (_, released, sent) = scripted_view(0, Drift::Change(grounded));
        assert_eq!((released, sent), (grounded, grounded));
    }
}

#[test]
fn both_pin_paths_retain_the_same_escape_material_slot() {
    // No time of this test may reach `T`.
    LONGER.set(1000);
    for pin in [NORMAL_PIN, DURESS_PIN] {
        let script = Arc::new(Script::default());
        let federation = script.federation(SLACK);
        // A Spend with its value left out leaves nothing behind (`SPN-26`).
        let (spend, _) = federation.psbt_with(COIN, &federation.hot, HOT_FEE, false);
        let (escape, _) = federation.psbt(COIN, &federation.escape, ESCAPE_FEE);
        let fields = json!({"spend": spend, "escape": escape, "pin": pin});
        let refused = federation.sign("spend", fields, 100 + LONGER.get());
        assert_eq!(refused["refusal"]["code"], "USER_SIG_INVALID", "{refused}");
        {
            let state = federation.members[0].0.state();
            assert!(state.authorized.iter().next().is_none() && state.candidates.is_empty());
            assert!(state.escape_history.iter().next().is_none());
            assert!(state.acceptance_keys.is_empty());
        }
        // `DUR-22`: only a value that the chain confirmed is evidence later on.
        for confirmed in [true, false] {
            script.pooled.store(!confirmed, Ordering::SeqCst);
            let txid = federation.submit((COIN.0, u32::from(confirmed), COIN.2), pin);
            let state = federation.members[0].0.state();
            let (_, slot) = state
                .escape_history
                .iter()
                .find(|(_, slot)| slot.spend.tx.txid_display_hex() == txid)
                .expect("the accepted Escape has a retained slot");
            assert_eq!(slot.grounded, confirmed);
            assert!(!slot.selected, "only Lockdown selects");
            assert_eq!(state.escape_history.iter().count(), 2 - usize::from(confirmed));
        }
    }
}

/// `STO-7`: a request is charged for its own transactions, and one without room leaves nothing behind.
#[test]
fn a_spend_without_room_in_the_history_is_refused() {
    let script = Arc::new(Script::default());
    let federation = script.federation(SLACK);
    let runtime = &federation.members[0].0;
    let filler = Command {
        nonce: "filler".into(),
        id: "filler".into(),
        expiry: wall() + 100,
        refresh: true,
        present: true,
        size: 1000,
        age: 1000,
        history: policy_ffi::rev5::History {
            bytes: 128 * 1024 * 1024 - 3000,
            ..Default::default()
        },
        ..runtime.command("admit")
    };
    let filled = runtime.state().apply(&filler, true).unwrap();
    assert_eq!(filled.code, "accepted");
    let (reply, _) = federation.ask(COIN, NORMAL_PIN);
    assert_eq!(reply["refusal"]["code"], "HISTORY_CAPACITY", "{reply}");
    assert_eq!(reply["refusal"]["check"], "retained_history_capacity");
    let state = runtime.state();
    assert!(state.authorized.iter().next().is_none() && state.candidates.is_empty());
    assert!(state.escape_history.iter().next().is_none() && state.acceptance_keys.is_empty());
}

/// Leave exactly so many bytes of room in the outbound queue.
fn leave_room(runtime: &Runtime, limit: usize, room: usize) {
    let mut state = runtime.state();
    state.sends.retain(|job| job.kind != "filler");
    let used = state.outbox() + runtime.fan_out(0) + room;
    let body = Zeroizing::new(vec![0; limit - used]);
    runtime.queue(&mut state, "filler", 0, body, wall() + 1000);
    assert_eq!(limit - state.outbox(), room);
}

/// `CNF-164`: a request whose relay lacks one byte of room is refused alike under every PIN, uses up
/// its nonce and nothing else, and passes when its relay fills the queue exactly.
#[test]
fn a_full_outbound_queue_refuses_a_request_before_its_pin() {
    let script = Arc::new(Script::default());
    let federation = script.prepared(SLACK);
    let runtime = &federation.members[0].0;
    let ask = |request: &Request| {
        let reply = runtime.request(request, None, false).unwrap();
        (reply.status, String::from_utf8(reply.body).unwrap())
    };
    let spend = |pin: &str, to: &[u8]| {
        let (spend, _) = federation.psbt(COIN, to, HOT_FEE);
        let (escape, _) = federation.psbt(COIN, &federation.escape, ESCAPE_FEE);
        let fields = json!({"spend": spend, "escape": escape, "pin": pin});
        let body = federation.request("spend", fields, wall() + 100);
        Request::parse(body.as_bytes()).unwrap()
    };
    let refresh = || {
        let (refresh, _) = federation.psbt(COIN, &federation.vault.script_pubkey, HOT_FEE);
        let body = federation.request("refresh", json!({"refresh": refresh}), wall() + 100);
        Request::parse(body.as_bytes()).unwrap()
    };
    let size = |request: &Request| {
        let body = request.padded(runtime.manifest.max_msg_bytes).unwrap();
        runtime.fan_out(body.len())
    };
    assert_eq!(RELAYS, 58_720_256);
    // More wrong PINs than the budget allows.
    let mut pins = vec!["3333"; 6];
    pins.extend([DURESS_PIN, NORMAL_PIN]);
    let mut requests: Vec<_> = pins.iter().map(|pin| spend(pin, &federation.hot)).collect();
    requests.push(refresh());
    for request in &requests {
        leave_room(runtime, RELAYS, size(request) - 1);
        let rows = runtime.state().sends.len();
        let refused = json!({"refusal": {"code": "HISTORY_CAPACITY",
            "check": "relay_outbox_capacity", "detail": "relay outbox reservation unavailable"}});
        assert_eq!(ask(request), (200, refused.to_string()));
        assert!(ask(request).1.contains("NONCE_REPLAYED"), "the nonce is used up");
        let state = runtime.state();
        assert_eq!((state.sends.len(), state.unfinished.len()), (rows, 0));
        assert!(state.candidates.is_empty() && state.authorized.iter().next().is_none());
    }

    // A refusal that is not relayed gives its space back.
    let foreign = spend(NORMAL_PIN, &[0x51]);
    leave_room(runtime, RELAYS, size(&foreign));
    let refused = ask(&foreign).1;
    assert!(refused.contains("destination_allowlist"), "{refused}");
    assert_eq!(RELAYS - runtime.state().outbox(), size(&foreign));

    for (request, answer) in [
        (spend(NORMAL_PIN, &federation.hot), "accepted"),
        (refresh(), "REFRESH_SUBORDINATED"),
    ] {
        leave_room(runtime, RELAYS, size(&request));
        let reply = ask(&request).1;
        assert!(reply.contains(answer), "{reply}");
        assert_eq!(runtime.state().outbox(), RELAYS, "the relay fills its part");
    }

    // The requests that are being ruled on hold their space already.
    runtime.state().sends.clear();
    leave_room(runtime, RELAYS, runtime.fan_out(1000));
    let claim = |nonce: &str| {
        let mut command = runtime.command("admit");
        (command.nonce, command.expiry) = (nonce.into(), wall() + 100);
        runtime.claim(&mut command, Some(1000)).unwrap().unwrap()
    };
    assert_eq!([claim("a"), claim("b")], ["ok", "outbox"]);
    runtime.finish(&mut runtime.state(), "a");
    assert_eq!(claim("c"), "ok");
}

/// `STO-16`: the last row of a payload gives its space back when it is delivered.
#[test]
fn the_outbound_queue_empties_on_the_last_delivery() {
    for (live, left) in [(3, 0), (2, 1)] {
        let script = Arc::new(Script::default());
        script.tip.store(5, Ordering::SeqCst);
        let fake = Arc::clone(&script);
        let rpc = backend(Arc::new(move |method, params| fake.answer(method, params)));
        let federation = Federation::prepared(rpc, live, SLACK);
        *script.vault.lock().unwrap() = hex::encode(&federation.vault.script_pubkey);
        federation.serve();
        federation.until_ready(10);
        let runtime = &federation.members[0].0;
        federation.submit(COIN, NORMAL_PIN);
        until(10, "the deliveries", || {
            let state = runtime.state();
            let body = state.sends.front().map_or(0, |job| job.body.len() + OUTBOX_ROW);
            (state.sends.len() == left && state.unfinished.is_empty())
                .then(|| assert_eq!(state.outbox(), body))
        });
    }
}

/// `STO-16`: a request keeps the space of its relay until its ruling ends, past its deadline too, so a
/// clock that jumps and comes back costs it no relay.
#[test]
fn a_late_ruling_still_has_room_for_its_relay() {
    let script = Arc::new(Script::default());
    let federation = script.prepared(SLACK);
    let runtime = &federation.members[0].0;
    let command = |nonce: &str, secs| {
        let mut command = runtime.command("admit");
        (command.nonce, command.expiry) = (nonce.into(), wall() + secs);
        command
    };
    let claim = |mut command, size| runtime.claim(&mut command, Some(size)).unwrap().unwrap();
    let whole = RELAYS - runtime.fan_out(0);
    let late = command("late", 3);
    let expiry = late.expiry;
    assert_eq!(claim(late, whole), "ok");
    assert_eq!(runtime.state().outbox(), RELAYS, "the request fills the queue");
    until(10, "the deadline", || (wall() > expiry).then_some(()));
    assert_eq!(claim(command("a", 100), 1), "outbox");
    let mut state = runtime.state();
    let mut decision = state.apply(&runtime.command("tick"), false).unwrap();
    decision.relay = true;
    let body = Zeroizing::new(vec![0; whole]);
    runtime.relay(&mut state, &decision, &command("late", 100), Some(body));
    assert_eq!(state.sends.len(), runtime.manifest.nodes.len() - 1);
    assert_eq!(state.outbox(), RELAYS, "the relay takes what the request held");
}

/// `STO-16`: a row past its deadline holds no space and no nonce, it ends no later request of the same
/// nonce, and a body counts once wherever its rows stand.
#[test]
fn expired_work_gives_its_space_back_and_ends_no_later_request() {
    let script = Arc::new(Script::default());
    let federation = script.prepared(SLACK);
    let runtime = &federation.members[0].0;
    let claim = |nonce: &str| {
        let mut command = runtime.command("admit");
        (command.nonce, command.expiry) = (nonce.into(), wall() + 100);
        runtime.claim(&mut command, Some(1000)).unwrap().unwrap()
    };
    let body = || Zeroizing::new(vec![0; 1000]);
    assert_eq!(claim("old"), "ok");
    let mut state = runtime.state();
    let id = state.unfinished["old"].id;
    runtime.queue(&mut state, "request", id, body(), 0);
    state.unfinished.get_mut("old").unwrap().relay = 0;
    drop(state);
    assert_eq!(claim("old"), "ok", "an expired relay holds no nonce");
    // A row of the first hold expires only now, when the nonce is in use again.
    let mut state = runtime.state();
    runtime.queue(&mut state, "request", id, Zeroizing::new(vec![0; 1001]), 0);
    runtime.expire(&mut state);
    assert_eq!(state.outbox(), runtime.fan_out(1000), "an expired row holds no space");
    assert!(state.sends.is_empty() && state.unfinished.contains_key("old"));
    for _ in 0..2 {
        runtime.queue(&mut state, "request", 0, body(), wall() + 100);
    }
    let rows = state.sends.make_contiguous();
    rows.sort_by_key(|job| job.peer);
    assert_eq!(state.outbox(), 3 * runtime.fan_out(1000));
}

/// `CNF-164`, `DUR-29`: a due Escape gets no partial while the queue lacks one byte of room for it,
/// and gets it on a later pass, when there is exactly that room or relays alone fill their part.
#[test]
fn a_full_outbound_queue_authorizes_no_partial() {
    for relays_alone in [false, true] {
        let script = Arc::new(Script::default());
        script.tip.store(5, Ordering::SeqCst);
        let opinion = Arc::new(Mutex::new((None, None)));
        let federation = Federation::prepared(opinionated(&script, &opinion), 2, SLACK);
        let runtime = &federation.members[0].0;
        let spend = due_escape(&federation, &script);
        let room = runtime.fan_out(PARTIAL_LENGTH);
        let enough = if relays_alone { (RELAYS, 0) } else { (OUTBOX, room) };
        for ((limit, left), released) in [((OUTBOX, room - 1), false), (enough, true)] {
            leave_room(runtime, limit, left);
            let before = runtime.state().outbox();
            runtime.release_one("escape", &spend, true).unwrap();
            let state = runtime.state();
            let row = &state.candidates["escape"];
            assert_eq!((row.released, row.partials[0].len()), (released, 1 + usize::from(released)));
            assert_eq!(state.outbox() - before, if released { room } else { 0 });
            let sent = script.count("sendrawtransaction");
            assert_eq!(sent, u64::from(released), "the other partial alone sends nothing");
        }
    }
}

/// `CNF-158`: a locked-out guardian binds a Duress request to a pair only by its exact bytes. With
/// other bytes for the same transactions, the pair's own decision releases the Hot spend.
#[test]
fn a_refused_duress_request_names_only_the_pair_of_its_exact_bytes() {
    let script = Arc::new(Script::default());
    let federation = script.prepared(SLACK);
    let spend = federation.psbt(COIN, &federation.hot, HOT_FEE).0;
    let escape = federation.psbt(COIN, &federation.escape, ESCAPE_FEE).0;
    let mut explicit = PsbtV0::deserialize(&STANDARD.decode(&spend).unwrap()).unwrap();
    explicit.inputs[0].sighash_type = Some(1);
    let explicit = STANDARD.encode(explicit.serialize());
    assert_ne!(explicit, spend);
    let expiry = wall() + 100;
    for ((runtime, ..), (bytes, arms)) in federation
        .members
        .iter()
        .zip([(&spend, true), (&explicit, false)])
    {
        let request = |spend: &str, pin| {
            let fields = json!({"spend": spend, "escape": escape, "pin": pin});
            let body = federation.request("spend", fields, expiry);
            Request::parse(body.as_bytes()).unwrap()
        };
        let ask = |request: &Request, peer| -> Value {
            let reply = runtime.request(request, peer, false).unwrap();
            serde_json::from_slice(&reply.body).unwrap()
        };
        let normal = request(&spend, NORMAL_PIN);
        let accepted = ask(&normal, None);
        let id = accepted["accepted"]["commitment_id"].as_str().unwrap();
        for _ in 0..5 {
            ask(&request(&spend, "3333"), None);
        }
        let refused = ask(&request(bytes, DURESS_PIN), None);
        assert_eq!(
            refused["refusal"]["check"], "pin_attempt_budget",
            "{refused}"
        );
        // The first Carrier is on its way, and the copy of one peer completes its quorum.
        runtime.finish(&mut runtime.state(), normal.nonce());
        let counted = ask(&normal, Some(1 - runtime.local));
        assert_eq!(counted["status"], "ACCEPTED", "{counted}");
        let mut release = runtime.command("release");
        (release.id, release.present) = (id.into(), true);
        release.now += HOLD + 1;
        release.elapsed += 1000 * (HOLD + 1);
        let answer = runtime.state().apply(&release, false).unwrap();
        let released = answer.code == "release";
        assert_eq!((released, answer.locked_down), (!arms, arms), "{answer:?}");
    }
}

/// `CNF-158`, gate 16: the decision for the original Carrier comes while the Duress request waits for
/// its previous outputs. It reads the mark, opens and arms in one step, and freezes the Hot spend. The
/// request then leaves at gate 16 when the clock was set back meanwhile, or is ruled on. A wrong PIN
/// never gets as far as the backend.
#[test]
fn a_decision_during_the_preflight_reads_the_duress_mark() {
    // No time of this test may reach `T`.
    LONGER.set(1000);
    for late in [false, true] {
        let script = Arc::new(Script::default());
        let federation = script.prepared(SLACK);
        let runtime = &federation.members[0].0;
        let spend = federation.psbt(COIN, &federation.hot, HOT_FEE).0;
        let escape = federation.psbt(COIN, &federation.escape, ESCAPE_FEE).0;
        let expiry = wall() + 100 + LONGER.get();
        let request = |pin| {
            let fields = json!({"spend": spend, "escape": escape, "pin": pin});
            let body = federation.request("spend", fields, expiry);
            Request::parse(body.as_bytes()).unwrap()
        };
        let ask = |request: &Request, peer| -> Value {
            let reply = runtime.request(request, peer, false).unwrap();
            serde_json::from_slice(&reply.body).unwrap()
        };
        let normal = request(NORMAL_PIN);
        let accepted = ask(&normal, None);
        let id = accepted["accepted"]["commitment_id"].as_str().unwrap();
        runtime.finish(&mut runtime.state(), normal.nonce());

        let reads = script.count("gettxout");
        assert_eq!(ask(&request("3333"), None)["refusal"]["check"], "pin");
        assert_eq!(script.count("gettxout"), reads, "a wrong PIN needs no backend");

        script.coins_held.store(true, Ordering::SeqCst);
        let duress = request(DURESS_PIN);
        thread::scope(|scope| {
            let entry = scope.spawn(|| ask(&duress, None));
            until(20, "a waiting preflight", || {
                (script.count("gettxout") > reads).then_some(())
            });
            let counted = ask(&normal, Some(1 - runtime.local));
            let mut release = runtime.command("release");
            (release.id, release.present) = (id.into(), true);
            release.now += HOLD + LONGER.get() + 1;
            release.elapsed += 1000 * (HOLD + LONGER.get() + 1);
            let answer = runtime.state().engine.step(&release, false).unwrap();
            if late {
                runtime.behind.store(1_000_000, Ordering::SeqCst);
            }
            script.coins_held.store(false, Ordering::SeqCst);
            let reply = entry.join().unwrap();
            assert_eq!(counted["status"], "ACCEPTED", "{counted}");
            let frozen = answer.code != "release" && answer.locked_down;
            assert!(frozen, "the decision did not read the mark: {answer:?}");
            if late {
                assert_eq!(reply["refusal"]["code"], "COMMITMENT_EXPIRED", "{reply}");
            } else {
                assert_eq!(reply["accepted"]["commitment_id"], id, "{reply}");
            }
        });
    }
}

/// `NCH-29`, `SPN-23`: a pair is one holder short when Lockdown latches. The last peer's copy still
/// counts and brings the pair's decision, with the same reply under both PINs. Nothing new gets in,
/// and `NCH-37` keeps a stale envelope out.
#[test]
fn a_copy_that_comes_after_lockdown_still_counts_its_sender() {
    // No time of this test may reach `T`.
    LONGER.set(1000);
    let opened = [NORMAL_PIN, DURESS_PIN].map(|pin| {
        let script = Arc::new(Script::default());
        let federation = script.prepared(SLACK);
        let runtime = &federation.members[0].0;
        let request = |vout, pin| {
            let coin = (COIN.0, vout, COIN.2);
            let (spend, _) = federation.psbt(coin, &federation.hot, HOT_FEE);
            let (escape, txid) = federation.psbt(coin, &federation.escape, ESCAPE_FEE);
            let fields = json!({"spend": spend, "escape": escape, "pin": pin});
            let body = federation.request("spend", fields, wall() + 100 + LONGER.get());
            (Request::parse(body.as_bytes()).unwrap(), txid)
        };
        let ask = |request: &Request, peer, stale| -> Value {
            let reply = runtime.request(request, peer, stale).unwrap();
            serde_json::from_slice(&reply.body).unwrap()
        };
        let peer = Some(1 - runtime.local);
        let [(duress, _), (last, escape)] = [(0, DURESS_PIN), (1, pin)].map(|(vout, pin)| {
            let (request, escape) = request(vout, pin);
            let reply = ask(&request, None, false);
            assert!(reply["accepted"].is_object(), "{reply}");
            runtime.finish(&mut runtime.state(), request.nonce());
            (request, escape)
        });
        assert_eq!(ask(&duress, peer, false)["status"], "ACCEPTED");
        let later = |name: &str| {
            let mut command = runtime.command(name);
            command.now += DURESS + LONGER.get() + 1;
            command
        };
        let cutoff = runtime.state().apply(&later("tick"), true);
        assert!(cutoff.unwrap().locked_down);
        let due = || {
            let mut state = runtime.state();
            let mut rows = state.candidates.iter();
            let row = rows.find(|(_, row)| row.spend.tx.txid_display_hex() == escape);
            let mut release = later("release");
            (release.id, release.present) = (row.unwrap().0.clone(), true);
            state.apply(&release, false).unwrap().code == "release"
        };
        let (new, _) = request(2, DURESS_PIN);
        assert_eq!(ask(&new, None, false)["refusal"]["check"], "lockdown");
        assert_eq!(ask(&new, peer, false)["status"], "ACCEPTED");
        assert_eq!(ask(&last, peer, true)["reason"], "STALE_TIMESTAMP");
        let rows = runtime.state().candidates.len();
        assert_eq!(rows, 4, "nothing new is registered");
        assert!(!due(), "the pair is one holder short");
        let reply = ask(&last, peer, false);
        assert_eq!(reply, json!({"status": "ACCEPTED"}));
        let epoch = runtime.state().authority_epoch;
        assert_eq!(ask(&last, peer, false), reply);
        let after = runtime.state().authority_epoch;
        assert_eq!(after, epoch, "a second copy changes no view");
        due()
    });
    assert_eq!(opened, [false, true]);
}

/// `CNF-33`: a Refresh meets a Spend that waits for its previous outputs, then the same Spend once it
/// is pending. Both refusals have the same bytes. A Spend whose worker panics there holds off no
/// Refresh afterwards, and a peer's copy of it gets an answer (`NCH-40`).
#[test]
fn a_refresh_waits_for_a_spend_in_its_preflight() {
    let script = Arc::new(Script::default());
    let federation = script.prepared(SLACK);
    let runtime = &federation.members[0].0;
    let ask = |kind, fields| {
        let body = federation.request(kind, fields, wall() + 100);
        Request::parse(body.as_bytes()).unwrap()
    };
    let refresh = || {
        let (refresh, _) = federation.psbt(COIN, &federation.vault.script_pubkey, HOT_FEE);
        let request = ask("refresh", json!({"refresh": refresh}));
        let reply = runtime.request(&request, None, false).unwrap();
        String::from_utf8(reply.body).unwrap()
    };
    let spend = || {
        let (spend, _) = federation.psbt(COIN, &federation.hot, HOT_FEE);
        let (escape, _) = federation.psbt(COIN, &federation.escape, ESCAPE_FEE);
        ask(
            "spend",
            json!({"spend": spend, "escape": escape, "pin": NORMAL_PIN}),
        )
    };
    // This backend proves the age of no coin, so a Refresh gets as far as that at best.
    let free = refresh();
    assert!(free.contains("prevout_ground_truth"), "{free}");

    let lost = spend();
    thread::scope(|scope| {
        let broken = scope.spawn(|| {
            IN_PREFLIGHT.set(true);
            runtime.request(&lost, None, false)
        });
        assert!(broken.join().is_err(), "the worker panics in its preflight");
    });
    assert_eq!(refresh(), free);
    let copy = runtime.request(&lost, Some(1 - runtime.local), false);
    assert_ne!(copy.unwrap().status, 429);

    let spend = spend();
    script.coins_held.store(true, Ordering::SeqCst);
    let reads = script.count("gettxout");
    let preflight = thread::scope(|scope| {
        let entry = scope.spawn(|| runtime.request(&spend, None, false).unwrap());
        until(20, "a waiting preflight", || {
            (script.count("gettxout") > reads).then_some(())
        });
        let refused = refresh();
        script.coins_held.store(false, Ordering::SeqCst);
        assert_eq!(entry.join().unwrap().status, 200);
        refused
    });
    assert!(preflight.contains("REFRESH_SUBORDINATED"), "{preflight}");
    let state = runtime.state().apply(&runtime.command("tick"), false);
    assert_eq!(state.unwrap().pending.len(), 1);
    assert_eq!(refresh(), preflight);
}

#[test]
fn changed_observations_or_authority_prevent_egress() {
    for coin in [
        ObservedCoin::Cached,
        ObservedCoin::Authorized,
        ObservedCoin::Target,
    ] {
        for change in [
            CoinChange::Missing,
            CoinChange::Amount,
            CoinChange::Script,
            CoinChange::Confirmation,
        ] {
            let (_, released, sent) = scripted_view(0, Drift::ClosingCoin(coin, change));
            assert!(
                !released && !sent,
                "opening and closing samples differed for {coin:?} {change:?}"
            );
            let (_, released, sent) = scripted_view(0, Drift::HandoffCoin(coin, change));
            assert!(
                released && !sent,
                "handoff observations moved for {coin:?} {change:?}"
            );
        }
    }
    for drift in [Drift::ReservationEpoch, Drift::Tip] {
        let (_, released, sent) = scripted_view(0, drift);
        assert!(!released && !sent, "{drift:?}");
    }
    for drift in [Drift::HandoffEpoch, Drift::HandoffTip] {
        let (_, released, sent) = scripted_view(0, drift);
        assert!(released && !sent, "{drift:?}");
    }
    let (counts, released, sent) = scripted_view(0, Drift::RecoverCoin);
    assert!(released && sent && counts[0] > scripted_view(0, Drift::None).0[0]);
}

#[test]
fn escape_export_checks_the_exact_fee_after_operator_authentication() {
    for moved in [false, true] {
        let script = Arc::new(Script::default());
        script.tip.store(5, Ordering::SeqCst);
        let authenticated = Arc::new(AtomicBool::new(false));
        let opened = Arc::clone(&authenticated);
        let (endpoint, server) =
            super::tests::operator_stub("listener", move || opened.store(true, Ordering::SeqCst));
        let backend_state = Arc::clone(&script);
        let rpc = backend(Arc::new(move |method, params| match method {
            "getmempoolinfo" => {
                let floor = if moved && authenticated.load(Ordering::SeqCst) {
                    0.00001
                } else {
                    0.001
                };
                Some(Ok(
                    json!({"mempoolminfee": floor, "minrelaytxfee": 0.00001}),
                ))
            }
            "testmempoolaccept" => Some(Ok(json!([{
                "txid": *backend_state.next.lock().unwrap(), "allowed": false,
                "reject-reason": "mempool min fee not met"
            }]))),
            "gettxout" if params[1] == 1 => Some(Ok(Value::Null)),
            _ => backend_state.answer(method, params),
        }));
        let mut federation = Federation::prepared(rpc, 2, SLACK);
        federation.provision_operator(endpoint);
        let spend = due_escape(&federation, &script);
        let runtime = &federation.members[0].0;
        let released = runtime.release_one("escape", &spend, true);
        let _ = TcpStream::connect(endpoint);
        released.unwrap();
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), if moved { 1 } else { 2 });
        assert_eq!(script.count("sendrawtransaction"), 0);
    }
}

/// What a scripted backend says of an Escape: its reason to refuse it, and its standalone
/// requirement in sat/kvB. Nothing stands for an acceptance, and for a failed reading.
type Opinion = (Option<&'static str>, Option<u64>);

fn opinionated(script: &Arc<Script>, opinion: &Arc<Mutex<Opinion>>) -> SocketAddr {
    let (script, opinion) = (Arc::clone(script), Arc::clone(opinion));
    backend(Arc::new(move |method, params| {
        let (reason, rate) = *opinion.lock().unwrap();
        match (method, rate) {
            ("getmempoolinfo", None) => Some(Err(-1)),
            ("getmempoolinfo", Some(rate)) => Some(Ok(
                json!({"mempoolminfee": rate as f64 / 1e8, "minrelaytxfee": 0.000001}),
            )),
            ("testmempoolaccept", _) => Some(Ok(json!([{
                "txid": *script.next.lock().unwrap(), "allowed": reason.is_none(),
                "reject-reason": reason,
            }]))),
            ("gettxout", _) if params[1] == 1 => Some(Ok(Value::Null)),
            _ => script.answer(method, params),
        }
    }))
}

/// `DUR-37`: every guardian grants its partial at the sealed floor, whatever the backend asks for.
#[test]
fn the_sealed_floor_alone_decides_an_escape_partial() {
    for (guardians, short) in [(3, 0), (3, 1), (15, 0), (15, 1)] {
        GUARDIANS.set(guardians);
        let script = Arc::new(Script::default());
        script.tip.store(5, Ordering::SeqCst);
        let opinion = Arc::new(Mutex::new((Some("min relay fee not met"), None)));
        let mut federation = Federation::prepared(opinionated(&script, &opinion), 2, SLACK);
        // The first guardian holds the table of an escape operator and the second does not.
        federation.provision_operator("127.0.0.1:1".parse().unwrap());
        let sample = federation.psbt(COIN, &federation.escape, 0).0;
        let sample = Spend::decode(&sample, &federation.vault).unwrap();
        // The floor is 1 sat/vB, and so the first three rates are below it, at it and at twice it.
        let fee = sample.upper_vsize(&federation.vault) - short;
        let paid = short == 0;
        for (runtime, ..) in &federation.members {
            let spend = due_escape_at(runtime, &federation, &script, fee);
            for rate in [Some(500), Some(1000), Some(2000), None] {
                opinion.lock().unwrap().1 = rate;
                runtime.release_one("escape", &spend, true).unwrap();
                let mut state = runtime.state();
                let queued = std::mem::take(&mut state.sends).len();
                let row = state.candidates.get_mut("escape").unwrap();
                let released = std::mem::take(&mut row.released);
                let signed = !std::mem::take(&mut row.partials[0]).is_empty();
                let case = format!("{} of {guardians}, {rate:?}, {fee}", runtime.local);
                assert_eq!((released, signed), (paid, paid), "{case}");
                assert_eq!(queued, usize::from(paid) * usize::from(guardians - 1));
            }
        }
    }
}

/// `DUR-37` after the witness, on a federation where one guardian alone holds the table: the
/// backend's verdict comes first, and the requirement at the exact size decides on an export.
#[test]
fn the_verdict_and_the_exact_size_choose_the_delivery_of_an_escape() {
    let script = Arc::new(Script::default());
    script.tip.store(5, Ordering::SeqCst);
    let opinion = Arc::new(Mutex::new((Some("min relay fee not met"), None)));
    let mut federation = Federation::prepared(opinionated(&script, &opinion), 3, SLACK);
    let (endpoint, server) = super::tests::operator_stub("listener", || ());
    federation.provision_operator(endpoint);
    let vault = &federation.vault;

    // Find an Escape that the shares of two peers finalize at two sizes, and a requirement that
    // only the smaller one meets. A rate in whole sat/vB would misjudge one of them.
    let sizes = |fee: u64| {
        let psbt = federation.psbt(COIN, &federation.escape, fee).0;
        let mut spend = Spend::decode(&psbt, vault).unwrap();
        check(&federation.members[0].0, &mut spend, Role::Escape);
        let share = |member: usize| {
            let key = &federation.members[member].0.held.signing;
            (key.public_key(), key.sign(&spend.digests[0]).unwrap())
        };
        let (_, user) = spend.user_signatures[0].split_last().unwrap();
        [1, 2].map(|peer| {
            let mut tx = spend.tx.clone();
            tx.inputs[0].witness = vault
                .assemble_cooperative_witness(user, &[share(0), share(peer)], 1)
                .unwrap();
            let bytes = 3 * tx.serialize_legacy().len() + tx.serialize_wire().len();
            (bytes.div_ceil(4) as u64, peer as u16)
        })
    };
    let (fee, rate, peers) = (ESCAPE_FEE..)
        .find_map(|fee| {
            let mut found = sizes(fee);
            found.sort_unstable();
            let [(small, _), (large, _)] = found;
            let rate = 1000 * fee / large + 1;
            (rate * small <= 1000 * fee
                && rate / 1000 * large <= fee
                && fee < rate.div_ceil(1000) * small)
                .then_some((fee, rate, found.map(|(_, peer)| peer)))
        })
        .unwrap();

    // Each guardian grants its partial without a reading, and its peers get it as it was queued.
    let partials: Vec<_> = federation
        .members
        .iter()
        .map(|(runtime, ..)| {
            let spend = due_escape_at(runtime, &federation, &script, fee);
            runtime.release_one("escape", &spend, true).unwrap();
            let body = runtime.state().sends[0].body.clone();
            // The wire's own parser takes no commitment with the short name used here.
            (spend, serde_json::from_slice::<Partial>(&body).unwrap())
        })
        .collect();
    let deliver = |member: usize, peer: u16| {
        let (runtime, sent) = (
            &federation.members[member].0,
            script.count("sendrawtransaction"),
        );
        {
            let mut state = runtime.state();
            let row = state.candidates.get_mut("escape").unwrap();
            row.partials[0].retain(|signer, _| usize::from(*signer) == member);
            row.export_after = 0;
        }
        let message = partials[usize::from(peer)].1.clone();
        assert_eq!(runtime.partial(peer, message).unwrap().status, 200);
        runtime
            .release_one("escape", &partials[member].0, true)
            .unwrap();
        let exported = runtime.state().candidates["escape"].export_after != 0;
        let broadcast = script.count("sendrawtransaction") > sent;
        if broadcast {
            script.evict();
        }
        (broadcast, exported)
    };
    const UNPAID: Option<&str> = Some("mempool min fee not met");
    for (reason, rate, large_exports) in [
        (None, Some(rate), false),
        (None, None, false),
        (UNPAID, None, false),
        (
            Some("bad-txns-inputs-missingorspent"),
            Some(2 * rate),
            false,
        ),
        (UNPAID, Some(rate), true),
    ] {
        *opinion.lock().unwrap() = (reason, rate);
        let accepted = reason.is_none();
        let case = format!("{reason:?} {rate:?}");
        assert_eq!(deliver(0, peers[0]), (accepted, false), "{case}, small");
        assert_eq!(
            deliver(0, peers[1]),
            (accepted, large_exports),
            "{case}, large"
        );
        // The quorum that the first guardian exports, completed at the one of the two without the table.
        let other = usize::from(peers[1]);
        assert_eq!(deliver(other, 0), (accepted, false), "{case}, no table");
    }
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].1["fee"], fee);
}

#[test]
fn named_ancestry_reuses_the_diamond_and_proves_refresh_replacement() {
    let first: Arc<Mutex<HashMap<(String, String), u64>>> = Arc::default();
    let trace = Arc::clone(&first);
    let records = Arc::new(Mutex::new(BTreeMap::<String, (bool, bool)>::new()));
    let known = Arc::clone(&records);
    let branch = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let leaves = Arc::clone(&branch);
    let script = Arc::new(Mutex::new(Vec::<u8>::new()));
    let paid = Arc::clone(&script);
    let replaced = Arc::new(Mutex::new(None::<String>));
    let spender = Arc::clone(&replaced);
    let rpc = backend(Arc::new(move |method, params| {
        let id = params[0].as_str().unwrap_or("").to_owned();
        *trace
            .lock()
            .unwrap()
            .entry((method.into(), id.clone()))
            .or_default() += 1;
        let status = *known.lock().unwrap().get(&id).unwrap_or(&(false, false));
        Some(match method {
            "getblockchaininfo" => Ok(chain_info(5, "tip")),
            "getmempoolentry" if status.0 => Ok(json!({})),
            "getrawtransaction" if status.1 => {
                Ok(json!({"txid": id, "confirmations": 2, "blockhash": "block"}))
            }
            "getrawtransaction" if status.0 => Ok(json!({"txid": id})),
            "gettxout"
                if leaves.lock().unwrap().contains(&id) && spender.lock().unwrap().is_none() =>
            {
                Ok(
                    json!({"value": 0.0001, "coinbase": false, "confirmations": 0,
                    "scriptPubKey": {"hex": hex::encode(&*paid.lock().unwrap())}}),
                )
            }
            "gettxout" if status.1 && params[2] == false => Ok(
                json!({"value": 0.0001, "coinbase": false, "confirmations": 2,
                    "scriptPubKey": {"hex": hex::encode(&*paid.lock().unwrap())}}),
            ),
            "gettxout" => Ok(Value::Null),
            "gettxspendingprevout" => Ok(
                json!([{"txid": params[0][0]["txid"], "vout": params[0][0]["vout"],
                "spendingtxid": *spender.lock().unwrap()}]),
            ),
            _ => Err(-5),
        })
    }));
    let federation = Federation::prepared(rpc, 1, SLACK);
    *script.lock().unwrap() = federation.vault.script_pubkey.clone();
    let make = |inputs: &[(&str, u32)], n: usize, value: u64| {
        let inputs = inputs
            .iter()
            .map(|(txid, vout)| TxInput::from_display_txid_hex(txid, *vout, 0xffff_fffd).unwrap())
            .collect();
        let coin = TxOut {
            amount: 10_000,
            script_pubkey: federation.vault.script_pubkey.clone(),
        };
        let tx = BitcoinTx::new_v2(
            inputs,
            vec![
                TxOut {
                    amount: value,
                    ..coin.clone()
                };
                n
            ],
            0,
        );
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        for (index, input) in psbt.inputs.iter_mut().enumerate() {
            input.witness_utxo = Some(coin.clone());
            let script = &federation.vault.witness_script;
            let digest = tx.bip143_sighash(index as u32, script, coin.amount, 1);
            let mut signature = federation.user.sign(&digest.unwrap()).unwrap();
            signature.push(1);
            let user = federation.user.public_key();
            input.partial_sigs.insert(user, signature);
        }
        let spend = Spend::decode(&STANDARD.encode(psbt.serialize()), &federation.vault).unwrap();
        (tx.txid_display_hex(), Arc::new(spend))
    };
    let (common, c) = make(&[(COIN.0, 0)], 2, 10_000);
    let (left, l) = make(&[(&common, 0)], 1, 10_000);
    let (right, r) = make(&[(&common, 1)], 1, 10_000);
    let inputs = [(&*left, 0), (&*right, 0)];
    let (_, target) = make(&inputs, 1, 19_000);
    let (_, cheaper) = make(&inputs, 1, 19_600);
    let (prior, p) = make(&inputs, 1, 19_500);
    branch.lock().unwrap().extend([left.clone(), right.clone()]);
    records.lock().unwrap().extend([
        (COIN.0.into(), (false, true)),
        (common.clone(), (true, false)),
        (left.clone(), (true, false)),
        (right.clone(), (true, false)),
        (prior.clone(), (true, false)),
    ]);
    let mut history = History::default();
    for (txid, known) in [
        (
            common.clone(),
            Authorized {
                spend: c,
                role: Role::Refresh,
            },
        ),
        (
            left.clone(),
            Authorized {
                spend: l,
                role: Role::Refresh,
            },
        ),
        (
            right.clone(),
            Authorized {
                spend: r,
                role: Role::Refresh,
            },
        ),
        (
            prior.clone(),
            Authorized {
                spend: p,
                role: Role::Refresh,
            },
        ),
    ] {
        history.insert(txid, known);
    }
    let rpc = &federation.members[0].0.rpc;
    let try_view = || {
        let pinned = Pinned {
            epoch: 0,
            target: Arc::clone(&target),
            history: history.clone(),
            escape_history: Retained::default(),
            cache: None,
            role: Role::Refresh,
        };
        View::prepare(rpc, pinned, &federation.vault.script_pubkey, || true)
    };
    assert!(try_view().is_ok());
    {
        let counts = first.lock().unwrap();
        assert_eq!(
            counts.get(&("getmempoolentry".into(), common.clone())),
            Some(&3)
        );
        assert!(!counts.contains_key(&("getmempoolentry".into(), left)));
        assert!(!counts.contains_key(&("getmempoolentry".into(), right.clone())));
        assert!(!counts.keys().any(|(method, _)| method == "getrawmempool"));
        let deposit = ("getrawtransaction".into(), COIN.0.into());
        assert!(
            !counts.contains_key(&deposit),
            "a deposit has no size bound"
        );
    }
    let view = try_view().ok().unwrap();
    let move_ancestor = || {
        let mut records = records.lock().unwrap();
        let row = records.get_mut(&common).unwrap();
        *row = (row.1, row.0);
        Ok(())
    };
    assert!(view.refresh(rpc, move_ancestor).is_err());
    records
        .lock()
        .unwrap()
        .insert(common.clone(), (true, false));
    let (fresh, ()) = view
        .refresh(rpc, || {
            records
                .lock()
                .unwrap()
                .insert(common.clone(), (false, true));
            Ok(())
        })
        .unwrap();
    assert!(!view.matches(&fresh));
    records.lock().unwrap().insert(common, (true, false));
    *replaced.lock().unwrap() = Some(prior);
    assert!(try_view().is_ok());

    // The release itself. The guardian signs only the replacement with the higher fee.
    let runtime = &federation.members[0].0;
    for (spend, signed) in [(&cheaper, false), (&target, true)] {
        let id = spend.tx.txid_display_hex();
        let now = wall();
        let admit = Command {
            seen: now,
            expiry: now + 300,
            refresh: true,
            present: true,
            nonce: id.clone(),
            key: id.clone(),
            id: id.clone(),
            coins: outpoints(spend),
            fee: spend.fee,
            size: 1000,
            age: 1000,
            ..runtime.command("admit")
        };
        let mut spend = Spend::clone(spend);
        check(runtime, &mut spend, Role::Refresh);
        let candidate = Candidate::new(spend, now + 300, false, 0);
        let row = Arc::clone(&candidate.spend);
        {
            let mut state = runtime.state();
            assert_eq!(state.apply(&admit, true).unwrap().code, "accepted");
            state.authorized = history.clone();
            state.authorize(&candidate, Role::Refresh);
            state.candidates.insert(id.clone(), candidate);
        }
        runtime.release_one(&id, &row, false).unwrap();
        let state = runtime.state();
        let row = &state.candidates[&id];
        assert_eq!(row.released, signed);
        assert_eq!(row.partials[0].contains_key(&0), signed);
        assert_eq!(row.refusals.is_empty(), signed);
    }
    records.lock().unwrap().remove(&right);
    assert!(
        try_view().is_err(),
        "a missing replacement parent must refuse"
    );
}

const CORE_USER: &str = "user";
const CORE_PASSWORD: &str = "pass";

struct Core {
    process: std::process::Child,
    folder: Folder,
    address: String,
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Core {
    fn start(bitcoind: &str, relay_fee: f64) -> Self {
        let folder = Folder::new("core");
        let address = format!("127.0.0.1:{}", free_ports(1)[0]);
        let core = Self {
            process: Self::spawn(bitcoind, &folder.0, &address, 0, relay_fee),
            folder,
            address,
        };
        core.until_up();
        core.call("", "createwallet", json!(["miner"]));
        core
    }

    fn until_up(&self) {
        until(30, "Bitcoin Core", || {
            self.rpc("").get_blockchain_info().ok()
        });
    }

    fn spawn(
        bitcoind: &str,
        folder: &Path,
        address: &str,
        mocktime: u64,
        relay_fee: f64,
    ) -> std::process::Child {
        std::process::Command::new(bitcoind)
            .args([
                "-regtest",
                "-server",
                "-listen=0",
                "-txindex",
                "-checkmempool=0",
                "-fallbackfee=0.0001",
            ])
            .arg(format!("-rpcuser={CORE_USER}"))
            .arg(format!("-rpcpassword={CORE_PASSWORD}"))
            .arg(format!("-rpcport={}", address.rsplit(':').next().unwrap()))
            .arg(format!("-datadir={}", folder.display()))
            .arg(format!("-mocktime={mocktime}"))
            .arg(format!("-minrelaytxfee={relay_fee:.8}"))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    fn rpc(&self, wallet: &str) -> BitcoinRpcClient {
        let wallet = Some(wallet).filter(|name| !name.is_empty());
        BitcoinRpcClient::with_credentials(&self.address, CORE_USER, CORE_PASSWORD, wallet)
    }

    #[track_caller]
    fn call(&self, wallet: &str, method: &str, params: Value) -> Value {
        self.rpc(wallet).call(method, params).unwrap()
    }

    fn mine(&self, blocks: u64) {
        let to = self.call("miner", "getnewaddress", json!([]));
        self.call("miner", "generatetoaddress", json!([blocks, to]));
    }

    fn fund(&self, script: &[u8], coins: f64) -> (String, u32) {
        let script = hex::encode(script);
        let address = self.call("", "decodescript", json!([script]))["address"].clone();
        let txid = self.call("miner", "sendtoaddress", json!([address, coins]));
        let funded = self.call("", "getrawtransaction", json!([txid, true]));
        let out = funded["vout"]
            .as_array()
            .unwrap()
            .iter()
            .find(|out| out["scriptPubKey"]["hex"] == script)
            .unwrap();
        (
            txid.as_str().unwrap().to_owned(),
            out["n"].as_u64().unwrap() as u32,
        )
    }
}

/// The journey of `STO-14` and `WTC-4` on a real Bitcoin Core behind a proxy: one scan reply is
/// lost and the next takes far longer than a stall window, while blocks arrive and Lockdown falls
/// due. The scan ends in a current cache and the Escape confirms.
#[test]
fn live_bitcoind_a_long_scan_ends_in_a_current_cache_and_a_confirmed_escape() {
    let Some(core) = live_core() else { return };
    core.mine(101);
    let direct = core.rpc("");
    let (starts, held) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicBool::new(true)));
    let (count, hold) = (Arc::clone(&starts), Arc::clone(&held));
    let proxy = backend(Arc::new(move |method, params| {
        if method == "scantxoutset" && params[0] == "status" && hold.load(Ordering::SeqCst) {
            return Some(Ok(json!({"progress": 40})));
        }
        let reply = direct.call(method, params.clone());
        if method == "scantxoutset" && params[0] == "start" {
            // Two guardians at one backend: the later one can meet the other's scan.
            if matches!(reply, Err(policy_btc::BtcError::Rpc { code: -8, .. })) {
                return Some(Err(-8));
            }
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                return None;
            }
            while hold.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(20));
            }
        }
        Some(reply.map_err(|error| match error {
            policy_btc::BtcError::Rpc { code, .. } => code,
            _ => -1,
        }))
    }));
    let federation = Federation::start(proxy, 2);
    let script = hex::encode(&federation.vault.script_pubkey);
    let vault = core.call("", "decodescript", json!([script]))["address"].clone();
    let txid = core.call("miner", "sendtoaddress", json!([vault, 0.1]));
    let txid = txid.as_str().unwrap();
    let paid = core.call("", "getrawtransaction", json!([txid, true]));
    let paid = paid["vout"].as_array().unwrap().iter();
    let mut paid = paid.filter(|out| out["scriptPubKey"]["hex"] == json!(script));
    let vout = paid.next().unwrap()["n"].as_u64().unwrap() as u32;
    // The deposit and more blocks than one walk covers arrive while both scans are open.
    until(20, "a second scan", || {
        (starts.load(Ordering::SeqCst) >= 3).then_some(())
    });
    core.mine(1);
    core.mine(70);

    let submitted = wall();
    let escape = federation.submit((txid, vout, 10_000_000), DURESS_PIN);
    until(DURESS + 3, "Lockdown", || {
        federation.health(0).locked_down.then_some(())
    });
    assert!(wall() >= submitted + DURESS);
    for member in 0..2 {
        until(10, "a reported stall", || {
            (federation.sync(member).state == SyncState::Stalled).then_some(())
        });
    }
    let pool = core.call("", "getrawmempool", json!([]));
    assert_eq!(pool, json!([]), "no Escape leaves without a cache");

    held.store(false, Ordering::SeqCst);
    federation.until_ready(20);
    until(20, "the Escape", || {
        let pool = core.call("", "getrawmempool", json!([]));
        (pool == json!([escape])).then_some(())
    });
    core.mine(1);
    let tx = core.call("", "getrawtransaction", json!([escape, true]));
    assert_eq!(tx["confirmations"], 1);
    assert_eq!(
        starts.load(Ordering::SeqCst),
        3,
        "no finished scan was repeated"
    );
    federation.until_ready(20);

    // The Operator's framing also completes a full scan and bracket on real Core.
    let rpc = core.rpc("").for_operator();
    let inventory = policy_btc::inventory::Reader {
        backend: &rpc,
        script: &federation.vault.script_pubkey,
        network: "regtest",
        limits: LIMITS,
        say: &mut |_| (),
        stage: &|_| (),
        meter: None,
    }
    .read()
    .unwrap();
    assert_eq!(inventory.anchor.height, 173);
    assert!(inventory.coins.is_empty());
}

/// `SPN-46` and `WTC-25`, then the same for Hot spends: a transaction that no block takes holds up
/// no later one of its coin.
#[test]
fn live_bitcoind_a_stuck_refresh_and_a_stuck_spend_give_way() {
    let Some(core) = live_core() else { return };
    core.mine(101);
    let federation = Federation::prepared(core.address.parse().unwrap(), 2, 20);
    federation.serve();
    let coins = [(); 2].map(|()| core.fund(&federation.vault.script_pubkey, 0.1));
    let coins = coins
        .each_ref()
        .map(|(txid, vout)| (txid.as_str(), *vout, 10_000_000));
    core.mine(12);
    federation.until_ready(20);
    let pool = || core.call("", "getrawmempool", json!([]));
    let confirm = |txid: &str| {
        until(20, "the transaction", || {
            (pool() == json!([txid])).then_some(())
        });
        core.mine(1);
        let tx = core.call("", "getrawtransaction", json!([txid, true]));
        assert_eq!(tx["confirmations"], 1);
    };

    let stuck = federation.refresh(coins[0], 2000);
    federation.until_row("the first Refresh", &stuck, |row| row.settled);
    let cheaper = federation.refresh(coins[0], 1999);
    federation.until_row("a refusal", &cheaper, |row| !row.refusals.is_empty());
    assert_eq!(pool(), json!([stuck]));
    confirm(&federation.refresh(coins[0], 9000));

    // Core relays no transaction that pays 5 sats. Both guardians sign it and it expires.
    let lives = HOLD + 20 + 2;
    let expired = wall() + lives;
    let reply = federation.spend(coins[1], NORMAL_PIN, 5, lives).0;
    assert!(reply["accepted"].is_object(), "{reply}");
    let (_, stuck) = federation.psbt(coins[1], &federation.hot, 5);
    federation.until_row("a signed spend", &stuck, |row| {
        row.partials[0].len() == 2 && !row.refusals.is_empty()
    });
    until(lives, "its expiry", || (wall() > expired).then_some(()));
    assert_eq!(pool(), json!([]));
    let reply = federation.spend(coins[1], NORMAL_PIN, HOT_FEE, 100).0;
    assert!(reply["accepted"].is_object(), "{reply}");
    confirm(&federation.psbt(coins[1], &federation.hot, HOT_FEE).1);
}

/// The last check of `SPN-27`: a guardian that is asked directly takes no Hot spend with the Escape of
/// another pair, though the user has signed both.
#[test]
fn live_bitcoind_a_hot_spend_with_the_escape_of_another_pair_is_refused() {
    let Some(core) = live_core() else { return };
    core.mine(101);
    let federation = Federation::prepared(core.address.parse().unwrap(), 2, 20);
    federation.serve();
    let coins = [(); 2].map(|()| core.fund(&federation.vault.script_pubkey, 0.1));
    let [one, two] = coins
        .each_ref()
        .map(|(txid, vout)| (txid.as_str(), *vout, 10_000_000));
    core.mine(1);
    federation.until_ready(20);
    let ask = |spent, swept| {
        let (spend, _) = federation.psbt(spent, &federation.hot, HOT_FEE);
        let (escape, _) = federation.psbt(swept, &federation.escape, ESCAPE_FEE);
        let fields = json!({"spend": spend, "escape": escape, "pin": NORMAL_PIN});
        federation.sign("spend", fields, 100)
    };
    let pending = |member: usize| {
        let reply = http(federation.ports[member], "GET", "/pending", b"", 1).unwrap();
        reply["pending"].as_array().unwrap().len()
    };
    let refusal = json!({"code": "PSBT_INCONSISTENT", "check": "escape:psbt_consistency",
        "detail": "validation failed"});
    assert_eq!(ask(one, two), json!({"refusal": refusal}));
    assert_eq!([0, 1].map(pending), [0, 0]);
    // The same Hot spend passes with its own Escape.
    let reply = ask(one, one);
    assert!(reply["accepted"].is_object(), "{reply}");
    assert_eq!(pending(0), 1);
}

/// `DUR-37` where Core and the signed fee disagree, since Core judges a fee with the delta that its
/// operator set. An accepted Escape is broadcast below the requirement. One that Core refuses for
/// its fee alone stays here while its signed fee meets the requirement.
#[test]
fn live_bitcoind_a_fee_delta_moves_the_verdict_and_not_the_signed_fee() {
    let Some(core) = live_core_at(0.0002) else {
        return;
    };
    core.mine(101);
    let mut federation = Federation::prepared(core.address.parse().unwrap(), 2, SLACK);
    let operator = TcpListener::bind("127.0.0.1:0").unwrap();
    operator.set_nonblocking(true).unwrap();
    federation.provision_operator(operator.local_addr().unwrap());
    let coins = [(); 2].map(|()| core.fund(&federation.vault.script_pubkey, 0.1));
    core.mine(1);
    let anchor = policy_btc::chain::tip(&core.rpc("")).unwrap();
    // The requirement is 20 sat/vB, and an Escape has about 215 vB. The first guardian holds the
    // table of an escape operator.
    for (member, fee, deltas) in [(0, 6000, [-5000, 5000]), (1, 2000, [0, 5000])] {
        let (txid, vout) = &coins[member];
        let runtime = &federation.members[member].0;
        let (psbt, escape) = federation.psbt((txid, *vout, COIN.2), &federation.escape, fee);
        let cache = Cache {
            anchor: anchor.clone(),
            coins: BTreeMap::from([(format!("{txid}:{vout}"), COIN.2)]),
        };
        let spend = select_escape(runtime, &federation, &psbt, cache);
        let share = federation.members[1 - member]
            .0
            .held
            .signing
            .sign(&spend.digests[0]);
        runtime
            .state()
            .candidates
            .get_mut("escape")
            .unwrap()
            .partials[0]
            .insert(1 - member as u16, share.unwrap());
        let sent = deltas.map(|delta| {
            core.call("", "prioritisetransaction", json!([escape, 0, delta]));
            runtime.release_one("escape", &spend, true).unwrap();
            core.rpc("")
                .call("getmempoolentry", json!([escape]))
                .is_ok()
        });
        assert_eq!(sent, [false, true], "{fee}");
    }
    let reached = operator.accept().map(drop).map_err(|error| error.kind());
    assert_eq!(reached, Err(std::io::ErrorKind::WouldBlock), "no export");
}

/// Bitcoin Core's default relay fee, in coins for each 1,000 vbytes.
const RELAY_FEE: f64 = 0.000001;

fn live_core() -> Option<Core> {
    live_core_at(RELAY_FEE)
}

fn live_core_at(relay_fee: f64) -> Option<Core> {
    (std::env::var("BTC_POLICY_REGTEST_BITCOIND").as_deref() == Ok("1")).then(|| {
        let binary = std::env::var("BITCOIND_BIN").unwrap_or_else(|_| "bitcoind".into());
        Core::start(&binary, relay_fee)
    })
}

/// Core verifies these independent transactions normally. Their P2WSH script evaluates true
/// and pays only the test traffic, so no wallet signing or mempool test hooks are needed.
fn traffic_tx(script: &[u8], txid: &str, vout: u32, count: usize, amount: u64) -> BitcoinTx {
    let mut input = TxInput::from_display_txid_hex(txid, vout, 0xffff_fffd).unwrap();
    input.witness = vec![vec![0x51]];
    BitcoinTx::new_v2(
        vec![input],
        vec![
            TxOut {
                amount,
                script_pubkey: script.to_vec()
            };
            count
        ],
        0,
    )
}

#[test]
fn live_bitcoind_escape_with_fifty_thousand_residents_and_arrivals() {
    use sha2::{Digest, Sha256};

    let Some(core) = live_core() else { return };
    const SPLITS: usize = 25;
    const LEAVES: usize = 2000;
    core.mine(112);
    let federation = Federation::start(core.address.parse().unwrap(), 2);
    let (vault, vout) = core.fund(&federation.vault.script_pubkey, 0.1);
    let script = [&[0, 32][..], &Sha256::digest([0x51])].concat();
    let (funding, index) = core.fund(&script, 1.65);
    core.mine(1);
    let send = |tx: BitcoinTx| {
        core.call(
            "",
            "sendrawtransaction",
            json!([hex::encode(tx.serialize_wire())]),
        )
        .as_str()
        .unwrap()
        .to_owned()
    };
    let root = send(traffic_tx(&script, &funding, index, SPLITS + 1, 6_300_000));
    core.mine(1);
    let splits: Vec<_> = (0..=SPLITS)
        .map(|index| {
            let id = send(traffic_tx(&script, &root, index as u32, LEAVES, 3000));
            if index % 10 == 9 || index == SPLITS {
                core.mine(1);
            }
            id
        })
        .collect();
    let rpc = core.rpc("");
    for split in &splits[..SPLITS] {
        for first in (0..LEAVES).step_by(250) {
            let calls: Vec<_> = (first..first + 250)
                .map(|n| {
                    let tx = traffic_tx(&script, split, n as u32, 1, 2700);
                    (
                        "sendrawtransaction",
                        json!([hex::encode(tx.serialize_wire())]),
                    )
                })
                .collect();
            assert!(rpc
                .call_batch(&calls)
                .unwrap()
                .iter()
                .all(|reply| reply.is_ok()));
        }
    }
    assert_eq!(
        core.call("", "getmempoolinfo", json!([]))["size"],
        SPLITS * LEAVES
    );
    federation.until_ready(10);
    thread::scope(|workers| {
        let (stop, done) = mpsc::channel::<()>();
        let split = &splits[SPLITS];
        let send = &send;
        let script = &script;
        let arrivals = workers.spawn(move || {
            let mut sent = 0;
            while let Err(mpsc::RecvTimeoutError::Timeout) =
                done.recv_timeout(Duration::from_millis(200))
            {
                send(traffic_tx(&script, split, sent, 1, 2700));
                sent += 1;
            }
            sent
        });
        let (escape, seen) = federation.submit_at((&vault, vout, 10_000_000), DURESS_PIN);
        let cutoff = seen + DURESS;
        let observed = until(DURESS + 15, "Escape in the busy Core mempool", || {
            rpc.call("getmempoolentry", json!([escape]))
                .ok()
                .map(|_| wall())
        });
        assert!((cutoff..=cutoff + 15).contains(&observed));
        drop(stop);
        assert!(arrivals.join().unwrap() >= 5, "traffic ran during Duress");
        eprintln!(
            "Escape reached 50,000 residents at T+{} s",
            observed - cutoff
        );
    });
}

#[test]
fn live_bitcoind_repairs_a_one_block_reorg_without_a_second_scan() {
    let Some(core) = live_core() else { return };
    core.mine(101);
    let direct = core.rpc("");
    let starts = Arc::new(AtomicU64::new(0));
    let count = Arc::clone(&starts);
    let proxy = backend(Arc::new(move |method, params| {
        if method == "scantxoutset" && params[0] == "start" {
            count.fetch_add(1, Ordering::SeqCst);
        }
        Some(
            direct
                .call(method, params.clone())
                .map_err(|error| match error {
                    policy_btc::BtcError::Rpc { code, .. } => code,
                    _ => -1,
                }),
        )
    }));
    let federation = Federation::start(proxy, 1);
    federation.until_ready(10);
    assert!(!federation.health(0).vault_wallet_serving);
    core.fund(&federation.vault.script_pubkey, 0.1);
    core.mine(1);
    let old = core.call("", "getbestblockhash", json!([]));
    let runtime = &federation.members[0].0;
    until(10, "cache at the block to disconnect", || {
        runtime.vault_at(old.as_str().unwrap())
    });
    core.call("", "invalidateblock", json!([old]));
    core.mine(1);
    let new = core.call("", "getbestblockhash", json!([]));
    assert_ne!(old, new);
    let cache = until(10, "cache at the replacement block", || {
        runtime.vault_at(new.as_str().unwrap())
    });
    assert_eq!(cache.coins.values().sum::<u64>(), 10_000_000);
    federation.until_ready(5);
    assert_eq!(starts.load(Ordering::SeqCst), 1);
}
