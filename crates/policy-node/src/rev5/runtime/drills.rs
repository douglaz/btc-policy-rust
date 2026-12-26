//! Whole guardians in one process, on a backend that can hold, drop and refuse single calls.

use super::*;
use policy_btc::chain::SyncState;
use policy_btc::psbt::PsbtV0;
use policy_btc::tx::TxInput;
use policy_btc::vault_script::VaultScript;
use policy_crypto::rev5::Pins;
use policy_ffi::TxOut;
use policy_operator::rev5::{assemble, seal};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

const LIMITS: Limits = Limits {
    sample: Duration::from_millis(100),
    stall: Duration::from_secs(2),
    retry: Duration::from_millis(100),
    retry_max: Duration::from_millis(400),
};
const HOLD: u64 = 4;
const DURESS: u64 = 3;
const SLACK: u64 = 60;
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

fn backend(answer: Arc<Answer>) -> SocketAddr {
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

fn answer_one(mut stream: TcpStream, answer: &Answer) -> Option<()> {
    let body = read_body(&mut BufReader::new(stream.try_clone().ok()?))?;
    let ask: Value = serde_json::from_slice(&body).ok()?;
    let reply = match answer(ask["method"].as_str()?, &ask["params"])? {
        Ok(result) => json!({"result": result, "error": null}),
        Err(code) => json!({"result": null, "error": {"code": code, "message": "refused"}}),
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
    user: Key,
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

    /// Run a 2-of-3 regtest ceremony and prepare the first `live` guardians.
    fn prepared(rpc: SocketAddr, live: usize, slack: u64) -> Self {
        Self::prepared_with(rpc, live, slack, |held, own, config| {
            prepare(held, own, config, false).unwrap()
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
        let mut held: Vec<_> = (0..3)
            .map(|_| {
                let signing = Key::generate().unwrap();
                Held {
                    channel: signing.channel_key().unwrap(),
                    signing,
                    pins: Pins::enroll(NORMAL_PIN.as_bytes(), DURESS_PIN.as_bytes(), true).unwrap(),
                    allow_durable: true,
                }
            })
            .collect();
        held.sort_by_key(|held| held.signing.public_key());
        let free: Vec<_> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let ports: Vec<_> = free
            .iter()
            .map(|socket| socket.local_addr().unwrap().port())
            .collect();
        drop(free);
        let key = || hex::encode(Key::generate().unwrap().public_key());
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
        spec["recovery_pubkeys"] = json!([key(), key(), key()]);
        spec["read_auth"] = json!(false);
        spec.as_object_mut().unwrap().remove("escape_operator");
        for (name, value) in [
            ("max_derivation_index", 1),
            ("hold_secs", HOLD),
            ("duress_delay_secs", DURESS),
            ("epsilon_secs", 0),
            ("combine_slack_secs", slack),
            ("delivery_horizon_secs", 1),
            ("escape_feerate_floor", 1),
        ] {
            spec["policy"][name] = json!(value);
        }
        let (input, assembly) = (folder.0.join("ceremony.json"), folder.0.join("assembly"));
        std::fs::write(&input, spec.to_string()).unwrap();
        assemble(&input, &assembly).unwrap();
        for (id, held) in held.iter().enumerate() {
            let template =
                std::fs::read(assembly.join(format!("node-{id}.unsigned.toml"))).unwrap();
            let signature = held.endorse(&template, false).unwrap();
            std::fs::write(assembly.join(format!("endorsement-{id}.txt")), signature).unwrap();
        }
        seal(&assembly).unwrap();

        let (mut facts, mut members) = (None, Vec::new());
        for (id, held) in held.into_iter().enumerate().take(live) {
            let own = folder.0.join(format!("guardian-{id}"));
            std::fs::create_dir(&own).unwrap();
            let sealed = std::fs::read_to_string(assembly.join(format!("sealed/node-{id}.toml")));
            let config = own.join("node.toml");
            let hole = "REPLACE-ON-THE-GUARDIAN:base64-of-rpcuser:rpcpassword";
            let text = sealed.unwrap().replace(hole, "dXNlcjpwYXNz");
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
            user,
            coordinator,
            wallet,
            vault,
            hot,
            escape,
            _folder: folder,
        }
    }

    /// Pay a whole coin less the fee to one script. Returns the signed PSBT and its txid.
    fn psbt(&self, coin: Coin, script: &[u8], fee: u64) -> (String, String) {
        let input = TxInput::from_display_txid_hex(coin.0, coin.1, 0xffff_fffd).unwrap();
        let output = TxOut {
            amount: coin.2 - fee,
            script_pubkey: script.to_vec(),
        };
        let tx = BitcoinTx::new_v2(vec![input], vec![output], 0);
        let digest = tx.bip143_sighash(0, &self.vault.witness_script, coin.2, 1);
        let mut signature = self.user.sign(&digest.unwrap()).unwrap();
        signature.push(1);
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        psbt.inputs[0].witness_utxo = Some(TxOut {
            amount: coin.2,
            script_pubkey: self.vault.script_pubkey.clone(),
        });
        let user = self.user.public_key();
        psbt.inputs[0].partial_sigs.insert(user, signature);
        (STANDARD.encode(psbt.serialize()), tx.txid_display_hex())
    }

    /// Submit a Hot spend of one coin with its Escape. Returns the Escape's txid.
    fn submit(&self, coin: Coin, pin: &str) -> String {
        let (spend, _) = self.psbt(coin, &self.hot, HOT_FEE);
        let (escape, txid) = self.psbt(coin, &self.escape, ESCAPE_FEE);
        let nonce = hex::encode(random::<32>().unwrap());
        let mut body = json!({"spend": {"spend": spend, "escape": escape, "pin": pin,
            "nonce": nonce, "expiry": wall() + 100, "policy_version": 1, "coord_sig": ""}});
        let unsigned = Request::parse(body.to_string().as_bytes()).unwrap();
        let signature = self.coordinator.sign(&unsigned.digest(&self.wallet));
        body["spend"]["coord_sig"] = json!(hex::encode(signature.unwrap()));
        let body = body.to_string();
        let reply = http(self.ports[0], "POST", "/sign", body.as_bytes(), 10);
        let reply = reply.expect("a ruling");
        assert!(reply["accepted"].is_object(), "{reply}");
        txid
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
        self.tip.store(5, Ordering::SeqCst);
        let fake = Arc::clone(self);
        let rpc = backend(Arc::new(move |method, params| fake.answer(method, params)));
        let federation = Federation::prepared(rpc, 2, slack);
        *self.vault.lock().unwrap() = hex::encode(&federation.vault.script_pubkey);
        federation.serve();
        federation.until_ready(10);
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
            "getblockchaininfo" => {
                json!({"chain": "regtest", "blocks": tip, "bestblockhash": hash(tip)})
            }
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
            "gettxout" if spent => Value::Null,
            "gettxout" => json!({"value": 0.1, "confirmations": 5,
                "scriptPubKey": {"hex": *self.vault.lock().unwrap()}}),
            "getbestblockhash" => json!(hash(tip)),
            "getrawmempool" => json!({"txids": [], "mempool_sequence": 1}),
            "getmempoolinfo" => json!({"mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}),
            "getmempoolentry" if ours && self.pooled.load(Ordering::SeqCst) => json!({}),
            "getrawtransaction" if ours && mined => json!({"confirmations": 1}),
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

thread_local! {
    static BEFORE_POLICY_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = Default::default();
}

pub(super) fn before_policy_write() {
    BEFORE_POLICY_WRITE.with(|hook| {
        if let Some(check) = hook.take() {
            check();
        }
    });
}

#[test]
fn lockdown_is_visible_before_policy_persistence() {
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
        assert_eq!(state.apply(&admit, true).unwrap().code, "accepted");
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
            assert!(check.health().locked_down, "latch must precede the WAL");
            let written = rustix::fs::fgetxattr_query(&marker, LOCKDOWN);
            assert_ne!(written, Ok(1), "latch must precede its attribute");
        };
        let before = state.wal.next_seq();
        if index != 1 {
            assert!(!state.apply(&receipt, true).unwrap().locked_down);
            BEFORE_POLICY_WRITE.with(|hook| hook.replace(Some(Box::new(before_write))));
            let command = if index == 0 { "tick" } else { "release" };
            let command = Command {
                now: at,
                ..runtime.command(command)
            };
            let reply = state.apply(&command, true).unwrap();
            assert!(reply.locked_down);
            assert_eq!(reply.code, if index == 0 { "ok" } else { "unknown" });
            assert_eq!(state.wal.next_seq(), before + 2);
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
            // The immediate Duress receipt latches even when its persistent marker fails.
            rustix::fs::fremovexattr(&state.generation, LOCKDOWN).unwrap();
            BEFORE_POLICY_WRITE.with(|hook| hook.replace(Some(Box::new(before_write))));
            assert!(state.apply(&receipt, true).is_err());
            assert!(runtime.poisoned());
            assert_eq!(state.wal.next_seq(), before);
        }
        assert!(runtime.health().locked_down);
        assert!(BEFORE_POLICY_WRITE.with(|hook| hook.take().is_none()));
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
    // No number of requests that meet the broken state uses up the places of the health report.
    federation.serve();
    for _ in 0..130 {
        assert!(http(federation.ports[0], "GET", "/events?since=0", b"", 5).is_none());
    }
    assert!(federation.health(0).locked_down);
}

thread_local! {
    static FAIL_THREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LOSE_CLAIM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn before_thread(name: &str) -> Result<()> {
    if name == "release" && FAIL_THREAD.replace(false) {
        Err("scripted thread shortage".into())
    } else {
        Ok(())
    }
}

pub(super) fn before_claim(generation: &File) {
    if LOSE_CLAIM.replace(false) {
        use rustix::fs::{fsetxattr, XattrFlags};
        fsetxattr(generation, GENERATION, b"competitor", XattrFlags::CREATE).unwrap();
    }
}

#[test]
fn a_failed_claim_leaves_no_wal() {
    let script = Script::default();
    let rpc = backend(Arc::new(move |m, p| script.answer(m, p)));
    Federation::prepared_with(rpc, 1, SLACK, |held, own, config| {
        LOSE_CLAIM.set(true);
        let ready = prepare(held, own, config, false).unwrap();
        assert_eq!(ready.claim().unwrap_err().0, 123);
        drop(ready);
        assert!(
            !own.join("policy.wal").exists(),
            "the failed claim consumed the WAL path"
        );
        assert_eq!(std::fs::read_dir(own).unwrap().count(), 1);
        rustix::fs::removexattr(config, GENERATION).unwrap();
        rustix::fs::setxattr(config, LOCKDOWN, b"1", rustix::fs::XattrFlags::REPLACE).unwrap();
        let ready = prepare(held, own, config, false).unwrap();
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
        assert_eq!(ready.state.wal.next_seq(), 1);
        ready
    });
}

#[test]
fn a_start_short_of_threads_can_be_repeated() {
    let script = Arc::new(Script::default());
    let fake = Arc::clone(&script);
    let rpc = backend(Arc::new(move |m, p| fake.answer(m, p)));
    let federation = Federation::prepared_with(rpc, 1, SLACK, |held, own, config| {
        FAIL_THREAD.set(true);
        let (status, reason) = prepare(held, own, config, false).err().unwrap();
        assert_eq!((status, reason.as_str()), (143, "scripted thread shortage"));
        assert_eq!(
            rustix::fs::getxattr_query(config, GENERATION),
            Err(rustix::io::Errno::NODATA),
            "the generation was used before all required threads existed"
        );
        assert!(!own.join("policy.wal").exists());
        let ready = prepare(held, own, config, false).unwrap();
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
    let rpc = backend(Arc::new(move |method, params| {
        Some(match method {
            "getblockchaininfo" => {
                Ok(json!({"chain": "regtest", "blocks": 0, "bestblockhash": ""}))
            }
            "getmempoolentry" => {
                let id = params[0].as_str().unwrap().to_owned();
                asked.lock().unwrap().push(id.clone());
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
        assert_eq!(state.apply(&admit, true).unwrap().code, "accepted");
        if index == 1 || extra_due {
            let receipt = Command {
                kind: "receipt".into(),
                peer: Some(1),
                ..admit
            };
            assert_eq!(state.apply(&receipt, true).unwrap().code, "known");
        }
        state
            .candidates
            .insert(id.into(), Candidate::new(spend, now + 300, true, 0));
    }
    drop(state);
    let mut mempool = MempoolRead::default();
    let _ = runtime.release_pass(&mut mempool);
    assert!(
        runtime.state().candidates["b"].settled,
        "a due Escape must be reached"
    );
    if extra_due {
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
            "getblockchaininfo" => {
                Ok(json!({"chain": "regtest", "blocks": 0, "bestblockhash": ""}))
            }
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
    script.until_sent_after(0);
    federation.until_settled();
    let sent = script.evict();
    thread::sleep(5 * RETRY);
    assert_eq!(script.count("sendrawtransaction"), sent);
}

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
    fn start(bitcoind: &str) -> Self {
        let folder = Folder::new("core");
        let port = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = port.local_addr().unwrap().to_string();
        drop(port);
        let process = std::process::Command::new(bitcoind)
            .args([
                "-regtest",
                "-server",
                "-listen=0",
                "-txindex",
                "-fallbackfee=0.0001",
            ])
            .arg(format!("-rpcport={}", address.rsplit(':').next().unwrap()))
            .arg(format!("-datadir={}", folder.0.display()))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let core = Self {
            process,
            folder,
            address,
        };
        until(30, "Bitcoin Core", || {
            core.rpc("")?.get_blockchain_info().ok()
        });
        core.call("", "createwallet", json!(["miner"]));
        core
    }

    fn rpc(&self, wallet: &str) -> Option<BitcoinRpcClient> {
        let cookie = self.folder.0.join("regtest/.cookie");
        let wallet = Some(wallet).filter(|name| !name.is_empty());
        BitcoinRpcClient::from_cookie_file(&self.address, &cookie, wallet).ok()
    }

    #[track_caller]
    fn call(&self, wallet: &str, method: &str, params: Value) -> Value {
        self.rpc(wallet).unwrap().call(method, params).unwrap()
    }

    fn mine(&self, blocks: u64) {
        let to = self.call("miner", "getnewaddress", json!([]));
        self.call("miner", "generatetoaddress", json!([blocks, to]));
    }
}

/// The journey of `STO-14` and `WTC-4` on a real Bitcoin Core behind a proxy: one scan reply is
/// lost and the next takes far longer than a stall window, while blocks arrive and Lockdown falls
/// due. The scan ends in a current cache and the Escape confirms.
#[test]
fn live_bitcoind_a_long_scan_ends_in_a_current_cache_and_a_confirmed_escape() {
    if std::env::var("BTC_POLICY_REGTEST_BITCOIND").as_deref() != Ok("1") {
        return;
    }
    let bitcoind = std::env::var("BITCOIND_BIN").unwrap_or_else(|_| "bitcoind".into());
    let core = Core::start(&bitcoind);
    core.mine(101);
    let direct = core.rpc("").unwrap();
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

    // The Operator's EOF framing also completes a full scan and bracket on real Core.
    let rpc = core.rpc("").unwrap().for_operator();
    let inventory = policy_btc::inventory::Reader {
        backend: &rpc,
        script: &federation.vault.script_pubkey,
        network: "regtest",
        limits: LIMITS,
        say: &mut |_| (),
        stage: &|_| (),
    }
    .read()
    .unwrap();
    assert_eq!(inventory.anchor.height, 173);
    assert!(inventory.coins.is_empty());
}
