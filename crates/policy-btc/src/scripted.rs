//! A scripted backend with its own clock, so that a scan of hours takes milliseconds. It serves
//! real serialized blocks and runs one full scan at a time, as Bitcoin Core does.

use crate::chain::{Cache, ChainSync, Refresher, SyncState, VaultSpend, Watchtower};
use crate::inventory::{Evidence, Inventory, Reader};
use crate::scan::{Backend, Limits, Pending};
use crate::tx::{push_compact_size, BitcoinTx, TxInput};
use crate::wallet::VaultWallet;
use crate::{BtcError, OVER_CAP};
use policy_ffi::TxOut;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

mod spend;
mod wallet;
use wallet::CoreWallet;

const VAULT: [u8; 34] = [0x20; 34];
const OTHER: [u8; 22] = [0x14; 22];
const HOUR: u64 = 3600;

fn sha256d(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(bytes)).into()
}

fn secs(count: u64) -> Duration {
    Duration::from_secs(count)
}

#[derive(Clone)]
struct Block {
    hash: String,
    raw: Vec<u8>,
    txs: Vec<BitcoinTx>,
}

/// How one scan of ours goes. Its percentage stops at `stuck` until it ends.
#[derive(Clone, Copy)]
struct Plan {
    secs: u64,
    stuck: u64,
    end: End,
}

#[derive(Clone, Copy, PartialEq)]
enum End {
    Reply,
    /// The connection drops after so many seconds and the scan goes on.
    Drop(u64),
    /// The scan ends and the connection stays open and silent.
    Silent,
    Fail,
    Malformed,
    MissingSuccess,
}

const fn plan(secs: u64, stuck: u64, end: End) -> Plan {
    Plan { secs, stuck, end }
}

struct Running {
    start: Duration,
    plan: Plan,
    result: Value,
}

type Fault = Box<dyn FnMut(&str, &Value) -> Option<Result<Value, BtcError>>>;

struct World {
    now: Cell<Duration>,
    status_delay: Cell<Duration>,
    chain: RefCell<Vec<Block>>,
    disconnected: RefCell<BTreeMap<String, Value>>,
    plans: RefCell<VecDeque<Plan>>,
    scan: RefCell<Option<Rc<Running>>>,
    fault: RefCell<Fault>,
    calls: RefCell<Vec<String>>,
    /// The size of a scan reply.
    size: Cell<usize>,
    /// The open call takes a reply with its long strings cut.
    cut: Cell<bool>,
    salt: Cell<u32>,
    wallet: RefCell<CoreWallet>,
    /// The script whose coins a scan lists.
    vault: RefCell<Vec<u8>>,
    /// The mempool.
    pool: RefCell<Vec<BitcoinTx>>,
    /// The bytes of the replies so far.
    received: Cell<u64>,
}

struct Call {
    world: Rc<World>,
    /// Nothing when the backend was busy.
    scan: Option<Rc<Running>>,
    fits: bool,
    quick: Option<(Duration, Result<Value, BtcError>)>,
}

impl Drop for Call {
    fn drop(&mut self) {
        if self.quick.is_none() {
            self.world.calls.borrow_mut().push("close".into());
        }
    }
}

impl Pending for Call {
    fn poll(&mut self) -> Option<Result<Value, BtcError>> {
        if let Some((ready, reply)) = &self.quick {
            return (self.world.now.get() >= *ready).then(|| reply.clone());
        }
        let Some(scan) = &self.scan else {
            let message = "Scan already in progress".into();
            return Some(Err(BtcError::Rpc { code: -8, message }));
        };
        let age = self.world.now.get() - scan.start;
        let done = age >= secs(scan.plan.secs);
        match scan.plan.end {
            End::Drop(at) if age >= secs(at) => Some(Err(BtcError::Network("lost".into()))),
            End::Reply if done && !self.fits => {
                Some(Err(BtcError::Protocol("RPC response exceeds bound".into())))
            }
            End::Reply if done => Some(Ok(scan.result.clone())),
            End::Fail if done => Some(Ok(json!({"success": false}))),
            End::Malformed if done => Some(Ok(json!({"success": "false"}))),
            End::MissingSuccess if done => Some(Ok(json!({}))),
            _ => None,
        }
    }
}

impl Backend for Rc<World> {
    type Call = Call;

    fn wallet(&self, _: &str) -> Self {
        Rc::clone(self)
    }

    fn now(&self) -> Duration {
        self.now.get()
    }

    fn sleep(&self, time: Duration) {
        self.now.set(self.now.get() + time);
    }

    fn call(&self, method: &str, params: Value, limit: usize) -> Result<Value, BtcError> {
        if method == "scantxoutset" && params[0] == "status" {
            self.sleep(self.status_delay.get());
        }
        let reply = self.reply(method, params)?;
        let size = reply.to_string().len();
        if size > limit {
            return Err(BtcError::Framing { status: Some(200), reason: OVER_CAP });
        }
        self.received.set(self.received.get() + size as u64);
        Ok(reply)
    }

    fn received(&self) -> u64 {
        self.received.get()
    }

    fn call_quick(&self, method: &str, params: Value) -> Call {
        let ready = self.now() + self.status_delay.get();
        Call {
            world: Rc::clone(self),
            scan: None,
            fits: true,
            quick: Some((ready, self.reply(method, params))),
        }
    }

    fn call_trimmed(&self, method: &str, params: Value, limit: usize) -> Result<Value, BtcError> {
        self.cut.set(true);
        let reply = self.call(method, params, limit);
        self.cut.set(false);
        reply
    }

    fn call_long(&self, method: &str, params: Value, limit: usize) -> Call {
        if method != "scantxoutset" {
            return self.call_quick(method, params);
        }
        assert_eq!(params[0], "start");
        let busy = self.running().is_some();
        self.calls
            .borrow_mut()
            .push(if busy { "busy" } else { "start" }.into());
        let scan = (!busy).then(|| {
            let plan = self.plans.borrow_mut().pop_front();
            self.launch(plan.unwrap_or(plan_default()))
        });
        Call {
            world: Rc::clone(self),
            scan,
            fits: self.size.get() <= limit,
            quick: None,
        }
    }
}

impl World {
    fn reply(&self, method: &str, params: Value) -> Result<Value, BtcError> {
        self.calls.borrow_mut().push(format!("{method} {params}"));
        // A fault may make calls of its own, which meet no fault.
        let mut fault = self.fault.replace(Box::new(|_, _| None));
        let answer = fault(method, &params);
        *self.fault.borrow_mut() = fault;
        if let Some(answer) = answer {
            return answer;
        }
        let chain = self.chain.borrow();
        let tip = chain.last().unwrap();
        Ok(match method {
            "getblockchaininfo" => json!({"chain": "regtest", "blocks": chain.len() - 1,
                "bestblockhash": tip.hash, "initialblockdownload": false}),
            "getbestblockhash" => json!(tip.hash),
            "getblockhash" => match chain.get(params[0].as_u64().unwrap() as usize) {
                Some(block) => json!(block.hash),
                None => {
                    let message = "Block height out of range".into();
                    return Err(BtcError::Rpc { code: -8, message });
                }
            },
            "getblock" => {
                let Some(height) = chain.iter().position(|block| block.hash == params[0]) else {
                    return self
                        .disconnected
                        .borrow()
                        .get(params[0].as_str().unwrap())
                        .cloned()
                        .ok_or_else(|| BtcError::Rpc {
                            code: -5,
                            message: "block not found".into(),
                        });
                };
                match params[1].as_u64().unwrap() {
                    0 => json!(hex::encode(&chain[height].raw)),
                    _ => {
                        assert!(self.cut.get(), "a valid block can pass any bound uncut");
                        self.verbose(height)
                    }
                }
            }
            "scantxoutset" => {
                assert_eq!(params[0], "status", "only a long call may start a scan");
                match self.running() {
                    None => Value::Null,
                    Some(scan) => {
                        let age = (self.now.get() - scan.start).as_secs();
                        json!({"progress": (age * 100 / scan.plan.secs).min(scan.plan.stuck)})
                    }
                }
            }
            "getblockheader" if params[1] == true => {
                let height = chain.iter().position(|block| block.hash == params[0]);
                let height = height.unwrap();
                let mut header = self.verbose(height);
                header.as_object_mut().unwrap().remove("tx");
                header["mediantime"] = json!(median(height));
                header
            }
            "getrawtransaction" => {
                assert_eq!(params[1], false);
                let mut blocks = chain.iter().filter(|block| block.hash == params[2]);
                let mut txs = blocks.next().unwrap().txs.iter();
                match txs.find(|tx| tx.txid_display_hex() == params[0]) {
                    Some(tx) => json!(hex::encode(tx.serialize_wire())),
                    None => return missing(),
                }
            }
            "gettxout" => {
                drop(chain);
                self.unspent(&params)
            }
            "gettxspendingprevout" => {
                let (asked, pool) = (&params[0][0], self.pool.borrow());
                let name = format!("{}:{}", asked["txid"].as_str().unwrap(), asked["vout"]);
                let mut spenders = pool.iter().filter(|tx| tx.inputs.iter().any(|input| point(input) == name));
                let mut row = asked.clone();
                if let Some(tx) = spenders.next() {
                    row["spendingtxid"] = json!(tx.txid_display_hex());
                    row["spendingtx"] = json!(hex::encode(tx.serialize_wire()));
                }
                json!([row])
            }
            other => {
                drop(chain);
                return self.wallet_reply(other, &params);
            }
        })
    }
}

fn plan_default() -> Plan {
    plan(100, 100, End::Reply)
}

impl World {
    fn new(blocks: usize) -> Rc<Self> {
        let world = Rc::new(Self {
            status_delay: Cell::new(Duration::ZERO),
            now: Cell::new(secs(1_000)),
            chain: RefCell::default(),
            disconnected: RefCell::default(),
            plans: RefCell::default(),
            scan: RefCell::default(),
            fault: RefCell::new(Box::new(|_, _| None)),
            calls: RefCell::default(),
            size: Cell::new(0),
            cut: Cell::new(false),
            salt: Cell::new(0),
            wallet: RefCell::default(),
            vault: RefCell::new(VAULT.to_vec()),
            pool: RefCell::default(),
            received: Cell::default(),
        });
        for _ in 0..blocks {
            world.mine(&OTHER, vec![]);
        }
        world
    }

    fn launch(&self, plan: Plan) -> Rc<Running> {
        let (chain, coins) = (self.chain.borrow(), self.coins());
        let unspents: Vec<_> = coins
            .iter()
            .map(|(point, (height, amount))| {
                let (txid, vout) = point.split_once(':').unwrap();
                json!({"txid": txid, "vout": vout.parse::<u32>().unwrap(), "height": height,
                    "amount": *amount as f64 / 1e8, "scriptPubKey": hex::encode(&*self.vault.borrow())})
            })
            .collect();
        let result = json!({"success": true, "height": chain.len() - 1,
            "bestblock": chain.last().unwrap().hash, "unspents": unspents});
        let start = self.now.get();
        let scan = Rc::new(Running {
            start,
            plan,
            result,
        });
        *self.scan.borrow_mut() = Some(Rc::clone(&scan));
        scan
    }

    fn running(&self) -> Option<Rc<Running>> {
        let scan = self.scan.borrow().clone();
        scan.filter(|scan| self.now.get() - scan.start < secs(scan.plan.secs))
    }

    /// Mine one block whose coinbase pays `script`. Returns the coinbase outpoint.
    fn mine(&self, script: &[u8], txs: Vec<BitcoinTx>) -> String {
        self.salt.set(self.salt.get() + 1);
        let mut coinbase = pay(&format!("{}:{}", "00".repeat(32), u32::MAX), script);
        coinbase.inputs[0].script_sig = self.salt.get().to_le_bytes().to_vec();
        coinbase.inputs[0].witness = vec![vec![0; 32]];
        let point = format!("{}:0", coinbase.txid_display_hex());
        let txs: Vec<_> = std::iter::once(coinbase).chain(txs).collect();
        let mut chain = self.chain.borrow_mut();
        let mut previous = chain
            .last()
            .map_or(vec![0; 32], |block| hex::decode(&block.hash).unwrap());
        previous.reverse();
        let mut level: Vec<_> = txs.iter().map(BitcoinTx::txid_le).collect();
        while level.len() > 1 {
            let pairs = level.chunks(2);
            level = pairs
                .map(|pair| sha256d(&[pair[0], pair[pair.len() - 1]].concat()))
                .collect();
        }
        let header = [&[4, 0, 0, 0], previous.as_slice(), &level[0], &[0; 12]].concat();
        let mut hash = sha256d(&header);
        hash.reverse();
        let mut raw = header;
        push_compact_size(&mut raw, txs.len() as u64);
        for tx in &txs {
            raw.extend(tx.serialize_wire());
        }
        let hash = hex::encode(hash);
        chain.push(Block { hash, raw, txs });
        self.wallet.borrow_mut().connect(chain.last().unwrap());
        point
    }

    /// Replace the top `depth` blocks by `with` new ones.
    fn reorg(&self, depth: usize, with: usize) {
        let len = self.chain.borrow().len();
        let kept = len - depth;
        for height in kept..len {
            let mut value = self.verbose(height);
            value["confirmations"] = json!(-1);
            self.disconnected
                .borrow_mut()
                .insert(value["hash"].as_str().unwrap().into(), value);
        }
        self.chain.borrow_mut().truncate(kept);
        for _ in 0..with {
            self.mine(&OTHER, vec![]);
        }
    }

    /// The vault's coins as the whole chain leaves them.
    fn coins(&self) -> BTreeMap<String, (u64, u64)> {
        let mut coins = BTreeMap::new();
        for (height, block) in self.chain.borrow().iter().enumerate() {
            for tx in &block.txs {
                for input in &tx.inputs {
                    coins.remove(&point(input));
                }
                for (index, output) in tx.outputs.iter().enumerate() {
                    if output.script_pubkey == *self.vault.borrow() {
                        let coin = (height as u64, output.amount);
                        coins.insert(format!("{}:{index}", tx.txid_display_hex()), coin);
                    }
                }
            }
        }
        coins
    }

    /// `gettxout`, with the mempool if it is asked for.
    fn unspent(&self, params: &Value) -> Value {
        let name = format!("{}:{}", params[0].as_str().unwrap(), params[1]);
        let (chain, pool) = (self.chain.borrow(), self.pool.borrow());
        let pool: &[BitcoinTx] = if params[2] == true { &pool } else { &[] };
        let mined = chain.iter().enumerate();
        let mined = mined.flat_map(|(at, block)| block.txs.iter().map(move |tx| (Some(at), tx)));
        let all: Vec<_> = mined.chain(pool.iter().map(|tx| (None, tx))).collect();
        if all.iter().any(|(_, tx)| tx.inputs.iter().any(|input| point(input) == name)) {
            return Value::Null;
        }
        let made = all.iter().find(|(_, tx)| Some(tx.txid_display_hex().as_str()) == params[0].as_str());
        let output = made.and_then(|(at, tx)| Some((at, tx.outputs.get(params[1].as_u64()? as usize)?)));
        output.map_or(Value::Null, |(at, output)| {
            json!({"bestblock": chain.last().unwrap().hash,
                "confirmations": at.map_or(0, |at| chain.len() - at),
                "value": output.amount as f64 / 1e8,
                "scriptPubKey": {"hex": hex::encode(&output.script_pubkey)}})
        })
    }

    fn verbose(&self, height: usize) -> Value {
        let chain = self.chain.borrow();
        let paid = |input: &TxInput| {
            let name = point(input);
            let (txid, vout) = name.split_once(':').unwrap();
            let blocks = chain.iter().enumerate();
            let mut txs = blocks.flat_map(|(at, block)| block.txs.iter().map(move |tx| (at, tx)));
            let made = txs.find(|(_, tx)| tx.txid_display_hex() == txid);
            let (at, tx) = made.unwrap();
            let out = &tx.outputs[vout.parse::<usize>().unwrap()];
            json!({"height": at, "value": out.amount as f64 / 1e8,
                "scriptPubKey": {"hex": hex::encode(&out.script_pubkey)}})
        };
        let txs = chain[height].txs.iter().enumerate().map(|(index, tx)| {
            let vin = tx.inputs.iter().map(|input| match index {
                0 => json!({"coinbase": "00"}),
                _ => json!({"txid": input_txid(input), "vout": input.prev_vout,
                    "prevout": paid(input),
                    "txinwitness": input.witness.iter().map(hex::encode).collect::<Vec<_>>()}),
            });
            let vout = tx.outputs.iter().enumerate().map(|(n, output)| {
                json!({"n": n, "value": output.amount as f64 / 1e8,
                    "scriptPubKey": {"hex": hex::encode(&output.script_pubkey)}})
            });
            json!({"txid": tx.txid_display_hex(), "vin": vin.collect::<Vec<_>>(),
                "vout": vout.collect::<Vec<_>>()})
        });
        let mut block = json!({"hash": chain[height].hash, "height": height,
            "confirmations": 1, "tx": txs.collect::<Vec<_>>()});
        if height > 0 {
            block["previousblockhash"] = json!(chain[height - 1].hash);
        }
        block
    }

    fn tip(&self) -> String {
        self.chain.borrow().last().unwrap().hash.clone()
    }

    fn count(&self, prefix: &str) -> usize {
        let calls = self.calls.borrow();
        calls.iter().filter(|call| call.starts_with(prefix)).count()
    }

    fn fail(&self, fault: impl FnMut(&str, &Value) -> Option<Result<Value, BtcError>> + 'static) {
        *self.fault.borrow_mut() = Box::new(fault);
    }
}

fn input_txid(input: &TxInput) -> String {
    point(input).split_once(':').unwrap().0.into()
}

fn point(input: &TxInput) -> String {
    format!("{}:{}", crate::rev5::display_prev(input), input.prev_vout)
}

/// Spend one outpoint to one script.
fn pay(from: &str, script: &[u8]) -> BitcoinTx {
    let (txid, vout) = from.split_once(':').unwrap();
    let mut input = TxInput::from_display_txid_hex(txid, vout.parse().unwrap(), 0).unwrap();
    input.witness = vec![vec![1], vec![1], vec![2]];
    let output = TxOut {
        amount: 5_000,
        script_pubkey: script.to_vec(),
    };
    BitcoinTx::new_v2(vec![input], vec![output], 0)
}

fn lost<T>() -> Option<Result<T, BtcError>> {
    Some(Err(BtcError::Network("timed out".into())))
}

fn missing<T>() -> Result<T, BtcError> {
    Err(BtcError::Rpc {
        code: -5,
        message: "Block not found".into(),
    })
}

/// A refresher on a scripted backend, with every report it published.
struct Guardian {
    world: Rc<World>,
    refresher: Refresher<Call>,
    wallet: Arc<VaultWallet>,
    caches: Vec<Arc<Cache>>,
    /// The last report said that the wallet served the cache.
    served: bool,
    states: Vec<ChainSync>,
    said: Vec<String>,
}

impl Guardian {
    fn new(world: &Rc<World>) -> Self {
        let wallet = Arc::new(VaultWallet::new(&[1; 32], 0, &VAULT));
        Self {
            world: Rc::clone(world),
            refresher: Refresher::new(Arc::clone(&wallet), Limits::FIXED),
            wallet,
            caches: vec![],
            served: false,
            states: vec![],
            said: vec![],
        }
    }

    fn pass(&mut self) -> Vec<VaultSpend> {
        let (caches, states) = (&mut self.caches, &mut self.states);
        let (world, served) = (Rc::clone(&self.world), &mut self.served);
        let mut publish = |sync: ChainSync, cache: Option<&Arc<Cache>>, wallet| {
            *served = wallet;
            if let Some(cache) = cache {
                assert_eq!(
                    world
                        .chain
                        .borrow()
                        .get(cache.anchor.height as usize)
                        .map(|block| &block.hash),
                    Some(&cache.anchor.hash),
                    "published a disconnected cache",
                );
            }
            if sync.state == SyncState::Ready {
                assert_eq!(cache.unwrap().anchor.hash, world.tip());
            }
            if states.last() != Some(&sync) {
                states.push(sync);
            }
            // A new pointer is a new cache to an Escape in progress, whatever it holds.
            let known =
                |cache: &Arc<Cache>| caches.last().is_some_and(|old| Arc::ptr_eq(old, cache));
            if let Some(cache) = cache.filter(|cache| !known(cache)) {
                caches.push(Arc::clone(cache));
            }
        };
        let said = &mut self.said;
        let mut say = |line| said.push(line);
        self.refresher.pass(&self.world, &mut publish, &mut say).0
    }

    /// Refresh once per second for so long.
    fn run(&mut self, time: u64) -> Vec<VaultSpend> {
        let mut spends = vec![];
        for _ in 0..time {
            spends.extend(self.pass());
            self.world.sleep(secs(1));
        }
        spends
    }

    fn state(&self) -> SyncState {
        self.refresher.sync().state
    }

    fn matches_chain(&self) -> bool {
        let truth = self
            .world
            .coins()
            .into_iter()
            .map(|(point, coin)| (point, coin.1));
        self.caches.last().is_some_and(|cache| {
            cache.anchor.hash == self.world.tip() && cache.coins == truth.collect()
        })
    }
}

#[test]
fn a_scan_of_hours_is_published_at_its_own_block_and_then_caught_up() {
    let world = World::new(3);
    let held = world.mine(&VAULT, vec![]);
    world
        .plans
        .borrow_mut()
        .push_back(plan(9 * HOUR, 100, End::Reply));
    let mut guardian = Guardian::new(&world);
    guardian.run(9 * HOUR - 1);
    assert_eq!((world.count("start"), world.count("close")), (1, 0));
    assert!(guardian.caches.is_empty());
    let percents: Vec<_> = guardian
        .states
        .iter()
        .filter_map(|sync| sync.percent)
        .collect();
    assert_eq!(percents, (0..100).collect::<Vec<_>>());
    assert_eq!(guardian.state(), SyncState::Scanning);

    // More blocks than two walks cover: a deposit, spends, an immature coinbase, and a coin that
    // is created and spent in one block.
    let deposit = world.mine(&VAULT, vec![]);
    let spend = pay(&held, &VAULT);
    let change = format!("{}:0", spend.txid_display_hex());
    world.mine(&OTHER, vec![spend, pay(&change, &OTHER)]);
    for _ in 0..66 {
        world.mine(&OTHER, vec![]);
    }
    world.mine(&VAULT, vec![]);
    let spends = guardian.run(8);
    let heights: Vec<_> = guardian
        .caches
        .iter()
        .map(|cache| cache.anchor.height)
        .collect();
    assert_eq!(heights, [3, 35, 67, 72]);
    assert!(guardian.matches_chain() && guardian.caches[3].coins.contains_key(&deposit));
    assert_eq!(guardian.caches[3].coins.len(), 2);
    let outpoints: Vec<_> = spends.iter().map(|spend| &spend.outpoint).collect();
    assert_eq!(outpoints, [&held, &change]);
    assert_eq!(
        (guardian.state(), world.count("start")),
        (SyncState::Ready, 1)
    );

    // Each new block is walked, and a failed tip read clears readiness.
    world.mine(&VAULT, vec![]);
    guardian.pass();
    assert!(guardian.matches_chain());
    world.fail(|method, _| (method == "getblockchaininfo").then(|| lost().unwrap()));
    guardian.pass();
    assert_eq!(guardian.state(), SyncState::CatchingUp);
}

#[test]
fn a_scan_outside_the_disconnect_limit_is_discarded() {
    for (with, cached) in [(0, false), (102, false), (102, true)] {
        let world = World::new(103);
        let mut guardian = Guardian::new(&world);
        guardian.run(if cached { 102 } else { 50 });
        let publications = guardian.caches.len();
        world.reorg(101, with);
        guardian.run(52);
        assert_eq!(guardian.caches.len(), publications);
        assert_eq!(world.count("start"), 2);
        guardian.run(101);
        assert!(guardian.matches_chain());
    }
    // An unanswered check proves nothing: the scan is kept until it is answered.
    let world = World::new(6);
    let mut guardian = Guardian::new(&world);
    guardian.run(50);
    world.fail(|method, _| (method == "getblockhash").then(|| lost().unwrap()));
    guardian.run(60);
    assert!(guardian.caches.is_empty());
    world.fail(|_, _| None);
    guardian.pass();
    assert!(guardian.matches_chain() && world.count("start") == 1);
}

#[test]
fn the_cache_disconnects_by_hash_without_publishing_the_old_branch() {
    for (depth, cold) in [(1, false), (2, true), (100, false)] {
        let world = World::new(5);
        let held = world.mine(&VAULT, vec![]);
        let parent = pay(&held, &VAULT);
        let same_block = format!("{}:0", parent.txid_display_hex());
        world.mine(&VAULT, vec![parent, pay(&same_block, &OTHER)]);
        for _ in 1..depth {
            world.mine(&OTHER, vec![]);
        }
        let mut guardian = Guardian::new(&world);
        guardian.run(if cold { 50 } else { 102 });
        let publications = guardian.caches.len();
        world.reorg(depth, usize::from(depth != 1));
        guardian.run(52);
        assert_eq!(world.count("start"), 1);
        assert!(guardian.matches_chain());
        assert_eq!(guardian.caches.len(), publications + 1);
        assert!(guardian.caches.last().unwrap().coins.contains_key(&held));
        assert!(!guardian
            .caches
            .last()
            .unwrap()
            .coins
            .contains_key(&same_block));
    }
}

#[test]
fn a_failed_disconnect_or_forward_proof_requires_a_cold_scan() {
    for fault in ["missing", "prevout", "height", "forward"] {
        let world = World::new(5);
        let held = world.mine(&VAULT, vec![]);
        world.mine(&OTHER, vec![pay(&held, &OTHER)]);
        let old = world.tip();
        let mut guardian = Guardian::new(&world);
        guardian.run(102);
        world.reorg(1, 1);
        let replacement = world.tip();
        let shared = Rc::downgrade(&world);
        world.fail(move |method, params| {
            let world = shared.upgrade().unwrap();
            if fault == "forward" && method == "getblock" && params[0] == replacement {
                let value = world.verbose(6);
                world.reorg(1, 1);
                return Some(Ok(value));
            }
            if method != "getblock" || params[0] != old {
                return None;
            }
            let mut value = world.disconnected.borrow()[&old].clone();
            match fault {
                "missing" => return Some(missing()),
                "prevout" => value["tx"][1]["vin"][0]["prevout"] = Value::Null,
                "height" => value["height"] = json!(7),
                _ => return None,
            }
            Some(Ok(value))
        });
        let before = guardian.caches.len();
        guardian.pass();
        assert_eq!(guardian.caches.len(), before);
        assert_eq!(world.count("start"), 2);
        assert_eq!(guardian.state(), SyncState::Scanning);
        world.fail(|_, _| None);
        guardian.run(102);
        assert!(guardian.matches_chain());
    }
}
#[test]
fn a_failed_walk_starts_a_scan_that_holds_nothing_up() {
    let world = World::new(4);
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    assert_eq!(guardian.state(), SyncState::Ready);
    world
        .plans
        .borrow_mut()
        .push_back(plan(3 * HOUR, 100, End::Reply));
    world.mine(&VAULT, vec![]);
    world.fail(|method, _| (method == "getblock").then(|| lost().unwrap()));
    guardian.run(200);
    // A stale cache with a running scan reports the scan and its percentage.
    assert_eq!(guardian.state(), SyncState::Scanning);
    assert_eq!(guardian.refresher.sync().percent, Some(1));
    world.fail(|_, _| None);
    guardian.pass();
    assert!(guardian.matches_chain() && guardian.state() == SyncState::Ready);
    // The scan's older block does not roll the cache back.
    guardian.run(3 * HOUR);
    let heights: Vec<_> = guardian
        .caches
        .iter()
        .map(|cache| cache.anchor.height)
        .collect();
    assert_eq!((heights, world.count("start")), (vec![3, 4], 2));
}

#[test]
fn an_unanswered_disconnect_keeps_its_base_while_a_cold_scan_runs() {
    for finished_scan in [false, true] {
        let world = World::new(6);
        let mut guardian = Guardian::new(&world);
        guardian.run(if finished_scan { 100 } else { 102 });
        let old = world.tip();
        world.reorg(1, 1);
        world.fail(move |method, params| {
            (method == "getblock" && params[0] == old).then(|| lost().unwrap())
        });
        guardian.run(3);
        assert_eq!(world.count("start"), 2);
        assert_eq!(guardian.state(), SyncState::Scanning);
        world.fail(|_, _| None);
        guardian.pass();
        assert!(guardian.matches_chain());
        assert_eq!(guardian.state(), SyncState::Ready);
    }
}
#[test]
fn a_scan_whose_repair_is_impossible_is_dropped() {
    for answer in [missing, || Ok(json!({}))] {
        let world = World::new(6);
        let mut guardian = Guardian::new(&world);
        guardian.run(100);
        let old = world.tip();
        world.reorg(1, 1);
        world.fail(move |method, params| (method == "getblock" && params[0] == old).then(answer));
        guardian.pass();
        world.fail(|_, _| None);
        guardian.pass();
        assert_eq!(guardian.state(), SyncState::Scanning);
        guardian.run(102);
        assert!(guardian.matches_chain() && world.count("start") == 2);
    }
}

#[test]
fn a_slow_progress_read_cannot_hold_up_the_walk() {
    let world = World::new(4);
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    world
        .plans
        .borrow_mut()
        .push_back(plan(3 * HOUR, 100, End::Reply));
    world.mine(&VAULT, vec![]);
    world.fail(|method, _| (method == "getblock").then(|| lost().unwrap()));
    guardian.pass();
    world.fail(|_, _| None);
    world.status_delay.set(secs(60));
    world.sleep(secs(10));
    let before = world.now();
    guardian.pass();
    assert_eq!(world.now(), before, "a status call blocked the refresher");
    assert!(guardian.matches_chain());
}

#[test]
fn a_second_inactive_scan_does_not_replace_the_held_repair_base() {
    let world = World::new(6);
    let mut guardian = Guardian::new(&world);
    guardian.run(100);
    let first = world.tip();
    world.reorg(1, 1);
    world.fail(move |method, params| {
        (method == "getblock" && params[0] == first).then(|| lost().unwrap())
    });
    guardian.pass();
    assert_eq!(world.count("start"), 2);
    world.sleep(secs(101));
    let second = world.tip();
    world.reorg(1, 1);
    world.fail(move |method, params| {
        (method == "getblock" && params[0] == second).then(|| lost().unwrap())
    });
    guardian.pass();
    assert!(guardian.matches_chain() && world.count("start") == 2);
}
#[test]
fn a_progress_read_from_an_earlier_scan_is_discarded() {
    let world = World::new(4);
    world
        .plans
        .borrow_mut()
        .push_back(plan(11, 100, End::Drop(11)));
    let mut scan = crate::scan::Scan::new(&VAULT, usize::MAX, Limits::FIXED);
    let mut say = |_| ();
    world.status_delay.set(secs(30));
    scan.want(&world);
    world.sleep(secs(10));
    scan.poll(&world, &mut say);
    world.sleep(secs(1));
    assert!(scan.poll(&world, &mut say).unwrap().is_err());
    world.sleep(secs(1));
    scan.poll(&world, &mut say);
    assert_eq!(world.count("start"), 2);
    world.sleep(secs(28));
    scan.poll(&world, &mut say);
    assert_eq!(
        world.count("scantxoutset"),
        1,
        "one outstanding status call"
    );
    assert_eq!(scan.percent(), None, "progress belonged to the first scan");
    world.status_delay.set(Duration::ZERO);
    scan.poll(&world, &mut say);
    assert_eq!(world.count("scantxoutset"), 2);
    assert!(scan.percent().is_some());
}

#[test]
fn a_progress_reply_read_late_is_no_stall() {
    let world = World::new(4);
    let plans = &world.plans;
    plans.borrow_mut().push_back(plan(3 * HOUR, 0, End::Reply));
    let mut scan = crate::scan::Scan::new(&VAULT, usize::MAX, Limits::FIXED);
    let mut say = |_| ();
    scan.want(&world);
    for wait in [10, 10, 600] {
        world.sleep(secs(wait));
        scan.poll(&world, &mut say);
        world.status_delay.set(secs(1));
    }
    assert_eq!((scan.percent(), scan.stalled()), (Some(0), false));
}

#[test]
fn a_lost_connection_waits_for_the_backend_and_scans_again() {
    let world = World::new(4);
    world
        .plans
        .borrow_mut()
        .push_back(plan(300, 100, End::Drop(100)));
    let mut guardian = Guardian::new(&world);
    guardian.run(101);
    assert_eq!(guardian.state(), SyncState::Stalled);
    // The lost scan still runs: its status is shown, and nothing is installed from it.
    guardian.run(150);
    assert_eq!(guardian.state(), SyncState::Scanning);
    assert!(guardian.refresher.sync().percent.is_some() && world.count("busy") > 2);
    guardian.run(110);
    assert_eq!((world.count("start"), guardian.caches.len()), (2, 0));
    guardian.run(101);
    assert!(guardian.matches_chain());
}

#[test]
fn another_programs_scan_is_waited_for() {
    let world = World::new(4);
    world.launch(plan(2 * HOUR, 0, End::Reply));
    let mut guardian = Guardian::new(&world);
    guardian.run(2 * HOUR);
    let states: Vec<_> = guardian.states.iter().map(|sync| sync.state).collect();
    assert!(states
        .iter()
        .all(|state| matches!(state, SyncState::NeverSynced | SyncState::Scanning)));
    // The retry delay doubles up to one minute.
    let busy = world.count("busy");
    assert!(
        (120..=128).contains(&busy) && world.count("start") == 0,
        "{busy}"
    );
    guardian.run(160);
    assert!(guardian.matches_chain() && world.count("start") == 1);
}

#[test]
fn a_stall_is_reported_and_never_abandoned() {
    let warned = |guardian: &Guardian| {
        let lines = guardian.said.iter();
        lines.filter(|line| line.contains("not advanced")).count()
    };
    let world = World::new(4);
    // Stuck at 5% after 30 minutes. It ends without a result after 2 hours.
    world
        .plans
        .borrow_mut()
        .extend([plan(2 * HOUR, 5, End::Fail), plan(2 * HOUR, 15, End::Reply)]);
    let mut guardian = Guardian::new(&world);
    guardian.run(900);
    assert_eq!(
        (guardian.state(), warned(&guardian)),
        (SyncState::Scanning, 0)
    );
    guardian.run(100);
    assert_eq!(
        (guardian.state(), warned(&guardian)),
        (SyncState::Stalled, 1)
    );
    guardian.run(2 * HOUR - 1_000);
    assert_eq!((world.count("start"), world.count("close")), (1, 0));
    // The next attempt has twice the window, and its valid completion is still taken.
    guardian.run(1_080 + 1_100);
    assert_eq!(
        (guardian.state(), warned(&guardian)),
        (SyncState::Scanning, 1)
    );
    guardian.run(200);
    assert_eq!(
        (guardian.state(), warned(&guardian)),
        (SyncState::Stalled, 2)
    );
    guardian.run(2 * HOUR);
    assert!(guardian.matches_chain() && world.count("start") == 2);

    // Reads that fail now and then break every interval, so they never make a stall.
    let world = World::new(4);
    world
        .plans
        .borrow_mut()
        .push_back(plan(3 * HOUR, 0, End::Reply));
    let mut reads = 0;
    world.fail(move |method, _| {
        reads += u32::from(method == "scantxoutset");
        (method == "scantxoutset" && reads % 50 == 0).then(|| lost().unwrap())
    });
    let mut guardian = Guardian::new(&world);
    guardian.run(3 * HOUR + 2);
    assert_eq!((warned(&guardian), world.count("start")), (0, 1));
    assert!(guardian.matches_chain());
}

#[test]
fn a_scan_that_ends_in_silence_is_started_again() {
    let world = World::new(4);
    world
        .plans
        .borrow_mut()
        .push_back(plan(100, 100, End::Silent));
    let mut guardian = Guardian::new(&world);
    guardian.run(400);
    // Somebody else's scan shows as running and restarts the window.
    world.launch(plan(60, 100, End::Reply));
    guardian.run(600);
    assert_eq!((world.count("start"), world.count("close")), (1, 0));
    guardian.run(90);
    assert_eq!((world.count("start"), world.count("close")), (2, 1));
    assert!(guardian.caches.is_empty());
    guardian.run(100);
    assert!(guardian.matches_chain());
}

/// Run watchtower passes until one that is not behind succeeds.
fn watch(world: &Rc<World>, tower: &mut Watchtower) -> Vec<(usize, Vec<VaultSpend>)> {
    let mut found = vec![];
    for attempt in 0..100 {
        match tower.pass(world, &mut |_| ()) {
            Ok((spends, behind)) => {
                found.push((attempt, spends));
                if !behind {
                    return found;
                }
            }
            Err(error) => assert!(error.unanswered(), "{error}"),
        }
    }
    panic!("the watchtower did not reach the tip");
}

#[test]
fn the_watchtower_starts_near_the_tip_and_commits_each_pass() {
    let world = World::new(20);
    let coin = world.mine(&VAULT, vec![]);
    let theft = pay(&coin, &OTHER);
    world.mine(&OTHER, vec![theft.clone()]);
    for _ in 0..1_000 {
        world.mine(&OTHER, vec![]);
    }
    let coin = world.mine(&VAULT, vec![]);
    let startup = world.chain.borrow().len() as u64 - 1;
    let mut tower = Watchtower::new(&VAULT, startup);
    let theft = pay(&coin, &OTHER);
    world.mine(&OTHER, vec![theft.clone()]);
    let found = watch(&world, &mut tower);
    assert_eq!(found.len(), 2);
    assert_eq!(world.count("getblock ["), 146);
    assert!(found[0].1.is_empty());
    assert_eq!(found[1].1[0].txid, theft.txid_display_hex());
    assert_eq!(
        (found[1].1[0].outpoint.as_str(), found[1].1[0].recovery),
        (coin.as_str(), false)
    );
    // With no new block a pass reads none.
    world.calls.borrow_mut().clear();
    assert_eq!(watch(&world, &mut tower).len(), 1);
    assert_eq!(world.count("getblock ["), 0);

    // An input without its previous output is an error, and the block is read again.
    let coin = world.mine(&VAULT, vec![]);
    world.mine(&OTHER, vec![pay(&coin, &OTHER)]);
    let height = world.chain.borrow().len() - 1;
    let mut bare = world.verbose(height);
    for input in bare["tx"][1]["vin"].as_array_mut().unwrap() {
        assert!(input.as_object_mut().unwrap().remove("prevout").is_some());
    }
    let hash = world.tip();
    world.fail(move |method, params| {
        (method == "getblock" && params[0] == hash).then(|| Ok(bare.clone()))
    });
    assert!(tower.pass(&world, &mut |_| ()).is_err());
    world.fail(|_, _| None);
    assert_eq!(watch(&world, &mut tower)[0].1.len(), 1);
}

#[test]
fn the_watchtower_retries_the_same_range_after_either_parent_link_fails() {
    let world = World::new(5);
    let mut tower = Watchtower::new(&VAULT, 4);
    watch(&world, &mut tower);
    let coin = world.mine(&VAULT, vec![]);
    world.mine(&OTHER, vec![pay(&coin, &OTHER)]);
    for height in [5, 6] {
        let mut block = world.verbose(height);
        block["previousblockhash"] = json!("wrong branch");
        world.fail(move |method, params| {
            (method == "getblock" && params[0] == block["hash"]).then(|| Ok(block.clone()))
        });
        assert!(tower.pass(&world, &mut |_| ()).is_err());
    }
    world.fail(|_, _| None);
    world.calls.borrow_mut().clear();
    assert_eq!(watch(&world, &mut tower)[0].1.len(), 1);
    assert_eq!(world.count("getblock ["), 2);
}

#[test]
fn the_watchtower_goes_back_to_the_fork() {
    let world = World::new(201);
    let mut tower = Watchtower::new(&VAULT, 200);
    watch(&world, &mut tower);
    world.reorg(4, 0);
    for _ in 0..5 {
        world.mine(&OTHER, vec![]);
    }
    world.calls.borrow_mut().clear();
    watch(&world, &mut tower);
    assert_eq!(world.count("getblock ["), 5);
    // Deeper than the cursor remembers: use the lower of startup and the new lookback.
    world.reorg(120, 121);
    world.calls.borrow_mut().clear();
    watch(&world, &mut tower);
    assert_eq!(world.count("getblock ["), 147);

    // The captured tip is replaced while the pass runs: nothing of the pass counts.
    let recovery = world.mine(&VAULT, vec![]);
    let mut spend = pay(&recovery, &OTHER);
    spend.inputs[0].witness = vec![vec![1], vec![], vec![2]];
    world.mine(&OTHER, vec![spend]);
    let (other, mut left) = (Rc::downgrade(&world), 2);
    world.fail(move |method, _| {
        left -= i32::from(method == "getblock");
        if left == 0 && method == "getblockhash" {
            left = -1;
            let world = other.upgrade().unwrap();
            let block = world.chain.borrow_mut().pop().unwrap();
            world.mine(&OTHER, block.txs[1..].to_vec());
        }
        None
    });
    assert!(tower.pass(&world, &mut |_| ()).is_err());
    let found = watch(&world, &mut tower);
    assert_eq!(found[0].1.len(), 1);
    assert!(found[0].1[0].recovery && found[0].1[0].outpoint == recovery);

    // Shorten below the original lookback and confirm a spend in the lowered range.
    let tip = world.chain.borrow().len() - 1;
    world.reorg(tip - 20, 0);
    let coin = world.mine(&VAULT, vec![]);
    world.mine(&OTHER, vec![pay(&coin, &OTHER)]);
    world.calls.borrow_mut().clear();
    let found = watch(&world, &mut tower);
    assert_eq!(world.count("getblock ["), world.chain.borrow().len());
    assert_eq!(found[0].1[0].outpoint, coin);

    // A block arriving above the captured tip belongs to the next pass.
    world.mine(&OTHER, vec![]);
    let shared = Rc::downgrade(&world);
    let mut extended = false;
    world.fail(move |method, _| {
        if method == "getblock" && !std::mem::replace(&mut extended, true) {
            shared.upgrade().unwrap().mine(&OTHER, vec![]);
        }
        None
    });
    assert!(!tower.pass(&world, &mut |_| ()).unwrap().1);
    world.fail(|_, _| None);
    world.calls.borrow_mut().clear();
    watch(&world, &mut tower);
    assert_eq!(world.count("getblock ["), 1);

    // Inject a panic into the final tip comparison, then exercise the production reset hook.
    world.mine(&OTHER, vec![]);
    let at = world.chain.borrow().len() - 1;
    let mut attempts = 0;
    world.fail(move |method, params| {
        if method == "getblockhash" && params[0] == at {
            attempts += 1;
            assert!(attempts < 3, "tip comparison panic");
        }
        None
    });
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tower.pass(&world, &mut |_| ())
    }));
    assert!(panic.is_err());
    tower.reset();
    world.fail(|_, _| None);
    world.calls.borrow_mut().clear();
    watch(&world, &mut tower);
    assert_eq!(world.count("getblock ["), world.chain.borrow().len());
}

/// CNF-89: the captured tip is A, the pass reads B, and A returns for one read of the captured
/// height, the one numbered `returns`. In a range that reaches that height B is then back, so only
/// the hash of the captured tip can refuse the range.
fn returning_fork(blocks: usize, returns: usize) {
    let world = World::new(2);
    let coin = world.mine(&VAULT, vec![]);
    let common = world.chain.borrow().clone();
    for _ in common.len()..blocks {
        world.mine(&OTHER, vec![]);
    }
    let a = world.chain.borrow().clone();
    *world.chain.borrow_mut() = common;
    world.mine(&OTHER, vec![pay(&coin, &OTHER)]);
    while world.chain.borrow().len() < blocks {
        world.mine(&OTHER, vec![]);
    }
    let b = world.chain.replace(a);
    let mut b = Some(b);
    let mut original = None;
    let (shared, mut tip_reads) = (Rc::downgrade(&world), 0);
    world.fail(move |method, params| {
        let world = shared.upgrade().unwrap();
        if method == "getblockhash" {
            if let Some(b) = b.take() {
                original = Some(world.chain.replace(b));
            } else if params[0] == blocks - 1 {
                tip_reads += 1;
                if tip_reads == returns || (blocks <= 144 && tip_reads == returns + 1) {
                    original = original.take().map(|other| world.chain.replace(other));
                }
            }
        }
        None
    });
    let mut tower = Watchtower::new(&VAULT, 2);
    let mut say = |_| ();
    assert!(
        tower.pass(&world, &mut say).is_err(),
        "the fork would publish a spend"
    );
    world.fail(|_, _| None);
    let count = world.count("getblock [");
    let (spends, _) = tower.pass(&world, &mut say).unwrap();
    assert!(spends.is_empty());
    assert_eq!(
        world.count("getblock [") - count,
        blocks.min(144),
        "the cursor had advanced"
    );
}

#[test]
fn a_returning_fork_is_discarded_at_the_captured_tip() {
    // The first read is the scan's own. A pass that proves the range's end before the tip comparison
    // makes the comparison third, one that proves it afterwards makes it second.
    returning_fork(8, 3);
    returning_fork(8, 2);
}

#[test]
fn a_returning_fork_is_discarded_below_the_captured_tip() {
    returning_fork(150, 1);
}

/// The first output of the newest coinbase, which pays no vault.
fn coin_of(world: &World) -> String {
    let chain = world.chain.borrow();
    format!("{}:0", chain.last().unwrap().txs[0].txid_display_hex())
}

/// Run the Operator's real entry point. Returns its lines too.
fn operate(world: &Rc<World>) -> (Result<Inventory, BtcError>, String) {
    operate_with(world, |reader| reader.read())
}

fn operate_with<T>(
    world: &Rc<World>,
    read: impl FnOnce(&mut Reader<Rc<World>>) -> Result<T, BtcError>,
) -> (Result<T, BtcError>, String) {
    let mut said = String::new();
    let script = world.vault.borrow().clone();
    let result = read(&mut Reader {
        backend: world,
        script: &script,
        network: "regtest",
        limits: Limits::FIXED,
        say: &mut |line| said += &(line + "\n"),
        stage: &|_| (),
        meter: None,
    });
    (result, said)
}

/// The scripted median time past of a block. No two blocks share one.
fn median(height: usize) -> u64 {
    1_700_000_000 + 1_000 * height as u64
}

/// Four blocks, then a vault coinbase and a payment to the vault in one block, then two blocks.
/// Returns the world with the outpoints of both coins.
fn funded() -> (Rc<World>, String, String) {
    let world = World::new(4);
    let payment = pay(&coin_of(&world), &VAULT);
    let paid = format!("{}:0", payment.txid_display_hex());
    let mined = world.mine(&VAULT, vec![payment]);
    world.mine(&OTHER, vec![]);
    world.mine(&OTHER, vec![]);
    (world, mined, paid)
}

fn prove(world: &Rc<World>, keep: &str) -> (Result<(Inventory, Evidence), BtcError>, String) {
    operate_with(world, |reader| reader.prove(&|point| point == keep))
}

#[test]
fn each_coin_is_proved_from_its_own_block() {
    let (world, mined, paid) = funded();
    // The tip moves inside the first bracket, and then the proof of a coin fails.
    let (shared, mut moved) = (Rc::downgrade(&world), false);
    world.fail(move |called, _| {
        (called == "getrawtransaction" && !std::mem::replace(&mut moved, true)).then(|| {
            shared.upgrade().unwrap().mine(&OTHER, vec![]);
            missing()
        })
    });
    let (result, said) = prove(&world, &paid);
    let (inventory, evidence) = result.unwrap();
    assert_whole(&world, &inventory);
    assert_eq!(
        (world.count("start"), said.matches("are discarded").count()),
        (1, 1)
    );
    assert_eq!((inventory.anchor.height, evidence.time), (7, median(7)));
    let (coinbase, payment) = (&evidence.proofs[&mined], &evidence.proofs[&paid]);
    // The lock counts from the block before the coin's (`OPR-62`).
    assert_eq!((coinbase.since, payment.since), (median(3), median(3)));
    assert_eq!((coinbase.coinbase, payment.coinbase), (true, false));
    assert_eq!(evidence.parents.len(), 1, "only what was asked for is held");
    let parent = &evidence.parents[paid.split_once(':').unwrap().0];
    let block = &world.chain.borrow()[4];
    assert_eq!(**parent, block.txs[1].serialize_wire());
}

#[test]
fn evidence_that_does_not_fit_refuses_the_whole_inventory() {
    type Change = fn(&World, Value) -> Value;
    let changes: [(&str, Change); 6] = [
        ("getrawtransaction", |world, _| {
            // Another transaction of the same block, with the same output.
            json!(hex::encode(
                world.chain.borrow()[4].txs[0].serialize_wire()
            ))
        }),
        ("getblockheader", |_, mut row| {
            row["confirmations"] = json!(-1);
            row
        }),
        ("getblockheader", |_, mut row| {
            row["mediantime"] = Value::Null;
            row
        }),
        ("getblockheader", |_, mut row| {
            row["height"] = json!(row["height"].as_u64().unwrap() + 1);
            row
        }),
        ("getblockheader", |_, mut row| {
            row["previousblockhash"] = row["hash"].clone();
            row
        }),
        ("getblockheader", |world, mut row| {
            row["hash"] = json!(world.chain.borrow()[1].hash);
            row
        }),
    ];
    for (index, (method, change)) in changes.into_iter().enumerate() {
        let (world, _, paid) = funded();
        let shared = Rc::downgrade(&world);
        world.fail(move |called, params| {
            let world = shared.upgrade().unwrap();
            (called == method).then(|| Ok(change(&world, world.reply(called, params.clone())?)))
        });
        let (result, said) = prove(&world, &paid);
        assert!(result.is_err(), "change {index}");
        assert_eq!((world.count("start"), said.contains("discarded")), (1, false));
    }
    // A scan that states another amount than the creating transaction, which pays the vault.
    let (world, _, paid) = funded();
    let mut inventory = operate(&world).0.unwrap();
    inventory.coins.get_mut(&paid).unwrap().amount += 1;
    let (result, _) = operate_with(&world, |reader| reader.evidence(&inventory, &|_| true));
    assert!(result.is_err());
}

#[test]
fn a_pruned_backend_is_named_before_the_scan_and_when_a_block_is_missing() {
    // Bitcoin Core gives many refusals the same code.
    for (text, missing) in [("Block not available (pruned data)", true), ("Something else", false)] {
        let error = BtcError::Rpc { code: -1, message: text.into() }.in_own_words();
        assert_eq!(error.missing_block(), missing);
        let (world, _, paid) = funded();
        world.fail(move |called, _| (called == "getrawtransaction").then(|| Err(error.clone())));
        let shown = prove(&world, &paid).0.unwrap_err().to_string();
        assert_eq!(shown.contains("is missing there"), missing, "{shown}");
    }
    let (world, _, paid) = funded();
    let shared = Rc::downgrade(&world);
    world.fail(move |called, params| match called {
        "getblockchaininfo" => {
            let mut info = shared.upgrade().unwrap().reply(called, params.clone()).unwrap();
            info["pruned"] = json!(true);
            Some(Ok(info))
        }
        "getrawtransaction" => {
            let message = "Block not available".into();
            Some(Err(BtcError::Rpc { code: -1, message }))
        }
        _ => None,
    });
    let (result, said) = prove(&world, &paid);
    assert!(said.starts_with("warning: this Bitcoin Core is pruned"), "{said}");
    let error = result.unwrap_err().to_string();
    assert!(error.contains("the block at height 4 made a coin of the vault and is missing"), "{error}");
}

fn assert_whole(world: &World, inventory: &Inventory) {
    let coins = inventory.coins.iter();
    let coins = coins.map(|(point, coin)| (point.clone(), (coin.height, coin.amount)));
    assert_eq!(coins.collect::<BTreeMap<_, _>>(), world.coins());
    assert_eq!(inventory.anchor.hash, world.tip());
}

/// Answer calls normally, and once per listed call number run an action before that answer.
fn before(
    world: &Rc<World>,
    method: &'static str,
    at: &'static [usize],
    act: impl Fn(&World) + 'static,
) {
    let (shared, mut seen) = (Rc::downgrade(world), 0);
    world.fail(move |called, _| {
        if called == method {
            seen += 1;
            if at.contains(&seen) {
                act(&shared.upgrade().unwrap());
            }
        }
        None
    });
}

#[test]
fn the_operator_walks_one_scan_to_the_tip() {
    let world = World::new(3);
    let held = world.mine(&VAULT, vec![]);
    world
        .plans
        .borrow_mut()
        .push_back(plan(6 * HOUR, 100, End::Reply));
    before(&world, "scantxoutset", &[60], move |world| {
        let spend = pay(&held, &VAULT);
        let change = format!("{}:0", spend.txid_display_hex());
        world.mine(&VAULT, vec![spend, pay(&change, &OTHER)]);
        for _ in 0..40 {
            world.mine(&OTHER, vec![]);
        }
        world.mine(&VAULT, vec![]);
    });
    let (result, said) = operate(&world);
    assert_whole(&world, &result.unwrap());
    assert_eq!((world.count("start"), world.coins().len()), (1, 2));
    assert!(
        said.contains("scanning: 50%") && said.contains("walked to height 45"),
        "{said}"
    );
}

#[test]
fn the_operator_repeats_only_unanswered_calls() {
    // After a scan every kind of missing answer is repeated in place.
    let faults = [
        BtcError::Network("timed out".into()),
        BtcError::HttpStatus(503, "Work queue depth exceeded".into()),
        BtcError::Rpc {
            code: -28,
            message: "Loading".into(),
        },
    ];
    let stages = [
        "getbestblockhash",
        "getblockhash",
        "getblock",
        "getblockchaininfo",
    ];
    for (method, error) in stages
        .into_iter()
        .flat_map(|stage| faults.clone().map(|e| (stage, e)))
    {
        let world = World::new(4);
        let (shared, mut failed) = (Rc::downgrade(&world), 0);
        world.fail(move |called, _| {
            let world = shared.upgrade().unwrap();
            if world.now.get() < secs(1_100) {
                return None;
            }
            if world.chain.borrow().len() == 4 {
                world.mine(&VAULT, vec![]);
            }
            failed += u32::from(called == method);
            (called == method && failed <= 3).then(|| Err(error.clone()))
        });
        let (result, said) = operate(&world);
        assert_whole(&world, &result.unwrap());
        assert_eq!(
            (world.count("start"), said.matches("no answer").count()),
            (1, 3),
            "{method}"
        );
    }
    // Any other error refuses, and so does a missing answer before the scan.
    for (error, after) in [
        (BtcError::HttpStatus(401, String::new()), 1_100),
        (BtcError::Network("timed out".into()), 0),
    ] {
        let world = World::new(4);
        let shared = Rc::downgrade(&world);
        world.fail(move |called, _| {
            let now = shared.upgrade().unwrap().now.get();
            (now >= secs(after) && called != "scantxoutset").then(|| Err(error.clone()))
        });
        assert!(operate(&world).0.is_err());
    }
}

#[test]
fn the_operator_refuses_bad_blocks() {
    type Edit = fn(&World) -> Vec<u8>;
    let edits: [(Edit, &str); 3] = [
        (
            |world| world.chain.borrow()[2].raw.clone(),
            "does not match its hash",
        ),
        (
            |world| {
                // The deposit is left out and the header stays.
                let block = world.chain.borrow().last().unwrap().clone();
                let mut raw = block.raw[..80].to_vec();
                raw.push(1);
                raw.extend(block.txs[0].serialize_wire());
                raw
            },
            "does not match its hash",
        ),
        (
            |world| {
                let raw = world.chain.borrow().last().unwrap().raw.clone();
                raw[..raw.len() - 1].to_vec()
            },
            "does not decode",
        ),
    ];
    for (edit, reason) in edits {
        let world = World::new(4);
        let shared = Rc::downgrade(&world);
        world.fail(move |called, _| {
            let world = shared.upgrade().unwrap();
            if world.chain.borrow().len() == 4 && world.scan.borrow().is_some() {
                let deposit = pay(&coin_of(&world), &VAULT);
                world.mine(&OTHER, vec![deposit]);
            }
            (called == "getblock").then(|| Ok(json!(hex::encode(edit(&world)))))
        });
        let (result, _) = operate(&world);
        assert!(result.unwrap_err().to_string().contains(reason));
        assert_eq!(world.count("start"), 1);
    }
    // A block that follows another parent, while the inventory's own block is still active.
    let world = World::new(4);
    let shared = Rc::downgrade(&world);
    world.fail(move |called, params| {
        let world = shared.upgrade().unwrap();
        if world.chain.borrow().len() == 4 && world.scan.borrow().is_some() {
            world.mine(&OTHER, vec![]);
            world.mine(&OTHER, vec![]);
        }
        let skips = called == "getblockhash" && params[0] == 4;
        skips.then(|| Ok(json!(world.chain.borrow()[5].hash)))
    });
    let error = operate(&world).0.unwrap_err().to_string();
    assert!(
        error.contains("does not follow the active inventory"),
        "{error}"
    );
}

#[test]
fn new_blocks_never_use_up_the_operators_brackets() {
    // The second best-block read of each bracket sees a new block. Reads: walk, bracket, bracket.
    let world = World::new(4);
    before(&world, "getbestblockhash", &[3, 7, 11, 15], |world| {
        world.mine(&VAULT, vec![]);
    });
    let (result, said) = operate(&world);
    assert_whole(&world, &result.unwrap());
    assert_eq!(
        (world.count("start"), said.matches("are discarded").count()),
        (1, 4)
    );

    // Movement that is reported three times at one tip refuses.
    let world = World::new(4);
    let mut reads = 0;
    world.fail(move |called, _| {
        reads += u32::from(called == "getbestblockhash");
        (called == "getbestblockhash" && reads % 3 == 0).then(|| Ok(json!("ff")))
    });
    let (result, said) = operate(&world);
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("three times at one tip"));
    assert_eq!(
        (world.count("start"), said.matches("are discarded").count()),
        (1, 3)
    );
}

#[test]
fn the_operator_scans_again_only_when_its_block_is_gone() {
    // The scan's own block, a walked block at the same height, and a shorter chain.
    let cases: [(&'static [usize], usize, usize); 3] = [(&[1], 1, 2), (&[3], 1, 1), (&[3], 2, 0)];
    for (at, depth, with) in cases {
        let world = World::new(4);
        let shared = Rc::downgrade(&world);
        let (mut mined, mut reads) = (false, 0);
        world.fail(move |called, _| {
            let world = shared.upgrade().unwrap();
            if !mined && at == [3] && world.scan.borrow().is_some() {
                mined = true;
                world.mine(&VAULT, vec![]);
            }
            reads += usize::from(called == "getbestblockhash");
            if called == "getbestblockhash" && at.contains(&reads) {
                world.reorg(depth, with);
            }
            None
        });
        let (result, said) = operate(&world);
        assert_whole(&world, &result.unwrap());
        assert_eq!(
            (world.count("start"), said.matches("scanning again").count()),
            (2, 1),
            "{said}"
        );
    }
}

#[test]
fn a_lost_or_capped_operator_scan_supplies_nothing() {
    let world = World::new(4);
    world
        .plans
        .borrow_mut()
        .push_back(plan(3_000, 100, End::Drop(500)));
    let (result, said) = operate(&world);
    assert_whole(&world, &result.unwrap());
    assert!(
        said.contains("waiting for a scan: 9") && world.count("start") == 2,
        "{said}"
    );
    // Past 16 MiB the Operator refuses, and a guardian still takes the coins.
    let world = World::new(4);
    world.size.set(40 << 20);
    let error = operate(&world).0.unwrap_err().to_string();
    assert!(error.contains("exceeds bound"), "{error}");
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    assert!(guardian.matches_chain());
}

#[test]
fn a_new_tip_after_the_third_bracket_earns_a_bracket() {
    // OPR-82: "at most three brackets per invocation may open at the same tip".
    let world = World::new(4);
    let (shared, mut reads) = (Rc::downgrade(&world), 0);
    world.fail(move |method, _| {
        if method == "getbestblockhash" {
            reads += 1;
            match reads {
                3 | 6 => return Some(Ok(json!("elsewhere"))),
                9 => {
                    shared.upgrade().unwrap().mine(&VAULT, vec![]);
                }
                _ => {}
            }
        }
        None
    });
    let (result, said) = operate(&world);
    assert_whole(&world, &result.unwrap());
    assert_eq!(
        (world.count("start"), said.matches("are discarded").count()),
        (1, 3)
    );
}

#[test]
fn a_malformed_scan_reply_is_not_a_stopped_scan() {
    for end in [End::Malformed, End::MissingSuccess] {
        let world = World::new(4);
        world.plans.borrow_mut().push_back(plan(1, 100, end));
        let (result, _) = operate(&world);
        assert!(matches!(result, Err(BtcError::Protocol(reason)) if reason.contains("boolean")));
        assert_eq!(world.count("start"), 1);

        world.plans.borrow_mut().push_back(plan(1, 100, end));
        let mut guardian = Guardian::new(&world);
        guardian.run(3);
        assert!(guardian.said.iter().any(|line| line.contains("boolean")));
        guardian.run(102);
        assert!(guardian.matches_chain());
    }
}
