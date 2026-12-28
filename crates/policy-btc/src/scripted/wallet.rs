//! The descriptor wallet against a scripted Bitcoin Core. As in the real one, a transaction enters the
//! wallet only if it pays the vault or spends a coin that the wallet already knows.

use super::*;
use crate::wallet::Importer;

#[derive(Default)]
pub(super) struct CoreWallet {
    exists: bool,
    label: Option<String>,
    /// When its descriptors were registered. Every block here has time zero.
    time: u64,
    descriptors: Vec<String>,
    /// Each known transaction and the block it was last seen in.
    known: BTreeMap<String, (String, BitcoinTx)>,
}

impl CoreWallet {
    pub(super) fn connect(&mut self, block: &Block) {
        let vault = format!("raw({})", hex::encode(VAULT));
        if !self.descriptors.iter().any(|held| held.starts_with(&vault)) {
            return;
        }
        for tx in &block.txs {
            let ours = |input: &TxInput| {
                let made = self.known.get(&input_txid(input));
                made.is_some_and(|(_, made)| {
                    made.outputs[input.prev_vout as usize].script_pubkey == VAULT
                })
            };
            let pays = tx.outputs.iter().any(|out| out.script_pubkey == VAULT);
            if pays || tx.inputs.iter().any(ours) {
                let row = (block.hash.clone(), tx.clone());
                self.known.insert(tx.txid_display_hex(), row);
            }
        }
    }

    fn markers(&self) -> usize {
        self.descriptors
            .iter()
            .filter(|held| held.starts_with("raw(6a"))
            .count()
    }
}

impl World {
    pub(super) fn wallet_reply(&self, method: &str, params: &Value) -> Result<Value, BtcError> {
        let refuse = |code| {
            let message = "refused".into();
            Err(BtcError::Rpc { code, message })
        };
        let (chain, mut wallet) = (self.chain.borrow(), self.wallet.borrow_mut());
        let active = |hash: &String| chain.iter().any(|block| block.hash == *hash);
        let spent = |point: &str, wallet: &CoreWallet| {
            let mut inputs = wallet.known.values().flat_map(|(_, tx)| &tx.inputs);
            inputs.any(|input| super::point(input) == point)
        };
        Ok(match method {
            "getdescriptorinfo" => {
                json!({"descriptor": format!("{}#sum", params[0].as_str().unwrap())})
            }
            "deriveaddresses" => json!(["vault"]),
            "getblockheader" => json!({"time": 0}),
            "gettxout" => {
                let point = format!("{}:{}", params[0].as_str().unwrap(), params[1]);
                drop((chain, wallet));
                let coin = self.coins().get(&point).copied();
                coin.map_or(Value::Null, |(_, amount)| {
                    json!({"value": amount as f64 / 1e8, "scriptPubKey": {"hex": hex::encode(VAULT)}})
                })
            }
            "createwallet" => {
                wallet.exists = true;
                Value::Null
            }
            _ if !wallet.exists => return refuse(-18),
            "getwalletinfo" => json!({"private_keys_enabled": false, "descriptors": true,
                "scanning": false, "lastprocessedblock":
                    {"height": chain.len() - 1, "hash": chain.last().unwrap().hash}}),
            "getaddressinfo" => json!({"labels": wallet.label.iter().collect::<Vec<_>>()}),
            "setlabel" => {
                wallet.label = Some(params[1].as_str().unwrap().into());
                Value::Null
            }
            "listdescriptors" => {
                let row = |held: &String| json!({"desc": held, "timestamp": wallet.time});
                json!({"descriptors": wallet.descriptors.iter().map(row).collect::<Vec<_>>()})
            }
            "importdescriptors" => {
                let row = &params[0][0];
                wallet
                    .descriptors
                    .push(row["desc"].as_str().unwrap().into());
                if let Some(label) = row["label"].as_str() {
                    wallet.label = Some(label.into());
                }
                json!([{"success": true}])
            }
            "rescanblockchain" => {
                let (first, last) = (params[0].as_u64().unwrap(), params[1].as_u64().unwrap());
                for block in &chain[first as usize..=last as usize] {
                    wallet.connect(block);
                }
                json!({"start_height": first, "stop_height": last})
            }
            "listunspent" => {
                let mut rows = vec![];
                for (txid, (hash, tx)) in &wallet.known {
                    for (vout, out) in tx.outputs.iter().enumerate() {
                        let hidden = spent(&format!("{txid}:{vout}"), &wallet);
                        if active(hash) && out.script_pubkey == VAULT && !hidden {
                            rows.push(json!({"txid": txid, "vout": vout,
                                "amount": out.amount as f64 / 1e8,
                                "scriptPubKey": hex::encode(VAULT)}));
                        }
                    }
                }
                json!(rows)
            }
            "listlockunspent" => json!([]),
            "listsinceblock" => {
                let open = wallet.known.iter().filter(|(_, (hash, _))| !active(hash));
                let open = open
                    .map(|(txid, _)| json!({"txid": txid, "category": "send", "confirmations": 0}));
                json!({"transactions": open.collect::<Vec<_>>(),
                    "lastblock": chain.last().unwrap().hash})
            }
            "gettransaction" => {
                let (_, tx) = &wallet.known[params[0].as_str().unwrap()];
                let inputs = tx.inputs.iter();
                let inputs =
                    inputs.map(|input| json!({"txid": input_txid(input), "vout": input.prev_vout}));
                json!({"decoded": {"vin": inputs.collect::<Vec<_>>()}})
            }
            other => panic!("unexpected call {other}"),
        })
    }

    fn ranges(&self) -> Vec<String> {
        let calls = self.calls.borrow();
        let ranges = calls.iter();
        let ranges = ranges.filter_map(|call| call.strip_prefix("rescanblockchain "));
        ranges.map(str::to_owned).collect()
    }
}

/// A chain of 402 blocks with two vault coins far below the settled block. One is spent just above
/// that block. Returns it. The older of the two alone sets the birthday.
fn old_coins(spent_is_older: bool) -> (Rc<World>, String) {
    let world = World::new(50);
    let coins = [world.mine(&VAULT, vec![]), world.mine(&VAULT, vec![])];
    let spent = coins[usize::from(!spent_is_older)].clone();
    for _ in 0..340 {
        world.mine(&OTHER, vec![]);
    }
    world.mine(&OTHER, vec![pay(&spent, &OTHER)]);
    for _ in 0..9 {
        world.mine(&OTHER, vec![]);
    }
    (world, spent)
}

fn importer(guardian: &Guardian) -> Importer<Call> {
    Importer::new(Arc::clone(&guardian.wallet), Limits::FIXED)
}

impl Guardian {
    /// Work and refresh in turn until nothing is due.
    #[track_caller]
    fn import(&mut self) {
        let (mut importer, mut idle) = (importer(self), 0);
        for _ in 0..20 {
            let worked = importer.pass(&self.world, &mut |line| self.said.push(line));
            idle = if worked { 0 } else { idle + 1 };
            self.pass();
            if idle == 2 {
                return;
            }
        }
        panic!("the wallet work did not end: {:?}", self.said.last());
    }

    fn served(&self) -> bool {
        self.matches_chain() && self.served
    }
}

#[test]
fn the_wallet_serves_only_a_history_proved_from_its_birthday() {
    let (world, spent) = old_coins(true);
    let mut guardian = Guardian::new(&world);
    // A first build waits for the cache's own scan.
    guardian.import();
    assert_eq!(world.count("importdescriptors"), 0);
    guardian.run(102);
    // The remaining old coin is spent in a block that connects while the history is scanned.
    let left = world.coins().into_keys().next().unwrap();
    let (shared, mut ranges) = (Rc::downgrade(&world), 0);
    world.fail(move |method, _| {
        ranges += u32::from(method == "rescanblockchain");
        if method == "rescanblockchain" && ranges == 1 {
            let world = shared.upgrade().unwrap();
            assert_eq!(world.wallet.borrow().markers(), 0);
            world.mine(&VAULT, vec![pay(&left, &OTHER)]);
        }
        None
    });
    guardian.import();
    assert!(guardian.served(), "{:?}", guardian.said);
    assert_eq!(world.ranges(), ["[50,193]", "[194,337]", "[338,402]"]);
    assert_eq!(
        (world.count("start"), world.wallet.borrow().markers()),
        (1, 1)
    );

    // The reorganization keeps the settled block and brings both old coins back.
    world.fail(|_, _| None);
    world.reorg(11, 12);
    guardian.run(3);
    guardian.import();
    assert!(guardian.served() && guardian.caches.last().unwrap().coins.contains_key(&spent));
    assert_eq!(
        (world.count("start"), world.wallet.borrow().markers()),
        (1, 1)
    );
}

#[test]
fn a_replaced_settled_block_latches_a_repair_that_only_a_new_scan_starts() {
    let (world, _) = old_coins(true);
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    guardian.import();
    assert!(guardian.served());
    world.reorg(14, 15);
    guardian.pass();
    importer(&guardian).pass(&world, &mut |_| ());
    let before = guardian.caches.len();
    guardian.run(50);
    world.mine(&VAULT, vec![]);
    guardian.run(49);
    // The scan ends, and its block cannot be checked for a while. That asks for no other scan.
    world.fail(|method, _| (method == "getblockhash").then(|| lost().unwrap()));
    guardian.run(3);
    world.fail(|_, _| None);
    assert_eq!((guardian.caches.len(), world.count("start")), (before, 2));
    let mut idle = importer(&guardian);
    assert!(!idle.pass(&world, &mut |_| ()), "no repair before its scan");
    guardian.run(5);
    assert!(guardian.matches_chain() && !guardian.served());
    // A failed repair keeps the latch and the scan.
    let mut failures = 3;
    world.fail(move |method, _| {
        let fails = method == "importdescriptors" && failures > 0;
        failures -= u32::from(fails);
        fails.then(|| lost().unwrap())
    });
    guardian.import();
    assert!(guardian.served(), "{:?}", guardian.said);
    assert_eq!(
        (world.count("start"), world.wallet.borrow().markers()),
        (2, 2)
    );
}

#[test]
fn an_interrupted_import_goes_on_from_what_the_wallet_holds() {
    let (world, _) = old_coins(false);
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    world.fail(|method, params| {
        (method == "rescanblockchain" && params[0] == 194)
            .then(|| Ok(json!({"start_height": 194, "stop_height": 200})))
    });
    let mut first = importer(&guardian);
    first.pass(&world, &mut |_| ());
    assert_eq!(world.wallet.borrow().markers(), 0);
    guardian.pass();
    assert!(!guardian.served());

    // A new worker repeats only the short range. The reply to its marker is lost.
    world.calls.borrow_mut().clear();
    let shared = Rc::downgrade(&world);
    world.fail(move |method, params| {
        let desc = params[0][0]["desc"].as_str().unwrap_or_default();
        let marker = method == "importdescriptors" && desc.starts_with("raw(6a");
        marker.then(|| {
            let world = shared.upgrade().unwrap();
            world.wallet.borrow_mut().descriptors.push(desc.into());
            lost().unwrap()
        })
    });
    // Core could still skip a new block, so the wallet waits for the chain's time.
    world.wallet.borrow_mut().time = 7_201;
    importer(&guardian).pass(&world, &mut |_| ());
    assert_eq!(world.wallet.borrow().markers(), 0);
    world.wallet.borrow_mut().time = 7_200;
    guardian.import();
    assert!(guardian.served(), "{:?}", guardian.said);
    assert_eq!(world.ranges(), ["[194,337]", "[338,401]"]);
    assert_eq!(world.wallet.borrow().markers(), 1);

    // An import whose settled block was replaced asks for a scan of its own.
    let (world, _) = old_coins(false);
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    world.fail(|method, _| (method == "rescanblockchain").then(|| lost().unwrap()));
    importer(&guardian).pass(&world, &mut |_| ());
    world.reorg(14, 15);
    world.fail(|_, _| None);
    guardian.import();
    guardian.run(103);
    guardian.import();
    assert!(guardian.served(), "{:?}", guardian.said);
    assert_eq!(world.count("start"), 2);
}

#[test]
fn a_new_guardian_repairs_the_wallet_that_an_earlier_one_left() {
    let (world, _) = old_coins(true);
    let mut earlier = Guardian::new(&world);
    earlier.run(102);
    earlier.import();
    assert!(earlier.served());
    world.reorg(14, 15);

    // The new guardian's cache is already above a slow scan when it finds the stale marker.
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    world.mine(&OTHER, vec![]);
    world.fail(|method, _| (method == "getblock").then(|| lost().unwrap()));
    guardian.pass();
    world.fail(|_, _| None);
    world.mine(&VAULT, vec![]);
    guardian.pass();
    assert!(guardian.matches_chain());
    let held = guardian.caches.last().unwrap().anchor.height;
    guardian.import();
    guardian.run(98);
    assert_eq!(guardian.caches.last().unwrap().anchor.height, held);
    let publications = guardian.caches.len();
    guardian.run(5);
    // The scan replaced the higher cache, and the walk went on from there.
    assert_eq!(guardian.caches[publications].anchor.height, held - 1);
    guardian.import();
    assert!(guardian.served(), "{:?}", guardian.said);
    assert_eq!(
        (world.count("start"), world.wallet.borrow().markers()),
        (3, 2)
    );
}

#[test]
fn an_answer_that_comes_during_a_failed_walk_needs_no_scan() {
    let (world, _) = old_coins(true);
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    guardian.import();
    // The first failed walk uses up the one wait for the wallet.
    world.mine(&VAULT, vec![]);
    world.fail(|method, _| (method == "getblock").then(|| lost().unwrap()));
    guardian.pass();
    world.mine(&VAULT, vec![]);
    let (mut worker, shared) = (importer(&guardian), Rc::downgrade(&world));
    world.fail(move |method, _| {
        (method == "getblock").then(|| {
            let world = shared.upgrade().unwrap();
            while worker.pass(&world, &mut |_| ()) {}
            lost().unwrap()
        })
    });
    guardian.pass();
    assert!(guardian.served(), "{:?}", guardian.said);
    assert_eq!((guardian.state(), world.count("start")), (SyncState::Ready, 1));
}

#[test]
fn a_wallet_that_does_not_answer_holds_up_no_walk_and_is_asked_ever_less_often() {
    let (world, _) = old_coins(true);
    let mut guardian = Guardian::new(&world);
    guardian.run(102);
    guardian.import();
    assert!(guardian.served());
    // One refresh reaches the new tip without a word from the wallet.
    world.mine(&VAULT, vec![]);
    guardian.pass();
    assert!(guardian.matches_chain() && !guardian.served());
    // The late answer changes the report and not the cache.
    let caches = guardian.caches.len();
    guardian.import();
    assert_eq!((guardian.served(), guardian.caches.len()), (true, caches));

    // A block that cannot be read needs no scan while the wallet can answer.
    world.mine(&VAULT, vec![]);
    world.fail(|method, _| (method == "getblock").then(|| lost().unwrap()));
    guardian.pass();
    guardian.import();
    assert_eq!((guardian.served(), world.count("start")), (true, 1));

    // It has one refresh for that, whatever the tip does meanwhile.
    for scans in [1, 2] {
        world.mine(&VAULT, vec![]);
        guardian.pass();
        assert_eq!(world.count("start"), scans);
    }

    // The wallet imports well and never lists its coins.
    world.fail(|method, _| (method == "listunspent").then(|| lost().unwrap()));
    world.mine(&VAULT, vec![]);
    guardian.pass();
    let (asked, end) = (world.count("listunspent"), world.now.get() + secs(600));
    let mut worker = importer(&guardian);
    let mut said = vec![];
    while world.now.get() < end {
        worker.pass(&world, &mut |line| said.push(line));
    }
    said.retain(|line| line.starts_with("WARNING"));
    assert_eq!(said.len(), 1, "one cause, one warning");
    let asked = world.count("listunspent") - asked;
    assert!((10..20).contains(&asked), "{asked} listings in ten minutes");
}
