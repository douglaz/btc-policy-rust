//! The vault wallet of whole guardians on a real Bitcoin Core.

use super::*;

/// Sees each call first. It may block, and returns whether the reply is lost.
type Hook = dyn Fn(&str, &Value) -> bool + std::marker::Send + Sync;

/// One Bitcoin Core, and guardians that reach it through a relay with a record of their calls.
struct Bench {
    core: Core,
    federation: Federation,
    calls: Arc<Mutex<Vec<String>>>,
    hook: Arc<Mutex<Arc<Hook>>>,
}

/// Five days ahead, at midnight.
fn later() -> u64 {
    (wall() / 86_400 + 5) * 86_400
}

fn pause() {
    thread::sleep(Duration::from_millis(20));
}

impl Bench {
    /// The vault gets two coins, and the chain then goes on for five days and 160 blocks, so an
    /// import finds them only by its history scans.
    fn prepared(live: usize) -> Option<Self> {
        let core = live_core()?;
        core.mine(101);
        let calls = Arc::<Mutex<Vec<String>>>::default();
        let hook: Arc<Mutex<Arc<Hook>>> = Arc::new(Mutex::new(Arc::new(|_, _| false)));
        let (log, shared, address) = (calls.clone(), hook.clone(), core.address.clone());
        let relay = backend_at(Arc::new(move |path, method, params| {
            let detail = match method {
                "rescanblockchain" => params.to_string(),
                _ if params[0] == "status" => "status".into(),
                _ => String::new(),
            };
            let line = format!("{path} {method}{detail}");
            log.lock().unwrap().push(line);
            let hook = shared.lock().unwrap().clone();
            let lost = hook(method, params);
            let wallet = path.strip_prefix("/wallet/");
            let core =
                BitcoinRpcClient::with_credentials(&address, CORE_USER, CORE_PASSWORD, wallet);
            let reply = core.call(method, params.clone());
            // The bench's own scans can take the one slot, so a refused start does not count.
            if method == "scantxoutset" && params[0] == "start" && reply.is_ok() {
                log.lock().unwrap().push("full scan".into());
            }
            match reply {
                _ if lost => None,
                Err(policy_btc::BtcError::Network(_)) => None,
                Err(policy_btc::BtcError::Rpc { code, .. }) => Some(Err(code)),
                reply => Some(reply.map_err(|_| -1)),
            }
        }));
        let bench = Self {
            federation: Federation::prepared(relay, live, SLACK),
            core,
            calls,
            hook,
        };
        bench.fund(0.1);
        bench.fund(0.1);
        bench.core.mine(1);
        bench.core.call("", "setmocktime", json!([later()]));
        bench.core.mine(160);
        Some(bench)
    }

    fn started(live: usize) -> Option<Self> {
        let bench = Self::prepared(live)?;
        bench.federation.serve();
        bench.at_tip(true);
        Some(bench)
    }

    fn on_call(&self, hook: impl Fn(&str, &Value) -> bool + std::marker::Send + Sync + 'static) {
        *self.hook.lock().unwrap() = Arc::new(hook);
    }

    /// Hold up every call of this method until the returned flag is cleared.
    fn hold(&self, held: &'static str, first: &'static str) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(true));
        let shared = flag.clone();
        self.on_call(move |method, params| {
            let ours = method == held && (first.is_empty() || params[0] == first);
            while ours && shared.load(Ordering::SeqCst) {
                pause();
            }
            false
        });
        flag
    }

    fn fund(&self, coins: f64) {
        let script = &self.federation.vault.script_pubkey;
        self.core.fund(script, coins);
    }

    /// The full scans that Core made for the guardians.
    fn scans(&self) -> usize {
        self.count("full scan")
    }

    fn count(&self, name: &str) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|call| call.ends_with(name)).count()
    }

    fn ranges(&self) -> Vec<String> {
        let calls = self.calls.lock().unwrap();
        let ranges = calls.iter();
        let ranges = ranges.filter_map(|call| call.split_once("rescanblockchain"));
        ranges.map(|(_, range)| range.into()).collect()
    }

    fn tip(&self) -> String {
        let tip = self.core.call("", "getbestblockhash", json!([]));
        tip.as_str().unwrap().into()
    }

    /// The cache at Core's tip, once every guardian has one that its wallet served, or did not. It
    /// holds exactly what a full scan finds.
    #[track_caller]
    fn at_tip(&self, served: bool) -> Arc<Cache> {
        let (tip, rpc) = (self.tip(), self.core.rpc(""));
        let script = hex::encode(&self.federation.vault.script_pubkey);
        let scan = json!(["start", [format!("raw({script})")]]);
        let found = until(20, "a scan slot", || {
            rpc.call("scantxoutset", scan.clone()).ok()
        });
        let row = |coin: &Value| {
            let point = format!("{}:{}", coin["txid"].as_str().unwrap(), coin["vout"]);
            (
                point,
                (coin["amount"].as_f64().unwrap() * 1e8).round() as u64,
            )
        };
        let truth: BTreeMap<_, _> = found["unspents"]
            .as_array()
            .unwrap()
            .iter()
            .map(row)
            .collect();
        let mut last = None;
        for (member, (runtime, ..)) in self.federation.members.iter().enumerate() {
            let cache = until(30, "a cache at the tip", || {
                let cache = runtime.vault_at(&tip)?;
                (runtime.wallet_serving.load(Ordering::SeqCst) == served).then_some(cache)
            });
            assert_eq!(cache.coins, truth);
            assert_eq!(self.federation.health(member).vault_wallet_serving, served);
            last = Some(cache);
        }
        last.unwrap()
    }

    /// Replace the top blocks by one more than there were.
    fn reorg(&self, depth: u64) {
        let tip = self.core.call("", "getblockcount", json!([]));
        let first = tip.as_u64().unwrap() + 1 - depth;
        let first = self.core.call("", "getblockhash", json!([first]));
        self.core.call("", "invalidateblock", json!([first]));
        self.core.mine(depth + 1);
    }
}

#[test]
fn live_bitcoind_the_vault_wallet_serves_every_coin_through_spends_and_a_short_reorg() {
    let Some(bench) = Bench::prepared(2) else {
        return;
    };
    let (core, federation) = (&bench.core, &bench.federation);
    // An immature coinbase output is a coin of the vault too.
    let script = json!([hex::encode(&federation.vault.script_pubkey)]);
    let vault = core.call("", "decodescript", script)["address"].clone();
    core.call("", "generatetoaddress", json!([1, vault]));
    let held = bench.hold("rescanblockchain", "");
    federation.serve();
    until(20, "a history scan", || {
        (!bench.ranges().is_empty()).then_some(())
    });
    // The import is held up. The guardians serve, and one old coin is spent meanwhile.
    let cache = bench.at_tip(false);
    let old = cache
        .coins
        .iter()
        .filter(|(_, amount)| **amount == 10_000_000);
    let old: Vec<_> = old
        .map(|(point, _)| point.split_once(':').unwrap())
        .collect();
    let spend = |index: usize| {
        let (txid, vout) = old[index];
        federation.submit((txid, vout.parse().unwrap(), 10_000_000), NORMAL_PIN);
        until(HOLD + 10, "a Hot spend", || {
            (core.call("", "getrawmempool", json!([])) != json!([])).then_some(())
        });
    };
    spend(0);
    core.mine(1);
    assert_eq!(bench.at_tip(false).coins.len(), 2);
    held.store(false, Ordering::SeqCst);
    assert_eq!(bench.at_tip(true).coins.len(), 2);

    // A listing that gets no reply holds up neither the walk of a new block nor its report.
    let held = bench.hold("listunspent", "");
    core.mine(1);
    bench.at_tip(false);
    held.store(false, Ordering::SeqCst);
    bench.at_tip(true);

    // A deposit, then a block without the spend that waits in the mempool, then one with it.
    bench.fund(0.3);
    core.mine(1);
    assert_eq!(bench.at_tip(true).coins.len(), 3);
    spend(1);
    let to = core.call("miner", "getnewaddress", json!([]));
    core.call("", "generateblock", json!([to, []]));
    assert_eq!(bench.at_tip(true).coins.len(), 3);
    core.mine(1);
    assert_eq!(bench.at_tip(true).coins.len(), 2);
    bench.reorg(3);
    bench.at_tip(true);
    assert_eq!(bench.scans(), 2, "one scan for each guardian");
}

#[test]
fn live_bitcoind_a_reorg_past_the_settled_block_repairs_the_wallet_from_a_new_scan() {
    let Some(bench) = Bench::started(1) else {
        return;
    };
    let asked = bench.count("scantxoutset");
    let held = bench.hold("scantxoutset", "start");
    bench.reorg(12);
    until(30, "the repair's scan", || {
        (bench.count("scantxoutset") > asked).then_some(())
    });
    // Until that scan is published nothing else moves the cache.
    bench.fund(0.3);
    bench.core.mine(1);
    thread::sleep(Duration::from_secs(3));
    let health = bench.federation.health(0);
    assert!(!health.vault_wallet_serving);
    let sync = health.vault_chain_sync.unwrap();
    assert!(!sync.automatic_escape_chain_ready);
    held.store(false, Ordering::SeqCst);
    assert_eq!(bench.at_tip(true).coins.len(), 3);
    assert_eq!(bench.scans(), 2);
}

#[test]
fn live_bitcoind_an_interrupted_import_resumes_after_bitcoin_core_restarts() {
    let Some(mut bench) = Bench::prepared(1) else {
        return;
    };
    // The second range waits here while Bitcoin Core restarts, and then loses its reply.
    let stage = Arc::new(AtomicU64::new(0));
    let shared = stage.clone();
    bench.on_call(move |method, _| {
        if method != "rescanblockchain" || shared.fetch_add(1, Ordering::SeqCst) != 1 {
            return false;
        }
        while shared.load(Ordering::SeqCst) < 100 {
            pause();
        }
        true
    });
    bench.federation.serve();
    until(30, "the second range", || {
        (stage.load(Ordering::SeqCst) == 2).then_some(())
    });
    bench.core.call("", "stop", json!([]));
    bench.core.process.wait().unwrap();
    let binary = std::env::var("BITCOIND_BIN").unwrap_or_else(|_| "bitcoind".into());
    let (folder, address) = (&bench.core.folder.0, &bench.core.address);
    bench.core.process = Core::spawn(&binary, folder, address, later(), RELAY_FEE);
    bench.core.until_up();
    stage.store(100, Ordering::SeqCst);
    bench.at_tip(true);
    let ranges = bench.ranges();
    assert!(!ranges[1..].contains(&ranges[0]), "{ranges:?}");
    assert!(ranges[2..].contains(&ranges[1]), "{ranges:?}");
    assert_eq!(bench.scans(), 1);
}

#[test]
fn live_bitcoind_the_guardian_reloads_refuses_and_rebuilds_its_wallet() {
    let Some(bench) = Bench::started(1) else {
        return;
    };
    let (core, name) = (&bench.core, bench.federation.members[0].0.wallet.name());
    core.call("", "unloadwallet", json!([name]));
    bench.fund(0.3);
    core.mine(1);
    assert_eq!(bench.at_tip(true).coins.len(), 3);

    // A foreign descriptor ends the wallet's service, not the guardian's.
    let foreign = core.call("", "getdescriptorinfo", json!(["raw(51)"]));
    let row = json!([[{"desc": foreign["descriptor"], "timestamp": "now"}]]);
    core.call(name, "importdescriptors", row);
    core.mine(1);
    bench.at_tip(false);

    // The operator deletes the wallet. It is built again from the scan the guardian has.
    core.call("", "unloadwallet", json!([name]));
    let wallets = core.folder.0.join("regtest/wallets");
    std::fs::remove_dir_all(wallets.join(name)).unwrap();
    core.mine(1);
    bench.at_tip(true);
    let info = core.call(name, "getwalletinfo", json!([]));
    assert_eq!(info["private_keys_enabled"], false);
    assert_eq!(bench.scans(), 1);
}

/// The wallet's calls follow the chain alone, whatever PIN came with a request.
#[test]
fn live_bitcoind_both_pin_paths_make_the_same_wallet_calls() {
    // Neither a broadcast nor a Lockdown may come before the block, however busy the machine is.
    LONGER.set(60);
    let observe = |pin| {
        let bench = Bench::started(1)?;
        let cache = bench.at_tip(true);
        let point = cache.coins.keys().next().unwrap();
        let (txid, vout) = point.split_once(':').unwrap();
        let wallet_calls = || -> Vec<String> {
            let calls = std::mem::take(&mut *bench.calls.lock().unwrap());
            let calls = calls
                .iter()
                .filter_map(|call| call.strip_prefix("/wallet/"));
            calls
                .map(|call| call.split_once(' ').unwrap().1.into())
                .collect()
        };
        wallet_calls();
        let coin = (txid, vout.parse().unwrap(), 10_000_000);
        let (_, seen) = bench.federation.submit_at(coin, pin);
        assert!(wallet_calls().is_empty(), "a request caused a wallet call");
        bench.core.mine(1);
        let tip = bench.tip();
        until(30, "the next block", || {
            let runtime = &bench.federation.members[0].0;
            runtime.vault_at(&tip)?;
            runtime.wallet_serving.load(Ordering::SeqCst).then_some(())
        });
        let mut health = bench.federation.health(0);
        assert!(
            wall() < seen + DURESS + LONGER.get(),
            "Lockdown was due too soon"
        );
        assert!(health.vault_wallet_serving);
        health.last_deadline_tick = None;
        Some((wallet_calls(), serde_json::to_string(&health).unwrap()))
    };
    let normal = observe(NORMAL_PIN);
    assert!(normal.as_ref().is_none_or(|(calls, _)| calls.len() > 5));
    assert_eq!(normal, observe(DURESS_PIN));
}
