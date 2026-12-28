//! The guardian's background duties (`STO-13`): the Lockdown deadline driver, the refresher of the
//! vault-coin cache, the builder of its descriptor wallet and the watchtower. Each has its own
//! thread, so none waits for another, and none makes a backend call while it holds the policy state.

use super::*;
use policy_btc::chain::{Refresher, Watchtower};
use policy_btc::wallet::Importer;
use std::panic::{catch_unwind, AssertUnwindSafe};

const REFRESH: Duration = Duration::from_secs(1);
const WATCH: Duration = Duration::from_secs(10);

/// Prints each message once until another one comes, so a lasting fault does not fill the log.
#[derive(Default)]
struct Voice {
    last: String,
    told: bool,
}

impl Voice {
    fn say(&mut self, text: String) {
        if text != self.last {
            (self.last, self.told) = (text, false);
        }
        self.repeat();
    }

    /// Print the last message if the full log dropped it. Its cause can last without a new one.
    fn repeat(&mut self) {
        self.told = self.told || self.last.is_empty() || log::ERR.say(self.last.clone());
    }
}

impl Runtime {
    /// Latch Lockdown at its deadline whatever the backend does. Ends once the guardian is
    /// poisoned, which leaves a stale heartbeat beside the latch.
    pub(super) fn drive_deadline(&self) {
        let mut next = Instant::now();
        while self.deadline_tick() {
            next = (next + Duration::from_secs(1)).max(Instant::now());
            thread::sleep(next.saturating_duration_since(Instant::now()));
        }
    }

    pub(super) fn deadline_tick(&self) -> bool {
        if self.poisoned() {
            return false;
        }
        self.heartbeat.fetch_max(wall() / 10 * 10, Ordering::AcqRel);
        // A tick that cannot be decided, or a state that a panic left behind, would let the
        // deadline pass unseen. Either fails closed.
        let (mut state, broken) = match self.state.lock() {
            Ok(state) => (state, false),
            Err(broken) => (broken.into_inner(), true),
        };
        let command = self.command("tick");
        if broken || state.apply(&command, true).is_err() {
            state.poison(&command);
        }
        true
    }

    pub(super) fn refresh(&self) {
        let mut voice = Voice::default();
        let mut refresher = Refresher::new(Arc::clone(&self.wallet), self.limits);
        let mut shown = None;
        loop {
            let mut publish = |sync: ChainSync, cache: Option<&Arc<Cache>>, served: bool| {
                let mut vault = self.vault.lock().expect("vault cache");
                self.wallet_serving.store(served, Ordering::Release);
                *vault = cache.cloned();
                drop(vault);
                self.sync.store(sync.pack(), Ordering::Release);
            };
            voice.repeat();
            let pass = catch_unwind(AssertUnwindSafe(|| {
                refresher.pass(&self.rpc, &mut publish, &mut |text| voice.say(text))
            }));
            let behind = match pass {
                Ok((spends, behind)) => {
                    self.spends.lock().expect("vault spends").extend(spends);
                    behind
                }
                Err(_) => {
                    refresher = Refresher::new(Arc::clone(&self.wallet), self.limits);
                    publish(refresher.sync(), None, false);
                    false
                }
            };
            let sync = refresher.sync();
            if shown.replace(sync.state) != Some(sync.state) {
                voice.say(match VaultChainSync::from(sync).warning() {
                    Some(warning) => format!("WARNING: {warning}"),
                    None => "the vault's coins are at the chain tip".into(),
                });
            }
            if !behind {
                thread::sleep(REFRESH);
            }
        }
    }

    /// Create, import, repair and read the descriptor wallet. The work can take hours, so nothing
    /// waits for it, and it reads no PIN, request or Lockdown state.
    pub(super) fn import(&self) {
        let mut voice = Voice::default();
        let mut importer = Importer::new(Arc::clone(&self.wallet), self.limits);
        loop {
            voice.repeat();
            let pass = catch_unwind(AssertUnwindSafe(|| {
                importer.pass(&self.rpc, &mut |text| voice.say(text))
            }));
            if !matches!(pass, Ok(true)) {
                self.wallet.pause(REFRESH);
            }
        }
    }

    pub(super) fn watch(&self) {
        let script = &self.checked.vault.script.script_pubkey;
        let mut voice = Voice::default();
        let mut tower = Watchtower::new(script, self.startup_height);
        while !self.state.is_poisoned() {
            voice.repeat();
            let pass = catch_unwind(AssertUnwindSafe(|| {
                let authorized = {
                    let mut state = self.state();
                    state.unstored = state.unstored.take().filter(|error| {
                        !log::ERR.say(format!(
                            "WARNING: the Lockdown attribute was not stored: {error}"
                        ))
                    });
                    Arc::clone(&state.authorized)
                };
                let (spends, behind) = tower
                    .pass(&self.rpc, &mut |text| voice.say(text))
                    .map_err(|err| err.to_string())?;
                self.record(&spends, Some(&authorized)).map(|()| behind)
            }));
            let behind = match pass {
                Ok(Ok(behind)) => behind,
                Ok(Err(err)) => {
                    voice.say(format!("the watchtower retries its unfinished pass: {err}"));
                    false
                }
                Err(_) => {
                    tower.reset();
                    false
                }
            };
            if !behind {
                thread::sleep(WATCH);
            }
        }
    }

    pub(super) fn release(&self) {
        let mut mempool = MempoolRead::default();
        let mut voice = Voice::default();
        while !self.poisoned() {
            voice.repeat();
            if let Ok(Err(error)) =
                catch_unwind(AssertUnwindSafe(|| self.release_pass(&mut mempool)))
            {
                voice.say(format!("release work will be retried: {error}"));
            }
            thread::sleep(RETRY);
        }
    }

    /// Alert on vault spends this guardian never accepted (`WTC-17`, `WTC-18`), then settle the
    /// candidates that confirmed.
    pub(super) fn record(&self, spends: &[VaultSpend], authorized: Option<&History>) -> Result<()> {
        if spends.is_empty() {
            return Ok(());
        }
        let script = hex::encode(&self.checked.vault.script.script_pubkey);
        let mut state = self.state();
        for (spend, authorized) in spends.iter().filter_map(|spend| Some((spend, authorized?))) {
            let kind = if spend.recovery {
                "RECOVERY_PATH_SPEND"
            } else if !authorized.contains_key(&spend.txid) {
                "UNRECOGNIZED_SPEND"
            } else {
                continue;
            };
            let key = (spend.txid.clone(), spend.outpoint.clone());
            if state.alert_keys.insert(key) {
                state
                    .alerts
                    .push(json!({"kind": kind, "spend_txid": spend.txid,
                    "outpoint": spend.outpoint, "script": script}));
            }
        }
        let spent = spends
            .iter()
            .map(|spend| (spend.outpoint.clone(), spend.txid.clone()))
            .collect();
        self.defeat(&mut state, &spent)?;
        let escapes: Vec<_> = state
            .candidates
            .iter()
            .filter(|(_, candidate)| candidate.is_escape)
            .filter(|(_, candidate)| {
                let txid = candidate.spend.tx.txid_display_hex();
                spends.iter().any(|spend| spend.txid == txid)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in escapes {
            self.mark_settled(&mut state, &id, "settle")?;
        }
        Ok(())
    }

    /// `/healthz` reads published values only. It takes no lock and makes no backend call.
    pub(super) fn health(&self) -> Health {
        let tick = self.heartbeat.load(Ordering::Acquire);
        let row = |(member, link): (usize, &Link)| {
            let failing = link.failing_since.load(Ordering::Acquire);
            PeerRow {
                member: member as u16,
                ok: failing == 0,
                failing_since: (failing > 0).then_some(failing),
            }
        };
        Health {
            serving: true,
            locked_down: self.locked.load(Ordering::Acquire),
            last_deadline_tick: (tick > 0).then_some(tick),
            generation_claimed: true,
            vault_wallet_serving: self.wallet_serving.load(Ordering::Acquire),
            vault_chain_sync: Some(ChainSync::unpack(self.sync.load(Ordering::Acquire)).into()),
            peers: matches!(self.network, Network::Routable { .. }).then(|| {
                let links = self.links.iter().enumerate();
                links
                    .filter(|(member, _)| *member != usize::from(self.local))
                    .map(row)
                    .collect()
            }),
        }
    }
}
