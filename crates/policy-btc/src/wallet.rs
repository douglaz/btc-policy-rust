//! The guardian's watch-only descriptor wallet in its own Bitcoin Core (`WTC-6` to `WTC-9`).
//!
//! The wallet holds no key. It watches the vault's script through the `raw(<script>)` descriptor
//! that the full scan uses. An import has stages, and each attempt goes on from what the wallet
//! itself records: the plan, the registered descriptor, the history proved in ranges of at most 144
//! blocks, and an inert completion marker. The plan and its checkpoints are the label of the
//! vault's address, so they live and die with the wallet and are not among its descriptors.
//!
//! [`Importer`] does this work on a thread of its own, and then reads the finished wallet there for
//! the cache refresher, which never waits for it. They meet in [`VaultWallet`], whose lock is never
//! held during a backend call.

use crate::chain::{bad, outpoint, vault_blocks, Anchor, Cache, SCAN_LIMIT};
use crate::rev5::sats;
use crate::scan::{text, Backend, Backoff, Limits, Pending, Scan, Work};
use crate::BtcError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// How far below the scan's block an import settles.
const SETTLED: u64 = 10;
/// The longest history range of one call.
const RANGE: u64 = 144;
/// Core follows and catches up on blocks whose time is at most this far below its descriptor's.
const GRACE: u64 = 7200;
const CHECKPOINTS: usize = 16;
const PLAN: &str = "btc-policy-rust-import/1";
/// `OP_RETURN`, a push of 60 bytes, and a tag.
const MARKER: &str = "6a3c42505657";

type Result<T> = std::result::Result<T, BtcError>;

/// What the wallet work needs of a full scan: its block, and the lowest height of a coin it found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seed {
    pub anchor: Anchor,
    pub lowest: Option<u64>,
}

/// What an import without a plan waits for.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Need {
    #[default]
    Nothing,
    /// The next full scan that the cache needs (`WTC-9`: a first build starts none).
    Seed,
    /// A full scan of its own.
    Scan,
}

#[derive(Default)]
struct Shared {
    /// A repair is due, and no wallet read replaces the cache.
    latched: bool,
    /// From the latch until its scan is published, nothing else moves the cache.
    replace: bool,
    need: Need,
    /// The last published scan. It stays, so that a deleted wallet can be built again.
    seed: Option<Seed>,
    /// The wallet is complete, with its history proved through this block.
    proved: Option<Anchor>,
    /// The tip at which the refresher wants the coins, until the wallet has answered for it.
    asked: Option<Anchor>,
    answer: Option<Cache>,
}

impl Shared {
    fn latch(&mut self) {
        *self = Self {
            latched: true,
            replace: true,
            ..Self::default()
        };
    }
}

/// The name and contents of one guardian's wallet, and the state of its work.
pub struct VaultWallet {
    name: String,
    owner: String,
    pub(crate) script: String,
    shared: Mutex<Shared>,
    bell: Condvar,
    /// The causes that were told since the wallet last answered whole.
    told: Mutex<BTreeSet<String>>,
}

struct Marker {
    settled: Anchor,
    birthday: u64,
}

/// What the wallet holds: when the vault's descriptor was registered, if it was, and the markers.
struct Held {
    since: Option<u64>,
    markers: Vec<Marker>,
}

impl Held {
    /// Whether a marker that covers this birthday has an active anchor.
    fn covers(&self, backend: &impl Backend, birthday: u64) -> Result<bool> {
        for marker in &self.markers {
            if marker.birthday <= birthday && marker.settled.active(backend)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

enum Outcome {
    /// The import is complete, with the history proved through this block.
    Ready(Anchor),
    Unplanned(Need),
    Coins(Cache),
    /// The tip moved, which says nothing about the wallet.
    Moved,
    /// The wallet holds markers and none of their blocks is active.
    Unseated,
}

fn le(value: u64) -> String {
    hex::encode((value as u32).to_le_bytes())
}

fn number(hex: &str) -> Option<u64> {
    let bytes = hex::decode(hex).ok()?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?).into())
}

fn reversed(hash: &str) -> Option<String> {
    let mut bytes = hex::decode(hash).ok()?;
    bytes.reverse();
    Some(hex::encode(bytes))
}

impl VaultWallet {
    pub fn new(vault: &[u8; 32], member: u16, script: &[u8]) -> Self {
        let digest = Sha256::new()
            .chain_update(b"btc-policy/vault-wallet/v1")
            .chain_update(vault)
            .chain_update(u32::from(member).to_le_bytes())
            .chain_update(script)
            .finalize();
        let owner = hex::encode(&digest[..16]);
        Self {
            name: format!("btc-policy-vault-{owner}"),
            owner,
            script: hex::encode(script),
            shared: Mutex::default(),
            bell: Condvar::new(),
            told: Mutex::default(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().expect("vault wallet state")
    }

    /// Ask for the coins at this tip. Whether a usable wallet has only now heard of it, or has just
    /// answered.
    pub(crate) fn ask(&self, tip: &Anchor) -> bool {
        let mut shared = self.shared();
        if (shared.answer.as_ref()).is_some_and(|cache| cache.anchor == *tip) {
            return true;
        }
        if shared.asked.as_ref() == Some(tip) {
            return false;
        }
        shared.asked = Some(tip.clone());
        self.bell.notify_one();
        shared.proved.is_some()
    }

    /// The coins that the wallet listed at exactly this tip. An older answer is dropped.
    pub(crate) fn answer(&self, tip: &Anchor) -> Option<Cache> {
        let answer = self.shared().answer.take();
        answer.filter(|cache| cache.anchor == *tip)
    }

    /// Pause the wallet work for so long, or until the refresher asks for a new tip.
    pub fn pause(&self, time: Duration) {
        drop(self.bell.wait_timeout(self.shared(), time));
    }

    /// Only a new full scan may move the cache.
    pub(crate) fn replacing(&self) -> bool {
        self.shared().replace
    }

    pub(crate) fn wants_scan(&self) -> bool {
        let shared = self.shared();
        shared.replace || shared.need == Need::Scan
    }

    /// Hand a scan to the wallet work, once the cache has been published. A repair takes only a
    /// scan that replaced the cache.
    pub(crate) fn offer(&self, seed: Seed, installed: bool) {
        let mut shared = self.shared();
        if shared.replace && !installed {
            return;
        }
        shared.seed = Some(seed);
        shared.replace = false;
        shared.need = Need::Nothing;
    }

    fn told(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.told.lock().expect("vault wallet warnings")
    }

    /// Warn of each cause once, until the wallet answers whole. `say` returns false when it could
    /// not take the line.
    pub fn warn(&self, error: &BtcError, say: impl FnOnce(String) -> bool) {
        let mut told = self.told();
        let cause = error.to_string();
        if !told.contains(&cause)
            && say(format!(
                "WARNING: the wallet {} cannot be used now ({cause}): the vault's coins come from \
                 scans and blocks until it can",
                self.name
            ))
        {
            told.insert(cause);
        }
    }

    /// `WTC-3`'s startup probe: whether Bitcoin Core can hold the wallet. It makes quick calls
    /// only, so it creates a missing wallet and leaves an unloaded one to the wallet work.
    pub fn probe(&self, backend: &impl Backend) -> Result<()> {
        let backend = backend.wallet(&self.name);
        let Some(refusal) = self.create(&backend)? else {
            return Ok(());
        };
        let known = backend.quick("listwalletdir", json!([]))?;
        let mut names = known["wallets"].as_array().into_iter().flatten();
        if names.any(|row| row["name"] == *self.name) {
            return Ok(());
        }
        Err(refusal)
    }

    /// Create the wallet unless it is loaded: no private keys, blank, descriptors, and not loaded
    /// when Bitcoin Core starts. Returns Core's refusal of a name whose wallet can exist unloaded.
    fn create(&self, backend: &impl Backend) -> Result<Option<BtcError>> {
        match backend.quick("getwalletinfo", json!([])) {
            Err(BtcError::Rpc { code: -18, .. }) => {}
            other => return other.map(|_| None),
        }
        let params = json!([self.name, true, true, "", false, true, false]);
        match backend.quick("createwallet", params) {
            Err(error @ BtcError::Rpc { code: -4, .. }) => Ok(Some(error)),
            other => other.map(|_| None),
        }
    }

    fn descriptor(&self) -> String {
        format!("raw({})", self.script)
    }

    fn marker(&self, plan: &Plan) -> Result<String> {
        let hash = reversed(&plan.settled.hash).ok_or_else(|| bad("invalid block hash"))?;
        let (height, birthday) = (le(plan.settled.height), le(plan.birthday));
        Ok(format!(
            "raw({MARKER}{}{height}{hash}{birthday})",
            self.owner
        ))
    }

    fn read_marker(&self, script: &str) -> Option<Marker> {
        let body = script.strip_prefix(MARKER)?.strip_prefix(&self.owner)?;
        if body.len() != 80 || !body.is_ascii() {
            return None;
        }
        Some(Marker {
            settled: Anchor {
                height: number(&body[..8])?,
                hash: reversed(&body[8..72])?,
            },
            birthday: number(&body[72..])?,
        })
    }

    /// The block the wallet has processed. A wallet that can hold keys is refused, and one that is
    /// scanning is left alone: the scan can be one whose reply was lost.
    fn processed(&self, backend: &impl Backend) -> Result<Anchor> {
        let info = backend.quick("getwalletinfo", json!([]))?;
        if info["private_keys_enabled"] != false || info["descriptors"] != true {
            return Err(bad("it is not a watch-only descriptor wallet"));
        }
        if info["scanning"] != false {
            return Err(bad("Bitcoin Core is still scanning for it"));
        }
        let block = &info["lastprocessedblock"];
        Ok(Anchor {
            height: block["height"]
                .as_u64()
                .ok_or_else(|| bad("wallet block missing"))?,
            hash: text(&block["hash"])?,
        })
    }

    fn held(&self, backend: &impl Backend) -> Result<Held> {
        let reply = backend.quick("listdescriptors", json!([]))?;
        let (mut since, mut markers) = (None, Vec::new());
        let rows = reply["descriptors"].as_array();
        for row in rows.ok_or_else(|| bad("wallet descriptors missing"))? {
            let desc = row["desc"].as_str().unwrap_or_default();
            let raw = desc
                .strip_prefix("raw(")
                .and_then(|raw| raw.split(')').next());
            let script = raw.unwrap_or_default();
            if script == self.script {
                let time = row["timestamp"].as_u64();
                since = Some(time.ok_or_else(|| bad("descriptor time missing"))?);
            } else if let Some(marker) = self.read_marker(script) {
                markers.push(marker);
            } else {
                return Err(bad("it holds a descriptor that is not the guardian's"));
            }
        }
        Ok(Held { since, markers })
    }

    /// `WTC-8`'s conditions, at the captured tip. Nothing when they all hold.
    fn standing(
        &self,
        backend: &impl Backend,
        proved: &Anchor,
        tip: &Anchor,
    ) -> Result<Option<Outcome>> {
        let processed = self.processed(backend)?;
        let held = self.held(backend)?;
        if held.since.is_none() || held.markers.is_empty() {
            return Err(bad("it lacks a descriptor or a completion marker"));
        }
        if !held.covers(backend, u64::MAX)? {
            return Ok(Some(Outcome::Unseated));
        }
        if !proved.active(backend)? {
            return Err(bad("the last block of its proved history was replaced"));
        }
        Ok((processed != *tip).then_some(Outcome::Moved))
    }

    /// The vault's confirmed coins at `tip`, from one unspent listing and a since-block
    /// reconciliation. Supplies nothing unless the wallet stands at that tip before and after.
    fn read(&self, backend: &impl Backend, proved: &Anchor, tip: &Anchor) -> Result<Outcome> {
        if let Some(other) = self.standing(backend, proved, tip)? {
            return Ok(other);
        }
        let immature = json!({"include_immature_coinbase": true});
        let params = json!([1, 9_999_999, [], true, immature]);
        let rows = backend.call("listunspent", params, SCAN_LIMIT)?;
        let list = |value: &Value| {
            let rows = value.as_array().cloned();
            rows.ok_or_else(|| bad("wallet list missing"))
        };
        let mut coins = std::collections::BTreeMap::new();
        for row in list(&rows)? {
            if row["scriptPubKey"] == *self.script {
                let coin = outpoint(&row).zip(sats(&row["amount"]));
                let (point, amount) = coin.ok_or_else(|| bad("invalid wallet coin"))?;
                coins.insert(point, amount);
            }
        }
        // The listing leaves out a coin that is locked, or that an unconfirmed transaction spends,
        // even one that has left the mempool. Each is still a coin at this tip unless the chain
        // says otherwise.
        let mut hidden = BTreeSet::new();
        let point = |row: &Value| outpoint(row).ok_or_else(|| bad("invalid wallet outpoint"));
        for row in list(&backend.quick("listlockunspent", json!([]))?)? {
            hidden.insert(point(&row)?);
        }
        let params = json!([tip.hash, 1, true, false, true]);
        let since = backend.call("listsinceblock", params, SCAN_LIMIT)?;
        let mut spenders = BTreeSet::new();
        for row in list(&since["transactions"])? {
            if row["category"] == "send" && row["confirmations"] == 0 {
                spenders.insert(text(&row["txid"])?);
            }
        }
        for txid in spenders {
            let spender = backend.quick("gettransaction", json!([txid, true, true]))?;
            for input in list(&spender["decoded"]["vin"])? {
                hidden.insert(point(&input)?);
            }
        }
        hidden.retain(|name| !coins.contains_key(name));
        for name in hidden {
            let (txid, vout) = name.split_once(':').expect("an outpoint");
            let vout: u32 = vout.parse().map_err(|_| bad("invalid wallet outpoint"))?;
            let coin = backend.quick("gettxout", json!([txid, vout, false]))?;
            if coin["scriptPubKey"]["hex"] == *self.script {
                let amount = sats(&coin["value"]).ok_or_else(|| bad("invalid wallet coin"))?;
                coins.insert(name, amount);
            }
        }
        if since["lastblock"] != *tip.hash {
            return Ok(Outcome::Moved);
        }
        let after = self.standing(backend, proved, tip)?;
        Ok(after.unwrap_or(Outcome::Coins(Cache {
            anchor: tip.clone(),
            coins,
        })))
    }
}

/// An import's settled block and birthday, and how far its history is proved, newest last. The
/// proved history is contiguous from the birthday.
#[derive(Clone)]
struct Plan {
    settled: Anchor,
    birthday: u64,
    proved: Vec<Anchor>,
}

impl Plan {
    fn text(&self, owner: &str) -> String {
        let mut text = format!("{PLAN} {owner} {}", self.birthday);
        for anchor in std::iter::once(&self.settled).chain(&self.proved) {
            text += &format!(" {}:{}", anchor.height, anchor.hash);
        }
        text
    }

    fn read(owner: &str, text: &str) -> Option<Self> {
        let mut words = text.strip_prefix(PLAN)?.strip_prefix(' ')?.split(' ');
        if words.next()? != owner {
            return None;
        }
        let birthday = words.next()?.parse().ok()?;
        let mut anchors = words.map(|word| {
            let (height, hash) = word.split_once(':')?;
            Some(Anchor {
                height: height.parse().ok()?,
                hash: hash.into(),
            })
        });
        Some(Self {
            settled: anchors.next()??,
            birthday,
            proved: anchors.collect::<Option<_>>()?,
        })
    }

    /// Add a checkpoint. It takes the place of one less than a full range above the one before, so
    /// a short list still reaches back past any likely reorganization.
    fn advance(&mut self, end: Anchor) {
        if let [.., before, last] = &self.proved[..] {
            if last.height < before.height + RANGE {
                self.proved.pop();
            }
        }
        self.proved.push(end);
        let extra = self.proved.len().saturating_sub(CHECKPOINTS);
        self.proved.drain(..extra);
    }
}

/// The one worker that creates, imports, repairs and reads the wallet.
pub struct Importer<C> {
    wallet: Arc<VaultWallet>,
    long: Scan<C>,
    limits: Limits,
    /// It starts again only after a whole read, because a wallet can import well and never list.
    backoff: Backoff,
    percent: Option<u64>,
    /// The last read was whole.
    reads: bool,
}

impl<C: Pending> Importer<C> {
    pub fn new(wallet: Arc<VaultWallet>, limits: Limits) -> Self {
        Self {
            wallet,
            // Each piece of work names its own call.
            long: Scan::new(&[], crate::MAX_RPC_RESPONSE_BYTES, limits),
            limits,
            backoff: Backoff::new(limits),
            percent: None,
            reads: false,
        }
    }

    /// One attempt at the wallet work, from what the wallet holds now, or one read of the finished
    /// wallet. It lasts as long as the work does. Returns false when there is nothing to do yet.
    pub fn pass(&mut self, backend: &impl Backend<Call = C>, say: &mut dyn FnMut(String)) -> bool {
        let wallet = Arc::clone(&self.wallet);
        let (seed, latched, proved, asked) = {
            let shared = wallet.shared();
            if shared.replace || shared.need != Need::Nothing {
                return false;
            }
            let (proved, asked) = (shared.proved.clone(), shared.asked.clone());
            (shared.seed.clone(), shared.latched, proved, asked)
        };
        let backend = backend.wallet(&wallet.name);
        let outcome = match (proved, asked) {
            (Some(_), None) => return false,
            (Some(proved), Some(tip)) => wallet.read(&backend, &proved, &tip),
            (None, _) => self.advance(&backend, seed.as_ref(), latched, say),
        };
        match outcome {
            Ok(Outcome::Ready(proved)) => {
                let mut shared = wallet.shared();
                shared.latched = false;
                shared.proved = Some(proved);
            }
            Ok(Outcome::Coins(cache)) => {
                self.backoff = Backoff::new(self.limits);
                wallet.told().clear();
                if !std::mem::replace(&mut self.reads, true) {
                    say(format!("the vault wallet {} is complete", wallet.name));
                }
                let mut shared = wallet.shared();
                if shared.asked.as_ref() == Some(&cache.anchor) {
                    shared.asked = None;
                }
                shared.answer = Some(cache);
            }
            Ok(Outcome::Moved) => return false,
            Ok(Outcome::Unseated) => {
                say(REPAIR.into());
                wallet.shared().latch();
            }
            Ok(Outcome::Unplanned(need)) => {
                let mut shared = wallet.shared();
                // A scan published meanwhile may carry the plan.
                if shared.seed == seed {
                    shared.seed = None;
                    shared.need = need;
                }
            }
            Err(error) => {
                self.reads = false;
                wallet.shared().proved = None;
                wallet.warn(&error, |line| {
                    say(line);
                    true
                });
                backend.sleep(self.backoff.next());
            }
        }
        true
    }

    fn advance(
        &mut self,
        backend: &impl Backend<Call = C>,
        seed: Option<&Seed>,
        latched: bool,
        say: &mut dyn FnMut(String),
    ) -> Result<Outcome> {
        let wallet = Arc::clone(&self.wallet);
        self.open(backend, say)?;
        wallet.processed(backend)?;
        let held = wallet.held(backend)?;
        if !latched && !held.markers.is_empty() && !held.covers(backend, u64::MAX)? {
            return Ok(Outcome::Unseated);
        }
        let address = self.address(backend)?;
        let old = self.recorded(backend, &address)?;
        let begun = old.is_some() || !held.markers.is_empty();
        let Some(mut plan) = self.plan(backend, &address, &held, old, seed)? else {
            let need = if begun { Need::Scan } else { Need::Seed };
            return Ok(Outcome::Unplanned(need));
        };
        if held.since.is_none() {
            plan.proved.clear();
            if !plan.settled.active(backend)? {
                return Err(bad("the settled block was replaced"));
            }
            let label = Some(plan.text(&wallet.owner));
            self.import(backend, &wallet.descriptor(), label, say)?;
        }
        let since = wallet.held(backend)?.since;
        let since = since.ok_or_else(|| bad("the vault's descriptor was not registered"))?;
        let proved = self.prove(backend, &address, &mut plan, say)?;
        // Until the chain's time reaches the descriptor's, Core can skip a new block. A later
        // attempt then proves it here.
        let header = backend.quick("getblockheader", json!([proved.hash]))?;
        if header["time"]
            .as_u64()
            .is_none_or(|time| time + GRACE < since)
        {
            return Err(bad("the chain's time is behind the wallet's"));
        }
        if !held.covers(backend, plan.birthday)? {
            if !plan.settled.active(backend)? || !proved.active(backend)? {
                return Err(bad("the imported history was replaced"));
            }
            self.import(backend, &wallet.marker(&plan)?, None, say)?;
            if !wallet.held(backend)?.covers(backend, plan.birthday)? {
                return Err(bad("the completion marker was not written"));
            }
        }
        Ok(Outcome::Ready(proved))
    }

    /// Load the guardian's wallet, or create it.
    fn open(
        &mut self,
        backend: &impl Backend<Call = C>,
        say: &mut dyn FnMut(String),
    ) -> Result<()> {
        let Some(created) = self.wallet.create(backend)? else {
            return Ok(());
        };
        let load = Work {
            name: "the load of the vault wallet",
            method: "loadwallet",
            params: json!([self.wallet.name, false]),
        };
        match self.long.run(backend, load, say) {
            Ok(_) | Err(BtcError::Rpc { code: -35, .. }) => Ok(()),
            // No such wallet, so the first refusal is the reason.
            Err(BtcError::Rpc { code: -18, .. }) => Err(created),
            Err(error) => Err(error),
        }
    }

    fn address(&self, backend: &impl Backend) -> Result<String> {
        let descriptor = with_checksum(backend, &self.wallet.descriptor())?;
        text(&backend.quick("deriveaddresses", json!([descriptor]))?[0])
    }

    fn recorded(&self, backend: &impl Backend, address: &str) -> Result<Option<Plan>> {
        let info = backend.quick("getaddressinfo", json!([address]))?;
        let labels = info["labels"].as_array();
        let labels = labels.ok_or_else(|| bad("wallet labels missing"))?;
        let mut plans = labels.iter().filter_map(Value::as_str);
        Ok(plans.find_map(|label| Plan::read(&self.wallet.owner, label)))
    }

    fn record(&self, backend: &impl Backend, address: &str, plan: &Plan) -> Result<()> {
        let label = plan.text(&self.wallet.owner);
        backend.quick("setlabel", json!([address, label])).map(drop)
    }

    /// The recorded plan while its settled block is active, else a new one from the scan. A new
    /// one never starts later than the wallet already covers.
    fn plan(
        &self,
        backend: &impl Backend,
        address: &str,
        held: &Held,
        old: Option<Plan>,
        seed: Option<&Seed>,
    ) -> Result<Option<Plan>> {
        if let Some(plan) = &old {
            if plan.settled.active(backend)? {
                return Ok(old);
            }
        }
        let Some(mut plan) = seed.map_or(Ok(None), |seed| self.plan_from(backend, seed))? else {
            return Ok(None);
        };
        let floors = held.markers.iter().map(|marker| marker.birthday);
        plan.birthday = floors.fold(plan.birthday, u64::min);
        if let Some(old) = old.filter(|old| old.birthday <= plan.birthday) {
            (plan.birthday, plan.proved) = (old.birthday, old.proved);
        }
        self.record(backend, address, &plan)?;
        Ok(Some(plan))
    }

    /// The settled block below the scan's, and the lowest height that made a coin the scan found or
    /// that a block above the settled one spends.
    fn plan_from(&self, backend: &impl Backend, seed: &Seed) -> Result<Option<Plan>> {
        if !seed.anchor.active(backend)? {
            return Ok(None);
        }
        let height = seed.anchor.height.saturating_sub(SETTLED);
        let hash = backend.active_hash(height)?;
        let hash = hash.ok_or_else(|| bad("no block at the settled height"))?;
        let parent = Some(hash.clone());
        let last = seed.anchor.height;
        let blocks = vault_blocks(backend, height + 1, last, parent, &self.wallet.script)?;
        let settled = Anchor { height, hash };
        let end = blocks.last().map_or(&settled, |block| &block.anchor);
        if *end != seed.anchor || !seed.anchor.active(backend)? {
            return Err(bad(
                "the walk above the settled block did not end at the scan",
            ));
        }
        let spent = blocks.iter().filter_map(|block| block.oldest);
        let birthday = spent.chain(seed.lowest).fold(height, u64::min);
        Ok(Some(Plan {
            settled,
            birthday,
            proved: vec![],
        }))
    }

    fn import(
        &mut self,
        backend: &impl Backend<Call = C>,
        descriptor: &str,
        label: Option<String>,
        say: &mut dyn FnMut(String),
    ) -> Result<()> {
        let mut row = json!({"desc": with_checksum(backend, descriptor)?, "timestamp": "now"});
        if let Some(label) = label {
            // Registering the script replaces its label, so the plan goes with it.
            row["label"] = json!(label);
        }
        let work = Work {
            name: "the import into the vault wallet",
            method: "importdescriptors",
            params: json!([[row]]),
        };
        let reply = self.long.run(backend, work, say)?;
        if reply[0]["success"] != true {
            let reason = reply[0]["error"]["message"].as_str().unwrap_or("no reason");
            return Err(bad(&format!("the import was refused: {reason}")));
        }
        Ok(())
    }

    /// Prove the history above the highest checkpoint that is still active, or from the birthday,
    /// until the wallet's own last block is the last one proved. A block that connects before the
    /// wallet knows a coin hides that coin's spend from it, so such a block is scanned too.
    fn prove(
        &mut self,
        backend: &impl Backend<Call = C>,
        address: &str,
        plan: &mut Plan,
        say: &mut dyn FnMut(String),
    ) -> Result<Anchor> {
        while let Some(done) = plan.proved.last() {
            if done.active(backend)? {
                break;
            }
            plan.proved.pop();
        }
        loop {
            let processed = self.wallet.processed(backend)?;
            let first = match plan.proved.last() {
                Some(done) if *done == processed => return Ok(processed),
                Some(done) => done.height + 1,
                None => plan.birthday,
            };
            if processed.height < first {
                return Err(bad("the active chain changed during the import"));
            }
            let height = processed.height.min(first + RANGE - 1);
            let hash = backend.active_hash(height)?;
            let hash = hash.ok_or_else(|| bad("no block at the end of the range"))?;
            let end = Anchor { height, hash };
            let work = Work {
                name: "the history scan of the vault wallet",
                method: "rescanblockchain",
                params: json!([first, height]),
            };
            let reply = self.long.run(backend, work, say)?;
            let whole = reply["start_height"] == first && reply["stop_height"] == height;
            let linked = plan
                .proved
                .last()
                .map_or(Ok(true), |done| done.active(backend))?;
            if !whole || !linked || !plan.settled.active(backend)? || !end.active(backend)? {
                return Err(bad("a history range was cut short or replaced"));
            }
            plan.advance(end);
            self.record(backend, address, plan)?;
            let total = processed.height + 1 - plan.birthday;
            let percent = (height + 1 - plan.birthday) * 100 / total;
            if self.percent.replace(percent) != Some(percent) {
                say(format!(
                    "the vault wallet's history is proved through block {height} of {}: {percent}%",
                    processed.height
                ));
            }
        }
    }
}

fn with_checksum(backend: &impl Backend, descriptor: &str) -> Result<String> {
    text(&backend.quick("getdescriptorinfo", json!([descriptor]))?["descriptor"])
}

const REPAIR: &str = "WARNING: a reorganization passed the vault wallet's settled block: \
    a new full scan starts, and Automatic Escape is unavailable, at once or from the next block, \
    until it has finished";
