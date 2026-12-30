//! What a guardian reads from its own chain: the vault-coin cache (`WTC-5`, `WTC-6`), its sync
//! report (`API-19`) and the watchtower cursor (`WTC-12` to `WTC-14`).

use crate::rev5::sats;
use crate::scan::{text, Backend, Limits, Pending, Scan};
use crate::wallet::{Seed, VaultWallet};
use crate::BtcError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

/// A full public block with its previous outputs is far larger than any other quick reply. No valid
/// block passes this once its long strings are cut.
const BLOCK_LIMIT: usize = 32 * 1024 * 1024;
/// Some 150 000 coins. A guardian whose scan reply is refused has no Automatic Escape, so sending it
/// dust must not get there cheaply.
pub(crate) const SCAN_LIMIT: usize = 64 * 1024 * 1024;
const WALK: u64 = 32;
const PASS: u64 = 144;
const UNDO: usize = 100;
const ANCHORS: usize = UNDO + 1;

type Result<T> = std::result::Result<T, BtcError>;

pub(crate) fn bad(message: &str) -> BtcError {
    BtcError::Protocol(message.into())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Anchor {
    pub height: u64,
    pub hash: String,
}

impl Anchor {
    /// Whether this block is on the active chain. An error proves nothing either way.
    pub fn active(&self, backend: &impl Backend) -> Result<bool> {
        Ok(backend.active_hash(self.height)?.as_ref() == Some(&self.hash))
    }
}

pub fn tip(backend: &impl Backend) -> Result<Anchor> {
    let info = backend.quick("getblockchaininfo", json!([]))?;
    Ok(Anchor {
        height: info["blocks"]
            .as_u64()
            .ok_or_else(|| bad("tip height missing"))?,
        hash: text(&info["bestblockhash"])?,
    })
}

/// The vault's confirmed coins at one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cache {
    pub anchor: Anchor,
    pub coins: BTreeMap<String, u64>,
}

/// The coins of a complete scan with the height each was confirmed at, at the scan's own block.
pub(crate) fn scan_rows(value: &Value) -> Result<(Anchor, Vec<(String, u64, u64)>)> {
    let anchor = Anchor {
        height: value["height"]
            .as_u64()
            .ok_or_else(|| bad("scan height missing"))?,
        hash: text(&value["bestblock"])?,
    };
    let rows = value["unspents"]
        .as_array()
        .ok_or_else(|| bad("scan coins missing"))?;
    let rows = rows.iter().map(|coin| {
        Some((
            outpoint(coin)?,
            coin["height"].as_u64()?,
            sats(&coin["amount"])?,
        ))
    });
    let rows = rows
        .collect::<Option<_>>()
        .ok_or_else(|| bad("invalid scan coin"))?;
    Ok((anchor, rows))
}

pub(crate) fn outpoint(value: &Value) -> Option<String> {
    let (txid, vout) = (value["txid"].as_str()?, value["vout"].as_u64()?);
    Some(format!("{txid}:{vout}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultSpend {
    pub txid: String,
    pub outpoint: String,
    pub recovery: bool,
}

fn list(value: &Value) -> Result<&Vec<Value>> {
    let rows = value.as_array();
    rows.ok_or_else(|| bad("block transaction field missing"))
}

pub(crate) struct VaultBlock {
    pub anchor: Anchor,
    spends: Vec<VaultSpend>,
    deposits: Vec<(String, u64)>,
    /// The lowest height at which a coin that this block spends was made.
    pub oldest: Option<u64>,
}

fn block_by_hash(backend: &impl Backend, anchor: &Anchor) -> Result<Value> {
    let value = backend.call_trimmed("getblock", json!([anchor.hash, 3]), BLOCK_LIMIT)?;
    if value["hash"].as_str() != Some(&anchor.hash)
        || value["height"].as_u64() != Some(anchor.height)
    {
        return Err(bad(
            "the returned block did not match its requested hash and height",
        ));
    }
    Ok(value)
}

fn vault_outputs<'a>(
    tx: &'a Value,
    script: &'a str,
) -> Result<impl Iterator<Item = Result<(String, u64)>> + 'a> {
    let txid = tx["txid"]
        .as_str()
        .ok_or_else(|| bad("block transaction id missing"))?;
    Ok(list(&tx["vout"])?.iter().filter_map(move |output| {
        (output.pointer("/scriptPubKey/hex").and_then(Value::as_str) == Some(script)).then(|| {
            let row = output["n"].as_u64().zip(sats(&output["value"]));
            let (index, amount) = row.ok_or_else(|| bad("invalid vault output"))?;
            Ok((format!("{txid}:{index}"), amount))
        })
    }))
}

/// Read the active block at `height`, which must follow `parent`. Genesis has no parent.
fn vault_block(
    backend: &impl Backend,
    height: u64,
    parent: Option<&str>,
    script: &str,
) -> Result<VaultBlock> {
    let hash = backend
        .active_hash(height)?
        .ok_or_else(|| bad("no block at the watched height"))?;
    let anchor = Anchor { height, hash };
    let value = block_by_hash(backend, &anchor)?;
    if value["previousblockhash"].as_str() != parent
        || value["confirmations"].as_i64().unwrap_or(0) < 1
    {
        return Err(bad("watched block does not follow on the active chain"));
    }
    let (mut spends, mut deposits, mut oldest) = (Vec::new(), Vec::new(), None);
    for tx in list(&value["tx"])? {
        let txid = text(&tx["txid"])?;
        for input in list(&tx["vin"])? {
            if input.get("coinbase").is_some() {
                continue;
            }
            // An input without its previous output could hide a spend of the vault (`WTC-12`).
            let paid = input.pointer("/prevout/scriptPubKey/hex");
            let paid = paid.and_then(Value::as_str);
            if paid.ok_or_else(|| bad("block input lacks its previous output"))? != script {
                continue;
            }
            // An unknown height counts as the lowest one, which only makes an import longer.
            let made = input.pointer("/prevout/height").and_then(Value::as_u64);
            let made = made.unwrap_or(0);
            oldest = Some(oldest.map_or(made, |known: u64| known.min(made)));
            let witness = list(&input["txinwitness"])?;
            spends.push(VaultSpend {
                txid: txid.clone(),
                outpoint: outpoint(input).ok_or_else(|| bad("invalid vault spend"))?,
                recovery: witness.iter().rev().nth(1).and_then(Value::as_str) == Some(""),
            });
        }
        for deposit in vault_outputs(tx, script)? {
            deposits.push(deposit?);
        }
    }
    Ok(VaultBlock {
        anchor,
        spends,
        deposits,
        oldest,
    })
}

/// Undo the disconnected suffix privately, starting with the inventory's own block.
fn disconnect(backend: &impl Backend, cache: &mut Cache, script: &str) -> Result<()> {
    for depth in 0..=UNDO {
        if cache.anchor.active(backend)? {
            return Ok(());
        }
        if depth == UNDO || cache.anchor.height == 0 {
            break;
        }
        let value = block_by_hash(backend, &cache.anchor)?;
        let parent = text(&value["previousblockhash"])?;
        for tx in list(&value["tx"])?.iter().rev() {
            for output in vault_outputs(tx, script)? {
                cache.coins.remove(&output?.0);
            }
            for input in list(&tx["vin"])? {
                if input.get("coinbase").is_some() {
                    continue;
                }
                let prevout = &input["prevout"];
                let script_hex = prevout.pointer("/scriptPubKey/hex").and_then(Value::as_str);
                let (paid, amount) = script_hex
                    .zip(sats(&prevout["value"]))
                    .ok_or_else(|| bad("disconnected block input lacks its previous output"))?;
                if paid == script {
                    let coin = outpoint(input).ok_or_else(|| bad("invalid disconnected input"))?;
                    cache.coins.insert(coin, amount);
                }
            }
        }
        cache.anchor = Anchor {
            height: cache.anchor.height - 1,
            hash: parent,
        };
    }
    Err(bad("no active cache ancestor within the disconnect limit"))
}

/// Read every block from `first` through `last` and prove that they form a contiguous chain.
pub(crate) fn vault_blocks(
    backend: &impl Backend,
    first: u64,
    last: u64,
    mut parent: Option<String>,
    script: &str,
) -> Result<Vec<VaultBlock>> {
    let mut blocks: Vec<VaultBlock> = Vec::new();
    for height in first..=last {
        let block = vault_block(backend, height, parent.as_deref(), script)?;
        parent = Some(block.anchor.hash.clone());
        blocks.push(block);
    }
    Ok(blocks)
}

fn prove_active_end(backend: &impl Backend, blocks: &[VaultBlock]) -> Result<()> {
    match blocks.last() {
        Some(end) if !end.anchor.active(backend)? => Err(bad("the active chain changed")),
        _ => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    Ready,
    Stalled,
    Scanning,
    CatchingUp,
    #[default]
    NeverSynced,
}

impl SyncState {
    const ALL: [Self; 5] = [
        Self::Ready,
        Self::Stalled,
        Self::Scanning,
        Self::CatchingUp,
        Self::NeverSynced,
    ];
}

/// The report behind `vault_chain_sync`. It holds only what the cache refresher observed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChainSync {
    pub state: SyncState,
    pub percent: Option<u8>,
}

impl ChainSync {
    /// One word, so that a reader needs no lock.
    pub fn pack(self) -> u32 {
        self.state as u32 | u32::from(self.percent.map_or(0, |percent| percent + 1)) << 8
    }

    pub fn unpack(word: u32) -> Self {
        Self {
            state: SyncState::ALL
                .get((word & 0xff) as usize)
                .copied()
                .unwrap_or_default(),
            percent: ((word >> 8) as u8).checked_sub(1),
        }
    }
}

/// A complete scan, and what the wallet work needs of it.
type Scanned = (Cache, Seed);

/// The owner of the vault-coin cache. It alone runs the full scan.
pub struct Refresher<C> {
    wallet: Arc<VaultWallet>,
    scan: Scan<C>,
    /// A complete scan whose block has not been checked yet.
    scanned: Option<Scanned>,
    /// What the wallet work needs of an active scan, until the cache has been published, and
    /// whether that scan is now the cache.
    seed: Option<(Seed, bool)>,
    /// An inactive scan held across an unanswered repair read.
    repair_base: Option<Scanned>,
    cache: Option<Arc<Cache>>,
    /// The descriptor wallet served the cache (`API-19`).
    served: bool,
    /// The cache matches the tip of the last successful tip read.
    current: bool,
    /// A walk has failed since the cache was last at the tip. The first one alone may wait for the
    /// wallet (`WTC-6`).
    failed: bool,
}

/// Where the refresher puts what it learns: its report, the cache in service, and whether the
/// descriptor wallet served that cache.
pub type Publish<'a> = &'a mut dyn FnMut(ChainSync, Option<&Arc<Cache>>, bool);

impl<C: Pending> Refresher<C> {
    pub fn new(wallet: Arc<VaultWallet>, limits: Limits) -> Self {
        let script = hex::decode(&wallet.script).expect("the vault script");
        Self {
            wallet,
            scan: Scan::new(&script, SCAN_LIMIT, limits),
            scanned: None,
            seed: None,
            repair_base: None,
            cache: None,
            served: false,
            current: false,
            failed: false,
        }
    }

    pub fn sync(&self) -> ChainSync {
        let state = if self.current {
            SyncState::Ready
        } else if self.scan.stalled() {
            SyncState::Stalled
        } else if self.scan.wanted() {
            SyncState::Scanning
        } else if self.cache.is_some() {
            SyncState::CatchingUp
        } else {
            SyncState::NeverSynced
        };
        let shown = matches!(state, SyncState::Stalled | SyncState::Scanning);
        ChainSync {
            state,
            percent: self.scan.percent().filter(|_| shown),
        }
    }

    /// One refresh: collect a finished scan, look at the tip, then take the wallet's answer for it,
    /// or walk at most 32 blocks towards it. Nothing here waits for the wallet. Returns the vault
    /// spends of the walked blocks, and whether to go on at once.
    pub fn pass(
        &mut self,
        backend: &impl Backend<Call = C>,
        publish: Publish<'_>,
        say: &mut dyn FnMut(String),
    ) -> (Vec<VaultSpend>, bool) {
        if let Some(Ok(value)) = self.scan.poll(backend, say) {
            match scan_rows(&value) {
                Ok((anchor, rows)) => {
                    let seed = Seed {
                        anchor: anchor.clone(),
                        lowest: rows.iter().map(|(_, height, _)| *height).min(),
                    };
                    let coins = rows.into_iter().map(|(coin, _, amount)| (coin, amount));
                    let cache = Cache {
                        anchor,
                        coins: coins.collect(),
                    };
                    self.scanned = Some((cache, seed));
                }
                Err(error) => say(format!("WARNING: unusable full scan: {error}")),
            }
        }
        self.failed &= !self.current;
        self.current = false;
        let Ok(tip) = tip(backend) else {
            publish(self.sync(), None, false);
            return (vec![], false);
        };
        let mut inactive_scan = match self.collect(backend) {
            Ok(scan) => scan,
            Err(error) => {
                say(format!(
                    "the scan's block could not be checked yet: {error}"
                ));
                None
            }
        };
        let at = self.cache.as_ref().map(|cache| &cache.anchor);
        self.current = at == Some(&tip);
        // Remove a disconnected anchor from service before any potentially slow repair work.
        let active = self.current
            || at.is_some_and(|anchor| anchor.active(backend).is_ok_and(|active| active));
        publish(
            self.sync(),
            self.cache.as_ref().filter(|_| active),
            active && self.served,
        );
        // The wallet work starts from a scan only after its publication.
        if let Some((seed, installed)) = self.seed.take() {
            self.wallet.offer(seed, installed);
        }
        self.adopt(&tip);
        let asked = !(self.current && self.served) && self.wallet.ask(&tip);
        // A finished scan that waits for its check is still the one that is wanted.
        if self.wallet.wants_scan() && self.scanned.is_none() {
            self.scan.want(backend);
        } else if self.current {
            self.scan.forgo_retry();
        }
        // Until the scan of a repair is published, nothing else moves the cache (`WTC-9`).
        if self.current || self.wallet.replacing() {
            self.repair_base = None;
            let shown = active || self.current;
            publish(
                self.sync(),
                self.cache.as_ref().filter(|_| shown),
                shown && self.served,
            );
            return (vec![], false);
        }
        let repair_base = self.repair_base.take().or_else(|| inactive_scan.take());
        let base = self
            .cache
            .as_deref()
            .filter(|_| active)
            .or(repair_base.as_ref().map(|(cache, _)| cache))
            .or(self.cache.as_deref());
        let walked = base
            .ok_or_else(|| bad("no cache"))
            .and_then(|base| self.walk(backend, &tip, base.clone()));
        // The wallet can have answered during a failed walk too. While that tip is still active, its
        // coins need neither a scan nor another walk.
        if walked.is_err()
            && !self.wallet.replacing()
            && tip.active(backend).is_ok_and(|active| active)
            && self.adopt(&tip)
        {
            publish(self.sync(), self.cache.as_ref(), self.served);
            return (vec![], false);
        }
        // Without a cache to walk from, or after a walk that was discarded whole, only a scan
        // helps for certain. The next refresh tries the walk again while it runs. A usable wallet
        // that was asked just now has until then to make the scan needless, once: neither a later
        // failure nor a newer tip renews that wait.
        if walked.is_err() {
            let waits = asked && !self.failed;
            self.failed = true;
            if self.scanned.is_none() && !waits {
                self.scan.want(backend);
            }
        }
        match walked {
            // The wallet work can find that a repair is due while the walk is under way.
            Ok(_) if self.wallet.replacing() => (vec![], true),
            Ok((next, spends)) => {
                // The wallet can have answered during the walk, and it is the preferred source.
                if !self.adopt(&tip) {
                    self.current = next.anchor == tip;
                    self.serve(next, false);
                }
                publish(self.sync(), self.cache.as_ref(), self.served);
                (spends, !self.current)
            }
            Err(error) => {
                // A transport failure cannot rule out the completed scan as a repair base.
                // The new cold scan can run while the next refresh retries this base.
                if !active
                    && !matches!(
                        error,
                        BtcError::Protocol(_) | BtcError::Rpc { code: -5, .. }
                    )
                {
                    self.repair_base = repair_base;
                }
                self.scanned = self.scanned.take().or(inactive_scan);
                say(format!("the vault cache walk will be retried: {error}"));
                publish(self.sync(), None, false);
                (vec![], false)
            }
        }
    }

    /// Put this inventory in service. One that equals the cache leaves it in place, because an Escape
    /// in progress is bound to that very cache.
    fn serve(&mut self, next: Cache, wallet: bool) {
        if self.cache.as_deref() != Some(&next) {
            self.cache = Some(Arc::new(next));
        }
        self.served = wallet;
    }

    /// Serve the wallet's coins if it has answered for this tip.
    fn adopt(&mut self, tip: &Anchor) -> bool {
        let Some(next) = self.wallet.answer(tip) else {
            return false;
        };
        self.serve(next, true);
        self.current = true;
        true
    }

    /// Install an active scan at its own block, or return an inactive scan for private repair.
    /// An unanswered check retains the result and a better active cache stays in place.
    fn collect(&mut self, backend: &impl Backend) -> Result<Option<Scanned>> {
        let Some((scanned, _)) = &self.scanned else {
            return Ok(None);
        };
        if !scanned.anchor.active(backend)? {
            return Ok(self.scanned.take());
        }
        let wins = match self.cache.as_deref().map(|cache| &cache.anchor) {
            _ if self.wallet.replacing() => true,
            Some(held) if held.height > scanned.anchor.height => !held.active(backend)?,
            _ => true,
        };
        if let Some((scanned, seed)) = self.scanned.take() {
            self.seed = Some((seed, wins));
            if wins {
                self.serve(scanned, false);
            }
        }
        Ok(None)
    }

    fn walk(
        &self,
        backend: &impl Backend,
        tip: &Anchor,
        mut next: Cache,
    ) -> Result<(Cache, Vec<VaultSpend>)> {
        disconnect(backend, &mut next, &self.wallet.script)?;
        let from = next.anchor.height;
        if from >= tip.height {
            if next.anchor != *tip || !next.anchor.active(backend)? {
                return Err(bad("the cache ancestor does not match the captured tip"));
            }
            return Ok((next, vec![]));
        }
        let parent = Some(next.anchor.hash.clone());
        let last = tip.height.min(from + WALK);
        let blocks = vault_blocks(backend, from + 1, last, parent, &self.wallet.script)?;
        prove_active_end(backend, &blocks)?;
        if last == tip.height && blocks.last().map(|block| &block.anchor) != Some(tip) {
            return Err(bad("the cache walk did not end at the captured tip"));
        }
        let mut spends = Vec::new();
        for block in blocks {
            // A block can create a coin and spend it again, so its deposits come first.
            next.coins.extend(block.deposits);
            for spend in &block.spends {
                next.coins.remove(&spend.outpoint);
            }
            spends.extend(block.spends);
            next.anchor = block.anchor;
        }
        Ok((next, spends))
    }
}

/// The watchtower's cursor: the blocks at the top of its scanned range, in memory only.
pub struct Watchtower {
    script: String,
    anchors: VecDeque<Anchor>,
    start: u64,
    reset: bool,
}

impl Watchtower {
    pub fn new(script: &[u8], startup_height: u64) -> Self {
        Self {
            script: hex::encode(script),
            anchors: VecDeque::new(),
            start: startup_height.saturating_sub(PASS),
            reset: false,
        }
    }

    /// Discard a cursor whose pass panicked, keeping its original startup boundary.
    pub fn reset(&mut self) {
        self.anchors.clear();
        self.reset = true;
    }

    /// Scan at most 144 blocks above the cursor and commit them. Returns their vault spends, and
    /// whether the cursor is still below the tip. A pass that fails leaves its range to the next.
    pub fn pass(
        &mut self,
        backend: &impl Backend,
        say: &mut dyn FnMut(String),
    ) -> Result<(Vec<VaultSpend>, bool)> {
        let tip = tip(backend)?;
        let mut retained = self.anchors.len();
        while retained > 0 {
            if self.anchors[retained - 1].active(backend)? {
                break;
            }
            retained -= 1;
        }
        let rewound = retained < self.anchors.len();
        if rewound || self.reset {
            say(format!(
                "WARNING: the watchtower restarts below height {}",
                self.anchors
                    .back()
                    .map_or(tip.height, |anchor| anchor.height)
            ));
        }
        let newest = retained.checked_sub(1).map(|index| &self.anchors[index]);
        let first = match newest {
            Some(anchor) => anchor.height + 1,
            None if rewound || self.reset => self.start.min(tip.height.saturating_sub(PASS)),
            None => self.start,
        };
        if tip.height < first {
            self.anchors.truncate(retained);
            return Ok((vec![], false));
        }
        let last = tip.height.min(first + PASS - 1);
        let parent = match (newest, first.checked_sub(1)) {
            (Some(anchor), _) => Some(anchor.hash.clone()),
            (None, Some(height)) => Some(
                backend
                    .active_hash(height)?
                    .ok_or_else(|| bad("watchtower parent missing"))?,
            ),
            (None, None) => None,
        };
        let blocks = vault_blocks(backend, first, last, parent, &self.script)?;
        if last == tip.height {
            prove_active_end(backend, &blocks)?;
        }
        if !tip.active(backend)? {
            return Err(bad("the captured tip was replaced"));
        }
        if last == tip.height {
            if blocks.last().map(|block| &block.anchor) != Some(&tip) {
                return Err(bad("the scanned range did not end at the captured tip"));
            }
        } else {
            prove_active_end(backend, &blocks)?;
        }
        self.anchors.truncate(retained);
        self.reset = false;
        let mut spends = Vec::new();
        for block in blocks {
            self.anchors.push_back(block.anchor);
            spends.extend(block.spends);
        }
        self.anchors
            .drain(..self.anchors.len().saturating_sub(ANCHORS));
        Ok((spends, last < tip.height))
    }
}
