//! The Operator's scanned inventory (`OPR-50`, `OPR-82`): one complete full scan, brought forward
//! block by block to the tip that it is reported at, with the chain's own evidence for each coin.

use crate::chain::{bad, scan_rows, Anchor};
use crate::scan::{text, Backend, Backoff, Limits, Scan};
use crate::rev5::sats;
use crate::{BtcError, OPERATOR_RESPONSE_BYTES};
use policy_ffi::TxOut;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

/// The most bytes of creating transactions that one artifact carries, counted once for each coin
/// (`OPR-35`).
pub const RETAINED: usize = 64 << 20;
/// How often the command looks at its open scan.
const TICK: Duration = Duration::from_millis(250);

type Result<T> = std::result::Result<T, BtcError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub height: u64,
    pub amount: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    pub anchor: Anchor,
    pub coins: BTreeMap<String, Coin>,
}

/// What the block-qualified reads of one bracket prove about a coin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// The median time past of the block before the coin's, from which BIP-68 counts its lock.
    pub since: u64,
    pub coinbase: bool,
    /// The bytes of the creating transaction.
    pub size: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    /// The median time past of the accepted tip.
    pub time: u64,
    /// One proof for each coin of the inventory.
    pub proofs: BTreeMap<String, Proof>,
    /// The creating transactions of the coins that were asked for, each held once. Empty if one
    /// artifact cannot carry them all (`RETAINED`).
    pub parents: BTreeMap<String, Rc<Vec<u8>>>,
}

/// The fee signals of `OPR-36`, in satoshis for 1,000 vB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fees {
    /// The conservative six-block estimate, if the backend has one.
    pub estimate: Option<u64>,
    /// The higher of the two floors of the backend's mempool.
    pub floor: u64,
}

impl Fees {
    /// The highest of them in sat/vB, rounded up.
    pub fn rate(&self) -> u64 {
        self.estimate.unwrap_or(0).max(self.floor).div_ceil(1_000)
    }

    /// Whether a transaction of this size and fee is below what the backend's mempool takes.
    pub fn refuse(&self, size: u64, fee: u64) -> bool {
        u128::from(fee) * 1_000 < u128::from(self.floor) * u128::from(size)
    }
}

/// Whether an interrupted command leaves a scan of its own running in the backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Scanning,
    Reading,
}

pub struct Reader<'a, B: Backend> {
    pub backend: &'a B,
    pub script: &'a [u8],
    pub network: &'a str,
    pub limits: Limits,
    pub say: &'a mut dyn FnMut(String),
    pub stage: &'a dyn Fn(Stage),
}

impl<B: Backend> Reader<'_, B> {
    /// The confirmed coins of the vault script at the tip, with every tip read of one bracket
    /// agreeing. This makes no other per-coin check.
    pub fn read(&mut self) -> Result<Inventory> {
        self.identify()?;
        Ok(self.accept(|_, _| Ok(()))?.0)
    }

    /// The same coins, each proved from its own block inside that bracket (`OPR-82`). `keep` names
    /// the coins whose creating transactions are returned. Their size refuses no proof.
    pub fn prove(&mut self, keep: &dyn Fn(&str) -> bool) -> Result<(Inventory, Evidence)> {
        if self.identify()? {
            (self.say)(
                "warning: this Bitcoin Core is pruned. If the block of any coin of the vault is gone \
                 there, the command is refused after the scan"
                    .into(),
            );
        }
        self.accept(|reader, inventory| reader.evidence(inventory, keep))
    }

    /// Check the chain before any other read. True if the backend deletes old blocks.
    fn identify(&mut self) -> Result<bool> {
        let info = self.backend.quick("getblockchaininfo", json!([]))?;
        let pruned = info["pruned"] == true;
        self.chain_info(info)?;
        Ok(pruned)
    }

    fn accept<T>(
        &mut self,
        evidence: impl Fn(&mut Self, &Inventory) -> Result<T>,
    ) -> Result<(Inventory, T)> {
        let mut opened: BTreeMap<String, u32> = BTreeMap::new();
        loop {
            let mut inventory = self.scan()?;
            (self.stage)(Stage::Reading);
            while self.walk(&mut inventory)? {
                let hash = &inventory.anchor.hash;
                let count = opened.entry(hash.clone()).or_default();
                if *count == 3 {
                    return Err(bad("the backend reported movement three times at one tip"));
                }
                *count += 1;
                let info = self.ask("getblockchaininfo", json!([]))?;
                let info = self.chain_info(info)?;
                let before = text(&self.ask("getbestblockhash", json!([]))?)?;
                let opens = info.bestblockhash == *hash
                    && info.blocks == inventory.anchor.height
                    && before == *hash;
                // A failed proof is judged after the closing read: only a tip that moved
                // meanwhile earns another bracket.
                let found = opens.then(|| evidence(self, &inventory));
                let closing = text(&self.ask("getbestblockhash", json!([]))?)?;
                if let Some(found) = found.filter(|_| closing == *hash) {
                    return Ok((inventory, found?));
                }
                (self.say)(format!(
                    "the tip moved from height {}: these tip reads are discarded, the scan is kept",
                    inventory.anchor.height
                ));
            }
            (self.say)(format!(
                "the block at height {} left the active chain: the inventory is discarded, scanning again",
                inventory.anchor.height
            ));
        }
    }

    pub(crate) fn evidence(
        &mut self,
        inventory: &Inventory,
        keep: &dyn Fn(&str) -> bool,
    ) -> Result<Evidence> {
        let mut headers = BTreeMap::new();
        let tip = self.header(&mut headers, inventory.anchor.height)?;
        if tip.hash != inventory.anchor.hash {
            return Err(bad("the tip's height holds another block"));
        }
        // A stranger can pay the vault many times in one transaction, so each is read once.
        let mut made: BTreeMap<&str, Vec<(u32, &String, &Coin)>> = BTreeMap::new();
        for (point, coin) in &inventory.coins {
            let (txid, vout) = split_outpoint(point).ok_or_else(|| bad("invalid scan coin"))?;
            made.entry(txid).or_default().push((vout, point, coin));
        }
        let (mut proofs, mut parents, mut retained) = (BTreeMap::new(), BTreeMap::new(), 0usize);
        for (txid, coins) in made {
            let height = coins[0].2.height;
            if coins.iter().any(|(_, _, coin)| coin.height != height) {
                return Err(bad("the scan gives one transaction two heights"));
            }
            if height > inventory.anchor.height {
                return Err(bad("the scan gives a coin above the tip"));
            }
            let own = self.header(&mut headers, height)?;
            let since = if height == 0 {
                own.time
            } else {
                let previous = self.header(&mut headers, height - 1)?;
                if own.previous.as_ref() != Some(&previous.hash) {
                    return Err(bad("a coin's block does not follow the block below it"));
                }
                previous.time
            };
            let raw = self.ask("getrawtransaction", json!([txid, false, own.hash]));
            let raw = text(&raw.map_err(|error| match error {
                error if error.missing_block() => BtcError::Rpc {
                    code: -1,
                    message: format!(
                        "the block at height {height} made a coin of the vault and is missing there. \
                         Use a Bitcoin Core that is not pruned past it"
                    ),
                },
                error => error,
            })?)?;
            let raw = hex::decode(raw)
                .map_err(|_| bad("a creating transaction is not hexadecimal"))?;
            let differs = || bad("a creating transaction does not make the scanned coin");
            let (tx, coinbase) = created(&raw, txid).ok_or_else(differs)?;
            for (vout, point, coin) in &coins {
                tx.outputs
                    .get(*vout as usize)
                    .filter(|(amount, script)| *amount == coin.amount && *script == self.script)
                    .ok_or_else(differs)?;
                let size = raw.len();
                proofs.insert((*point).clone(), Proof { since, coinbase, size });
            }
            let kept = coins.iter().filter(|(_, point, _)| keep(point)).count();
            retained = retained.saturating_add(kept * raw.len());
            if retained > RETAINED {
                parents.clear();
            } else if kept > 0 {
                parents.insert(txid.to_owned(), Rc::new(raw));
            }
        }
        Ok(Evidence {
            time: tip.time,
            proofs,
            parents,
        })
    }

    /// The active block at a height. One bracket reads each header once.
    fn header(&mut self, known: &mut BTreeMap<u64, Header>, height: u64) -> Result<Header> {
        if let Some(header) = known.get(&height) {
            return Ok(header.clone());
        }
        let hash = self
            .active_hash(height)?
            .ok_or_else(|| bad("no active block at the height of a coin"))?;
        let row = self.ask("getblockheader", json!([hash, true]))?;
        let time = row["mediantime"]
            .as_u64()
            .filter(|time| *time <= u64::from(u32::MAX));
        let header = time
            .filter(|_| {
                row["hash"] == hash.as_str()
                    && row["height"] == height
                    && row["confirmations"].as_i64().is_some_and(|count| count >= 1)
            })
            .map(|time| Header {
                previous: row["previousblockhash"].as_str().map(str::to_owned),
                hash,
                time,
            })
            .ok_or_else(|| bad("a block header does not match its active block"))?;
        known.insert(height, header.clone());
        Ok(header)
    }

    /// The backend's fee quotes. Read after the inventory.
    pub fn fees(&mut self) -> Result<Fees> {
        let quote = |value: &Value| sats(value).ok_or_else(|| bad("a fee quote is malformed"));
        let estimate = match self.ask("estimatesmartfee", json!([6, "CONSERVATIVE"])) {
            // A backend that estimates no fees refuses the call, such as one with -blocksonly.
            Err(BtcError::Rpc { .. }) => Value::Null,
            reply => {
                let reply = reply?;
                let row = reply.as_object().ok_or_else(|| bad("a fee quote is malformed"))?;
                row.get("feerate").cloned().unwrap_or_default()
            }
        };
        let estimate = (!estimate.is_null()).then(|| quote(&estimate)).transpose()?;
        let pool = self.ask("getmempoolinfo", json!([]))?;
        let floor = quote(&pool["incrementalrelayfee"])?.max(quote(&pool["mempoolminfee"])?);
        Ok(Fees { estimate, floor })
    }

    /// Check the chain and return its tip.
    fn chain_info(&self, info: Value) -> Result<crate::BlockchainInfo> {
        if info["initialblockdownload"] != false {
            return Err(bad("the backend is still in initial block download"));
        }
        // A type error of the decoder would quote the backend's value (`OPR-8`).
        let chain: crate::BlockchainInfo =
            serde_json::from_value(info).map_err(|_| bad("the chain info is malformed"))?;
        if !chain.follows(self.network) {
            return Err(bad("the backend follows another network than the vault"));
        }
        Ok(chain)
    }

    fn scan(&mut self) -> Result<Inventory> {
        let mut scan = Scan::new(self.script, OPERATOR_RESPONSE_BYTES, self.limits);
        scan.want(self.backend);
        let mut shown = None;
        let value = loop {
            match scan.poll(self.backend, self.say) {
                Some(Ok(value)) => break value,
                // A lost connection is retried. Any other failure would only repeat itself, except
                // a scan that somebody stopped.
                Some(Err(error)) if !error.unanswered() && !scan_stopped(&error) => {
                    return Err(error)
                }
                _ => {}
            }
            let now = (scan.open_now(), scan.percent());
            (self.stage)(if now.0 {
                Stage::Scanning
            } else {
                Stage::Reading
            });
            if shown.replace(now) != Some(now) {
                let work = if now.0 {
                    "scanning"
                } else {
                    "waiting for a scan"
                };
                let done = now
                    .1
                    .map_or("progress unknown".into(), |done| format!("{done}%"));
                (self.say)(format!("{work}: {done}"));
            }
            self.backend.sleep(TICK);
        };
        let (anchor, rows) = scan_rows(&value)?;
        let coins = rows
            .into_iter()
            .map(|(point, height, amount)| (point, Coin { height, amount }));
        Ok(Inventory {
            anchor,
            coins: coins.collect(),
        })
    }

    fn ask(&mut self, method: &str, params: Value) -> Result<Value> {
        ask(self.backend, self.limits, self.say, method, params)
    }

    fn active_hash(&mut self, height: u64) -> Result<Option<String>> {
        match self.ask("getblockhash", json!([height])) {
            Ok(hash) => text(&hash).map(Some),
            Err(BtcError::Rpc { code: -8, .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn stands(&mut self, inventory: &Inventory) -> Result<bool> {
        let hash = self.active_hash(inventory.anchor.height)?;
        Ok(hash.as_ref() == Some(&inventory.anchor.hash))
    }

    /// Bring the inventory to the tip. False when its block has left the active chain.
    fn walk(&mut self, inventory: &mut Inventory) -> Result<bool> {
        let mut backoff = Backoff::new(self.limits);
        while text(&self.ask("getbestblockhash", json!([]))?)? != inventory.anchor.hash {
            let height = inventory.anchor.height + 1;
            let Some(hash) = self.active_hash(height)? else {
                if !self.stands(inventory)? {
                    return Ok(false);
                }
                let delay = backoff.next();
                (self.say)(format!(
                    "the backend names another tip but no block at height {height}: \
                     reading the tip again in {} s",
                    delay.as_secs()
                ));
                self.backend.sleep(delay);
                continue;
            };
            let raw = text(&self.ask("getblock", json!([hash, 0]))?)?;
            let raw = hex::decode(raw).map_err(|_| bad("the raw block is not hexadecimal"))?;
            let block = Block::parse(&raw).ok_or_else(|| bad("the raw block does not decode"))?;
            if block.hash != hash || !block.merkle {
                return Err(bad("the raw block does not match its hash"));
            }
            if block.previous != inventory.anchor.hash {
                if !self.stands(inventory)? {
                    return Ok(false);
                }
                return Err(bad("the next block does not follow the active inventory"));
            }
            for (txid, tx) in block.txs {
                for point in tx.spent {
                    inventory.coins.remove(&point);
                }
                for (index, (amount, script)) in tx.outputs.into_iter().enumerate() {
                    if script == self.script {
                        let coin = Coin { height, amount };
                        inventory.coins.insert(format!("{txid}:{index}"), coin);
                    }
                }
            }
            inventory.anchor = Anchor { height, hash };
            backoff = Backoff::new(self.limits);
            (self.say)(format!("walked to height {height}"));
        }
        Ok(true)
    }
}

/// Repeat one call until the backend answers it.
pub fn ask(
    backend: &impl Backend,
    limits: Limits,
    say: &mut dyn FnMut(String),
    method: &str,
    params: Value,
) -> Result<Value> {
    let mut backoff = Backoff::new(limits);
    loop {
        match backend.quick(method, params.clone()) {
            Err(error) if error.unanswered() => {
                let delay = backoff.next();
                say(format!(
                    "no answer to {method} ({error}): asking again in {} s",
                    delay.as_secs()
                ));
                backend.sleep(delay);
            }
            answer => return answer,
        }
    }
}

#[derive(Clone)]
struct Header {
    hash: String,
    previous: Option<String>,
    time: u64,
}

/// The two parts of `txid:vout`.
pub fn split_outpoint(point: &str) -> Option<(&str, u32)> {
    let (txid, vout) = point.split_once(':')?;
    Some((txid, vout.parse().ok()?))
}

/// The id of one serialized transaction.
pub fn transaction_id(raw: &[u8]) -> Option<String> {
    let mut bytes = Bytes(raw);
    let (id, _) = bytes.transaction()?;
    bytes.0.is_empty().then(|| display(id))
}

/// One output of a serialized transaction with this id, and whether the transaction is a coinbase.
/// Nothing if the bytes are not exactly that transaction.
pub fn created_output(raw: &[u8], txid: &str, vout: u32) -> Option<(TxOut, bool)> {
    let (tx, coinbase) = created(raw, txid)?;
    let (amount, script) = tx.outputs.get(vout as usize)?;
    let output = TxOut {
        amount: *amount,
        script_pubkey: script.to_vec(),
    };
    Some((output, coinbase))
}

/// The transaction with this id, and whether it is a coinbase.
fn created<'a>(raw: &'a [u8], txid: &str) -> Option<(Tx<'a>, bool)> {
    let mut bytes = Bytes(raw);
    let (id, tx) = bytes.transaction()?;
    if !bytes.0.is_empty() || display(id) != txid {
        return None;
    }
    let coinbase = tx.spent == [format!("{}:{}", "0".repeat(64), u32::MAX)];
    Some((tx, coinbase))
}

fn scan_stopped(error: &BtcError) -> bool {
    matches!(error, BtcError::Protocol(reason) if reason == crate::scan::STOPPED)
}

fn sha256d(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(bytes)).into()
}

fn display(mut hash: [u8; 32]) -> String {
    hash.reverse();
    hex::encode(hash)
}

struct Block<'a> {
    hash: String,
    previous: String,
    merkle: bool,
    txs: Vec<(String, Tx<'a>)>,
}

struct Tx<'a> {
    spent: Vec<String>,
    outputs: Vec<(u64, &'a [u8])>,
}

/// A cursor over serialized block bytes. Every read fails at the end.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(head)
    }

    fn number(&mut self, size: usize) -> Option<u64> {
        let bytes = self.take(size)?.iter().rev();
        Some(bytes.fold(0, |value, byte| value << 8 | u64::from(*byte)))
    }

    fn compact(&mut self) -> Option<usize> {
        let value = match self.number(1)? {
            0xfd => self.number(2)?,
            0xfe => self.number(4)?,
            0xff => self.number(8)?,
            small => small,
        };
        value.try_into().ok()
    }

    fn variable(&mut self) -> Option<&'a [u8]> {
        let size = self.compact()?;
        self.take(size)
    }

    /// One transaction and its id, which leaves out the witness.
    fn transaction(&mut self) -> Option<([u8; 32], Tx<'a>)> {
        let mut plain = self.take(4)?.to_vec();
        let segwit = self.0.starts_with(&[0, 1]);
        if segwit {
            self.take(2)?;
        }
        let body = self.0;
        let inputs = self.compact()?;
        let mut spent = Vec::new();
        for _ in 0..inputs {
            let txid = display(self.take(32)?.try_into().ok()?);
            spent.push(format!("{txid}:{}", self.number(4)?));
            self.variable()?;
            self.take(4)?;
        }
        let mut outputs = Vec::new();
        for _ in 0..self.compact()? {
            outputs.push((self.number(8)?, self.variable()?));
        }
        plain.extend_from_slice(&body[..body.len() - self.0.len()]);
        if segwit {
            for _ in 0..inputs {
                for _ in 0..self.compact()? {
                    self.variable()?;
                }
            }
        }
        plain.extend_from_slice(self.take(4)?);
        Some((sha256d(&plain), Tx { spent, outputs }))
    }
}

impl<'a> Block<'a> {
    fn parse(raw: &'a [u8]) -> Option<Self> {
        let mut bytes = Bytes(raw);
        let header = bytes.take(80)?;
        let (mut hashes, mut txs) = (Vec::new(), Vec::new());
        for _ in 0..bytes.compact()? {
            let (txid, tx) = bytes.transaction()?;
            hashes.push(txid);
            txs.push((display(txid), tx));
        }
        if hashes.is_empty() || !bytes.0.is_empty() {
            return None;
        }
        while hashes.len() > 1 {
            hashes = hashes
                .chunks(2)
                .map(|pair| sha256d(&[pair[0], *pair.last().expect("a pair")].concat()))
                .collect();
        }
        Some(Self {
            hash: display(sha256d(header)),
            previous: display(header[4..36].try_into().ok()?),
            merkle: hashes[0] == header[36..68],
            txs,
        })
    }
}
