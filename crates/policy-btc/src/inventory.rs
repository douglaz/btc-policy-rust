//! The Operator's scanned inventory (`OPR-50`, `OPR-82`): one complete full scan, brought forward
//! block by block to the tip that it is reported at.

use crate::chain::{bad, scan_rows, Anchor};
use crate::scan::{text, Backend, Backoff, Limits, Scan};
use crate::BtcError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Duration;

/// How often the command looks at its open scan.
const TICK: Duration = Duration::from_millis(250);
/// The reply cap of `OPR-50`.
const SCAN_LIMIT: usize = 16 * 1024 * 1024;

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
        self.chain_info(self.backend.quick("getblockchaininfo", json!([]))?)?;
        loop {
            let mut inventory = self.scan()?;
            (self.stage)(Stage::Reading);
            let mut opened: BTreeMap<String, u32> = BTreeMap::new();
            while self.walk(&mut inventory)? {
                let hash = &inventory.anchor.hash;
                let info = self.ask("getblockchaininfo", json!([]))?;
                let mut tips = vec![self.chain_info(info)?];
                for _ in 0..2 {
                    tips.push(text(&self.ask("getbestblockhash", json!([]))?)?);
                }
                if tips.iter().all(|tip| tip == hash) {
                    return Ok(inventory);
                }
                (self.say)(format!(
                    "the tip moved from height {}: these tip reads are discarded, the scan is kept",
                    inventory.anchor.height
                ));
                let count = opened.entry(hash.clone()).or_default();
                *count += 1;
                if *count == 3 {
                    return Err(bad("the backend reported movement three times at one tip"));
                }
            }
            (self.say)(format!(
                "the block at height {} left the active chain: the inventory is discarded, scanning again",
                inventory.anchor.height
            ));
        }
    }

    /// Check the chain and return its tip.
    fn chain_info(&self, info: Value) -> Result<String> {
        if info["initialblockdownload"] != false {
            return Err(bad("the backend is still in initial block download"));
        }
        let chain: crate::BlockchainInfo =
            serde_json::from_value(info).map_err(|error| BtcError::Protocol(error.to_string()))?;
        if !chain.follows(self.network) {
            return Err(bad("the backend follows another network than the vault"));
        }
        Ok(chain.bestblockhash)
    }

    fn scan(&mut self) -> Result<Inventory> {
        let mut scan = Scan::new(self.script, SCAN_LIMIT, self.limits);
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

    /// Repeat one call until the backend answers it.
    fn ask(&mut self, method: &str, params: Value) -> Result<Value> {
        let mut backoff = Backoff::new(self.limits);
        loop {
            match self.backend.quick(method, params.clone()) {
                Err(error) if error.unanswered() => {
                    let delay = backoff.next();
                    (self.say)(format!(
                        "no answer to {method} ({error}): asking again in {} s",
                        delay.as_secs()
                    ));
                    self.backend.sleep(delay);
                }
                answer => return answer,
            }
        }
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
