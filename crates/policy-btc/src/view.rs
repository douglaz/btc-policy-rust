//! The chain view of a composition (`OPR-33`, `OPR-39`): every scanned coin read with the mempool
//! included, and for a Spend at most one resident parent, proved from its own witness.

use crate::inventory::{
    outpoint_order, split_outpoint, witnessed, Budget, Evidence, Inventory, Meter, Reader, Witnessed,
    RESTLESS,
};
use crate::rev5::backend_output;
use crate::scan::{text, Backend};
use crate::tx::SIGHASH_ALL;
use crate::vault_script::VaultScript;
use crate::{BtcError, OVER_CAP, SPENDER};
use policy_crypto::rev5::verify;
use policy_ffi::{bip143_digest, TxOut};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// The confirmations from which a coinbase output can be spent.
const MATURE: u64 = 100;

/// Why nothing is composed. The order is that of `OPR-39`: where two apply, the first is given.
#[derive(Debug)]
pub enum Refusal {
    Shape,
    Authority,
    Inconsistent,
    Unavailable,
    /// The method that failed and how.
    Backend(String, BtcError),
    /// The targeted spender lookup, which `OPR-32` gives its own reasons.
    Lookup(&'static str),
    Changed,
    Budget(&'static str),
    NotFound,
    NoneExists,
    Unfunded,
    /// One of the three above with the report of the immature coinbases (`OPR-38`).
    Uncovered(Box<Refusal>, String),
    /// The refusals outside this list keep their own words.
    Other(String),
}

impl Refusal {
    fn rank(&self) -> u8 {
        match self {
            Self::Shape => 0,
            Self::Authority => 1,
            Self::Inconsistent => 2,
            Self::Unavailable => 3,
            Self::Backend(..) | Self::Lookup(_) => 4,
            Self::Changed => 5,
            Self::Budget(_) => 6,
            Self::NotFound => 7,
            Self::NoneExists => 8,
            Self::Unfunded => 9,
            Self::Uncovered(..) | Self::Other(_) => 10,
        }
    }
}

impl From<BtcError> for Refusal {
    fn from(error: BtcError) -> Self {
        match error {
            BtcError::Budget(limit) => Self::Budget(limit),
            BtcError::Evidence(_) => Self::Inconsistent,
            BtcError::Protocol(reason) if reason == RESTLESS => Self::Changed,
            error => Self::Backend(String::new(), error),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const RECONCILE: &str = "A coin of the vault is not unspent for Bitcoin Core. Reconcile the vault \
             independently, with another view of the chain, before a new request";
        match self {
            Self::Shape => write!(f, "unsupported unconfirmed vault shape. {RECONCILE}"),
            Self::Authority => write!(f, "unconfirmed vault authority not proved. {RECONCILE}"),
            Self::Inconsistent => f.write_str("unconfirmed vault evidence inconsistent"),
            Self::Unavailable => write!(f, "vault coin unavailable. {RECONCILE}"),
            Self::Backend(step, error) if step.is_empty() => write!(f, "Bitcoin Core failed: {error}"),
            Self::Backend(step, error) => write!(f, "Bitcoin Core failed at {step}: {error}"),
            Self::Lookup(reason) => {
                write!(f, "the spender lookup (gettxspendingprevout) is {reason}")
            }
            Self::Changed => f.write_str("unconfirmed vault view changed"),
            Self::Budget(limit) => write!(f, "composition budget exhausted: {limit}"),
            Self::NotFound => f.write_str("this search found no covering set"),
            Self::NoneExists => f.write_str("no covering set exists"),
            Self::Unfunded => f.write_str("the payment cannot be funded"),
            Self::Uncovered(reason, report) => write!(f, "{reason}: {report}"),
            Self::Other(reason) => f.write_str(reason),
        }
    }
}

/// The change of the one resident parent, which every Spend of this view must take.
#[derive(Clone, Debug)]
pub struct Pending {
    pub point: String,
    pub amount: u64,
    pub parent: Rc<Vec<u8>>,
}

/// One accepted bracket.
pub struct View {
    pub inventory: Inventory,
    pub evidence: Evidence,
    /// The mature confirmed coins that were read live, in canonical order.
    pub live: Vec<String>,
    /// The verified immature coinbases.
    pub immature: Vec<String>,
    pub pending: Option<Pending>,
}

impl View {
    pub fn confirmations(&self, point: &str) -> u64 {
        confirmations(&self.inventory, point)
    }
}

fn confirmations(inventory: &Inventory, point: &str) -> u64 {
    (inventory.anchor.height + 1).saturating_sub(inventory.coins[point].height)
}

/// One answer of `gettxout`.
struct Unspent {
    tip: String,
    confirmations: u64,
    output: TxOut,
}

/// The first refusal of the list that any read of one step gave.
#[derive(Default)]
struct Faults(Option<Refusal>);

impl Faults {
    fn add(&mut self, fault: Refusal) {
        if self.0.as_ref().is_none_or(|held| fault.rank() < held.rank()) {
            self.0 = Some(fault);
        }
    }

    fn check(&mut self, sound: bool, fault: Refusal) {
        if !sound {
            self.add(fault);
        }
    }

    fn judge(self) -> Result<(), Refusal> {
        self.0.map_or(Ok(()), Err)
    }
}

impl<B: Backend> Reader<'_, B> {
    /// The view that one Spend is composed from. The budgets of `OPR-84` hold in each bracket.
    pub fn view(&mut self, vault: &VaultScript) -> Result<View, Refusal> {
        self.meter.get_or_insert_with(|| Meter::new(Budget::FIXED));
        self.composed(vault, true)
    }

    /// The view that a Refresh is composed from. It takes no coin that is spent in the mempool, and it
    /// holds no creating transaction, however many coins there are.
    pub fn settled(&mut self, vault: &VaultScript) -> Result<View, Refusal> {
        self.composed(vault, false)
    }

    fn composed(&mut self, vault: &VaultScript, pays: bool) -> Result<View, Refusal> {
        let found = self
            .begin()
            .map_err(Refusal::from)
            .and_then(|()| self.accept(true, |reader, inventory| reader.look(vault, inventory, pays)));
        let (inventory, found) = found.map_err(|refusal| self.named(refusal))?;
        let Found {
            evidence,
            live,
            immature,
            pending,
        } = found;
        Ok(View {
            inventory,
            evidence,
            live,
            immature,
            pending,
        })
    }

    /// A backend refusal with the call that it came from.
    fn named(&self, refusal: Refusal) -> Refusal {
        let step = self.meter.as_ref().map(|meter| meter.step.clone());
        match refusal {
            Refusal::Backend(_, error) => Refusal::Backend(step.unwrap_or_default(), error),
            other => other,
        }
    }

    fn unspent(&mut self, point: &str) -> Result<Option<Unspent>, BtcError> {
        let (txid, vout) = split_outpoint(point).ok_or(BtcError::Evidence("invalid coin"))?;
        let row = self.ask("gettxout", json!([txid, vout, true]))?;
        if row.is_null() {
            return Ok(None);
        }
        let count = row["confirmations"].as_u64();
        let malformed = || BtcError::Protocol("an unspent output is malformed".into());
        Ok(Some(Unspent {
            tip: text(&row["bestblock"])?,
            confirmations: count.ok_or_else(malformed)?,
            output: backend_output(&row).map_err(|_| malformed())?,
        }))
    }

    /// The evidence of one bracket, for a Spend if it `pays`. Nothing if a read saw another tip.
    fn look(
        &mut self,
        vault: &VaultScript,
        inventory: &Inventory,
        pays: bool,
    ) -> Result<Option<Found>, Refusal> {
        if inventory.coins.is_empty() {
            return Err(Refusal::Other("the vault holds no confirmed coin".into()));
        }
        if self.meter.as_ref().is_some_and(|meter| inventory.coins.len() > meter.budget.rows) {
            return Err(Refusal::Budget("1 024 confirmed coins at the vault address"));
        }
        let tip = &inventory.anchor.hash;
        let mut points: Vec<&String> = inventory.coins.keys().collect();
        points.sort_by_key(|point| outpoint_order(point));
        let sound = |point: &str, read: &Unspent| {
            read.confirmations > 0
                && read.output.amount == inventory.coins[point].amount
                && read.output.script_pubkey == vault.script_pubkey
        };

        let (mut faults, mut spent) = (Faults::default(), BTreeSet::new());
        for point in &points {
            match self.unspent(point)? {
                Some(read) if read.tip != *tip => return Ok(None),
                Some(read) => faults.check(sound(point, &read), Refusal::Inconsistent),
                None => {
                    spent.insert(*point);
                }
            }
        }
        let evidence = match self.evidence(inventory, &|_| pays) {
            Ok(evidence) => evidence,
            Err(error) => {
                faults.add(error.into());
                return Err(faults.0.expect("a fault"));
            }
        };
        let (immature, mature): (Vec<&String>, Vec<&String>) =
            points.iter().copied().partition(|point| {
                evidence.proofs[*point].coinbase && confirmations(inventory, point) < MATURE
            });
        faults.check(
            !immature.iter().any(|point| spent.contains(point)) && (pays || spent.is_empty()),
            Refusal::Unavailable,
        );
        faults.judge()?;

        let mut pending = None;
        if let Some(root) = mature.iter().find(|point| spent.contains(*point)) {
            let (named, raw) = self.spender(root)?;
            let parent = witnessed(&raw).ok_or(Refusal::Lookup("malformed"))?;
            let roots: BTreeSet<_> = mature.iter().copied().collect();
            let change = authorized(vault, inventory, &named, &parent, &roots, &spent)?;
            let point = format!("{}:{}", parent.txid, change.0);
            let amount = change.1;
            let Some(leaf) = self.unspent(&point)? else {
                return Err(Refusal::Unavailable);
            };
            if leaf.tip != *tip {
                return Ok(None);
            }
            if leaf.confirmations != 0
                || leaf.output.amount != amount
                || leaf.output.script_pubkey != vault.script_pubkey
            {
                return Err(Refusal::Inconsistent);
            }
            pending = Some(Pending {
                point,
                amount,
                parent: Rc::new(raw),
            });
        }

        let mut faults = Faults::default();
        for point in points.iter().filter(|point| !spent.contains(*point)) {
            match self.unspent(point)? {
                Some(read) if read.tip != *tip => return Ok(None),
                Some(read) => faults.check(sound(point, &read), Refusal::Inconsistent),
                None => faults.add(Refusal::Unavailable),
            }
        }
        faults.judge()?;
        let live = mature.into_iter().filter(|point| !spent.contains(point));
        Ok(Some(Found {
            live: live.cloned().collect(),
            immature: immature.into_iter().cloned().collect(),
            evidence,
            pending,
        }))
    }

    /// The transaction in the mempool that spends this coin, with the id that the backend gives it
    /// (`OPR-32`).
    fn spender(&mut self, point: &str) -> Result<(String, Vec<u8>), Refusal> {
        const MALFORMED: Refusal = Refusal::Lookup("malformed");
        let (txid, vout) = split_outpoint(point).ok_or(Refusal::Inconsistent)?;
        let options = json!({"mempool_only": true, "return_spending_tx": true});
        let params = json!([[{"txid": txid, "vout": vout}], options]);
        let reply = self.ask(SPENDER, params);
        let reply = reply.map_err(|error| match error {
            BtcError::Budget(limit) => Refusal::Budget(limit),
            BtcError::Framing { reason, .. } if reason == OVER_CAP => Refusal::Lookup("over its limit"),
            BtcError::Rpc { .. } | BtcError::HttpStatus(..) => Refusal::Lookup("unavailable"),
            _ => MALFORMED,
        })?;
        let row = match reply.as_array().map(Vec::as_slice) {
            Some([Value::Object(row)]) => row,
            _ => return Err(MALFORMED),
        };
        if row.get("txid") != Some(&json!(txid)) || row.get("vout") != Some(&json!(vout)) {
            return Err(MALFORMED);
        }
        let (named, raw) = match (row.len(), row.get("spendingtxid"), row.get("spendingtx")) {
            (2, None, None) => return Err(Refusal::Unavailable),
            (4, Some(Value::String(named)), Some(Value::String(raw))) => (named, raw),
            _ => return Err(MALFORMED),
        };
        if named.len() != 64 || hex::decode(named).is_err() || raw.is_empty() {
            return Err(MALFORMED);
        }
        if let Some(meter) = &mut self.meter {
            meter.hold(raw.len() / 2)?;
        }
        let raw = hex::decode(raw).map_err(|_| MALFORMED)?;
        Ok((named.to_ascii_lowercase(), raw))
    }
}

struct Found {
    evidence: Evidence,
    live: Vec<String>,
    immature: Vec<String>,
    pending: Option<Pending>,
}

/// The number and the amount of the one vault output of a resident parent, once the parent is proved
/// to spend exactly the roots that are gone, by the Normal path (`OPR-39`).
fn authorized(
    vault: &VaultScript,
    inventory: &Inventory,
    named: &str,
    parent: &Witnessed<'_>,
    roots: &BTreeSet<&String>,
    spent: &BTreeSet<&String>,
) -> Result<(usize, u64), Refusal> {
    let mut faults = Faults::default();
    let inputs: BTreeSet<&String> = parent.tx.spent.iter().collect();
    let outputs = parent.tx.outputs.iter().enumerate();
    let kept: Vec<_> = outputs
        .filter(|(_, (_, script))| *script == vault.script_pubkey)
        .map(|(index, (amount, _))| (index, *amount))
        .collect();
    let shaped = inputs.is_subset(roots)
        && inputs.len() == parent.tx.spent.len()
        && matches!(kept[..], [(_, 1..)]);
    faults.check(shaped, Refusal::Shape);
    faults.check(inputs == *spent, Refusal::Unavailable);
    let signed = || {
        parent.witnesses.len() == parent.tx.spent.len()
            && parent.tx.spent.iter().zip(&parent.witnesses).enumerate().all(
                |(index, (point, witness))| {
                    let amount = inventory.coins.get(point).map(|coin| coin.amount);
                    amount.is_some_and(|amount| normal(vault, &parent.plain, index, amount, witness))
                },
            )
    };
    // The witnesses of an input that is no root have no proved script and value to be checked over.
    faults.check(
        parent.txid == named && parent.tx.bare && (!shaped || signed()),
        Refusal::Authority,
    );
    faults.judge()?;
    Ok(kept[0])
}

/// Whether this is a complete witness of the Normal path for one input (`CHN-9`, `CHN-11`, `CHN-13`).
fn normal(vault: &VaultScript, tx: &[u8], index: usize, amount: u64, witness: &[&[u8]]) -> bool {
    let [dummy, quorum @ .., user, selector, script] = witness else {
        return false;
    };
    if !dummy.is_empty()
        || quorum.len() != usize::from(vault.threshold)
        || *selector != [1]
        || *script != vault.witness_script
    {
        return false;
    }
    let digest = bip143_digest(tx, index as u32, script, amount, SIGHASH_ALL);
    let Ok(digest) = digest else { return false };
    let signs = |key: &[u8; 33], signature: &[u8]| {
        signature.split_last().is_some_and(|(kind, der)| {
            u32::from(*kind) == SIGHASH_ALL && verify(key, &digest, der)
        })
    };
    // Each signature takes the next key that it verifies under, so their order is the descriptor's.
    let mut keys = vault.guardian_pubkeys.iter();
    signs(&vault.user_pubkey, user)
        && quorum.iter().all(|signature| keys.any(|key| signs(key, signature)))
}

/// Whether a creating transaction is itself a vault payment that kept one change output: the shape
/// whose own Escape a guardian may still count (`OPR-85`, item 17).
pub fn left_change(vault: &VaultScript, raw: &[u8]) -> bool {
    witnessed(raw).is_some_and(|made| {
        let kept = made.tx.outputs.iter().filter(|(_, script)| *script == vault.script_pubkey);
        let own = |witness: &Vec<&[u8]>| witness.last().is_some_and(|item| *item == vault.witness_script);
        made.witnesses.len() == made.tx.spent.len()
            && made.witnesses.iter().all(own)
            && kept.count() == 1
            && made.tx.outputs.len() > 1
    })
}

/// The creating transaction of a coin of this view.
pub fn parent_of<'v>(parents: &'v BTreeMap<String, Rc<Vec<u8>>>, point: &str) -> Option<&'v Rc<Vec<u8>>> {
    parents.get(split_outpoint(point)?.0)
}
