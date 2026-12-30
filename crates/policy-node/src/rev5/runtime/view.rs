//! Named chain evidence for assembly and Escape release.

use super::*;
use policy_btc::{chain::tip, rev5::backend_output, tx::TxInput, BtcError};
use policy_ffi::TxOut;

const ANCESTORS: usize = 24;
const BATCH: usize = 128;
/// Of a retained map, which holds 65,536 entries at most.
const PARTS: usize = 256;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Point(String, u32);

impl Point {
    fn input(input: &TxInput) -> Self {
        Self(display_prev(input), input.prev_vout)
    }

    fn cached(key: &str) -> Result<Self> {
        let (txid, index) = key.split_once(':').ok_or("invalid cached outpoint")?;
        Ok(Self(
            txid.into(),
            index.parse().map_err(|_| "invalid cached output index")?,
        ))
    }

    fn key(&self) -> String {
        format!("{}:{}", self.0, self.1)
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Query {
    Coin(Point, bool),
    Resident(String),
    Confirmed(String),
    Spender(Point),
}

#[derive(Debug, Eq, PartialEq)]
struct Coin {
    output: TxOut,
    confirmations: u64,
    coinbase: bool,
}

#[derive(Debug, Eq, PartialEq)]
enum Fact {
    Coin(Option<Coin>),
    Resident(bool),
    Confirmed(Option<String>),
    Spender(Option<String>),
}

impl Query {
    fn call(&self) -> (&'static str, Value) {
        match self {
            Self::Coin(Point(txid, vout), mempool) => ("gettxout", json!([txid, vout, mempool])),
            Self::Resident(txid) => ("getmempoolentry", json!([txid])),
            Self::Confirmed(txid) => ("getrawtransaction", json!([txid, true])),
            Self::Spender(Point(txid, vout)) => (
                "gettxspendingprevout",
                json!([[{"txid": txid, "vout": vout}]]),
            ),
        }
    }

    fn fact(&self, value: std::result::Result<Value, BtcError>) -> Result<Fact> {
        let value = match value {
            Ok(value) => value,
            Err(BtcError::Rpc { code: -5, .. }) => match self {
                Self::Resident(_) => return Ok(Fact::Resident(false)),
                Self::Confirmed(_) => return Ok(Fact::Confirmed(None)),
                _ => return Err("required previous output or spender read failed".into()),
            },
            Err(error) => return Err(error.to_string()),
        };
        match self {
            Self::Coin(_, _) if value.is_null() => Ok(Fact::Coin(None)),
            Self::Coin(_, _) => Ok(Fact::Coin(Some(Coin {
                output: backend_output(&value)?,
                confirmations: value["confirmations"]
                    .as_u64()
                    .ok_or("prevout confirmation flag missing")?,
                coinbase: value["coinbase"]
                    .as_bool()
                    .ok_or("prevout coinbase flag missing")?,
            }))),
            Self::Resident(_) if value.is_object() => Ok(Fact::Resident(true)),
            Self::Confirmed(txid) if value["txid"].as_str() == Some(txid) => {
                match value.get("confirmations") {
                    Some(depth) if depth.as_i64().ok_or("invalid confirmation depth")? > 0 => {
                        let hash = value["blockhash"]
                            .as_str()
                            .ok_or("confirming block missing")?;
                        Ok(Fact::Confirmed(Some(hash.into())))
                    }
                    _ => Ok(Fact::Confirmed(None)),
                }
            }
            Self::Spender(Point(txid, vout)) => {
                let Some([row]) = value.as_array().map(Vec::as_slice) else {
                    return Err("invalid named spender reply".into());
                };
                if row["txid"].as_str() != Some(txid)
                    || row["vout"].as_u64() != Some(u64::from(*vout))
                {
                    return Err("named spender reply returned a different outpoint".into());
                }
                let spender = row
                    .get("spendingtxid")
                    .map(|id| id.as_str().ok_or("invalid spender txid"))
                    .transpose()?;
                Ok(Fact::Spender(spender.map(str::to_owned)))
            }
            _ => Err("invalid named transaction reply".into()),
        }
    }
}

#[derive(Default, PartialEq, Eq)]
struct Reads(BTreeMap<Query, Fact>);

impl Reads {
    fn fetch(
        &mut self,
        rpc: &BitcoinRpcClient,
        keys: impl IntoIterator<Item = Query>,
    ) -> Result<()> {
        let keys: BTreeSet<_> = keys
            .into_iter()
            .filter(|key| !self.0.contains_key(key))
            .collect();
        let keys: Vec<_> = keys.into_iter().collect();
        for chunk in keys.chunks(BATCH) {
            let calls: Vec<_> = chunk.iter().map(Query::call).collect();
            let rows = rpc.call_batch(&calls).map_err(|error| error.to_string())?;
            for (key, value) in chunk.iter().zip(rows) {
                self.0.insert(key.clone(), key.fact(value)?);
            }
        }
        Ok(())
    }

    fn coin(&self, point: &Point, mempool: bool) -> Result<Option<&Coin>> {
        match self.0.get(&Query::Coin(point.clone(), mempool)) {
            Some(Fact::Coin(coin)) => Ok(coin.as_ref()),
            _ => Err("prevout is outside the checked keys".into()),
        }
    }

    fn spender(&self, point: &Point) -> Result<Option<&str>> {
        match self.0.get(&Query::Spender(point.clone())) {
            Some(Fact::Spender(txid)) => Ok(txid.as_deref()),
            _ => Err("spender is outside the checked keys".into()),
        }
    }

    fn status(&self, txid: &str) -> Result<Presence> {
        let resident = self.0.get(&Query::Resident(txid.into()));
        let confirmed = self.0.get(&Query::Confirmed(txid.into()));
        match (resident, confirmed) {
            (Some(Fact::Resident(false)), Some(Fact::Confirmed(Some(_)))) => {
                Ok(Presence::Confirmed)
            }
            (Some(Fact::Resident(true)), Some(Fact::Confirmed(None))) => Ok(Presence::Resident),
            (Some(Fact::Resident(false)), Some(Fact::Confirmed(None))) => Ok(Presence::Absent),
            _ => Err("missing or inconsistent transaction classification".into()),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Presence {
    Absent,
    Resident,
    Confirmed,
}

fn presence(txid: &str) -> [Query; 2] {
    [Query::Resident(txid.into()), Query::Confirmed(txid.into())]
}

#[derive(Clone)]
pub(super) struct Authorized {
    pub(super) spend: Arc<Spend>,
    pub(super) role: Role,
}

pub(super) type History = Retained<Authorized>;

/// A map that lives as long as the guardian. A snapshot copies no entry, and a write copies only the
/// entries of the one part that a snapshot still holds, so a full map stops no request (`STO-7`).
#[derive(Clone)]
pub(super) struct Retained<V>(Vec<Arc<BTreeMap<String, V>>>);

impl<V> Default for Retained<V> {
    fn default() -> Self {
        Self((0..PARTS).map(|_| Arc::default()).collect())
    }
}

impl<V: Clone> Retained<V> {
    fn part(key: &str) -> usize {
        key.bytes().fold(0, |sum: usize, byte| {
            sum.wrapping_mul(31).wrapping_add(byte.into())
        }) % PARTS
    }

    pub(super) fn get(&self, key: &str) -> Option<&V> {
        self.0[Self::part(key)].get(key)
    }

    pub(super) fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        let part = &mut self.0[Self::part(key)];
        part.contains_key(key)
            .then(|| Arc::make_mut(part).get_mut(key))?
    }

    /// The first value of a key stays.
    pub(super) fn insert(&mut self, key: String, value: V) {
        let part = &mut self.0[Self::part(&key)];
        if !part.contains_key(&key) {
            Arc::make_mut(part).insert(key, value);
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.0.iter().flat_map(|part| part.iter())
    }
}

#[derive(Clone)]
pub(super) struct EscapeMaterial {
    pub(super) spend: Arc<Spend>,
    /// Set once the policy core finds this Escape due: under Lockdown, and inside its window.
    pub(super) selected: bool,
    /// The chain confirmed the value of every input before this Escape was accepted.
    pub(super) grounded: bool,
}

/// Discover the needed keys before taking the two compared collections. Once pinned, any
/// additional dependency is a refusal. Each discovered query is reused for diamond ancestry.
struct ReadPlan<'a> {
    rpc: &'a BitcoinRpcClient,
    history: &'a History,
    target: &'a Spend,
    points: Vec<Point>,
    replacement: bool,
}

impl ReadPlan<'_> {
    fn assemble(&self, reads: &mut Reads, discover: bool) -> Result<()> {
        let txid = self.target.tx.txid_display_hex();
        if reads.status(&txid)? != Presence::Absent {
            return Ok(());
        }
        let missing = self.points.iter().try_fold(false, |missing, point| {
            Ok::<_, String>(reads.coin(point, true)?.is_none() || missing)
        })?;
        let replaced = if missing && self.replacement {
            self.replacement(reads, discover)?
        } else if missing {
            return Err("target inputs are no longer unspent".into());
        } else {
            false
        };
        let mut parents = BTreeSet::new();
        let mut positive = BTreeSet::new();
        for (point, expected) in self.points.iter().zip(&self.target.prevouts) {
            if let Some(coin) = reads.coin(point, !replaced)? {
                if &coin.output != expected || (coin.coinbase && coin.confirmations < 100) {
                    return Err("target input does not match a mature previous output".into());
                }
                if coin.confirmations != 0 {
                    continue;
                }
                if replaced {
                    return Err("confirmed-only output was unconfirmed".into());
                }
                positive.insert(point.0.clone());
            } else if !replaced {
                return Err("target input lacks an unspent previous output".into());
            }
            let parent = self
                .history
                .get(&point.0)
                .ok_or("unconfirmed parent is not authorized")?;
            if parent.spend.tx.outputs.get(point.1 as usize) != Some(expected) {
                return Err("target input does not match its authorized parent output".into());
            }
            parents.insert(point.0.clone());
        }
        self.ancestry(reads, discover, parents, &positive)
    }

    fn replacement(&self, reads: &mut Reads, discover: bool) -> Result<bool> {
        if discover {
            reads.fetch(
                self.rpc,
                self.points
                    .iter()
                    .cloned()
                    .flat_map(|point| [Query::Spender(point.clone()), Query::Coin(point, false)]),
            )?;
        }
        let first = self.points.first().ok_or("replacement has no inputs")?;
        let resident = reads
            .spender(first)?
            .ok_or("missing replacement spender")?
            .to_owned();
        let prior = self
            .history
            .get(&resident)
            .ok_or("replacement spender is not authorized")?;
        if prior.role != Role::Refresh
            || !prior
                .spend
                .tx
                .inputs
                .iter()
                .map(Point::input)
                .eq(self.points.iter().cloned())
        {
            return Err("replacement does not spend the authorized Refresh inputs in order".into());
        }
        for point in &self.points {
            if reads.spender(point)? != Some(&resident) {
                return Err("replacement inputs have different spenders".into());
            }
        }
        if discover {
            reads.fetch(self.rpc, presence(&resident))?;
        }
        if reads.status(&resident)? != Presence::Resident {
            return Err("replacement spender is no longer resident".into());
        }
        Ok(true)
    }

    /// Every parent reached here is unconfirmed, so it must be resident and authorized. An input
    /// with a confirmed-only prevout ends its branch. That reply holds one output, while the
    /// deposit that made it can be larger than any reply bound.
    fn ancestry(
        &self,
        reads: &mut Reads,
        discover: bool,
        mut pending: BTreeSet<String>,
        positive: &BTreeSet<String>,
    ) -> Result<()> {
        let mut residents = BTreeSet::new();
        while !pending.is_empty() {
            let named = pending.iter().filter(|txid| !positive.contains(*txid));
            if discover {
                reads.fetch(self.rpc, named.clone().cloned().map(Query::Resident))?;
            }
            for txid in named {
                if reads.0.get(&Query::Resident(txid.clone())) != Some(&Fact::Resident(true)) {
                    return Err("unconfirmed ancestor is not resident".into());
                }
            }
            let mut inputs = BTreeSet::new();
            for txid in std::mem::take(&mut pending) {
                let parent = self
                    .history
                    .get(&txid)
                    .ok_or("resident ancestor is not authorized")?;
                inputs.extend(parent.spend.tx.inputs.iter().map(Point::input));
                residents.insert(txid);
            }
            if residents.len() > ANCESTORS {
                return Err("too many distinct unconfirmed ancestors".into());
            }
            if discover {
                let confirmed = inputs
                    .iter()
                    .cloned()
                    .map(|point| Query::Coin(point, false));
                reads.fetch(self.rpc, confirmed)?;
            }
            for point in inputs {
                if let Some(coin) = reads.coin(&point, false)? {
                    if coin.confirmations == 0 {
                        return Err("confirmed-only output was unconfirmed".into());
                    }
                    continue;
                }
                if self
                    .history
                    .get(&point.0)
                    .is_some_and(|known| known.spend.tx.outputs.get(point.1 as usize).is_none())
                {
                    return Err("ancestor spends an invalid output index".into());
                }
                if !residents.contains(&point.0) {
                    pending.insert(point.0);
                }
            }
        }
        Ok(())
    }
}

pub(super) struct Pinned {
    pub(super) epoch: u64,
    pub(super) target: Arc<Spend>,
    pub(super) history: History,
    pub(super) escape_history: Retained<EscapeMaterial>,
    pub(super) cache: Option<Arc<Cache>>,
    pub(super) role: Role,
}

pub(super) struct View {
    pub(super) pinned: Pinned,
    tip: Anchor,
    observations: Reads,
    pub(super) presence: Presence,
    pub(super) amount: Option<u64>,
}

pub(super) struct Fresh {
    tip: Anchor,
    observations: Reads,
}

impl View {
    pub(super) fn matches(&self, fresh: &Fresh) -> bool {
        self.tip == fresh.tip && self.observations == fresh.observations
    }

    /// The Refresh in the mempool that the target replaces. `ReadPlan::replacement` has checked
    /// that it is authorized and spends every input.
    pub(super) fn resident(&self) -> Option<&Authorized> {
        let first = Point::input(self.pinned.target.tx.inputs.first()?);
        match self.observations.0.get(&Query::Spender(first)) {
            Some(Fact::Spender(Some(txid))) => self.pinned.history.get(txid),
            _ => None,
        }
    }

    pub(super) fn prepare(
        rpc: &BitcoinRpcClient,
        pinned: Pinned,
        vault: &[u8],
        allowed: impl Fn() -> bool,
    ) -> Result<Self> {
        let plan = ReadPlan {
            rpc,
            history: &pinned.history,
            target: &pinned.target,
            points: pinned.target.tx.inputs.iter().map(Point::input).collect(),
            replacement: pinned.role == Role::Refresh,
        };
        let txid = plan.target.tx.txid_display_hex();
        let mut failed = "named observations failed".into();
        for _ in 0..2 {
            if !allowed() {
                return Err("release mode changed during observation".into());
            }
            let checked = (|| {
                let before = tip(rpc).map_err(|error| error.to_string())?;
                let mut discover = Reads::default();
                discover.fetch(rpc, presence(&txid))?;
                if !allowed() {
                    return Err("release mode changed during observation".into());
                }
                let found = discover.status(&txid)?;
                let mut watched = BTreeSet::new();
                if found == Presence::Absent {
                    discover.fetch(
                        rpc,
                        plan.points
                            .iter()
                            .cloned()
                            .map(|point| Query::Coin(point, true)),
                    )?;
                    plan.assemble(&mut discover, true)?;
                    if let Some(cache) = &pinned.cache {
                        if cache.anchor != before {
                            return Err("vault cache is not at the observed tip".into());
                        }
                        for key in cache.coins.keys() {
                            watched.insert(Query::Coin(Point::cached(key)?, true));
                        }
                        watched.extend(
                            authorized_outputs(&pinned.history, vault)
                                .map(|point| Query::Coin(point, true)),
                        );
                    }
                }
                watched.extend(discover.0.into_keys());
                let (mut observations, ()) =
                    collect(rpc, &before, watched.iter().cloned(), &mut || Ok(()))?;
                let presence = observations.status(&txid)?;
                if presence != found {
                    return Err("target classification moved after key discovery".into());
                }
                plan.assemble(&mut observations, false)?;
                let amount = pinned
                    .cache
                    .as_ref()
                    .filter(|_| presence == Presence::Absent)
                    .map(|cache| protected_value(&pinned, cache, &observations, vault))
                    .transpose()?;
                Ok((before, observations, presence, amount))
            })();
            match checked {
                Ok((tip, observations, presence, amount)) => {
                    return Ok(Self {
                        pinned,
                        tip,
                        observations,
                        presence,
                        amount,
                    });
                }
                Err(error) => failed = error,
            }
        }
        Err(failed)
    }

    /// Repeat the complete pinned bracket after slow work. The exact fee verdict is sampled
    /// between collections, independently of equality.
    pub(super) fn refresh<T>(
        &self,
        rpc: &BitcoinRpcClient,
        mut evidence: impl FnMut() -> Result<T>,
    ) -> Result<(Fresh, T)> {
        for _ in 0..2 {
            match tip(rpc) {
                Ok(before) if before == self.tip => {}
                Ok(_) => break,
                Err(_) => continue,
            }
            if let Ok((current, evidence)) = collect(
                rpc,
                &self.tip,
                self.observations.0.keys().cloned(),
                &mut evidence,
            ) {
                return Ok((
                    Fresh {
                        tip: self.tip.clone(),
                        observations: current,
                    },
                    evidence,
                ));
            }
        }
        Err("pinned network observations moved before handoff".into())
    }
}

fn collect<T>(
    rpc: &BitcoinRpcClient,
    before: &Anchor,
    keys: impl Iterator<Item = Query> + Clone,
    evidence: &mut impl FnMut() -> Result<T>,
) -> Result<(Reads, T)> {
    let mut first = Reads::default();
    first.fetch(rpc, keys.clone())?;
    let evidence = evidence()?;
    let mut second = Reads::default();
    second.fetch(rpc, keys)?;
    let after = tip(rpc).map_err(|error| error.to_string())?;
    if first != second || &after != before {
        return Err("named observations or chain tip moved during collection".into());
    }
    Ok((second, evidence))
}

fn authorized_outputs<'a>(
    history: &'a History,
    vault: &'a [u8],
) -> impl Iterator<Item = Point> + 'a {
    history.iter().flat_map(move |(txid, row)| {
        row.spend
            .tx
            .outputs
            .iter()
            .enumerate()
            .filter_map(move |(index, output)| {
                (output.script_pubkey == vault).then(|| Point(txid.clone(), index as u32))
            })
    })
}

fn protected_value(pinned: &Pinned, cache: &Cache, reads: &Reads, vault: &[u8]) -> Result<u64> {
    let mut live = BTreeMap::new();
    for (key, amount) in &cache.coins {
        let point = Point::cached(key)?;
        if let Some(coin) = reads.coin(&point, true)? {
            if coin.output.amount != *amount
                || coin.output.script_pubkey != vault
                || coin.confirmations == 0
            {
                return Err("sampled vault coin does not match the confirmed cache".into());
            }
            live.insert(point, *amount);
        }
    }
    for point in authorized_outputs(&pinned.history, vault) {
        if let Some(coin) = reads
            .coin(&point, true)?
            .filter(|coin| coin.confirmations == 0)
        {
            let known = pinned.history.get(&point.0);
            let outputs = known.map(|known| &known.spend.tx.outputs);
            if outputs.and_then(|outputs| outputs.get(point.1 as usize)) != Some(&coin.output) {
                return Err("sampled authorized output differs from its exact transaction".into());
            }
            live.insert(point, coin.output.amount);
        }
    }
    let selected = || {
        let rows = pinned.escape_history.iter().map(|(_, material)| material);
        rows.filter(|material| material.selected)
    };
    let mut counted = BTreeSet::new();
    let escapes = selected().map(|material| &material.spend);
    for spend in std::iter::once(&pinned.target).chain(escapes) {
        for (input, claimed) in spend.tx.inputs.iter().zip(&spend.prevouts) {
            let point = Point::input(input);
            counted.insert(point.clone());
            if cache
                .coins
                .get(&point.key())
                .is_some_and(|amount| *amount != claimed.amount)
                || live
                    .insert(point, claimed.amount)
                    .is_some_and(|amount| amount != claimed.amount)
            {
                return Err(
                    "retained Escape value contradicts grounded or retained evidence".into(),
                );
            }
        }
    }
    // `X_e` of `DUR-22`: the inputs of a selected Escape already count for what it pays back to the
    // vault. A coin that a counted Escape spends stays.
    for material in selected().filter(|material| material.grounded) {
        let txid = material.spend.tx.txid_display_hex();
        for index in 0..material.spend.tx.outputs.len() {
            let point = Point(txid.clone(), index as u32);
            if !counted.contains(&point) {
                live.remove(&point);
            }
        }
    }
    live.values()
        .try_fold(0u64, |acc, value| acc.checked_add(*value))
        .filter(|amount| *amount > 0)
        .ok_or_else(|| "empty or overflowing protected value".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COPIES: AtomicUsize = AtomicUsize::new(0);

    struct Counted;

    impl Clone for Counted {
        fn clone(&self) -> Self {
            COPIES.fetch_add(1, Ordering::Relaxed);
            Self
        }
    }

    #[test]
    fn a_write_beside_a_snapshot_copies_a_small_part_of_a_full_history() {
        const FULL: usize = 65_536;
        let key = |index: usize| format!("{index:064x}");
        let mut history = Retained::default();
        for index in 0..FULL {
            history.insert(key(index), Counted);
        }
        let snapshot = history.clone();
        assert_eq!(COPIES.load(Ordering::Relaxed), 0);
        history.insert(key(FULL), Counted);
        assert!(COPIES.load(Ordering::Relaxed) < FULL / 64);
        assert!(snapshot.get(&key(FULL)).is_none() && history.get(&key(FULL)).is_some());
        assert_eq!(snapshot.iter().count(), FULL);
    }
}
