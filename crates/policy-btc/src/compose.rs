//! The price of a Spend and its Escape, the bounded search for its coins (`OPR-38`, `OPR-83`), and
//! the batches of a Refresh (`OPR-65`). Nothing here reads the chain.

use crate::inventory::{outpoint_order, Evidence, Fees, Inventory, RETAINED};
use crate::account::Account;
use crate::psbt::{Derivations, PsbtInput, PsbtV0};
use crate::recovery::{unsigned, Funds, LARGEST};
use crate::rev5::{finalized_vsize, LONGEST_SIGNATURE};
use crate::signer::{Group, Policy, Stage};
use crate::tx::{legacy_size, BitcoinTx, SIGHASH_ALL};
use crate::vault_script::VaultScript;
use crate::view::{left_change, parent_of, Refusal, View};
use policy_ffi::{dust_threshold, TxOut};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::rc::Rc;

/// The most inputs whose partials stay below the default quota of a peer (`OPR-83`).
const MOST_INPUTS: usize = 598;
/// `SPN-44`.
const BATCH: usize = 24;
/// The sequence of every input of a composed Spend, Escape and Refresh (`CHN-15`, `CHN-18`).
const SEQUENCE: u32 = 0xffff_fffd;
/// The confirmations from which a coinbase output can be spent, less the first.
const RIPENS: u64 = 99;
/// The virtual size of a child with one P2WPKH input and one P2WPKH output beside its anchor input,
/// which the notice's estimate assumes. The escape wallet measures the child that it signs.
const CHILD: u64 = 122;

/// The delivery form that the Escape is priced for (`DUR-37`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Standalone,
    Cpfp,
}

/// One Spend before its coins are chosen.
pub struct Payment<'a> {
    /// The sealed network.
    pub network: &'a str,
    pub policy: &'a Policy<'a>,
    pub destination: &'a [u8],
    pub amount: u64,
    /// The script that the Escape pays.
    pub escape: &'a [u8],
    pub escape_feerate_floor: u64,
    pub escape_coverage_pct: u8,
    /// Whether a request with members of these base64 lengths fits a guardian (`OPR-46`).
    pub fits: &'a dyn Fn(usize, usize) -> bool,
    /// The user key's account, if the vault has a wallet policy file.
    pub signer: Option<&'a Account>,
}

/// The composed pair and what the notice of `OPR-85` says about it.
pub struct Pair {
    pub hot: String,
    pub escape: String,
    pub group: Group,
    pub facts: Facts,
    pub hot_charge: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The positive coin reads of the final bracket, the change of the parent included.
    pub reads: usize,
    pub pending: bool,
    /// The mature coins left out, and their sum.
    pub left: (usize, u64),
    /// The verified immature coinbases, and their sum.
    pub immature: (usize, u64),
    pub form: Form,
    pub escape_fee: u64,
    pub child_fee: u64,
    /// A coin left out is the change of a vault payment with fewer than ten confirmations.
    pub former: bool,
}

/// One coin that a candidate can hold.
struct Choice {
    funds: Funds,
    /// The bytes of its creating transaction.
    bytes: u64,
}

/// One candidate: the coins by their place in the canonical list, and their totals.
#[derive(Clone, Default)]
struct Pick {
    coins: Vec<usize>,
    value: u64,
    bytes: u64,
}

struct Search<'a> {
    payment: &'a Payment<'a>,
    fees: Fees,
    /// Every coin that can be chosen, in canonical order.
    choices: Vec<Choice>,
    /// The place of the pending change among them.
    required: Option<usize>,
    /// The whole known value (`OPR-83`).
    known: u128,
    /// The most inputs by count, by size of either member and by bytes on the wire.
    width: usize,
    /// The dust thresholds of the payment, the change and the Escape.
    dust: [u64; 3],
}

impl Search<'_> {
    fn vault(&self) -> &VaultScript {
        self.payment.policy.rules.vault
    }

    fn hot_size(&self, inputs: usize) -> u64 {
        hot_size(self.payment, inputs)
    }

    fn escape_size(&self, inputs: usize) -> u64 {
        escape_size(self.payment, inputs)
    }

    fn add(&self, pick: &mut Pick, coin: usize) -> bool {
        let choice = &self.choices[coin];
        let bytes = pick.bytes + choice.bytes;
        // Each creating transaction is carried by both members (`OPR-35`).
        if pick.coins.len() >= self.width || 2 * bytes > RETAINED as u64 {
            return false;
        }
        pick.coins.push(coin);
        pick.value += choice.funds.amount;
        pick.bytes = bytes;
        true
    }

    fn hot_fee(&self, inputs: usize) -> u64 {
        self.fees.rate().saturating_mul(self.hot_size(inputs))
    }

    /// The Escape's fee in one form. A CPFP one pays the lowest rate that is allowed, which delivers
    /// most.
    fn escape_fee(&self, form: Form, inputs: usize) -> u64 {
        let floor = self.payment.escape_feerate_floor;
        let rate = match form {
            Form::Standalone => floor.max(self.fees.rate()),
            Form::Cpfp => floor,
        };
        rate.saturating_mul(self.escape_size(inputs))
    }

    /// The vault change, if the set pays the exact amount and its fee with no output below dust.
    fn change(&self, pick: &Pick) -> Option<u64> {
        let left = pick.value.checked_sub(self.payment.amount)?;
        let change = left.checked_sub(self.hot_fee(pick.coins.len()))?;
        let [paid, kept, _] = self.dust;
        (!pick.coins.is_empty() && self.payment.amount >= paid && change >= kept).then_some(change)
    }

    /// What the Escape delivers, if the set passes every check in this form.
    fn passes(&self, form: Form, pick: &Pick) -> Option<u64> {
        let inputs = pick.coins.len();
        self.change(pick)?;
        let (hot, escape) = (self.hot_fee(inputs), self.escape_fee(form, inputs));
        let capped = |fee: u64| 10 * u128::from(fee) <= u128::from(pick.value);
        let sweep = pick.value.checked_sub(escape)?;
        // `DUR-37`: a CPFP Escape pays strictly less than it must to enter a mempool by itself.
        let alone = u128::from(self.fees.alone) * u128::from(self.escape_size(inputs));
        let shaped = form == Form::Standalone || u128::from(escape) < alone.div_ceil(1_000);
        let covers = self.covers(u128::from(sweep));
        (capped(hot) && capped(escape) && shaped && covers && sweep >= self.dust[2]).then_some(sweep)
    }

    fn covers(&self, sweep: u128) -> bool {
        sweep * 100 >= self.known * u128::from(self.payment.escape_coverage_pct)
    }

    fn optional(&self) -> Vec<usize> {
        let all = 0..self.choices.len();
        all.filter(|coin| Some(*coin) != self.required).collect()
    }

    /// Show every candidate of `OPR-83` to `see`.
    fn each(&self, see: &mut dyn FnMut(&Pick)) {
        let mut first = Pick::default();
        if let Some(coin) = self.required {
            if !self.add(&mut first, coin) {
                return;
            }
        }
        see(&first);
        let mut all = first.clone();
        if self.optional().into_iter().all(|coin| self.add(&mut all, coin)) {
            see(&all);
        }
        let of = |coin: usize| {
            let choice = &self.choices[coin];
            (u128::from(choice.funds.amount), u128::from(choice.bytes))
        };
        let value = |a: usize, b: usize| of(b).0.cmp(&of(a).0);
        let ratio = |a: usize, b: usize, extra: u128| {
            let ((a, a_bytes), (b, b_bytes)) = (of(a), of(b));
            (b * (a_bytes + extra)).cmp(&(a * (b_bytes + extra)))
        };
        type Order<'o> = &'o dyn Fn(usize, usize) -> Ordering;
        let orders: [Order<'_>; 3] = [
            &|a, b| value(a, b).then(of(a).1.cmp(&of(b).1)),
            &|a, b| ratio(a, b, 0).then(value(a, b)),
            &|a, b| ratio(a, b, 100_000),
        ];
        for order in orders {
            let mut coins = self.optional();
            // The list is in canonical order, which a stable sort keeps among equals.
            coins.sort_by(|a, b| order(*a, *b));
            let mut pick = first.clone();
            for coin in coins {
                if self.add(&mut pick, coin) {
                    see(&pick);
                }
            }
        }
    }

    /// The best candidate of one form: the greatest delivery, then more inputs, then the smallest
    /// canonical list.
    fn best(&self, form: Form) -> Option<Pick> {
        let mut best: Option<(u64, Pick)> = None;
        self.each(&mut |pick| {
            let Some(sweep) = self.passes(form, pick) else { return };
            let mut pick = pick.clone();
            pick.coins.sort_unstable();
            let better = best.as_ref().is_none_or(|(held, old)| {
                let more = sweep.cmp(held).then(pick.coins.len().cmp(&old.coins.len()));
                more.then_with(|| old.coins.cmp(&pick.coins)).is_gt()
            });
            if better {
                best = Some((sweep, pick));
            }
        });
        best.map(|(_, pick)| pick)
    }

    /// Why no candidate passes.
    fn refusal(&self, view: &View) -> Refusal {
        let mut funded = false;
        self.each(&mut |pick| funded |= self.change(pick).is_some());
        let reason = if !funded {
            Refusal::Unfunded
        } else {
            let most = (1..=LARGEST as usize / 41)
                .take_while(|inputs| self.escape_size(*inputs) <= LARGEST)
                .last()
                .unwrap_or(0);
            let amount = |coin: usize| self.choices[coin].funds.amount;
            let mut amounts: Vec<u64> = self.optional().into_iter().map(amount).collect();
            amounts.sort_unstable_by(|a, b| b.cmp(a));
            let heaviest = self.required.map(amount).into_iter().chain(amounts).take(most);
            if self.covers(heaviest.map(u128::from).sum()) {
                Refusal::NotFound
            } else {
                Refusal::NoneExists
            }
        };
        let (_, sum) = held(&view.inventory, &view.immature);
        let ripe = view.immature.iter().map(|point| view.inventory.coins[point].height + RIPENS);
        let ripe = ripe.max().map_or(String::new(), |height| {
            format!(", and every one of them has 100 confirmations at height {height}")
        });
        Refusal::Uncovered(Box::new(reason), format!("immature coinbases hold {sum} sat{ripe}"))
    }
}

fn hot_size(payment: &Payment<'_>, inputs: usize) -> u64 {
    let vault = payment.policy.rules.vault;
    let outputs = [payment.destination, &vault.script_pubkey[..]];
    finalized_vsize(vault, inputs, legacy_size(inputs, &outputs))
}

fn escape_size(payment: &Payment<'_>, inputs: usize) -> u64 {
    finalized_vsize(payment.policy.rules.vault, inputs, legacy_size(inputs, &[payment.escape]))
}

/// The base64 length of the wire form of a member with so many inputs, each with the user's signature
/// at its longest (`OPR-46`). The bytes of one input are those of a real one.
pub(crate) fn wire_length(vault: &VaultScript, inputs: usize, outputs: &[&[u8]]) -> usize {
    let tx = |inputs: usize| PsbtV0 {
        unsigned_tx_bytes: vec![0; legacy_size(inputs, outputs)],
        inputs: vec![],
        outputs: vec![Derivations::new(); outputs.len()],
    };
    let mut one = tx(1);
    let bare = one.serialize().len();
    one.inputs.push(PsbtInput {
        witness_utxo: Some(TxOut {
            amount: 0,
            script_pubkey: vault.script_pubkey.clone(),
        }),
        witness_script: Some(vault.witness_script.clone()),
        sighash_type: Some(SIGHASH_ALL),
        partial_sigs: [(vault.user_pubkey, vec![0; LONGEST_SIGNATURE])].into(),
        ..PsbtInput::default()
    });
    let input = one.serialize().len() - bare;
    (tx(inputs).serialize().len() + inputs * input).div_ceil(3) * 4
}

/// How many of these coins there are, and what they hold.
fn held(inventory: &Inventory, points: &[String]) -> (usize, u64) {
    let amounts = points.iter().map(|point| inventory.coins[point].amount);
    (points.len(), amounts.sum())
}

/// The artifact of a Spend's member or of a Refresh. With an account, the user key's derivation field is in
/// every input and in every output to the vault (`OPR-94`).
fn planned(
    vault: &VaultScript,
    coins: &[Funds],
    outputs: Vec<TxOut>,
    signer: Option<&Account>,
) -> Result<(PsbtV0, BitcoinTx), Refusal> {
    let signers = signer.map_or(&[][..], std::slice::from_ref);
    let (mut psbt, tx) = unsigned(vault, coins, (SEQUENCE, 0), outputs, signers).map_err(Refusal::Other)?;
    for (fields, output) in psbt.outputs.iter_mut().zip(&tx.outputs) {
        if output.script_pubkey == vault.script_pubkey {
            fields.extend(signer.map(Account::field));
        }
    }
    Ok((psbt, tx))
}

fn dust(script: &[u8]) -> Result<u64, Refusal> {
    dust_threshold(script).map_err(|err| Refusal::Other(format!("the dust check cannot run: {err}")))
}

/// Compose the Spend of the final bracket (`OPR-38`, `OPR-83`).
pub fn spend(view: &View, fees: Fees, payment: &Payment<'_>) -> Result<Pair, Refusal> {
    let vault = payment.policy.rules.vault;
    let mut choices: Vec<Choice> = view
        .live
        .iter()
        .map(|point| {
            let parent = parent_of(&view.evidence.parents, point).expect("a kept transaction");
            Choice {
                bytes: parent.len() as u64,
                funds: Funds {
                    point: point.clone(),
                    amount: view.inventory.coins[point].amount,
                    parent: Rc::clone(parent),
                },
            }
        })
        .collect();
    choices.extend(view.pending.iter().map(|change| Choice {
        bytes: change.parent.len() as u64,
        funds: Funds {
            point: change.point.clone(),
            amount: change.amount,
            parent: Rc::clone(&change.parent),
        },
    }));
    choices.sort_by(|a, b| outpoint_order(&a.funds.point).cmp(&outpoint_order(&b.funds.point)));
    let pending = view.pending.as_ref().map(|change| &change.point);
    let required = choices.iter().position(|choice| Some(&choice.funds.point) == pending);
    let immature = held(&view.inventory, &view.immature);
    let hot_outputs = [payment.destination, &vault.script_pubkey[..]];
    let width = (1..=MOST_INPUTS)
        .take_while(|inputs| {
            hot_size(payment, *inputs) <= LARGEST
                && escape_size(payment, *inputs) <= LARGEST
                && (payment.fits)(
                    wire_length(vault, *inputs, &hot_outputs),
                    wire_length(vault, *inputs, &[payment.escape]),
                )
        })
        .last()
        .unwrap_or(0);
    let amounts = choices.iter().map(|choice| u128::from(choice.funds.amount));
    let search = Search {
        known: amounts.sum::<u128>() + u128::from(immature.1),
        payment,
        fees,
        choices,
        required,
        width,
        dust: [dust(payment.destination)?, dust(&vault.script_pubkey)?, dust(payment.escape)?],
    };
    // `OPR-38` fixes no criterion. An Escape goes out by itself, unless no set passes in that form and
    // one does in the other.
    // On mainnet nobody pays for a child (`MAN-42`), so there it goes out by itself or not at all.
    let forms: &[Form] = match payment.network {
        "bitcoin" => &[Form::Standalone],
        _ => &[Form::Standalone, Form::Cpfp],
    };
    let found = forms.iter().copied().filter_map(|form| Some((form, search.best(form)?))).next();
    let (form, pick) = found.ok_or_else(|| search.refusal(view))?;

    let inputs = pick.coins.len();
    let hot_charge = payment.amount.saturating_add(search.hot_fee(inputs));
    if hot_charge > payment.policy.hot_max_per_tx {
        return Err(Refusal::Other(format!(
            "hot_charge {hot_charge} sat, the amount and its fee, is above hot_max_per_tx {} sat",
            payment.policy.hot_max_per_tx
        )));
    }
    let chosen: BTreeSet<usize> = pick.coins.iter().copied().collect();
    let coins: Vec<Funds> = pick.coins.iter().map(|coin| search.choices[*coin].funds.clone()).collect();
    let member = |outputs: Vec<TxOut>| -> Result<String, Refusal> {
        let (psbt, _) = planned(vault, &coins, outputs, payment.signer)?;
        Ok(psbt.to_base64())
    };
    let pays = |script: &[u8], amount: u64| TxOut {
        amount,
        script_pubkey: script.to_vec(),
    };
    let change = search.change(&pick).expect("a passing candidate");
    let sweep = search.passes(form, &pick).expect("a passing candidate");
    let hot = member(vec![pays(payment.destination, payment.amount), pays(&vault.script_pubkey, change)])?;
    let escape = member(vec![pays(payment.escape, sweep)])?;
    let group = Group::spend(hot.as_bytes(), escape.as_bytes(), payment.policy, Stage::Unsigned)
        .map_err(|reason| Refusal::Other(format!("the composed pair is refused: {reason}")))?;

    let left = search.optional().into_iter().filter(|coin| !chosen.contains(coin));
    let left: Vec<String> = left.map(|coin| search.choices[coin].funds.point.clone()).collect();
    let former = left.iter().any(|point| {
        let parent = parent_of(&view.evidence.parents, point).expect("a kept transaction");
        view.confirmations(point) < 10 && left_change(search.vault(), parent)
    });
    let escape_fee = search.escape_fee(form, inputs);
    let package = fees.rate().saturating_mul(search.escape_size(inputs) + CHILD);
    Ok(Pair {
        hot,
        escape,
        group,
        hot_charge,
        facts: Facts {
            reads: view.live.len() + view.immature.len() + usize::from(view.pending.is_some()),
            pending: view.pending.is_some(),
            left: held(&view.inventory, &left),
            immature,
            form,
            escape_fee,
            child_fee: package.saturating_sub(escape_fee).max(CHILD),
            former,
        },
    })
}

/// One batch of a Refresh, oldest coins first (`OPR-65`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// The coins in the order of their age.
    pub coins: Vec<String>,
    pub sum: u64,
    pub fee: u64,
    /// No guardian can release it: its fee is above the cap, or its output is dust.
    pub aside: bool,
    /// The median time past from which the lock of its first coin counts (`OPR-62`).
    pub since: u64,
}

/// The eligible coins in batches, and how many coins are held back.
pub fn batches(
    inventory: &Inventory,
    evidence: &Evidence,
    fees: Fees,
    vault: &VaultScript,
    interval: u64,
    most: u64,
) -> Result<(Vec<Batch>, usize), Refusal> {
    let waited = |point: &String| {
        let proof = &evidence.proofs[point];
        let grown = inventory.anchor.height + 1 - inventory.coins[point].height;
        let ripe = !proof.coinbase || grown > RIPENS;
        let least = proof.mined.saturating_add(interval).saturating_add(interval.min(86_400));
        ripe && evidence.time >= least
    };
    let mut ready: Vec<&String> = inventory.coins.keys().filter(|point| waited(point)).collect();
    ready.sort_by_key(|point| (evidence.proofs[*point].mined, outpoint_order(point)));
    let least = dust(&vault.script_pubkey)?;
    let batches = ready.chunks(BATCH).map(|coins| {
        let coins: Vec<String> = coins.iter().map(|point| (*point).clone()).collect();
        let (count, sum) = held(inventory, &coins);
        let size = finalized_vsize(vault, count, legacy_size(count, &[&vault.script_pubkey]));
        let fee = fees.rate().min(most).saturating_mul(size);
        let capped = 10 * u128::from(fee) > u128::from(sum);
        Batch {
            aside: capped || sum.saturating_sub(fee) < least,
            since: coins.iter().map(|point| evidence.proofs[point].since).min().unwrap_or(0),
            coins,
            sum,
            fee,
        }
    });
    Ok((batches.collect(), inventory.coins.len() - ready.len()))
}

/// The artifact of one batch and its checked transaction. `parents` holds the creating transactions.
pub fn refresh(
    batch: &Batch,
    inventory: &Inventory,
    parents: &std::collections::BTreeMap<String, Rc<Vec<u8>>>,
    policy: &Policy<'_>,
    signer: Option<&Account>,
) -> Result<(String, BitcoinTx), Refusal> {
    let mut coins = batch.coins.clone();
    coins.sort_by(|a, b| outpoint_order(a).cmp(&outpoint_order(b)));
    let coins: Option<Vec<Funds>> = coins
        .into_iter()
        .map(|point| {
            Some(Funds {
                amount: inventory.coins[&point].amount,
                parent: Rc::clone(parent_of(parents, &point)?),
                point,
            })
        })
        .collect();
    let coins = coins.ok_or_else(|| Refusal::Other("a creating transaction is missing".into()))?;
    let output = TxOut {
        amount: batch.sum - batch.fee,
        script_pubkey: policy.rules.vault.script_pubkey.clone(),
    };
    let (psbt, tx) = planned(policy.rules.vault, &coins, vec![output], signer)?;
    let text = psbt.to_base64();
    Group::refresh(text.as_bytes(), policy, Stage::Unsigned)
        .map_err(|reason| Refusal::Other(format!("a composed batch is refused: {reason}")))?;
    Ok((text, tx))
}
