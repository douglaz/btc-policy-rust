//! The chain view, the search and the price of a Spend and a Refresh against a scripted Bitcoin Core.

use super::*;
use crate::compose::{self, Facts, Form, Pair, Payment};
use crate::inventory::{Budget, Fees, Meter};
use crate::psbt::PsbtV0;
use crate::rev5::{sats, vault_descriptor, Rules, Vault};
use crate::signer::{Group, Policy, Stage};
use crate::tx::SIGHASH_ALL;
use crate::view::{Refusal, View};
use policy_crypto::rev5::Key;
use std::collections::BTreeSet;

const HOT: [u8; 22] = [0, 20, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];
const ESCAPE: [u8; 22] = [0, 20, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2];
const FEES: Fees = Fees {
    estimate: Some(3_000),
    floor: 1_000,
    alone: 1_000,
};

/// A vault with every key of it, and a chain.
struct Desk {
    world: Rc<World>,
    vault: Vault,
    user: Key,
    guardians: Vec<Key>,
    hot: BTreeSet<Vec<u8>>,
    escape: BTreeSet<Vec<u8>>,
    /// `escape_feerate_floor` and `escape_coverage_pct`.
    sealed: (u64, u8),
    network: &'static str,
}

impl Desk {
    fn new() -> Self {
        let mut keys: Vec<_> = (0..7).map(|_| Key::generate().unwrap()).collect();
        keys[1..4].sort_by_key(Key::public_key);
        let text: Vec<_> = keys.iter().map(|key| hex::encode(key.public_key())).collect();
        let text = vault_descriptor(&text[0], 2, &text[1..4], 0x0040_0004, &text[4..]).unwrap();
        let vault = Vault::parse(&text).unwrap();
        let world = World::new(4);
        *world.vault.borrow_mut() = vault.script.script_pubkey.clone();
        let mut keys = keys.into_iter();
        Self {
            world,
            vault,
            user: keys.next().unwrap(),
            guardians: keys.take(3).collect(),
            hot: [HOT.to_vec()].into(),
            escape: [ESCAPE.to_vec()].into(),
            sealed: (1, 80),
            network: "regtest",
        }
    }

    /// Confirm one payment for each amount, each with some bytes of its own.
    fn fund(&self, amounts: &[(u64, usize)]) -> Vec<String> {
        let source = coin_of(&self.world);
        let mut points = vec![];
        let txs = amounts.iter().enumerate().map(|(index, (amount, padding))| {
            let mut tx = pay(&source, &self.vault.script.script_pubkey);
            tx.inputs[0].sequence = index as u32 + 1;
            tx.inputs[0].witness.push(vec![0; *padding]);
            tx.outputs[0].amount = *amount;
            points.push(format!("{}:0", tx.txid_display_hex()));
            tx
        });
        let txs = txs.collect();
        self.world.mine(&OTHER, txs);
        points
    }

    fn policy(&self) -> Policy<'_> {
        Policy {
            rules: Rules {
                vault: &self.vault.script,
                hot: &self.hot,
                escape: &self.escape,
            },
            hot_max_per_tx: 10_000_000,
            refresh_max_feerate: 50,
        }
    }

    fn view(&self) -> Result<View, Refusal> {
        self.viewed().0
    }

    fn viewed(&self) -> (Result<View, Refusal>, String) {
        self.read(|reader| reader.view(&self.vault.script))
    }

    fn read<T>(&self, read: impl FnOnce(&mut Reader<'_, Rc<World>>) -> T) -> (T, String) {
        let (found, said, _) = self.metered(None, read);
        (found, said)
    }

    fn metered<T>(
        &self,
        budget: Option<Budget>,
        read: impl FnOnce(&mut Reader<'_, Rc<World>>) -> T,
    ) -> (T, String, Option<Meter>) {
        let mut said = String::new();
        let mut reader = Reader {
            backend: &self.world,
            script: &self.vault.script.script_pubkey,
            network: "regtest",
            limits: Limits::FIXED,
            say: &mut |line| said += &(line + "\n"),
            stage: &|_| (),
            meter: budget.map(Meter::new),
        };
        let found = read(&mut reader);
        let meter = reader.meter;
        (found, said, meter)
    }

    fn spend(&self, amount: u64, fees: Fees) -> Result<Pair, Refusal> {
        self.spend_within(amount, fees, &|_, _| true)
    }

    fn spend_within(
        &self,
        amount: u64,
        fees: Fees,
        fits: &dyn Fn(usize, usize) -> bool,
    ) -> Result<Pair, Refusal> {
        let payment = Payment {
            network: self.network,
            policy: &self.policy(),
            destination: &HOT,
            amount,
            escape: &ESCAPE,
            escape_feerate_floor: self.sealed.0,
            escape_coverage_pct: self.sealed.1,
            fits,
            signer: None,
        };
        compose::spend(&self.view()?, fees, &payment)
    }

    /// The artifact with the user's signatures, and the final transaction.
    fn sign(&self, artifact: &str) -> (PsbtV0, BitcoinTx) {
        let mut psbt = PsbtV0::read_artifact(artifact.as_bytes()).unwrap();
        let mut tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).unwrap();
        for index in 0..tx.inputs.len() {
            let script = &self.vault.script;
            let amount = psbt.inputs[index].witness_utxo.as_ref().unwrap().amount;
            let digest = tx.bip143_sighash(index as u32, &script.witness_script, amount, SIGHASH_ALL);
            let digest = digest.unwrap();
            let user = self.user.sign(&digest).unwrap();
            let shares = self.guardians[1..].iter();
            let shares: Vec<_> = shares.map(|key| (key.public_key(), key.sign(&digest).unwrap())).collect();
            tx.inputs[index].witness = script.assemble_cooperative_witness(&user, &shares, 1).unwrap();
            let user = [user, vec![1]].concat();
            psbt.inputs[index].partial_sigs.insert(self.user.public_key(), user);
        }
        (psbt, tx)
    }
}

fn inputs(tx: &BitcoinTx) -> Vec<String> {
    tx.inputs.iter().map(point).collect()
}

/// Why something was refused.
#[track_caller]
fn why<T>(result: Result<T, Refusal>) -> String {
    match result {
        Ok(_) => panic!("nothing was refused"),
        Err(refusal) => refusal.to_string(),
    }
}

#[test]
fn a_spend_and_its_escape_are_priced_over_one_set_of_proved_coins() {
    let desk = Desk::new();
    let coins = desk.fund(&[(400_000, 0), (300_000, 9_000), (200_000, 0)]);
    let pair = desk.spend(500_000, FEES).unwrap();
    let [hot, escape] = &pair.group.0[..] else { panic!("a Spend has two members") };
    let mut all = coins.clone();
    all.sort();
    assert_eq!((inputs(&hot.spend.tx), inputs(&escape.spend.tx)), (all.clone(), all));
    let size = |member: &crate::signer::Member| member.spend.upper_vsize(&desk.vault.script);
    assert_eq!((hot.spend.fee, escape.spend.fee), (3 * size(hot), 3 * size(escape)));
    let paid: Vec<_> = hot.spend.tx.outputs.iter().map(|output| output.amount).collect();
    assert_eq!(paid, [500_000, 400_000 - hot.spend.fee]);
    assert_eq!(pair.hot_charge, 500_000 + hot.spend.fee);
    let facts = Facts {
        reads: 3,
        pending: false,
        left: (0, 0),
        immature: (0, 0),
        form: Form::Standalone,
        escape_fee: escape.spend.fee,
        child_fee: 366,
        former: false,
    };
    assert_eq!(pair.facts, facts);
    // Both members carry each whole creating transaction, and the guardians get none of them.
    for (artifact, member) in [(&pair.hot, hot), (&pair.escape, escape)] {
        let psbt = PsbtV0::read_artifact(artifact.as_bytes()).unwrap();
        let chain = desk.world.chain.borrow();
        for (name, input) in inputs(&member.spend.tx).iter().zip(&psbt.inputs) {
            let made = chain.last().unwrap().txs.iter();
            let made = made.map(BitcoinTx::serialize_wire).find(|raw| Some(raw) == input.non_witness_utxo.as_ref());
            assert_eq!(format!("{}:0", crate::inventory::transaction_id(&made.unwrap()).unwrap()), *name);
        }
        let mut wire = member.wire(&desk.vault.script);
        let outputs: Vec<&[u8]> = member.spend.tx.outputs.iter().map(|output| &output.script_pubkey[..]).collect();
        for input in &mut wire.inputs {
            assert_eq!(input.non_witness_utxo, None);
            input.partial_sigs.insert(desk.user.public_key(), vec![0; 72]);
        }
        assert_eq!(compose::wire_length(&desk.vault.script, 3, &outputs), wire.to_base64().len());
    }
    // The display counts the change as staying.
    let shown = pair.group.display(&[7; 32], &desk.vault.script, "regtest");
    let lines: Vec<_> = shown.lines().collect();
    assert_eq!(lines.len(), 6, "{shown}");
    assert!(lines[0].ends_with("authorization (caller hint; the sealed state is authority)"));
    let fee = hot.spend.fee;
    assert_eq!(lines[1], format!("primary hot-destination transaction: {fee} sat fee, 500000 sat leaving the vault, 3 input(s)"));
    assert!(lines[2].starts_with("  output 0: 500000 sat to bcrt1q") && !lines[2].contains("change"));
    assert!(lines[3].ends_with(" (vault change)"));
    assert!(lines[4].starts_with("escape-destination transaction: "));
}

#[test]
fn a_signed_group_is_taken_only_as_the_sealed_vault_allows() {
    let desk = Desk::new();
    desk.fund(&[(400_000, 0), (300_000, 0)]);
    let pair = desk.spend(100_000, FEES).unwrap();
    let (hot, escape) = (desk.sign(&pair.hot).0, desk.sign(&pair.escape).0);
    let policy = desk.policy();
    let group = |hot: &PsbtV0, escape: &PsbtV0| {
        let (hot, escape) = (hot.to_base64(), escape.to_base64());
        Group::spend(hot.as_bytes(), escape.as_bytes(), &policy, Stage::Signed).map(|group| group.0)
    };
    // A signer may drop the creating transactions. One that is there must be the right one.
    let bare = |psbt: &PsbtV0| {
        let mut psbt = psbt.clone();
        psbt.inputs.iter_mut().for_each(|input| input.non_witness_utxo = None);
        psbt
    };
    for (hot, escape) in [(hot.clone(), escape.clone()), (bare(&hot), bare(&escape))] {
        let members = group(&hot, &escape).unwrap();
        assert_eq!(members[0].wire(&desk.vault.script), bare(&hot));
        assert_eq!(members[1].wire(&desk.vault.script), bare(&escape));
    }
    type Change = fn(&mut PsbtV0);
    let faults: [(Change, &str); 7] = [
        (|psbt| psbt.inputs[1].partial_sigs.clear(), "lacks the user's valid signature"),
        (|psbt| psbt.inputs.swap(0, 1), "input 0: the previous transaction does not make this coin"),
        (|psbt| psbt.inputs[0].witness_utxo.as_mut().unwrap().amount += 1, "stated amount"),
        (|psbt| psbt.inputs[1].witness_script = Some(vec![0x51]), "witness script"),
        (|psbt| psbt.inputs[1].sighash_type = Some(3), "do not cover"),
        (|psbt| psbt.inputs[0].witness_utxo = None, "stated amount"),
        (
            |psbt| psbt.inputs[0].partial_sigs.values_mut().for_each(|signature| *signature.last_mut().unwrap() ^= 1),
            "signature",
        ),
    ];
    for (index, (change, expected)) in faults.into_iter().enumerate() {
        let mut changed = hot.clone();
        change(&mut changed);
        let refusal = group(&changed, &escape).err().unwrap_or_else(|| panic!("fault {index}"));
        assert!(refusal.starts_with("primary hot-destination transaction: "), "{refusal}");
        assert!(refusal.contains(expected), "fault {index}: {refusal}");
    }
    // The same transaction twice, the two in the wrong places, and two that spend other coins.
    assert!(group(&hot, &hot).is_err() && group(&escape, &hot).is_err() && group(&escape, &escape).is_err());
    desk.world.mine(&OTHER, vec![pay(&inputs(&desk.sign(&pair.hot).1)[0], &OTHER)]);
    let fewer = desk.sign(&desk.spend(100_000, FEES).unwrap().escape).0;
    assert_eq!(group(&hot, &fewer).err().unwrap(), "the payment and its Escape do not spend the same coins");
    let unsigned = Group::spend(pair.hot.as_bytes(), pair.escape.as_bytes(), &policy, Stage::Signed);
    assert!(unsigned.is_err(), "the user signed nothing");
}

/// A vault whose first Spend is in the mempool, over two of its three coins. Returns its change.
fn pending() -> (Desk, String) {
    let desk = Desk::new();
    let coins = desk.fund(&[(400_000, 0), (300_000, 0)]);
    let (_, parent) = desk.sign(&desk.spend(100_000, FEES).unwrap().hot);
    assert_eq!(inputs(&parent).len(), 2);
    let change = format!("{}:1", parent.txid_display_hex());
    desk.world.pool.borrow_mut().push(parent);
    assert!(coins.iter().all(|coin| *coin != change));
    desk.fund(&[(50_000, 0)]);
    (desk, change)
}

#[test]
fn the_change_of_one_proved_parent_is_spent_and_counted_once() {
    let (desk, change) = pending();
    let pair = desk.spend(50_000, FEES).unwrap();
    let spent = inputs(&pair.group.0[0].spend.tx);
    assert!(spent.contains(&change) && spent.len() == 2, "{spent:?}");
    assert_eq!((pair.facts.reads, pair.facts.pending), (2, true));
    // Its change is change of unconfirmed change once it is in the mempool itself. The one lookup finds
    // the parent or the child, by the order of the coins that are gone.
    let (_, child) = desk.sign(&pair.hot);
    desk.world.pool.borrow_mut().push(child);
    let refusal = why(desk.view());
    let reasons = ["vault coin unavailable. ", "unsupported unconfirmed vault shape. "];
    assert!(reasons.iter().any(|reason| refusal.starts_with(reason)), "{refusal}");
    assert!(refusal.contains("Reconcile") && !refusal.contains("wait"));
    // A parent that confirmed left an ordinary coin.
    let (desk, change) = pending();
    let parent = desk.world.pool.borrow_mut().pop().unwrap();
    desk.world.mine(&OTHER, vec![parent]);
    let view = desk.view().unwrap();
    assert!(view.pending.is_none() && view.live.contains(&change));
    // Left out, it is reported until its tenth confirmation, because a guardian may still count its Escape.
    let larger = desk.fund(&[(5_000_000, 0)]);
    let one = compose::wire_length(&desk.vault.script, 1, &[&ESCAPE]);
    let left_out = || {
        let pair = desk.spend_within(50_000, FEES, &|_, escape| escape <= one).unwrap();
        assert_eq!(inputs(&pair.group.0[0].spend.tx), larger);
        assert_eq!(pair.facts.left.0, 2, "the change and a coin that no payment made");
        (desk.view().unwrap().confirmations(&change), pair.facts.former)
    };
    assert_eq!(left_out(), (2, true));
    (0..7).for_each(|_| drop(desk.world.mine(&OTHER, vec![])));
    assert_eq!(left_out(), (9, true));
    desk.world.mine(&OTHER, vec![]);
    assert_eq!(left_out(), (10, false));
}

/// The answer that a fault gives in place of the backend's own, if it gives any.
type Lie = Box<dyn FnMut(&World, &str, &Value, Value) -> Value>;

#[test]
fn a_view_that_is_not_proved_is_refused_with_the_first_reason_that_applies() {
    let on = |method: &'static str, change: fn(&mut Value)| -> Lie {
        Box::new(move |_, called, _, mut reply| {
            if called == method {
                change(&mut reply);
            }
            reply
        })
    };
    // Change the parent and give the reply the id of the changed bytes.
    let parent = |change: fn(&mut BitcoinTx)| -> Lie {
        Box::new(move |world, called, _, mut reply| {
            if called == "gettxspendingprevout" {
                let mut tx = world.pool.borrow()[0].clone();
                change(&mut tx);
                reply[0]["spendingtxid"] = json!(tx.txid_display_hex());
                reply[0]["spendingtx"] = json!(hex::encode(tx.serialize_wire()));
            }
            reply
        })
    };
    // Change one read of a coin that is there: the first one, the change of the parent or the closing one.
    let read = |which: usize, change: fn(&mut Value)| -> Lie {
        let mut count = 0;
        Box::new(move |_, called, _, mut reply| {
            if called == "gettxout" && !reply.is_null() {
                if count == which {
                    change(&mut reply);
                }
                count += 1;
            }
            reply
        })
    };
    let zero: fn(&mut Value) = |row| row["confirmations"] = json!(0);
    let dearer: fn(&mut Value) = |row| row["value"] = json!((sats(&row["value"]).unwrap() + 1) as f64 / 1e8);
    let foreign: fn(&mut Value) = |row| row["scriptPubKey"]["hex"] = json!("51");
    let (shape, authority) = ("unsupported unconfirmed vault shape", "unconfirmed vault authority not proved");
    let (evidence, gone) = ("unconfirmed vault evidence inconsistent", "vault coin unavailable");
    let malformed = "the spender lookup (gettxspendingprevout) is malformed";
    let faults: Vec<(&str, Lie)> = vec![
        (shape, parent(|tx| tx.inputs[1].prev_vout = 9)),
        (shape, parent(|tx| tx.inputs[1] = tx.inputs[0].clone())),
        (shape, parent(|tx| tx.outputs[1].amount = 0)),
        (shape, parent(|tx| tx.outputs[1].script_pubkey = HOT.to_vec())),
        (shape, parent(|tx| tx.outputs.push(tx.outputs[1].clone()))),
        (authority, on("gettxspendingprevout", |row| row[0]["spendingtxid"] = json!("ab".repeat(32)))),
        (authority, parent(|tx| tx.inputs[0].script_sig = vec![0x51])),
        // The Recovery branch, a lost signature, one key twice, another signed amount, no witness.
        (authority, parent(|tx| tx.inputs[1].witness[4] = vec![])),
        (authority, parent(|tx| tx.inputs[0].witness[3][10] ^= 1)),
        (authority, parent(|tx| tx.inputs[0].witness[2] = tx.inputs[0].witness[1].clone())),
        (authority, parent(|tx| tx.outputs[0].amount += 1)),
        (authority, parent(|tx| tx.inputs.iter_mut().for_each(|input| input.witness.clear()))),
        (evidence, read(0, zero)),
        (evidence, read(0, dearer)),
        (evidence, read(1, |row| row["confirmations"] = json!(1))),
        (evidence, read(1, dearer)),
        (evidence, read(1, foreign)),
        (evidence, read(2, zero)),
        (evidence, read(2, foreign)),
        (evidence, on("getblockheader", |row| row["height"] = json!(1))),
        (gone, on("gettxspendingprevout", |row| {
            row[0].as_object_mut().unwrap().retain(|name, _| !name.starts_with("spending"));
        })),
        // Another coin is gone too, which the parent does not spend.
        (gone, read(0, |row| *row = Value::Null)),
        (gone, read(1, |row| *row = Value::Null)),
        (gone, read(2, |row| *row = Value::Null)),
        (malformed, on("gettxspendingprevout", |row| row[0]["blockhash"] = json!("ab".repeat(32)))),
        (malformed, on("gettxspendingprevout", |row| row[0]["spendingtxid"] = Value::Null)),
        (malformed, on("gettxspendingprevout", |row| row[0]["spendingtx"] = json!("00"))),
        (malformed, on("gettxspendingprevout", |row| row[0]["vout"] = json!(7))),
        (malformed, on("gettxspendingprevout", |row| *row = json!([row[0], row[0]]))),
        (malformed, on("gettxspendingprevout", |row| *row = Value::Null)),
        ("Bitcoin Core failed at gettxout: ", read(1, |row| row["value"] = json!("1"))),
        ("Bitcoin Core failed at gettxout: ", read(0, |row| row["bestblock"] = Value::Null)),
    ];
    for (index, (expected, mut lie)) in faults.into_iter().enumerate() {
        let (desk, _) = pending();
        let shared = Rc::downgrade(&desk.world);
        desk.world.fail(move |called, params| {
            let world = shared.upgrade().unwrap();
            let reply = world.reply(called, params.clone());
            Some(reply.map(|reply| lie(&world, called, params, reply)))
        });
        let (view, said) = desk.viewed();
        let refusal = why(view);
        assert!(refusal.starts_with(expected), "fault {index}: {refusal}");
        // A failure earns no other bracket, and names no coin.
        assert!(!said.contains("discarded"), "fault {index}: {said}");
        let coins = desk.world.coins();
        assert!(!coins.keys().any(|point| refusal.contains(&point[..64])), "{refusal}");
    }
    // The lookup itself fails.
    let over = BtcError::Framing { status: Some(200), reason: crate::OVER_CAP };
    let unknown = BtcError::Rpc { code: -32601, message: "x".into() };
    for (error, expected) in [(over, "over its limit"), (unknown, "unavailable")] {
        let (desk, _) = pending();
        desk.world.fail(move |called, _| (called == "gettxspendingprevout").then(|| Err(error.clone())));
        assert!(why(desk.view()).ends_with(expected));
    }
}

#[test]
fn only_a_tip_that_moves_earns_a_bracket_and_the_third_is_the_last() {
    // The tip of the change differs from the bracket's, once and then for ever.
    for (times, brackets) in [(1, 1), (usize::MAX, 3)] {
        let (desk, change) = pending();
        let (shared, mut left) = (Rc::downgrade(&desk.world), times);
        let scans = desk.world.count("start");
        let wanted = change.clone();
        desk.world.fail(move |called, params| {
            let asked = called == "gettxout" && wanted.starts_with(params[0].as_str().unwrap());
            (asked && left > 0).then(|| {
                left -= 1;
                let mut row = shared.upgrade().unwrap().reply(called, params.clone())?;
                row["bestblock"] = json!("ab".repeat(32));
                Ok(row)
            })
        });
        let (view, said) = desk.viewed();
        assert_eq!(said.matches("are discarded").count(), brackets, "{times}: {said}");
        assert_eq!(desk.world.count("start") - scans, 1);
        match view {
            Ok(view) => assert_eq!((times, view.pending.unwrap().point), (1, change)),
            Err(refusal) => {
                assert_eq!((times, refusal.to_string().as_str()), (usize::MAX, "unconfirmed vault view changed"));
            }
        }
    }
}

#[test]
fn a_bracket_stays_within_its_budgets() {
    // Each coin in a block of its own costs the most calls: seven, with one more tip block.
    let desk = Desk::new();
    for _ in 0..5 {
        desk.world.mine(&OTHER, vec![]);
        desk.fund(&[(100_000, 0)]);
    }
    desk.world.mine(&OTHER, vec![]);
    desk.world.fail(|_, _| None);
    desk.view().unwrap();
    let calls = desk.world.calls.borrow();
    let from = calls.iter().rposition(|call| call.starts_with("getblockchaininfo")).unwrap();
    assert_eq!(calls.len() - from, 7 * 5 + 4);
    drop(calls);
    let Budget { rows, calls, .. } = Budget::FIXED;
    assert_eq!(calls, 7 * rows as u64 + 4 + 2 - 1);
    // One coin more than the limit is refused before any coin is read.
    let mut tx = pay(&coin_of(&desk.world), &desk.vault.script.script_pubkey);
    tx.outputs = vec![tx.outputs[0].clone(); 1_020];
    desk.world.mine(&OTHER, vec![tx]);
    let reads = desk.world.count("gettxout");
    let refusal = why(desk.view());
    assert_eq!(refusal, "composition budget exhausted: 1 024 confirmed coins at the vault address");
    assert_eq!(desk.world.count("gettxout"), reads);
}

#[test]
fn each_budget_is_enough_at_its_limit_and_refused_one_below() {
    // A coin of each kind, so that every call of a bracket is made.
    let (desk, _) = pending();
    let within = |budget: Budget| {
        let before = desk.world.received.get();
        let (view, _, meter) = desk.metered(Some(budget), |reader| reader.view(&desk.vault.script));
        (view, meter.unwrap(), desk.world.received.get() - before)
    };
    let (view, used, all) = within(Budget::FIXED);
    let exact = Budget {
        rows: view.unwrap().inventory.coins.len(),
        calls: used.calls,
        raw: used.raw,
        decoded: used.decoded,
        parents: used.parents,
    };
    assert!(within(exact).0.is_ok());
    let fixed = Budget::FIXED;
    for (name, budget, read) in [
        ("1 024 confirmed coins at the vault address", Budget { rows: exact.rows - 1, ..fixed }, false),
        ("7 173 calls of Bitcoin Core", Budget { calls: exact.calls - 1, ..fixed }, false),
        ("1 GiB of replies", Budget { raw: exact.raw - 1, ..fixed }, false),
        ("256 MiB of decoded data", Budget { decoded: exact.decoded - 1, ..fixed }, false),
        // This one is charged before its text is decoded and held.
        ("128 MiB of creating transactions", Budget { parents: exact.parents - 1, ..fixed }, true),
    ] {
        let (view, _, received) = within(budget);
        assert_eq!(why(view), format!("composition budget exhausted: {name}"));
        assert!(read || received < all, "{name}: the reply over the limit was taken");
    }
}

/// Every set of the coins, priced as the composer prices it, to compare with what the search found.
#[test]
fn the_search_takes_the_best_passing_set_and_names_why_there_is_none() {
    let desk = Desk::new();
    // One coin that costs more than it brings, and one with a large creating transaction.
    desk.fund(&[(400_000, 0), (300_000, 0), (400, 0), (200_000, 50_000)]);
    let pair = desk.spend(150_000, FEES).unwrap();
    assert_eq!((pair.facts.left, pair.facts.reads), ((1, 400), 4));
    let sizes = |count: usize, outputs: &[&[u8]]| {
        crate::rev5::finalized_vsize(&desk.vault.script, count, crate::tx::legacy_size(count, outputs))
    };
    let amounts = [400_000u64, 300_000, 400, 200_000];
    let best = (1..16u32).filter_map(|set| {
        let chosen = (0..4).filter(|bit| set >> bit & 1 == 1);
        let sum: u64 = chosen.map(|bit| amounts[bit]).sum();
        let count = set.count_ones() as usize;
        let hot = 3 * sizes(count, &[&HOT, &desk.vault.script.script_pubkey]);
        let sweep = sum.checked_sub(3 * sizes(count, &[&ESCAPE]))?;
        let funded = sum > 150_000 + hot + 330 && 10 * hot <= sum;
        (funded && sweep * 100 >= 900_400 * 80).then_some(sweep)
    });
    let sweep = pair.group.0[1].spend.tx.outputs[0].amount;
    assert_eq!(Some(sweep), best.max());

    let report = "immature coinbases hold 0 sat";
    assert_eq!(why(desk.spend(899_000, FEES)), format!("the payment cannot be funded: {report}"));
    // The width of a request that a guardian takes: one input pays, and no set of one covers.
    let one = compose::wire_length(&desk.vault.script, 1, &[&ESCAPE]);
    let refused = desk.spend_within(100_000, FEES, &|_, escape| escape <= one);
    assert_eq!(why(refused), format!("this search found no covering set: {report}"));
    // Immature coinbases count in the floor and cannot be spent.
    let blocks = desk.world.chain.borrow().len() as u64;
    let mut coinbase = pay(&format!("{}:{}", "00".repeat(32), u32::MAX), &desk.vault.script.script_pubkey);
    coinbase.outputs[0].amount = 5_000_000;
    let mined = desk.world.chain.borrow().len();
    desk.world.mine(&desk.vault.script.script_pubkey, vec![]);
    assert_eq!(mined as u64, blocks);
    let pair = desk.spend(150_000, FEES).unwrap();
    assert_eq!((pair.facts.immature, pair.facts.reads), ((1, 5_000), 5));
    let mut strict = desk;
    strict.sealed.1 = 100;
    let refusal = why(strict.spend(150_000, FEES));
    let ripe = format!(": immature coinbases hold 5000 sat, and every one of them has 100 confirmations at height {}", blocks + 99);
    assert_eq!(refusal, format!("no covering set exists{ripe}"));
    // The cap on one payment reopens no selection.
    let desk = Desk::new();
    desk.fund(&[(30_000_000, 0)]);
    let refusal = why(desk.spend(9_999_999, FEES));
    assert!(refusal.starts_with("hot_charge 100") && refusal.ends_with("hot_max_per_tx 10000000 sat"), "{refusal}");
}

#[test]
fn a_cpfp_escape_is_composed_only_where_no_standalone_one_passes() {
    let mut desk = Desk::new();
    desk.fund(&[(100_000, 0)]);
    desk.sealed = (2, 98);
    // At 20 sat/vB a standalone Escape costs more than the 2 percent that the coverage leaves.
    let dear = Fees { estimate: Some(20_000), floor: 5_000, alone: 5_000 };
    let pair = desk.spend(20_000, dear).unwrap();
    let escape = &pair.group.0[1].spend;
    let size = escape.upper_vsize(&desk.vault.script);
    assert_eq!((pair.facts.form, escape.fee), (Form::Cpfp, 2 * size));
    assert_eq!(pair.facts.child_fee, 20 * (size + 122) - 2 * size);
    // Not where the sealed floor already enters the mempool by itself.
    let refusal = why(desk.spend(20_000, Fees { alone: 2_000, ..dear }));
    assert!(refusal.starts_with("this search found no covering set"), "{refusal}");
    // And not on mainnet, where no guardian can hand it to a wallet that pays for the child.
    desk.network = "bitcoin";
    let refusal = why(desk.spend(20_000, dear));
    assert!(refusal.starts_with("this search found no covering set"), "{refusal}");
}

#[test]
fn refresh_batches_hold_the_oldest_coins_and_leave_what_no_guardian_releases() {
    let desk = Desk::new();
    // 24 coins of a stranger's dust, then 25 of the vault's own, then one that is too young.
    let dust = desk.fund(&vec![(600, 0); 24]);
    let own = desk.fund(&vec![(100_000, 0); 25]);
    desk.world.mine(&desk.vault.script.script_pubkey, vec![]);
    for _ in 0..8 {
        desk.world.mine(&OTHER, vec![]);
    }
    let young = desk.fund(&[(100_000, 0)]);
    let (found, _) = desk.read(|reader| reader.settled(&desk.vault.script));
    let View { inventory, evidence, .. } = found.unwrap();
    assert!(evidence.parents.is_empty(), "a refresh of many coins holds no creating transaction yet");
    let batches = |interval: u64, most: u64| {
        compose::batches(&inventory, &evidence, FEES, &desk.vault.script, interval, most).unwrap()
    };
    // The own coins are 10 blocks of 1,000 s below the tip. The margin is as long as the interval.
    let (list, held) = batches(5_000, 50);
    assert_eq!(list.iter().map(|batch| (batch.coins.len(), batch.aside)).collect::<Vec<_>>(), [(24, true), (24, false), (1, false)]);
    assert_eq!(held, 2, "the young coin and the immature coinbase");
    assert!(list[0].coins.iter().all(|coin| dust.contains(coin)));
    assert!(list[1..].iter().all(|batch| batch.coins.iter().all(|coin| own.contains(coin))));
    assert!(!list.iter().any(|batch| batch.coins.contains(&young[0])));
    assert_eq!(batches(5_001, 50).0.len(), 1, "one second more holds the own coins back");
    // The sealed cap wins over a higher rate, and the batch is what a guardian takes.
    let capped = &batches(5_000, 1).0[2];
    let mut policy = desk.policy();
    policy.refresh_max_feerate = 1;
    let again = || {
        let proved = evidence.proofs.iter().filter(|(point, _)| capped.coins.contains(point));
        operate_with(&desk.world, |reader| reader.parents(proved)).0
    };
    let parents = again().unwrap();
    let (artifact, tx) = compose::refresh(capped, &inventory, &parents, &policy, None).unwrap();
    assert_eq!((tx.outputs.len(), tx.outputs[0].amount), (1, 100_000 - capped.fee));
    let (signed, _) = desk.sign(&artifact);
    let group = Group::refresh(signed.to_base64().as_bytes(), &policy, Stage::Signed).unwrap();
    assert_eq!(group.0[0].spend.fee, group.0[0].spend.upper_vsize(&desk.vault.script));
    // Another witness leaves the id as it is, and its size was never measured.
    let shared = Rc::downgrade(&desk.world);
    desk.world.fail(move |called, params| {
        let world = shared.upgrade().unwrap();
        let blocks = world.chain.borrow();
        let mut tx = blocks.iter().flat_map(|block| &block.txs).find(|tx| params[0] == tx.txid_display_hex())?.clone();
        tx.inputs[0].witness.push(vec![0; 50]);
        (called == "getrawtransaction").then(|| Ok(json!(hex::encode(tx.serialize_wire()))))
    });
    assert!(again().unwrap_err().to_string().contains("is not the one that was proved"));
}
