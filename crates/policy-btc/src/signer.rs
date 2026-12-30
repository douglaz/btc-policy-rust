//! What a user's signer checks and shows (`OPR-23` to `OPR-29`). The composer runs it on what it
//! writes, the submitting commands on what comes back, and the test signer on what it signs.

use crate::address::address_of;
use crate::inventory::created_output;
use crate::psbt::{Derivations, PsbtInput, PsbtV0};
use crate::rev5::{display_prev, Coin, Role, Rules, Spend};
use crate::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use crate::vault_script::VaultScript;
use crate::BtcError;
use policy_crypto::rev5::Key;
use policy_ffi::{rev5::Violation, TxOut};
use std::collections::BTreeSet;

/// The sealed policy that a group is judged against.
pub struct Policy<'a> {
    pub rules: Rules<'a>,
    pub hot_max_per_tx: u64,
    pub refresh_max_feerate: u64,
}

/// What the artifact of a member must carry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Before the signature: every input has its whole creating transaction.
    Unsigned,
    /// After it: every input has the user's valid signature. A creating transaction may be absent
    /// (`OPR-45`).
    Signed,
}

/// One transaction of a group, checked.
pub struct Member {
    pub role: Role,
    pub spend: Spend,
    /// The artifact as it was read.
    pub psbt: PsbtV0,
}

pub(crate) fn label(role: Role) -> &'static str {
    match role {
        Role::Spend => "primary hot-destination transaction",
        Role::Escape => "escape-destination transaction",
        Role::Refresh => "vault-refresh transaction",
    }
}

fn words(violation: Violation) -> &'static str {
    match violation {
        Violation::Consistency => "its version, lock time, sequences, size, amounts or outputs are refused",
        Violation::Sighash => "a signature does not cover the whole transaction",
        Violation::UserSignature => "an input lacks the user's valid signature",
        Violation::Prevout => "an input states another coin than its creating transaction",
        Violation::Ownership => "an input is not a coin of this vault",
        Violation::Replacement => "an input is not a known coin",
        Violation::Destination => "an output pays no sealed destination",
        Violation::Change => "an output claims to be change and is not the vault's",
        Violation::Fee => "its fee is above a tenth of what its inputs hold",
        Violation::HotBudget => "its amount and fee are above hot_max_per_tx",
        Violation::TransactionClass => "its outputs give it another class",
    }
}

/// The coin that an input of an artifact spends, from its whole creating transaction where that is
/// there (`OPR-24`).
pub(crate) fn input_coin(
    vault: &VaultScript,
    input: &TxInput,
    given: &PsbtInput,
    whole: bool,
) -> Result<TxOut, &'static str> {
    let stated = given.witness_utxo.as_ref();
    let coin = match &given.non_witness_utxo {
        Some(parent) => {
            let made = created_output(parent, &display_prev(input), input.prev_vout);
            made.ok_or("the previous transaction does not make this coin")?.0
        }
        None if whole => return Err("the previous transaction is missing, which an artifact carries"),
        None => stated.ok_or("it states no coin")?.clone(),
    };
    if coin.script_pubkey != vault.script_pubkey {
        return Err("its coin is not a coin of this vault");
    }
    if stated != Some(&coin) {
        return Err("its stated amount or script is not the coin's");
    }
    if given.witness_script.as_ref().is_some_and(|script| *script != vault.witness_script) {
        return Err("its witness script is not the script of this vault");
    }
    if given.sighash_type.is_some_and(|kind| kind != SIGHASH_ALL) {
        return Err("it asks for signatures that do not cover the whole payment");
    }
    Ok(coin)
}

/// The file is at fault here, and no protocol.
pub(crate) fn reason(err: BtcError) -> String {
    match err {
        BtcError::Protocol(reason) => reason,
        other => other.to_string(),
    }
}

impl Member {
    fn read(file: &[u8], role: Role, policy: &Policy<'_>, stage: Stage) -> Result<Self, String> {
        let member = Self::judge(file, role, policy, stage);
        member.map_err(|reason| format!("{}: {reason}", label(role)))
    }

    fn judge(file: &[u8], role: Role, policy: &Policy<'_>, stage: Stage) -> Result<Self, String> {
        let vault = policy.rules.vault;
        let psbt = PsbtV0::read_artifact(file).map_err(reason)?;
        let tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).map_err(reason)?;
        if tx.inputs.is_empty() {
            return Err("it spends no coin".into());
        }
        let mut coins = Vec::with_capacity(tx.inputs.len());
        for (index, (input, given)) in tx.inputs.iter().zip(&psbt.inputs).enumerate() {
            let coin = input_coin(vault, input, given, stage == Stage::Unsigned)
                .map_err(|reason| format!("input {index}: {reason}"))?;
            coins.push(Coin {
                output: Some(coin),
                age: None,
            });
        }
        let mut spend = Spend::decode(&wire(&psbt, vault).to_base64(), vault)?;
        let verdict = match stage {
            Stage::Signed => spend.check(role, &policy.rules, &coins),
            Stage::Unsigned => spend.check_unsigned(role, &policy.rules, &coins),
        };
        let capped = verdict.hot_charge > policy.hot_max_per_tx;
        let early = verdict.early.map(|finding| finding.violation);
        let found = early
            .or(capped.then_some(Violation::HotBudget))
            .or(verdict.late.map(|finding| finding.violation));
        if let Some(violation) = found {
            return Err(words(violation).into());
        }
        if role == Role::Refresh {
            if spend.tx.outputs.len() != 1 {
                return Err("a refresh pays one output".into());
            }
            let most = policy.refresh_max_feerate.saturating_mul(spend.upper_vsize(vault));
            if spend.fee > most {
                return Err("its fee is above refresh_max_feerate".into());
            }
        }
        Ok(Self { role, spend, psbt })
    }

    fn points(&self) -> BTreeSet<([u8; 32], u32)> {
        let inputs = self.spend.tx.inputs.iter();
        inputs.map(|input| (input.prev_txid_le, input.prev_vout)).collect()
    }

    /// The one form that a guardian gets (`OPR-46`): no creating transaction, no derivation field, and
    /// only what was checked and shown.
    pub fn wire(&self, vault: &VaultScript) -> PsbtV0 {
        wire(&self.psbt, vault)
    }

    /// The label line and the outputs of `OPR-29`.
    fn describe(&self, vault: &VaultScript, network: &str) -> String {
        let Spend { tx, fee, .. } = &self.spend;
        describe(label(self.role), tx, *fee, vault, network)
    }
}

fn wire(psbt: &PsbtV0, vault: &VaultScript) -> PsbtV0 {
    let mut wire = psbt.clone();
    for input in &mut wire.inputs {
        let signature = input.partial_sigs.remove_entry(&vault.user_pubkey);
        *input = PsbtInput {
            witness_utxo: input.witness_utxo.take(),
            witness_script: Some(vault.witness_script.clone()),
            sighash_type: Some(SIGHASH_ALL),
            partial_sigs: signature.into_iter().collect(),
            ..PsbtInput::default()
        };
    }
    wire.outputs.fill(Derivations::new());
    wire
}

/// One member as `OPR-29` shows it.
pub fn describe(
    label: &str,
    tx: &BitcoinTx,
    fee: u64,
    vault: &VaultScript,
    network: &str,
) -> String {
    let own = |output: &TxOut| output.script_pubkey == vault.script_pubkey;
    let leaving = tx.outputs.iter().filter(|output| !own(output));
    let leaving: u128 = leaving.map(|output| u128::from(output.amount)).sum();
    let count = tx.inputs.len();
    let mut text = format!("{label}: {fee} sat fee, {leaving} sat leaving the vault, {count} input(s)\n");
    for (index, output) in tx.outputs.iter().enumerate() {
        let payee = address_of(&output.script_pubkey, network);
        let payee = payee.unwrap_or_else(|| hex::encode(&output.script_pubkey));
        let change = if own(output) { " (vault change)" } else { "" };
        text += &format!("  output {index}: {} sat to {payee}{change}\n", output.amount);
    }
    text
}

/// The first line of `OPR-29`.
pub fn heading(wallet: &[u8; 32]) -> String {
    let wallet = hex::encode(wallet);
    format!("vault {wallet} authorization (caller hint; the sealed state is authority)\n")
}

/// One group that a user authorizes as a whole.
pub struct Group(pub Vec<Member>);

impl Group {
    /// The one admissible Spend: a Hot payment and its Escape over the same coins (`OPR-25`).
    pub fn spend(
        hot: &[u8],
        escape: &[u8],
        policy: &Policy<'_>,
        stage: Stage,
    ) -> Result<Self, String> {
        let hot = Member::read(hot, Role::Spend, policy, stage)?;
        let escape = Member::read(escape, Role::Escape, policy, stage)?;
        if hot.points() != escape.points() {
            return Err("the payment and its Escape do not spend the same coins".into());
        }
        Ok(Self(vec![hot, escape]))
    }

    pub fn refresh(file: &[u8], policy: &Policy<'_>, stage: Stage) -> Result<Self, String> {
        Ok(Self(vec![Member::read(file, Role::Refresh, policy, stage)?]))
    }

    /// The review of `OPR-29`, from the data that is signed and sent.
    pub fn display(&self, wallet: &[u8; 32], vault: &VaultScript, network: &str) -> String {
        let members = self.0.iter().map(|member| member.describe(vault, network));
        heading(wallet) + &members.collect::<String>()
    }
}

/// Sign every input of artifacts that were checked against this vault, with `SIGHASH_ALL`. Every digest
/// comes before the first signature, and an error leaves the artifacts as they were (`OPR-23`).
pub fn sign(artifacts: &mut [PsbtV0], vault: &VaultScript, key: &Key) -> Result<(), String> {
    let mut digests = Vec::new();
    for psbt in &*artifacts {
        let tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes).map_err(reason)?;
        for (index, input) in (0..).zip(&psbt.inputs) {
            let coin = input.witness_utxo.as_ref().ok_or("an input states no coin")?;
            let digest = tx.bip143_sighash(index, &vault.witness_script, coin.amount, SIGHASH_ALL);
            digests.push(digest.map_err(reason)?);
        }
    }
    let signatures: Result<Vec<_>, _> = digests.iter().map(|digest| key.sign(digest)).collect();
    let inputs = artifacts.iter_mut().flat_map(|psbt| &mut psbt.inputs);
    for (input, mut signature) in inputs.zip(signatures?) {
        signature.push(SIGHASH_ALL as u8);
        input.partial_sigs.insert(key.public_key(), signature);
    }
    Ok(())
}
