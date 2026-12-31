pub use crate::amount::sats;
use crate::descriptor::append_descriptor_checksum;
use crate::psbt::PsbtV0;
use crate::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use crate::vault_script::VaultScript;
use crate::{BitcoinRpcClient, BtcError};
use base64::{engine::general_purpose::STANDARD, Engine};
use policy_crypto::rev5::{point, tagged_hash, verify};
use policy_ffi::{rev5::Violation, TxOut};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub fn hex_bytes<const N: usize>(value: &str) -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    if value.bytes().any(|byte| byte.is_ascii_uppercase())
        || hex::decode_to_slice(value, &mut bytes).is_err()
    {
        return Err("invalid lowercase hexadecimal field".into());
    }
    Ok(bytes)
}

pub fn pubkey(value: &str) -> Result<[u8; 33], String> {
    let bytes = hex_bytes(value)?;
    if !point(&bytes) {
        return Err("invalid compressed public key".into());
    }
    Ok(bytes)
}

pub fn vault_descriptor(
    user: &str,
    threshold: u8,
    guardians: &[String],
    lock: u32,
    recovery: &[String],
) -> Result<String, String> {
    let body = format!(
        "wsh(or_i(and_v(v:pk({user}),multi({threshold},{})),and_v(v:older({lock}),multi(2,{}))))",
        guardians.join(","),
        recovery.join(",")
    );
    append_descriptor_checksum(&body).map_err(|err| err.to_string())
}

pub struct Vault {
    pub script: VaultScript,
    pub recovery_lock: u32,
    pub recovery_keys: Vec<[u8; 33]>,
}

/// The user key, the threshold, the guardians' keys, the lock and the recovery keys.
type Compiler =
    fn([u8; 33], u8, Vec<[u8; 33]>, u32, Vec<[u8; 33]>) -> Result<VaultScript, BtcError>;

impl Vault {
    pub fn parse(descriptor: &str) -> Result<Self, String> {
        Self::compile(descriptor, VaultScript::compile_time_recovery)
    }

    /// The vault of a cold artifact, whatever revision sealed it.
    pub fn parse_cold(descriptor: &str) -> Result<Self, String> {
        Self::compile(descriptor, VaultScript::compile_cold_recovery)
    }

    fn compile(
        descriptor: &str,
        script: Compiler,
    ) -> Result<Self, String> {
        let fail = || "invalid vault descriptor".to_owned();
        let (body, _) = descriptor.split_once('#').ok_or_else(fail)?;
        let inner = body
            .strip_prefix("wsh(or_i(and_v(v:pk(")
            .and_then(|text| text.strip_suffix("))))"))
            .ok_or_else(fail)?;
        let (user, rest) = inner.split_once("),multi(").ok_or_else(fail)?;
        let (guardians, rest) = rest.split_once(")),and_v(v:older(").ok_or_else(fail)?;
        let (lock, recovery) = rest.split_once("),multi(2,").ok_or_else(fail)?;
        let (threshold, guardians) = guardians.split_once(',').ok_or_else(fail)?;
        let threshold: u8 = threshold.parse().map_err(|_| fail())?;
        let recovery_lock = lock.parse().map_err(|_| fail())?;
        let guardian_text: Vec<_> = guardians.split(',').map(str::to_owned).collect();
        let recovery_text: Vec<_> = recovery.split(',').map(str::to_owned).collect();
        let guard_keys = guardian_text
            .iter()
            .map(|key| pubkey(key))
            .collect::<Result<Vec<_>, _>>()?;
        let recovery_keys = recovery_text
            .iter()
            .map(|key| pubkey(key))
            .collect::<Result<Vec<_>, _>>()?;
        let user_key = pubkey(user)?;
        let keys: BTreeSet<_> = guard_keys
            .iter()
            .chain(&recovery_keys)
            .chain([&user_key])
            .collect();
        if threshold < 2
            || guard_keys.len() != 2 * usize::from(threshold) - 1
            || guard_keys.len() > 15
            || keys.len() != guard_keys.len() + recovery_keys.len() + 1
            || !guard_keys.windows(2).all(|pair| pair[0] < pair[1])
            || vault_descriptor(
                user,
                threshold,
                &guardian_text,
                recovery_lock,
                &recovery_text,
            )? != descriptor
        {
            return Err(fail());
        }
        let script = script(
            user_key,
            threshold,
            guard_keys,
            recovery_lock,
            recovery_keys.clone(),
        )
        .map_err(|err| err.to_string())?;
        Ok(Self {
            script,
            recovery_lock,
            recovery_keys,
        })
    }
}

/// `CHN-34`: the maximum finalized vsize of a Normal-path transaction with so many inputs and bytes
/// before signing. A composer that knows no signature yet computes the same number, so a fee of exactly
/// a rate times this size is never read as below that rate.
pub fn finalized_vsize(vault: &VaultScript, inputs: usize, legacy: usize) -> u64 {
    fn prefixed(size: usize) -> usize {
        size + if size < 253 {
            1
        } else if size <= 65535 {
            3
        } else {
            5
        }
    }
    let threshold = usize::from(vault.threshold);
    let witness = prefixed(threshold + 4) - (threshold + 4)
        + 1
        + (threshold + 1) * prefixed(LONGEST_SIGNATURE)
        + 2
        + prefixed(vault.witness_script.len());
    (legacy * 4 + 2 + inputs * witness).div_ceil(4) as u64
}

fn total(outputs: &[TxOut]) -> u128 {
    outputs.iter().map(|out| u128::from(out.amount)).sum()
}

pub use crate::destination::{
    always_locked, canonical_destination, destination, first_script, key_trails, Destination, KeyTrail, Place,
};

/// One failing input or output of the check that refused a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub output: bool,
    pub index: usize,
    pub code: &'static str,
}

/// The first failing check, with every item that fails it where the check has items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub violation: Violation,
    pub items: Vec<Item>,
}

impl From<Violation> for Finding {
    fn from(violation: Violation) -> Self {
        Self {
            violation,
            items: vec![],
        }
    }
}

/// What the backend knows about one input. A coin it cannot confirm has no output here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coin {
    pub output: Option<TxOut>,
    pub age: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Spend,
    Escape,
    Refresh,
}

/// The sealed scripts a transaction is judged against.
pub struct Rules<'a> {
    pub vault: &'a VaultScript,
    pub hot: &'a BTreeSet<Vec<u8>>,
    pub escape: &'a BTreeSet<Vec<u8>>,
}

/// The checks on either side of the Hot cap, which the policy core applies to `hot_charge`.
#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub early: Option<Finding>,
    pub hot_charge: u64,
    pub late: Option<Finding>,
}

#[derive(Clone)]
pub struct Spend {
    pub tx: BitcoinTx,
    /// SHA-256 of the exact PSBT bytes.
    pub psbt_hash: [u8; 32],
    /// One BIP143 digest per input whose user signature verified.
    pub digests: Vec<[u8; 32]>,
    /// The user's signature on each input, empty where the PSBT has none.
    pub user_signatures: Vec<Vec<u8>>,
    pub prevouts: Vec<TxOut>,
    pub fee: u64,
    /// An input map names no value for its coin.
    valueless: bool,
    derived_outputs: Vec<usize>,
    wrong_sighash: bool,
}

impl Spend {
    /// Decode the PSBT's structure, refusing the fields that `SPN-8` keeps out of a node request.
    /// Policy is judged by `check`, so that a refusal keeps its cause.
    pub fn decode(encoded: &str, vault: &VaultScript) -> Result<Self, String> {
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| "invalid PSBT base64")?;
        let psbt = PsbtV0::deserialize_rev5(&bytes).map_err(|err| err.to_string())?;
        let tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes)
            .map_err(|err| err.to_string())?;
        let mut spend = Self {
            tx,
            psbt_hash: Sha256::digest(&bytes).into(),
            digests: vec![],
            user_signatures: vec![],
            prevouts: vec![],
            fee: 0,
            valueless: false,
            derived_outputs: (0..).zip(&psbt.outputs).filter(|(_, fields)| !fields.is_empty()).map(|(index, _)| index).collect(),
            wrong_sighash: false,
        };
        for mut input in psbt.inputs {
            let signature = input
                .partial_sigs
                .remove(&vault.user_pubkey)
                .unwrap_or_default();
            spend.wrong_sighash |= input.sighash_type.unwrap_or(SIGHASH_ALL) != SIGHASH_ALL
                || signature
                    .last()
                    .is_some_and(|byte| u32::from(*byte) != SIGHASH_ALL);
            if input
                .witness_script
                .is_some_and(|script| script != vault.witness_script)
            {
                return Err("PSBT input names a foreign witness script".into());
            }
            spend.valueless |= input.witness_utxo.is_none();
            spend
                .prevouts
                .push(input.witness_utxo.unwrap_or_else(|| TxOut {
                    amount: 0,
                    script_pubkey: vec![],
                }));
            spend.user_signatures.push(signature);
        }
        let fee = total(&spend.prevouts).saturating_sub(total(&spend.tx.outputs));
        spend.fee = u64::try_from(fee).map_err(|_| "PSBT amounts overflow")?;
        Ok(spend)
    }

    /// Verify the user's signature on every input, keeping the digests that members sign.
    fn user_signed(&mut self, vault: &VaultScript) -> bool {
        self.digests.clear();
        if self.valueless {
            return false;
        }
        for (index, (prevout, signature)) in
            self.prevouts.iter().zip(&self.user_signatures).enumerate()
        {
            let Some((_, der)) = signature.split_last() else {
                return false;
            };
            match self.tx.bip143_sighash(
                index as u32,
                &vault.witness_script,
                prevout.amount,
                SIGHASH_ALL,
            ) {
                Ok(digest) if verify(&vault.user_pubkey, &digest, der) => self.digests.push(digest),
                _ => return false,
            }
        }
        true
    }

    /// Judge the transaction in the order of `SPN-26`. `coins` holds one entry per input.
    pub fn check(&mut self, role: Role, rules: &Rules<'_>, coins: &[Coin]) -> Verdict {
        let signed = self.wrong_sighash || self.user_signed(rules.vault);
        self.judge(role, rules, coins, signed)
    }

    /// The same checks before the user signs, for the composer and the user's signer.
    pub fn check_unsigned(&self, role: Role, rules: &Rules<'_>, coins: &[Coin]) -> Verdict {
        self.judge(role, rules, coins, true)
    }

    fn judge(&self, role: Role, rules: &Rules<'_>, coins: &[Coin], signed: bool) -> Verdict {
        let vault = rules.vault;
        let is_vault = |out: &TxOut| out.script_pubkey == vault.script_pubkey;
        let outside: Vec<_> = self
            .tx
            .outputs
            .iter()
            .filter(|out| !is_vault(out))
            .collect();
        let all_in = |scripts: &BTreeSet<Vec<u8>>| {
            outside
                .iter()
                .all(|out| scripts.contains(&out.script_pubkey))
        };
        let class = if outside.is_empty() {
            Some(Role::Refresh)
        } else if all_in(rules.escape) {
            Some(Role::Escape)
        } else if all_in(rules.hot) {
            Some(Role::Spend)
        } else {
            None
        };
        let hot_charge = if class == Some(Role::Spend) {
            let leaving = outside
                .iter()
                .map(|out| u128::from(out.amount))
                .sum::<u128>();
            u64::try_from(leaving + u128::from(self.fee)).unwrap_or(u64::MAX)
        } else {
            0
        };
        let kept = self.tx.outputs.len() - outside.len();
        let early = self.early(role, rules, coins, signed);
        let late = if early.is_some() {
            None
        } else if self.misshapen(vault) {
            Some(Violation::Consistency.into())
        } else if class != Some(role) || kept > self.tx.inputs.len() {
            Some(Violation::TransactionClass.into())
        } else if role != Role::Spend
            && self
                .tx
                .inputs
                .iter()
                .any(|input| input.sequence != 0xffff_fffd)
        {
            Some(Violation::Consistency.into())
        } else if role == Role::Refresh && self.tx.inputs.len() > 24 {
            Some(Violation::TransactionClass.into())
        } else {
            None
        };
        Verdict {
            early,
            hot_charge,
            late,
        }
    }

    fn early(
        &self,
        role: Role,
        rules: &Rules<'_>,
        coins: &[Coin],
        signed: bool,
    ) -> Option<Finding> {
        let vault = rules.vault;
        if self.wrong_sighash {
            return Some(Violation::Sighash.into());
        }
        if !signed {
            return Some(Violation::UserSignature.into());
        }
        let inputs = |violation, code, fails: &dyn Fn(usize) -> bool| {
            let items: Vec<_> = (0..self.prevouts.len())
                .filter(|index| fails(*index))
                .map(|index| Item {
                    output: false,
                    index,
                    code,
                })
                .collect();
            (!items.is_empty()).then_some(Finding { violation, items })
        };
        let known = |index: usize| coins.get(index).and_then(|coin| coin.output.as_ref());
        inputs(Violation::Prevout, "PSBT_INCONSISTENT", &|index| {
            known(index).is_some_and(|output| *output != self.prevouts[index])
        })
        .or_else(|| {
            self.tx
                .outputs
                .is_empty()
                .then(|| Violation::Consistency.into())
        })
        .or_else(|| {
            inputs(Violation::Ownership, "UNKNOWN_INPUT", &|index| {
                self.prevouts[index].script_pubkey != vault.script_pubkey
            })
        })
        .or_else(|| {
            // Only a Refresh needs its coins confirmed here. A Spend is checked again at release.
            inputs(Violation::Replacement, "UNKNOWN_INPUT", &|index| {
                role == Role::Refresh && known(index).is_none()
            })
        })
        .or_else(|| self.strangers(rules))
        .or_else(|| {
            (total(&self.tx.outputs) > total(&self.prevouts)).then(|| Violation::Consistency.into())
        })
        .or_else(|| {
            (10 * u128::from(self.fee) > total(&self.prevouts)).then(|| Violation::Fee.into())
        })
    }

    fn strangers(&self, rules: &Rules<'_>) -> Option<Finding> {
        let items: Vec<_> = self
            .tx
            .outputs
            .iter()
            .enumerate()
            .filter(|(_, out)| {
                out.script_pubkey != rules.vault.script_pubkey
                    && !rules.hot.contains(&out.script_pubkey)
                    && !rules.escape.contains(&out.script_pubkey)
            })
            .map(|(index, _)| Item {
                output: true,
                index,
                code: if self.derived_outputs.contains(&index) {
                    "CHANGE_NOT_DERIVABLE"
                } else {
                    "DEST_NOT_ALLOWED"
                },
            })
            .collect();
        let violation = if items.first()?.code == "CHANGE_NOT_DERIVABLE" {
            Violation::Change
        } else {
            Violation::Destination
        };
        Some(Finding { violation, items })
    }

    fn misshapen(&self, vault: &VaultScript) -> bool {
        let points: BTreeSet<_> = self
            .tx
            .inputs
            .iter()
            .map(|input| (input.prev_txid_le, input.prev_vout))
            .collect();
        self.tx.version != 2
            || self.tx.locktime != 0
            || points.len() != self.tx.inputs.len()
            || total(&self.prevouts) > u128::from(u64::MAX)
            || self.upper_vsize(vault) > 100_000
            || self.tx.validate_outputs_above_dust().is_err()
    }

    /// `CHN-34`: the maximum finalized vsize.
    pub fn upper_vsize(&self, vault: &VaultScript) -> u64 {
        finalized_vsize(vault, self.tx.inputs.len(), self.tx.serialize_legacy().len())
    }

    /// What this transaction takes in memory while a guardian retains it, at most. The fixed parts
    /// cover the rows of each input and output, with spare vector capacity, a signature and the
    /// allocator's own bytes, and the keys and rows of the maps that hold the transaction.
    pub fn retained_bytes(&self) -> u64 {
        let outputs = self.tx.outputs.iter().chain(&self.prevouts);
        let scripts: usize = outputs.map(|out| out.script_pubkey.len()).sum();
        (1024 + 512 * self.tx.inputs.len() + 128 * self.tx.outputs.len() + scripts) as u64
    }

    pub fn commitment(&self, wallet: &[u8; 32], expiry: u64, policy: u32) -> [u8; 32] {
        let mut data = wallet.to_vec();
        data.extend(self.tx.version.to_be_bytes());
        data.extend(self.tx.locktime.to_be_bytes());
        data.extend((self.tx.inputs.len() as u32).to_be_bytes());
        for input in &self.tx.inputs {
            data.extend(input.prev_txid_le);
            data.extend(input.prev_vout.to_be_bytes());
            data.extend(input.sequence.to_be_bytes());
        }
        data.extend((self.tx.outputs.len() as u32).to_be_bytes());
        for output in &self.tx.outputs {
            data.extend((output.script_pubkey.len() as u32).to_be_bytes());
            data.extend_from_slice(&output.script_pubkey);
            data.extend(output.amount.to_be_bytes());
        }
        data.extend(self.fee.to_be_bytes());
        data.extend(expiry.to_be_bytes());
        data.extend(policy.to_be_bytes());
        Sha256::digest(data).into()
    }

    pub fn user_hash(&self) -> [u8; 32] {
        let mut data = Vec::new();
        for signature in &self.user_signatures {
            data.extend((signature.len().saturating_sub(1) as u32).to_le_bytes());
            data.extend_from_slice(signature);
        }
        tagged_hash("btc-policy/user-sig-hash/v0", &data)
    }

    /// Release needs every input confirmed, unspent and equal to its signed claim.
    pub fn verify_prevouts(
        &self,
        rpc: &BitcoinRpcClient,
        include_mempool: bool,
    ) -> Result<(), String> {
        for (input, expected) in self.tx.inputs.iter().zip(&self.prevouts) {
            let value = rpc
                .call(
                    "gettxout",
                    json!([display_prev(input), input.prev_vout, include_mempool]),
                )
                .map_err(|err| err.to_string())?;
            let confirmations = value["confirmations"].as_u64().unwrap_or(0);
            let maturity = if value["coinbase"].as_bool() == Some(true) {
                100
            } else {
                1
            };
            if confirmations < maturity || &backend_output(&value)? != expected {
                return Err("vault input is unconfirmed, unknown or mismatched".into());
            }
        }
        Ok(())
    }
}

pub fn backend_output(value: &Value) -> Result<TxOut, String> {
    Ok(TxOut {
        amount: value
            .get("value")
            .and_then(sats)
            .ok_or("backend output has no amount")?,
        script_pubkey: value
            .pointer("/scriptPubKey/hex")
            .and_then(Value::as_str)
            .and_then(|script| hex::decode(script).ok())
            .ok_or("backend output has no script")?,
    })
}

/// The unspent output in the confirmed set, or nothing when the backend has none.
fn confirmed_output(rpc: &BitcoinRpcClient, input: &TxInput) -> Result<Option<TxOut>, String> {
    let value = rpc
        .call(
            "gettxout",
            json!([display_prev(input), input.prev_vout, false]),
        )
        .map_err(|err| err.to_string())?;
    if value
        .get("confirmations")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        == 0
    {
        return Ok(None);
    }
    backend_output(&value).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acceptance {
    Accepted,
    /// Only the relay fee is missing.
    BelowFee,
    Refused,
}

/// The backend's standalone fee requirement in sat/kvB.
pub fn standalone_rate(rpc: &BitcoinRpcClient) -> Result<u64, String> {
    let info = rpc
        .call("getmempoolinfo", json!([]))
        .map_err(|err| err.to_string())?;
    let floor = |field| sats(&info[field]).ok_or("backend did not report a fee floor");
    Ok(floor("mempoolminfee")?.max(floor("minrelaytxfee")?))
}

/// Whether the transaction index is synced. Nothing if the backend has none.
pub fn index_synced(rpc: &BitcoinRpcClient) -> Result<Option<bool>, String> {
    let indexes = rpc
        .call("getindexinfo", json!(["txindex"]))
        .map_err(|err| err.to_string())?;
    Ok(indexes["txindex"]["synced"].as_bool())
}

/// The backend's incremental relay fee in sat/kvB.
pub fn incremental_rate(rpc: &BitcoinRpcClient) -> Result<u64, String> {
    let info = rpc
        .call("getnetworkinfo", json!([]))
        .map_err(|err| err.to_string())?;
    sats(&info["incrementalfee"])
        .ok_or_else(|| "backend did not report an incremental relay fee".into())
}

/// What the backend's mempool would do with a finalized transaction.
pub fn acceptance(rpc: &BitcoinRpcClient, txid: &str, raw: &str) -> Result<Acceptance, String> {
    let verdict = rpc
        .call("testmempoolaccept", json!([[raw]]))
        .map_err(|err| err.to_string())?;
    let Some([row]) = verdict.as_array().map(Vec::as_slice) else {
        return Err("backend returned an unexpected acceptance result".into());
    };
    if row["txid"].as_str() != Some(txid) {
        return Err("backend acceptance result names a different transaction".into());
    }
    Ok(
        match (row["allowed"].as_bool(), row["reject-reason"].as_str()) {
            (Some(true), _) => Acceptance::Accepted,
            (Some(false), Some("min relay fee not met" | "mempool min fee not met")) => {
                Acceptance::BelowFee
            }
            _ => Acceptance::Refused,
        },
    )
}

/// Admission evidence for a Spend or its Escape. An absent or unconfirmed coin is not an error.
pub fn spend_coins(rpc: &BitcoinRpcClient, inputs: &[TxInput]) -> Result<Vec<Coin>, String> {
    inputs
        .iter()
        .map(|input| {
            Ok(Coin {
                output: confirmed_output(rpc, input)?,
                age: None,
            })
        })
        .collect()
}

pub fn display_prev(input: &TxInput) -> String {
    let mut bytes = input.prev_txid_le;
    bytes.reverse();
    hex::encode(bytes)
}

pub fn rpc_from_auth(endpoint: &str, auth: &str) -> Result<BitcoinRpcClient, String> {
    let raw = zeroize::Zeroizing::new(
        STANDARD
            .decode(auth)
            .map_err(|_| "invalid RPC authentication")?,
    );
    let (user, password) = std::str::from_utf8(&raw)
        .ok()
        .and_then(|value| value.split_once(':'))
        .ok_or("invalid RPC authentication")?;
    Ok(BitcoinRpcClient::with_credentials(
        endpoint, user, password, None,
    ))
}

pub fn error(message: &str) -> BtcError {
    BtcError::Protocol(message.into())
}

/// Admission evidence for a Refresh. Each coin is found by its creating transaction and is as old
/// as the chain's median time since that transaction confirmed. An unconfirmed coin has no age.
pub fn refresh_coins(rpc: &BitcoinRpcClient, inputs: &[TxInput]) -> Result<Vec<Coin>, String> {
    // Core answers "Invalid address or key" for a transaction it does not know.
    const UNKNOWN_TRANSACTION: i64 = -5;
    let tip = rpc
        .call("getblockchaininfo", json!([]))
        .map_err(|err| err.to_string())?;
    let current = tip["mediantime"]
        .as_u64()
        .ok_or("tip median time missing")?;
    inputs
        .iter()
        .map(|input| {
            let tx = match rpc.call("getrawtransaction", json!([display_prev(input), true])) {
                Ok(tx) => tx,
                Err(BtcError::Rpc {
                    code: UNKNOWN_TRANSACTION,
                    ..
                }) => return Ok(Coin::default()),
                Err(err) => return Err(err.to_string()),
            };
            let Some(hash) = tx["blockhash"].as_str() else {
                let output = tx["vout"].get(input.prev_vout as usize);
                return Ok(Coin {
                    output: output.map(backend_output).transpose()?,
                    age: None,
                });
            };
            let header = rpc
                .call("getblockheader", json!([hash]))
                .map_err(|err| err.to_string())?;
            let median = header["mediantime"]
                .as_u64()
                .ok_or("coin median time missing")?;
            Ok(Coin {
                output: confirmed_output(rpc, input)?,
                age: Some(current.saturating_sub(median)),
            })
        })
        .collect()
}

/// 71 bytes of DER at most, since `S` is low, and the sighash byte (`CHN-34`).
pub(crate) const LONGEST_SIGNATURE: usize = 72;

#[cfg(test)]
mod tests {
    use super::*;
    use policy_crypto::rev5::Key;

    const HOT: [u8; 22] = [0x11; 22];
    const ESCAPE: [u8; 22] = [0x22; 22];

    fn vault(user: &Key) -> VaultScript {
        let keys = || {
            (0..3)
                .map(|_| Key::generate().unwrap().public_key())
                .collect()
        };
        VaultScript::compile_time_recovery(user.public_key(), 2, keys(), 0x0040_0004, keys())
            .unwrap()
    }

    fn sign(spend: &mut Spend, vault: &VaultScript, user: &Key) {
        spend.user_signatures = (0..spend.tx.inputs.len())
            .map(|index| {
                let digest = spend
                    .tx
                    .bip143_sighash(
                        index as u32,
                        &vault.witness_script,
                        spend.prevouts[index].amount,
                        SIGHASH_ALL,
                    )
                    .unwrap();
                let mut signature = user.sign(&digest).unwrap();
                signature.push(1);
                signature
            })
            .collect();
    }

    #[test]
    fn decoding_refuses_final_fields_and_a_foreign_witness_script() {
        let user = Key::generate().unwrap();
        let vault = vault(&user);
        let input = |byte| TxInput {
            prev_txid_le: [byte; 32],
            prev_vout: 0,
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        };
        let coin = TxOut {
            amount: 1_000_000,
            script_pubkey: vault.script_pubkey.clone(),
        };
        let tx = BitcoinTx::new_v2(vec![input(1), input(2)], vec![coin.clone()], 0);
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        for input in &mut psbt.inputs {
            input.witness_utxo = Some(coin.clone());
        }
        let plain = psbt.serialize();
        // Add one field to the second input, whose map ends before the empty output map.
        let decode = |field: Option<(u8, &[u8])>| {
            let mut bytes = plain.clone();
            if let Some((kind, value)) = field {
                let mut record = vec![1, kind];
                crate::tx::push_compact_size(&mut record, value.len() as u64);
                record.extend_from_slice(value);
                let end = bytes.len() - 2;
                bytes.splice(end..end, record);
            }
            Spend::decode(&STANDARD.encode(bytes), &vault)
        };
        // No outputs is a fault that `check` names, after the signatures.
        let bare = PsbtV0::from_unsigned_tx(&BitcoinTx::new_v2(vec![input(1)], vec![], 0));
        assert!(Spend::decode(&STANDARD.encode(bare.serialize()), &vault).is_ok());
        let script = vault.witness_script.as_slice();
        for accepted in [None, Some((0x05, script))] {
            assert_eq!(decode(accepted).unwrap().prevouts.len(), 2);
        }
        for (kind, value) in [
            (0x00, &[0x02][..]),
            (0x05, &[]),
            (0x05, &script[..script.len() - 1]),
            (0x05, &[0x51]),
            (0x07, &[]),
            (0x07, &[0x51]),
            (0x08, &[]),
            (0x08, &[0]),
            (0x08, &[1, 1, 0x51]),
        ] {
            assert!(decode(Some((kind, value))).is_err(), "{kind:#x} {value:?}");
        }
        // An output's derivation field decides a refusal code, so a malformed one is refused. An input's is not read.
        let hint = |kind: u8, key: &[u8], size: u8, maps_after: usize| {
            let record = [&[key.len() as u8 + 1, kind], key, &[size], &vec![0; size.into()]].concat();
            let mut bytes = plain.clone();
            let end = bytes.len() - 1 - maps_after;
            bytes.splice(end..end, record);
            Spend::decode(&STANDARD.encode(bytes), &vault).is_ok()
        };
        // The generator of the curve in its 65-byte form.
        let long = hex::decode(
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
             483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        )
        .unwrap();
        let (short, none) = (user.public_key(), [&[2][..], &[0xff; 32]].concat());
        let refused = [(&short[..], 3, false), (&short, 5, false), (&none, 4, false), (&long, 4, false)];
        for (key, size, formed) in [(&short[..], 4, true)].into_iter().chain(refused) {
            assert_eq!(hint(0x02, key, size, 0), formed, "{} {size}", hex::encode(key));
            assert!(hint(0x06, key, size, 1), "{} {size}", hex::encode(key));
        }
    }

    /// `CHN-34`'s upper bound, in weight units, written out from the specification.
    #[test]
    fn the_size_bound_is_the_one_a_composer_computes() {
        let user = Key::generate().unwrap();
        for (threshold, nodes) in [(2, 3), (3, 5)] {
            let keys = |count| {
                (0..count)
                    .map(|_| Key::generate().unwrap().public_key())
                    .collect()
            };
            let vault = VaultScript::compile_time_recovery(
                user.public_key(),
                threshold as u8,
                keys(nodes),
                0x0040_0004,
                keys(3),
            )
            .unwrap();
            for inputs in [1, 2, 3, 24] {
                let input = |byte| TxInput {
                    prev_txid_le: [byte; 32],
                    prev_vout: 0,
                    script_sig: vec![],
                    sequence: 0xffff_fffd,
                    witness: vec![],
                };
                let coin = TxOut {
                    amount: 1_000_000,
                    script_pubkey: vault.script_pubkey.clone(),
                };
                let spend = Spend {
                    tx: BitcoinTx::new_v2((0..inputs).map(input).collect(), vec![coin.clone()], 0),
                    psbt_hash: [0; 32],
                    digests: vec![],
                    user_signatures: vec![],
                    prevouts: vec![coin; usize::from(inputs)],
                    fee: 0,
                    valueless: false,
                    derived_outputs: vec![],
                    wrong_sighash: false,
                };
                let base = 4 * spend.tx.serialize_legacy().len() + 2;
                let size =
                    |witness: usize| (base + usize::from(inputs) * witness).div_ceil(4) as u64;
                assert_eq!(
                    spend.upper_vsize(&vault),
                    size(73 * threshold + 34 * nodes + 232)
                );
            }
        }
    }

    #[test]
    fn a_refusal_keeps_its_cause_and_its_items() {
        let user = Key::generate().unwrap();
        let vault = vault(&user);
        let (hot, escape) = (
            BTreeSet::from([HOT.to_vec()]),
            BTreeSet::from([ESCAPE.to_vec()]),
        );
        let rules = Rules {
            vault: &vault,
            hot: &hot,
            escape: &escape,
        };
        let coin = TxOut {
            amount: 1_000_000,
            script_pubkey: vault.script_pubkey.clone(),
        };
        // Each case edits a valid two-input Spend, which is then signed unless the case forbids it.
        let judge = |edit: &dyn Fn(&mut Spend, &mut Vec<Coin>), signed: bool, role: Role| {
            let input = |byte| TxInput {
                prev_txid_le: [byte; 32],
                prev_vout: 0,
                script_sig: vec![],
                sequence: 0xffff_fffd,
                witness: vec![],
            };
            let outputs = [
                (HOT.to_vec(), 900_000),
                (vault.script_pubkey.clone(), 1_000_000),
            ];
            let outputs = outputs.map(|(script_pubkey, amount)| TxOut {
                amount,
                script_pubkey,
            });
            let mut spend = Spend {
                tx: BitcoinTx::new_v2(vec![input(1), input(2)], outputs.to_vec(), 0),
                psbt_hash: [0; 32],
                digests: vec![],
                user_signatures: vec![vec![]; 2],
                prevouts: vec![coin.clone(); 2],
                fee: 100_000,
                valueless: false,
                derived_outputs: vec![],
                wrong_sighash: false,
            };
            let known = Coin {
                output: Some(coin.clone()),
                age: Some(9),
            };
            let mut coins = vec![known; 2];
            edit(&mut spend, &mut coins);
            if signed {
                sign(&mut spend, &vault, &user);
            }
            let verdict = spend.check(role, &rules, &coins);
            (verdict, spend.digests.len())
        };
        let accepted = Verdict {
            early: None,
            hot_charge: 1_000_000,
            late: None,
        };
        assert_eq!(judge(&|_, _| {}, true, Role::Spend), (accepted, 2));
        // An absent or unconfirmed coin does not stop a Spend here (`SPN-25`).
        let absent = |_: &mut Spend, coins: &mut Vec<Coin>| coins[1] = Coin::default();
        assert_eq!(judge(&absent, true, Role::Spend).0.early, None);

        type Edit<'a> = &'a dyn Fn(&mut Spend, &mut Vec<Coin>);
        let stranger = |spend: &mut Spend| {
            for output in &mut spend.tx.outputs {
                output.script_pubkey = vec![0x33; 22];
            }
        };
        // A signature over amount 0 and no script stands for no value that the PSBT leaves out.
        let valueless = |spend: &mut Spend| {
            spend.valueless = true;
            spend.prevouts[0] = TxOut {
                amount: 0,
                script_pubkey: vec![],
            };
        };
        // More leaves than the coins hold, which is judged before the Hot cap (`POL-12`).
        let overspend = |spend: &mut Spend| {
            spend.tx.outputs[0].amount = 1_000_001;
            spend.fee = 0;
        };
        let cases: [(Edit<'_>, bool, Violation, &[(bool, usize, &str)]); 13] = [
            // The signature check comes before the destination check.
            (&|s, _| stranger(s), false, Violation::UserSignature, &[]),
            (
                &|s, _| {
                    stranger(s);
                    s.wrong_sighash = true;
                },
                true,
                Violation::Sighash,
                &[],
            ),
            (
                &|s, _| stranger(s),
                true,
                Violation::Destination,
                &[(true, 0, "DEST_NOT_ALLOWED"), (true, 1, "DEST_NOT_ALLOWED")],
            ),
            (
                &|s, _| {
                    stranger(s);
                    s.derived_outputs = vec![0];
                },
                true,
                Violation::Change,
                &[
                    (true, 0, "CHANGE_NOT_DERIVABLE"),
                    (true, 1, "DEST_NOT_ALLOWED"),
                ],
            ),
            (&|s, _| s.fee = 200_001, true, Violation::Fee, &[]),
            (
                &|_, coins| coins[1].output.as_mut().unwrap().amount += 1,
                true,
                Violation::Prevout,
                &[(false, 1, "PSBT_INCONSISTENT")],
            ),
            (&|s, _| valueless(s), true, Violation::UserSignature, &[]),
            (
                &|s, _| {
                    valueless(s);
                    s.wrong_sighash = true;
                },
                true,
                Violation::Sighash,
                &[],
            ),
            (
                &|s, _| s.tx.outputs.clear(),
                false,
                Violation::UserSignature,
                &[],
            ),
            (
                &|s, _| s.tx.outputs.clear(),
                true,
                Violation::Consistency,
                &[],
            ),
            (&|s, _| overspend(s), true, Violation::Consistency, &[]),
            (
                &|s, _| {
                    overspend(s);
                    stranger(s);
                },
                true,
                Violation::Destination,
                &[(true, 0, "DEST_NOT_ALLOWED"), (true, 1, "DEST_NOT_ALLOWED")],
            ),
            (
                &|s, coins| {
                    s.prevouts[1].script_pubkey = vec![0x44; 34];
                    coins[1] = Coin::default();
                },
                true,
                Violation::Ownership,
                &[(false, 1, "UNKNOWN_INPUT")],
            ),
        ];
        for (edit, signed, violation, items) in cases {
            let found = judge(edit, signed, Role::Spend).0.early.unwrap();
            assert_eq!(found.violation, violation);
            let found: Vec<_> = found
                .items
                .iter()
                .map(|item| (item.output, item.index, item.code))
                .collect();
            assert_eq!(found, items, "{violation:?}");
        }
        // The class is judged only after everything above, and after the Hot cap.
        let verdict = judge(&|_, _| {}, true, Role::Escape).0;
        assert_eq!(verdict.early, None);
        assert_eq!(verdict.late, Some(Violation::TransactionClass.into()));
        // More vault outputs than inputs is a fault of the class too (`CHN-30`).
        let fan_out = |spend: &mut Spend, _: &mut Vec<Coin>| {
            spend.tx.outputs[1].amount = 500_000;
            let kept = spend.tx.outputs[1].clone();
            spend.tx.outputs.extend([kept.clone(), kept]);
            spend.tx.outputs[0].amount = 400_000;
        };
        let verdict = judge(&fan_out, true, Role::Spend).0;
        assert_eq!(verdict.early, None);
        assert_eq!(verdict.late, Some(Violation::TransactionClass.into()));
        // A Refresh does need its coins.
        let verdict = judge(&absent, true, Role::Refresh).0;
        assert_eq!(verdict.early.unwrap().violation, Violation::Replacement);
    }
}
