use crate::descriptor::append_descriptor_checksum;
use crate::psbt::PsbtV0;
use crate::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use crate::vault_script::VaultScript;
use crate::{BitcoinRpcClient, BtcError, MAX_RPC_RESPONSE_BYTES};
use base64::{engine::general_purpose::STANDARD, Engine};
use policy_crypto::rev5::{point, tagged_hash, verify};
use policy_ffi::{rev5::Violation, TxOut};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::Duration;

/// Bitcoin Core answers `scantxoutset` only after reading the whole UTXO set, which takes
/// minutes on a public chain.
const SCAN_TIMEOUT: Duration = Duration::from_secs(600);
/// A full public block with its previous outputs is far larger and slower than any other reply.
const BLOCK_TIMEOUT: Duration = Duration::from_secs(60);
const BLOCK_LIMIT: usize = 32 * 1024 * 1024;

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

impl Vault {
    pub fn parse(descriptor: &str) -> Result<Self, String> {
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
        let script = VaultScript::compile_time_recovery(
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

fn total(outputs: &[TxOut]) -> u128 {
    outputs.iter().map(|out| u128::from(out.amount)).sum()
}

pub use crate::destination::{
    canonical_destination, destination, key_trails, Destination, KeyTrail, Place,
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
    missing: Vec<usize>,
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
            missing: vec![],
            derived_outputs: psbt.derived_outputs,
            wrong_sighash: false,
        };
        for (index, mut input) in psbt.inputs.into_iter().enumerate() {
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
            if input.witness_utxo.is_none() {
                spend.missing.push(index);
            }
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
        let early = self.early(role, rules, coins);
        let late = if early.is_some() {
            None
        } else if self.misshapen(vault) {
            Some(Violation::Consistency.into())
        } else if class != Some(role) {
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

    fn early(&mut self, role: Role, rules: &Rules<'_>, coins: &[Coin]) -> Option<Finding> {
        let vault = rules.vault;
        if self.wrong_sighash {
            return Some(Violation::Sighash.into());
        }
        if !self.user_signed(vault) {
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
            !self.missing.contains(&index)
                && known(index).is_some_and(|output| *output != self.prevouts[index])
        })
        .or_else(|| {
            inputs(Violation::Consistency, "PSBT_INCONSISTENT", &|index| {
                self.missing.contains(&index)
            })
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
        let kept = self
            .tx
            .outputs
            .iter()
            .filter(|out| out.script_pubkey == vault.script_pubkey)
            .count();
        self.tx.version != 2
            || self.tx.locktime != 0
            || points.len() != self.tx.inputs.len()
            || kept > points.len()
            || total(&self.tx.outputs) > total(&self.prevouts)
            || total(&self.prevouts) > u128::from(u64::MAX)
            || self.upper_vsize(vault) > 100_000
            || self.tx.validate_outputs_above_dust().is_err()
    }

    pub fn upper_vsize(&self, vault: &VaultScript) -> u64 {
        self.witness_vsize(vault, 73)
    }

    pub fn lower_vsize(&self, vault: &VaultScript) -> u64 {
        self.witness_vsize(vault, 9)
    }

    fn witness_vsize(&self, vault: &VaultScript, guardian_sig_size: usize) -> u64 {
        fn prefixed(size: usize) -> usize {
            size + if size < 253 {
                1
            } else if size <= 65535 {
                3
            } else {
                5
            }
        }
        let fixed = prefixed(usize::from(vault.threshold) + 4) - (usize::from(vault.threshold) + 4)
            + 1
            + usize::from(vault.threshold) * prefixed(guardian_sig_size)
            + 2
            + prefixed(vault.witness_script.len());
        let witness: usize = self
            .user_signatures
            .iter()
            .map(|signature| fixed + prefixed(signature.len()))
            .sum();
        (self.tx.serialize_legacy().len() * 4 + 2 + witness).div_ceil(4) as u64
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
            data.extend(((signature.len() - 1) as u32).to_le_bytes());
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

fn backend_output(value: &Value) -> Result<TxOut, String> {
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

/// The backend's standalone fee requirement, rounded up to sat/vB.
pub fn standalone_rate(rpc: &BitcoinRpcClient) -> Result<u64, String> {
    let info = rpc
        .call("getmempoolinfo", json!([]))
        .map_err(|err| err.to_string())?;
    let floor = |field| sats(&info[field]).ok_or("backend did not report a fee floor");
    Ok(floor("mempoolminfee")?
        .max(floor("minrelaytxfee")?)
        .div_ceil(1000))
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

fn sats(number: &Value) -> Option<u64> {
    let number = format!("{:.8}", number.as_f64()?);
    let (integer, fraction) = number.split_once('.').unwrap_or((&number, ""));
    let coins = integer.parse::<u64>().ok()?;
    if fraction.len() > 8 {
        return None;
    }
    let extra = format!("{fraction:0<8}").parse::<u64>().ok()?;
    coins.checked_mul(100_000_000)?.checked_add(extra)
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
    Ok(
        BitcoinRpcClient::with_credentials(endpoint, user, password, None)
            .with_timeout(Duration::from_secs(3)),
    )
}

pub fn error(message: &str) -> BtcError {
    BtcError::Protocol(message.into())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Anchor {
    pub height: u64,
    pub hash: String,
}

pub struct VaultBlock {
    pub anchor: Anchor,
    pub spends: Vec<VaultSpend>,
    pub deposits: Vec<(String, u64)>,
}

pub struct VaultSpend {
    pub txid: String,
    pub outpoint: String,
    pub recovery: bool,
}

pub fn vault_snapshot(
    rpc: &BitcoinRpcClient,
    script: &[u8],
) -> Result<(Anchor, std::collections::BTreeMap<String, u64>), String> {
    let descriptor = format!("raw({})", hex::encode(script));
    let value = rpc
        .call_within(
            "scantxoutset",
            json!(["start", [descriptor]]),
            SCAN_TIMEOUT,
            MAX_RPC_RESPONSE_BYTES,
        )
        .map_err(|err| err.to_string())?;
    if value["success"] != true {
        return Err("vault snapshot did not finish".into());
    }
    let height = value["height"].as_u64().ok_or("snapshot height missing")?;
    let hash = value["bestblock"]
        .as_str()
        .ok_or("snapshot block hash missing")?
        .to_owned();
    let mut coins = std::collections::BTreeMap::new();
    for coin in value["unspents"]
        .as_array()
        .ok_or("snapshot coins missing")?
    {
        let point = outpoint(&coin).ok_or("invalid snapshot outpoint")?;
        let amount = sats(&coin["amount"]).ok_or("invalid snapshot amount")?;
        coins.insert(point, amount);
    }
    Ok((Anchor { height, hash }, coins))
}

pub fn active_block(
    rpc: &BitcoinRpcClient,
    previous: &Anchor,
    script: &[u8],
) -> Result<VaultBlock, String> {
    let height = previous
        .height
        .checked_add(1)
        .ok_or("watch height overflow")?;
    let hash = rpc.get_block_hash(height).map_err(|err| err.to_string())?;
    let value = rpc
        .call_within("getblock", json!([hash, 3]), BLOCK_TIMEOUT, BLOCK_LIMIT)
        .map_err(|err| err.to_string())?;
    if value["previousblockhash"].as_str() != Some(&previous.hash)
        || value["confirmations"].as_i64().unwrap_or(0) < 1
    {
        return Err("watch block is not on the active chain".into());
    }
    let script = hex::encode(script);
    let mut spends = Vec::new();
    let mut deposits = Vec::new();
    for tx in value["tx"].as_array().ok_or("block transactions missing")? {
        let txid = tx["txid"].as_str().ok_or("block transaction id missing")?;
        for input in tx["vin"]
            .as_array()
            .ok_or("block transaction inputs missing")?
        {
            if input
                .pointer("/prevout/scriptPubKey/hex")
                .and_then(Value::as_str)
                != Some(&script)
            {
                continue;
            }
            let witness = input["txinwitness"]
                .as_array()
                .ok_or("vault witness missing")?;
            let recovery = witness.iter().rev().nth(1).and_then(Value::as_str) == Some("");
            spends.push(VaultSpend {
                txid: txid.to_owned(),
                outpoint: outpoint(input).ok_or("invalid vault spend outpoint")?,
                recovery,
            });
        }
        for output in tx["vout"]
            .as_array()
            .ok_or("block transaction outputs missing")?
        {
            if output.pointer("/scriptPubKey/hex").and_then(Value::as_str) == Some(&script) {
                let index = output["n"].as_u64().ok_or("invalid vault output index")?;
                let amount = sats(&output["value"]).ok_or("invalid vault output value")?;
                deposits.push((format!("{txid}:{index}"), amount));
            }
        }
    }
    Ok(VaultBlock {
        anchor: Anchor { height, hash },
        spends,
        deposits,
    })
}

fn outpoint(value: &Value) -> Option<String> {
    Some(format!(
        "{}:{}",
        value["txid"].as_str()?,
        value["vout"].as_u64()?
    ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use policy_crypto::rev5::Key;

    #[test]
    fn a_scan_and_a_block_outgrow_the_bounds_of_other_calls() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::{Ipv4Addr, TcpListener};
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut line, mut length) = (String::new(), 0);
                while reader.read_line(&mut line).unwrap_or(0) > 2 {
                    if let Some(size) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = size.trim().parse().unwrap();
                    }
                    line.clear();
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "scantxoutset" => {
                        std::thread::sleep(Duration::from_millis(500));
                        json!({"success": true, "height": 7, "bestblock": "07", "unspents": []})
                    }
                    "getblock" => json!({
                        "previousblockhash": "07", "confirmations": 1, "tx": [],
                        "padding": "0".repeat(MAX_RPC_RESPONSE_BYTES),
                    }),
                    _ => json!("08"),
                };
                let body = json!({"result": result, "error": null}).to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let rpc = BitcoinRpcClient::with_credentials(address, "u", "p", None)
            .with_timeout(Duration::from_millis(100));
        let (anchor, coins) = vault_snapshot(&rpc, &[0x51]).unwrap();
        assert_eq!((anchor.height, coins.len()), (7, 0));
        let block = active_block(&rpc, &anchor, &[0x51]).unwrap();
        assert_eq!((block.anchor.height, block.anchor.hash.as_str()), (8, "08"));
        assert!(rpc.call("getblock", json!([])).is_err());
        // Last: the server is still asleep when this call gives up.
        assert!(rpc.call("scantxoutset", json!([])).is_err());
    }

    const HOT: [u8; 22] = [0x11; 22];
    const ESCAPE: [u8; 22] = [0x22; 22];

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
        let guardians = (0..3).map(|_| Key::generate().unwrap().public_key());
        let vault = VaultScript::compile(user.public_key(), 2, guardians.collect(), 4).unwrap();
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
    }

    #[test]
    fn a_refusal_keeps_its_cause_and_its_items() {
        let user = Key::generate().unwrap();
        let guardians = (0..3).map(|_| Key::generate().unwrap().public_key());
        let vault = VaultScript::compile(user.public_key(), 2, guardians.collect(), 4).unwrap();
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
                missing: vec![],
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
        let cases: [(Edit<'_>, bool, Violation, &[(bool, usize, &str)]); 8] = [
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
            (
                &|s, _| s.missing = vec![0],
                true,
                Violation::Consistency,
                &[(false, 0, "PSBT_INCONSISTENT")],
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
        // A Refresh does need its coins.
        let verdict = judge(&absent, true, Role::Refresh).0;
        assert_eq!(verdict.early.unwrap().violation, Violation::Replacement);
    }
}
