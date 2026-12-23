use crate::descriptor::append_descriptor_checksum;
use crate::psbt::PsbtV0;
use crate::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use crate::vault_script::VaultScript;
use crate::{BitcoinRpcClient, BtcError};
use base64::{engine::general_purpose::STANDARD, Engine};
use policy_crypto::rev5::{point, tagged_hash, verify};
use policy_ffi::TxOut;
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

pub use crate::destination::{canonical_destination, destination, Destination};

#[derive(Clone)]
pub struct Spend {
    pub tx: BitcoinTx,
    pub digests: Vec<[u8; 32]>,
    pub user_signatures: Vec<Vec<u8>>,
    pub prevouts: Vec<TxOut>,
    pub fee: u64,
}

impl Spend {
    pub fn decode(encoded: &str, vault: &VaultScript) -> Result<Self, String> {
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| "invalid PSBT base64")?;
        let psbt = PsbtV0::deserialize_rev5(&bytes).map_err(|err| err.to_string())?;
        let tx = BitcoinTx::deserialize_unsigned(&psbt.unsigned_tx_bytes)
            .map_err(|err| err.to_string())?;
        let mut digests = Vec::new();
        let mut user_signatures = Vec::new();
        let mut prevouts = Vec::new();
        let mut total = 0u64;
        for (index, input) in psbt.inputs.into_iter().enumerate() {
            let prevout = input.witness_utxo.ok_or("missing witness UTXO")?;
            let signature = input
                .partial_sigs
                .get(&vault.user_pubkey)
                .ok_or("missing user signature")?;
            if prevout.script_pubkey != vault.script_pubkey
                || input
                    .witness_script
                    .as_ref()
                    .is_some_and(|script| script != &vault.witness_script)
                || input.sighash_type.unwrap_or(SIGHASH_ALL) != SIGHASH_ALL
                || signature.last() != Some(&(SIGHASH_ALL as u8))
                || input.final_script_witness.is_some()
            {
                return Err("invalid vault witness input or sighash".into());
            }
            let digest = tx
                .bip143_sighash(
                    index as u32,
                    &vault.witness_script,
                    prevout.amount,
                    SIGHASH_ALL,
                )
                .map_err(|err| err.to_string())?;
            if !verify(
                &vault.user_pubkey,
                &digest,
                &signature[..signature.len() - 1],
            ) {
                return Err("invalid user signature".into());
            }
            total = total
                .checked_add(prevout.amount)
                .ok_or("PSBT input amount overflow")?;
            digests.push(digest);
            user_signatures.push(signature.clone());
            prevouts.push(prevout);
        }
        let fee = tx.fee_sats(total).map_err(|err| err.to_string())?;
        let inputs: BTreeSet<_> = tx
            .inputs
            .iter()
            .map(|input| (input.prev_txid_le, input.prev_vout))
            .collect();
        if tx.version != 2
            || tx.locktime != 0
            || inputs.len() != tx.inputs.len()
            || fee > total / 10
            || tx
                .outputs
                .iter()
                .filter(|out| out.script_pubkey == vault.script_pubkey)
                .count()
                > inputs.len()
            || (psbt.unsigned_tx_bytes.len().saturating_mul(4)
                + 2
                + inputs.len()
                    * (vault.witness_script.len() + 80 + usize::from(vault.threshold) * 74))
                > 400_000
        {
            return Err("invalid transaction shape or fee".into());
        }
        tx.validate_outputs_above_dust()
            .map_err(|err| err.to_string())?;
        Ok(Self {
            tx,
            digests,
            user_signatures,
            prevouts,
            fee,
        })
    }

    pub fn upper_vsize(&self, vault: &VaultScript) -> u64 {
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
            + usize::from(vault.threshold) * prefixed(73)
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

    pub fn verify_prevouts(&self, rpc: &BitcoinRpcClient) -> Result<(), String> {
        for (input, expected) in self.tx.inputs.iter().zip(&self.prevouts) {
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
                || value.get("value").and_then(sats) != Some(expected.amount)
                || value.pointer("/scriptPubKey/hex").and_then(Value::as_str)
                    != Some(&hex::encode(&expected.script_pubkey))
            {
                return Err("vault input is unconfirmed, unknown or mismatched".into());
            }
        }
        Ok(())
    }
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
            .with_timeout(std::time::Duration::from_secs(3)),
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
        .call("scantxoutset", json!(["start", [descriptor]]))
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
    let height = previous.height.checked_add(1).ok_or("watch height overflow")?;
    let hash = rpc.get_block_hash(height).map_err(|err| err.to_string())?;
    let value = rpc
        .call("getblock", json!([hash, 3]))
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

pub fn confirmation_age(rpc: &BitcoinRpcClient, inputs: &[TxInput]) -> Result<u64, String> {
    let tip = rpc
        .call("getblockchaininfo", json!([]))
        .map_err(|err| err.to_string())?;
    let current = tip["mediantime"]
        .as_u64()
        .ok_or("tip median time missing")?;
    let mut age = u64::MAX;
    for input in inputs {
        let tx = rpc
            .call("getrawtransaction", json!([display_prev(input), true]))
            .map_err(|err| err.to_string())?;
        let hash = tx["blockhash"].as_str().ok_or("coin block not confirmed")?;
        let header = rpc
            .call("getblockheader", json!([hash]))
            .map_err(|err| err.to_string())?;
        let median = header["mediantime"]
            .as_u64()
            .ok_or("coin median time missing")?;
        age = age.min(current.saturating_sub(median));
    }
    Ok(age)
}
