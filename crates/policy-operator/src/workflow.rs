#![forbid(unsafe_code)]

//! End-to-end Protocol v2 operator vault workflows:
//! - Cooperative `spend` / `refresh` / `escape` across a `t`-of-`n` federation with verified Lean
//!   BIP-143 sighashes, real ECDSA DER signature verification, P2WSH witness assembly, and optional
//!   Bitcoin Core `testmempoolaccept` + `sendrawtransaction`.
//! - `escape` with optional `--max-child-fee` CPFP child bump.
//! - `freeze` (duress/lockdown verification across peers).
//! - `recover-finalize` with BIP-68 CSV verification and broadcast.

use crate::ceremony_ops::{
    finalize_cooperative_spend, finalize_recovery_spend, CeremonyPackage, FinalizedTransaction,
};
use crate::{prevalidate_spend_request, validate_non_mainnet, OperatorError};
use policy_btc::escape::{build_cpfp_child, build_escape_sweep};
use policy_btc::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use policy_btc::vault_script::VaultScript;
use policy_btc::BitcoinRpcClient;
use policy_crypto::secp256k1::SecretKey;
use policy_fed::{PeerEndpoint, QuorumCoordinator};
use policy_ffi::{TxClass, TxOut};
use serde_json::json;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct SpendInputRef {
    pub txid_display_hex: String,
    pub vout: u32,
    pub amount_sats: u64,
}

#[derive(Debug, Clone)]
pub struct CooperativeWorkflowResult {
    pub finalized: FinalizedTransaction,
    pub broadcast_txid: Option<String>,
    pub distinct_signers: usize,
}

/// Compile a `VaultScript` directly from a sealed `CeremonyPackage`.
pub fn vault_script_from_package(pkg: &CeremonyPackage) -> Result<VaultScript, OperatorError> {
    let mut guardian_pks = Vec::with_capacity(pkg.endorsements.len());
    for e in &pkg.endorsements {
        let raw = hex::decode(&e.expected_pubkey_hex)
            .map_err(|_| OperatorError::InvalidCeremony("invalid endorsement pubkey hex".into()))?;
        if raw.len() != 33 {
            return Err(OperatorError::InvalidCeremony(
                "endorsement pubkey must be 33 bytes".into(),
            ));
        }
        let mut arr = [0u8; 33];
        arr.copy_from_slice(&raw);
        guardian_pks.push(arr);
    }
    // Extract user pubkey from canonical `wsh(or_d(and_v(v:pk(<66-hex>),...`
    let desc = &pkg.sealed.vault_descriptor;
    let marker = "v:pk(";
    let start = desc
        .find(marker)
        .ok_or_else(|| OperatorError::InvalidCeremony("malformed vault_descriptor".into()))?
        + marker.len();
    let end = start + 66;
    if end > desc.len() {
        return Err(OperatorError::InvalidCeremony(
            "truncated user pubkey in vault_descriptor".into(),
        ));
    }
    let user_raw = hex::decode(&desc[start..end])
        .map_err(|_| OperatorError::InvalidCeremony("invalid user pubkey in descriptor".into()))?;
    let mut user_pk = [0u8; 33];
    user_pk.copy_from_slice(&user_raw);

    VaultScript::compile(
        user_pk,
        pkg.sealed.threshold as u8,
        guardian_pks,
        pkg.sealed.recovery_csv_blocks as u16,
    )
    .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))
}

/// Execute a full cooperative `Hot` / `Escape` / `Refresh` spend against `peers`:
/// pre-validate -> compute verified Lean BIP-143 sighash -> submit `/sign` -> release via `/tick`
/// -> verify guardian ECDSA DER receipts -> assemble P2WSH witness -> optional `bitcoind` broadcast.
#[allow(clippy::too_many_arguments)]
pub fn execute_cooperative_spend(
    pkg: &CeremonyPackage,
    user_sk: &SecretKey,
    peers: Vec<PeerEndpoint>,
    input: &SpendInputRef,
    outputs: Vec<TxOut>,
    tx_class: TxClass,
    pin: &str,
    admit_now: u64,
    release_now: u64,
    budget: Duration,
    rpc: Option<&BitcoinRpcClient>,
) -> Result<CooperativeWorkflowResult, OperatorError> {
    validate_non_mainnet(&pkg.sealed.network)?;
    let vs = vault_script_from_package(pkg)?;

    let tx_inp = TxInput::from_display_txid_hex(&input.txid_display_hex, input.vout, 0xffff_fffe)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    let unsigned = BitcoinTx::new_v2(vec![tx_inp], outputs.clone(), 0);
    let fee_sats = unsigned
        .fee_sats(input.amount_sats)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;

    // SPN-26 fee-before-dust & Lean Core dust pre-validation
    prevalidate_spend_request(&pkg.sealed.policy, &outputs, fee_sats)?;

    let sighash = unsigned
        .bip143_sighash(0, &vs.witness_script, input.amount_sats, SIGHASH_ALL)
        .map_err(|e| OperatorError::Ffi(e.to_string()))?;
    let txid_hex = unsigned.txid_display_hex();

    let coord = QuorumCoordinator::new(pkg.sealed.threshold, peers, budget)
        .map_err(|e| OperatorError::QuorumFailed(e.to_string()))?;

    let outs_json: Vec<_> = outputs
        .iter()
        .map(|o| {
            json!({
                "amount": o.amount,
                "script_hex": hex::encode(&o.script_pubkey),
            })
        })
        .collect();
    let sign_body = json!({
        "txid_hex": txid_hex,
        "tx_class": tx_class,
        "outputs": outs_json,
        "fee": fee_sats,
        "pin": pin,
        "now": admit_now,
        "sighash_hex": hex::encode(sighash),
    })
    .to_string();

    let admit = coord.broadcast_json("/sign", &sign_body);
    if admit.responses.len() < pkg.sealed.threshold {
        return Err(OperatorError::QuorumFailed(format!(
            "admit reached only {}/{} guardians",
            admit.responses.len(),
            pkg.sealed.threshold
        )));
    }

    let tick_body = json!({ "now": release_now }).to_string();
    let release = coord.broadcast_json("/tick", &tick_body);
    coord
        .require_signing_quorum(&release)
        .map_err(|e| OperatorError::QuorumFailed(e.to_string()))?;

    // Collect verified guardian DER signatures matching our txid
    let mut guardian_sigs = Vec::new();
    for (_peer_id, reply) in &release.responses {
        for r in &reply.receipts {
            if r.txid_hex.eq_ignore_ascii_case(&txid_hex) && !r.ecdsa_sig_der_hex.is_empty() {
                let pk_raw = hex::decode(&r.guardian_pubkey_hex)
                    .map_err(|_| OperatorError::QuorumFailed("invalid receipt pubkey hex".into()))?;
                if pk_raw.len() != 33 {
                    continue;
                }
                let mut pk = [0u8; 33];
                pk.copy_from_slice(&pk_raw);
                let der = hex::decode(&r.ecdsa_sig_der_hex)
                    .map_err(|_| OperatorError::QuorumFailed("invalid receipt DER hex".into()))?;
                guardian_sigs.push((pk, der));
            }
        }
    }

    let finalized = finalize_cooperative_spend(
        &vs,
        user_sk,
        &input.txid_display_hex,
        input.vout,
        input.amount_sats,
        outputs,
        &guardian_sigs,
    )?;

    let broadcast_txid = if let Some(client) = rpc {
        let client = client.clone().for_operator();
        let allowed = client
            .test_mempool_accept(&finalized.raw_tx_hex)
            .map_err(|e| OperatorError::Io(format!("testmempoolaccept: {e}")))?;
        if !allowed {
            return Err(OperatorError::InvalidCeremony(
                "bitcoind testmempoolaccept rejected finalized transaction".into(),
            ));
        }
        let sent = client
            .send_raw_transaction(&finalized.raw_tx_hex)
            .map_err(|e| OperatorError::Io(format!("sendrawtransaction: {e}")))?;
        Some(sent)
    } else {
        None
    };

    Ok(CooperativeWorkflowResult {
        finalized,
        broadcast_txid,
        distinct_signers: release.distinct_signers,
    })
}

/// Build an Escape sweep + optional CPFP child fee-bump transaction bounded by `--max-child-fee`.
pub fn plan_escape_with_optional_cpfp(
    input: &SpendInputRef,
    cold_script_pubkey: Vec<u8>,
    parent_fee_sats: u64,
    max_parent_fee_sats: u64,
    cpfp_child_fee_sats: Option<u64>,
    max_child_fee_sats: u64,
) -> Result<(BitcoinTx, Option<BitcoinTx>), OperatorError> {
    let tx_inp = TxInput::from_display_txid_hex(&input.txid_display_hex, input.vout, 0xffff_fffd)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    let parent = build_escape_sweep(
        vec![(tx_inp, input.amount_sats)],
        cold_script_pubkey.clone(),
        parent_fee_sats,
        max_parent_fee_sats,
    )
    .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;

    let child = match cpfp_child_fee_sats {
        Some(cfee) => {
            let c = build_cpfp_child(
                &parent.tx.txid_display_hex(),
                0,
                parent.sweep_amount_sats,
                cold_script_pubkey,
                cfee,
                max_child_fee_sats,
            )
            .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
            Some(c.tx)
        }
        None => None,
    };
    Ok((parent.tx, child))
}

/// Finalize and optionally broadcast a BIP-68 CSV timelocked Recovery spend (ELSE branch).
#[allow(clippy::too_many_arguments)]
pub fn execute_recovery_broadcast(
    pkg: &CeremonyPackage,
    user_sk: &SecretKey,
    input: &SpendInputRef,
    n_sequence: u32,
    outputs: Vec<TxOut>,
    max_child_fee_sats: u64,
    rpc: Option<&BitcoinRpcClient>,
) -> Result<(FinalizedTransaction, Option<String>), OperatorError> {
    let vs = vault_script_from_package(pkg)?;
    let finalized = finalize_recovery_spend(
        &pkg.backup,
        &vs,
        user_sk,
        &input.txid_display_hex,
        input.vout,
        input.amount_sats,
        n_sequence,
        outputs,
        max_child_fee_sats,
    )?;

    let broadcast_txid = if let Some(client) = rpc {
        let client = client.clone().for_operator();
        let allowed = client
            .test_mempool_accept(&finalized.raw_tx_hex)
            .map_err(|e| OperatorError::Io(format!("testmempoolaccept: {e}")))?;
        if !allowed {
            return Err(OperatorError::InvalidCeremony(
                "bitcoind testmempoolaccept rejected recovery transaction".into(),
            ));
        }
        let sent = client
            .send_raw_transaction(&finalized.raw_tx_hex)
            .map_err(|e| OperatorError::Io(format!("sendrawtransaction: {e}")))?;
        Some(sent)
    } else {
        None
    };

    Ok((finalized, broadcast_txid))
}
