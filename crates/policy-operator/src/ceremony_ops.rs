#![forbid(unsafe_code)]

//! Operator ceremony assembly, endorsement bundle generation, cooperative P2WSH witness signing,
//! and BIP-68 CSV recovery transaction finalization.

use crate::{
    plan_recovery, seal_ceremony, validate_non_mainnet, CeremonySpec, DescriptorBackup,
    OperatorError, SealedCeremony,
};
use policy_btc::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use policy_btc::vault_script::VaultScript;
use policy_crypto::ceremony::{
    verify_enrollment_offer, EndorsementBundle, EnrollmentOffer,
};
use policy_crypto::secp256k1::{EcdsaSignature, PublicKey, SecretKey};
use policy_ffi::{PolicyConfig, TxOut};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Full sealed ceremony package ready for operator vault operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyPackage {
    pub sealed: SealedCeremony,
    pub backup: DescriptorBackup,
    pub vault_address: String,
    pub witness_script_hex: String,
    pub script_pubkey_hex: String,
    pub endorsements: Vec<EndorsementBundle>,
}

/// Assemble verified guardian PoP enrollment offers into a canonical `CeremonySpec`
/// and seal the complete `CeremonyPackage` (WIR-43 backup, P2WSH script, Bech32 address, endorsements).
pub fn assemble_and_seal_from_offers(
    network: &str,
    threshold: usize,
    user_pubkey_hex: &str,
    offers: &[EnrollmentOffer],
    recovery_csv_blocks: u32,
    policy: PolicyConfig,
) -> Result<CeremonyPackage, OperatorError> {
    let norm_net = validate_non_mainnet(network)?;
    if offers.is_empty() {
        return Err(OperatorError::InvalidCeremony(
            "at least one guardian enrollment offer is required".into(),
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut guardian_pks = Vec::with_capacity(offers.len());
    let mut guardian_pks_hex = Vec::with_capacity(offers.len());
    for offer in offers {
        if !seen_ids.insert(offer.node_id) {
            return Err(OperatorError::InvalidCeremony(format!(
                "duplicate guardian node_id {}",
                offer.node_id
            )));
        }
        let pk = verify_enrollment_offer(offer).map_err(|e| {
            OperatorError::InvalidCeremony(format!(
                "invalid enrollment PoP for node {}: {e}",
                offer.node_id
            ))
        })?;
        guardian_pks.push(pk);
        guardian_pks_hex.push(hex::encode(pk));
    }

    let spec = CeremonySpec {
        network: norm_net.clone(),
        threshold,
        user_pubkey_hex: user_pubkey_hex.to_string(),
        guardian_pubkeys_hex: guardian_pks_hex,
        recovery_csv_blocks,
        policy,
    };
    let sealed = seal_ceremony(&spec)?;
    let backup = sealed.descriptor_backup();

    let user_pk_vec = hex::decode(user_pubkey_hex)
        .map_err(|_| OperatorError::InvalidCeremony("invalid user_pubkey_hex".into()))?;
    if user_pk_vec.len() != 33 {
        return Err(OperatorError::InvalidCeremony(
            "user_pubkey_hex must be 33 bytes".into(),
        ));
    }
    let mut user_pk = [0u8; 33];
    user_pk.copy_from_slice(&user_pk_vec);

    let vs = VaultScript::compile(
        user_pk,
        threshold as u8,
        guardian_pks,
        recovery_csv_blocks as u16,
    )
    .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    let vault_address = vs
        .bech32_address(&norm_net)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;

    let endorsements = offers
        .iter()
        .map(|o| EndorsementBundle {
            node_id: o.node_id,
            ceremony_hash_hex: sealed.ceremony_hash_hex.clone(),
            vault_descriptor: sealed.vault_descriptor.clone(),
            expected_pubkey_hex: o.pubkey_hex.clone(),
        })
        .collect();

    Ok(CeremonyPackage {
        sealed,
        backup,
        vault_address,
        witness_script_hex: hex::encode(&vs.witness_script),
        script_pubkey_hex: hex::encode(&vs.script_pubkey),
        endorsements,
    })
}

/// Verified final cooperative transaction ready for `sendrawtransaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedTransaction {
    pub txid_hex: String,
    pub raw_tx_hex: String,
    pub sighash_hex: String,
    pub fee_sats: u64,
}

/// Verify guardian ECDSA DER signatures against the verified Lean BIP-143 sighash,
/// sign the user leg, and assemble the final P2WSH cooperative SegWit transaction.
pub fn finalize_cooperative_spend(
    vault_script: &VaultScript,
    user_sk: &SecretKey,
    prev_txid_display_hex: &str,
    prev_vout: u32,
    prev_amount_sats: u64,
    outputs: Vec<TxOut>,
    guardian_der_sigs: &[([u8; 33], Vec<u8>)],
) -> Result<FinalizedTransaction, OperatorError> {
    let inp = TxInput::from_display_txid_hex(prev_txid_display_hex, prev_vout, 0xffff_fffe)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    let mut tx = BitcoinTx::new_v2(vec![inp], outputs, 0);
    let fee_sats = tx
        .fee_sats(prev_amount_sats)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    tx.validate_outputs_above_dust()
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;

    let sighash = tx
        .bip143_sighash(0, &vault_script.witness_script, prev_amount_sats, SIGHASH_ALL)
        .map_err(|e| OperatorError::Ffi(e.to_string()))?;

    // Independently verify every submitted guardian ECDSA signature before witness assembly.
    let mut verified_sigs = Vec::new();
    for (pk_bytes, der) in guardian_der_sigs {
        let pk = PublicKey::from_compressed(pk_bytes)
            .map_err(|_| OperatorError::InvalidCeremony("invalid guardian pubkey".into()))?;
        let sig = EcdsaSignature::from_der(der)
            .map_err(|_| OperatorError::InvalidCeremony("invalid guardian DER sig".into()))?;
        if !sig.is_low_s() || !pk.verify_prehash(&sighash, &sig) {
            return Err(OperatorError::InvalidCeremony(
                "guardian ECDSA signature failed verification".into(),
            ));
        }
        verified_sigs.push((*pk_bytes, der.clone()));
    }

    let user_sig = user_sk
        .sign_prehash(&sighash)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    tx.inputs[0].witness = vault_script
        .assemble_cooperative_witness(&user_sig.to_der(), &verified_sigs, SIGHASH_ALL as u8)
        .map_err(|e| OperatorError::QuorumFailed(e.to_string()))?;

    Ok(FinalizedTransaction {
        txid_hex: tx.txid_display_hex(),
        raw_tx_hex: hex::encode(tx.serialize_wire()),
        sighash_hex: hex::encode(sighash),
        fee_sats,
    })
}

/// Finalize a BIP-68 CSV timelocked Recovery transaction (ELSE branch, user key only)
/// after validating WIR-43 backup, Lean `recovery_sequence_matches_lock`, fee cap, and Core dust.
pub fn finalize_recovery_spend(
    backup: &DescriptorBackup,
    vault_script: &VaultScript,
    user_sk: &SecretKey,
    prev_txid_display_hex: &str,
    prev_vout: u32,
    prev_amount_sats: u64,
    n_sequence: u32,
    outputs: Vec<TxOut>,
    max_child_fee_sats: u64,
) -> Result<FinalizedTransaction, OperatorError> {
    let inp = TxInput::from_display_txid_hex(prev_txid_display_hex, prev_vout, n_sequence)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    let mut tx = BitcoinTx::new_v2(vec![inp], outputs.clone(), 0);
    let fee_sats = tx
        .fee_sats(prev_amount_sats)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;

    let _plan = plan_recovery(
        backup,
        vault_script.csv_blocks as u32,
        n_sequence,
        &outputs,
        fee_sats,
        max_child_fee_sats,
    )?;

    let sighash = tx
        .bip143_sighash(0, &vault_script.witness_script, prev_amount_sats, SIGHASH_ALL)
        .map_err(|e| OperatorError::Ffi(e.to_string()))?;
    let user_sig = user_sk
        .sign_prehash(&sighash)
        .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?;
    tx.inputs[0].witness =
        vault_script.assemble_recovery_witness(&user_sig.to_der(), SIGHASH_ALL as u8);

    Ok(FinalizedTransaction {
        txid_hex: tx.txid_display_hex(),
        raw_tx_hex: hex::encode(tx.serialize_wire()),
        sighash_hex: hex::encode(sighash),
        fee_sats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy_crypto::ceremony::create_enrollment_offer;

    fn sk(v: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = v;
        SecretKey::from_bytes(&b).unwrap()
    }

    #[test]
    fn assemble_seal_and_finalize_cooperative_and_recovery_txs() {
        let user_sk = sk(21);
        let g1_sk = sk(22);
        let g2_sk = sk(23);
        let g3_sk = sk(24);
        let offers = vec![
            create_enrollment_offer(1, &g1_sk, &[1u8; 32]).unwrap(),
            create_enrollment_offer(2, &g2_sk, &[2u8; 32]).unwrap(),
            create_enrollment_offer(3, &g3_sk, &[3u8; 32]).unwrap(),
        ];
        let policy = PolicyConfig {
            hot_max_tx: 50_000,
            hot_max_window: 100_000,
            hot_window_secs: 3_600,
            max_fee_sats: 5_000,
            hold_secs: 600,
            duress_delay_secs: 1_800,
            dust_relay_fee: 3_000,
        };
        let pkg = assemble_and_seal_from_offers(
            "regtest",
            2,
            &hex::encode(user_sk.public_key().to_compressed()),
            &offers,
            144,
            policy,
        )
        .unwrap();
        assert!(pkg.vault_address.starts_with("bcrt1q"));
        assert_eq!(pkg.endorsements.len(), 3);

        let vs = VaultScript::compile(
            user_sk.public_key().to_compressed(),
            2,
            vec![
                g1_sk.public_key().to_compressed(),
                g2_sk.public_key().to_compressed(),
                g3_sk.public_key().to_compressed(),
            ],
            144,
        )
        .unwrap();

        let mut dest = vec![0x00, 0x14];
        dest.extend_from_slice(&[0x44u8; 20]);
        let outs = vec![TxOut {
            amount: 40_000,
            script_pubkey: dest.clone(),
        }];

        // Compute sighash so guardians sign the exact BIP-143 digest
        let prev_txid = "ee".repeat(32);
        let inp = TxInput::from_display_txid_hex(&prev_txid, 0, 0xffff_fffe).unwrap();
        let sh = BitcoinTx::new_v2(vec![inp], outs.clone(), 0)
            .bip143_sighash(0, &vs.witness_script, 41_000, SIGHASH_ALL)
            .unwrap();
        let g1_sig = g1_sk.sign_prehash(&sh).unwrap().to_der();
        let g2_sig = g2_sk.sign_prehash(&sh).unwrap().to_der();

        let finalized = finalize_cooperative_spend(
            &vs,
            &user_sk,
            &prev_txid,
            0,
            41_000,
            outs,
            &[
                (g1_sk.public_key().to_compressed(), g1_sig),
                (g2_sk.public_key().to_compressed(), g2_sig),
            ],
        )
        .unwrap();
        assert_eq!(finalized.fee_sats, 1_000);
        assert!(!finalized.raw_tx_hex.is_empty());

        // Finalize BIP-68 CSV recovery transaction
        let rec = finalize_recovery_spend(
            &pkg.backup,
            &vs,
            &user_sk,
            &prev_txid,
            0,
            41_000,
            144,
            vec![TxOut {
                amount: 40_200,
                script_pubkey: dest,
            }],
            2_000,
        )
        .unwrap();
        assert_eq!(rec.fee_sats, 800);
        assert!(!rec.raw_tx_hex.is_empty());
    }
}
