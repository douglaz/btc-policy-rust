//! Full cryptographic end-to-end test:
//! Guardian PoP enrollment -> VaultScript P2WSH compilation -> Bech32 regtest address ->
//! Verified Lean 4 BIP-143 sighash -> real secp256k1 RFC 6979 low-S DER signing by User + 2-of-3
//! Guardians -> P2WSH cooperative witness stack & BIP-68 CSV recovery witness stack assembly.

use policy_btc::tx::{BitcoinTx, TxInput, SIGHASH_ALL};
use policy_btc::vault_script::VaultScript;
use policy_crypto::ceremony::{
    create_echo_restore, create_enrollment_offer, verify_echo_restore, verify_enrollment_offer,
    EndorsementBundle,
};
use policy_crypto::secp256k1::{EcdsaSignature, PublicKey, SecretKey};
use policy_ffi::{recovery_sequence_matches_lock, PolicyConfig, TxOut};
use policy_operator::{seal_ceremony, verify_descriptor_backup_json, CeremonySpec};

fn sk_from_u8(v: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = v;
    SecretKey::from_bytes(&b).unwrap()
}

#[test]
fn end_to_end_ceremony_p2wsh_bip143_signing_and_recovery_witness() {
    let user_sk = sk_from_u8(10);
    let g1_sk = sk_from_u8(11);
    let g2_sk = sk_from_u8(12);
    let g3_sk = sk_from_u8(13);

    // 1. Guardian PoP enrollment offers verified before ceremony assembly
    let offers = vec![
        create_enrollment_offer(1, &g1_sk, &[0x11; 32]).unwrap(),
        create_enrollment_offer(2, &g2_sk, &[0x22; 32]).unwrap(),
        create_enrollment_offer(3, &g3_sk, &[0x33; 32]).unwrap(),
    ];
    let mut guardian_pks = Vec::new();
    let mut guardian_pks_hex = Vec::new();
    for o in &offers {
        let pk = verify_enrollment_offer(o).unwrap();
        guardian_pks.push(pk);
        guardian_pks_hex.push(hex::encode(pk));
    }

    // 2. Seal ceremony & verify strict WIR-43 descriptor-backup.json
    let policy = PolicyConfig {
        hot_max_tx: 50_000,
        hot_max_window: 100_000,
        hot_window_secs: 3_600,
        max_fee_sats: 5_000,
        hold_secs: 600,
        duress_delay_secs: 1_800,
        dust_relay_fee: 3_000,
    };
    let sealed = seal_ceremony(&CeremonySpec {
        network: "regtest".into(),
        threshold: 2,
        user_pubkey_hex: hex::encode(user_sk.public_key().to_compressed()),
        guardian_pubkeys_hex: guardian_pks_hex,
        recovery_csv_blocks: 144,
        policy,
    })
    .unwrap();
    let backup_json = serde_json::to_string(&sealed.descriptor_backup()).unwrap();
    let verified_backup = verify_descriptor_backup_json(&backup_json).unwrap();
    assert_eq!(verified_backup.vault_descriptor, sealed.vault_descriptor);

    // 3. Echo-restore attestation check for Guardian 1
    let bundle = EndorsementBundle {
        node_id: 1,
        ceremony_hash_hex: sealed.ceremony_hash_hex.clone(),
        vault_descriptor: sealed.vault_descriptor.clone(),
        expected_pubkey_hex: offers[0].pubkey_hex.clone(),
    };
    let echo = create_echo_restore(&bundle, &g1_sk).unwrap();
    verify_echo_restore(&bundle, &echo).unwrap();

    // 4. Compile real P2WSH VaultScript & Bech32 regtest address
    let vs = VaultScript::compile(
        user_sk.public_key().to_compressed(),
        2,
        guardian_pks.clone(),
        144,
    )
    .unwrap();
    let vault_addr = vs.bech32_address("regtest").unwrap();
    assert!(vault_addr.starts_with("bcrt1q"));

    // 5. Build real Hot spend tx, compute verified Lean 4 BIP-143 sighash, sign with User + G1 + G3
    let mut dest_p2wpkh = vec![0x00, 0x14];
    dest_p2wpkh.extend_from_slice(&[0x55; 20]);
    let inp = TxInput::from_display_txid_hex(&"f0".repeat(32), 0, 0xffff_fffe).unwrap();
    let mut hot_tx = BitcoinTx::new_v2(
        vec![inp],
        vec![TxOut {
            amount: 40_000,
            script_pubkey: dest_p2wpkh.clone(),
        }],
        0,
    );
    hot_tx.validate_outputs_above_dust().unwrap();
    let sighash = hot_tx
        .bip143_sighash(0, &vs.witness_script, 41_000, SIGHASH_ALL)
        .unwrap();

    let user_sig = user_sk.sign_prehash(&sighash).unwrap();
    let g1_sig = g1_sk.sign_prehash(&sighash).unwrap();
    let g3_sig = g3_sk.sign_prehash(&sighash).unwrap();

    // Verify all 3 signatures independently against compressed pubkeys & low-S
    for (pk_bytes, sig) in [
        (user_sk.public_key().to_compressed(), user_sig),
        (g1_sk.public_key().to_compressed(), g1_sig),
        (g3_sk.public_key().to_compressed(), g3_sig),
    ] {
        assert!(sig.is_low_s());
        let pk = PublicKey::from_compressed(&pk_bytes).unwrap();
        let parsed = EcdsaSignature::from_der(&sig.to_der()).unwrap();
        assert!(pk.verify_prehash(&sighash, &parsed));
    }

    // Assemble cooperative P2WSH witness stack (IF branch)
    hot_tx.inputs[0].witness = vs
        .assemble_cooperative_witness(
            &user_sig.to_der(),
            &[
                (g3_sk.public_key().to_compressed(), g3_sig.to_der()),
                (g1_sk.public_key().to_compressed(), g1_sig.to_der()),
            ],
            SIGHASH_ALL as u8,
        )
        .unwrap();
    assert!(hot_tx.has_witness());
    assert!(hot_tx.serialize_wire().len() > hot_tx.serialize_legacy().len());

    // 6. Build BIP-68 CSV Recovery tx (ELSE branch) verified by Lean recovery_sequence_matches_lock
    assert!(recovery_sequence_matches_lock(144, 144).unwrap());
    let rec_inp = TxInput::from_display_txid_hex(&"f0".repeat(32), 0, 144).unwrap();
    let mut rec_tx = BitcoinTx::new_v2(
        vec![rec_inp],
        vec![TxOut {
            amount: 40_500,
            script_pubkey: dest_p2wpkh,
        }],
        0,
    );
    let rec_sighash = rec_tx
        .bip143_sighash(0, &vs.witness_script, 41_000, SIGHASH_ALL)
        .unwrap();
    let rec_user_sig = user_sk.sign_prehash(&rec_sighash).unwrap();
    rec_tx.inputs[0].witness = vs.assemble_recovery_witness(&rec_user_sig.to_der(), SIGHASH_ALL as u8);
    assert_eq!(rec_tx.inputs[0].witness.len(), 3);
    assert!(rec_tx.has_witness());
}
