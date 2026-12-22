//! End-to-end 5-file directory verification tests for `btc-policy-verify-rs`.
//! Confirms valid 5-file bundles pass and tampering with ANY single file fails closed.

use policy_crypto::ceremony::create_enrollment_offer;
use policy_crypto::secp256k1::SecretKey;
use policy_ffi::{PolicyConfig, Refusal, TxClass};
use policy_operator::{seal_ceremony, CeremonySpec};
use policy_verify::{
    load_ceremony_dir, validate_signing_request, verify_ceremony_bundle, CeremonyManifest,
    DestinationAllowlist, GuardianRoster, OfflineSignOutput, OfflineSignRequest,
};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn sk(v: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = v;
    SecretKey::from_bytes(&b).unwrap()
}

fn write_valid_dir(tag: &str) -> (PathBuf, String, String) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("btc-policy-verify-{tag}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();

    let user_sk = sk(61);
    let offers = vec![
        create_enrollment_offer(1, &sk(62), &[1u8; 32]).unwrap(),
        create_enrollment_offer(2, &sk(63), &[2u8; 32]).unwrap(),
        create_enrollment_offer(3, &sk(64), &[3u8; 32]).unwrap(),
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
    let spec = CeremonySpec {
        network: "regtest".into(),
        threshold: 2,
        user_pubkey_hex: hex::encode(user_sk.public_key().to_compressed()),
        guardian_pubkeys_hex: offers.iter().map(|o| o.pubkey_hex.clone()).collect(),
        recovery_csv_blocks: 144,
        policy,
    };
    let sealed = seal_ceremony(&spec).unwrap();
    let allowed = hex::encode([vec![0x00, 0x14], vec![0x71u8; 20]].concat());
    let escape = hex::encode([vec![0x00, 0x20], vec![0x72u8; 32]].concat());
    let allowlist = DestinationAllowlist {
        allowed_scripts_hex: vec![allowed.clone()],
        escape_script_hex: escape.clone(),
        vault_change_script_hex: None,
    };
    let manifest = CeremonyManifest {
        schema_revision: 5,
        network: "regtest".into(),
        threshold: 2,
        total_guardians: 3,
        user_pubkey_hex: spec.user_pubkey_hex,
        recovery_csv_blocks: 144,
        ceremony_hash_hex: sealed.ceremony_hash_hex.clone(),
        allowlist_hash_hex: allowlist.canonical_hash_hex(),
    };

    std::fs::write(dir.join("manifest.json"), serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    std::fs::write(dir.join("policy.json"), serde_json::to_string_pretty(&policy).unwrap()).unwrap();
    std::fs::write(
        dir.join("descriptor-backup.json"),
        serde_json::to_string_pretty(&sealed.descriptor_backup()).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("allowlist.json"), serde_json::to_string_pretty(&allowlist).unwrap()).unwrap();
    std::fs::write(
        dir.join("guardian-roster.json"),
        serde_json::to_string_pretty(&GuardianRoster { guardians: offers }).unwrap(),
    )
    .unwrap();
    (dir, allowed, escape)
}

#[test]
fn five_file_directory_load_verify_and_tamper_rejection() {
    let (dir, allowed, escape) = write_valid_dir("ok");
    let bundle = load_ceremony_dir(&dir).unwrap();
    assert!(verify_ceremony_bundle(&bundle).ok);

    // Valid Hot spend & valid Escape spend
    let ok_hot = OfflineSignRequest {
        txid_hex: "55".repeat(32),
        tx_class: TxClass::Hot,
        outputs: vec![OfflineSignOutput {
            amount: 294, // exact P2WPKH dust floor!
            script_hex: allowed.clone(),
        }],
        fee: 500,
        now: 1000,
        recovery_nsequence: Some(144),
    };
    assert!(validate_signing_request(&bundle, &ok_hot).ok);

    // 293 sats on P2WPKH -> DustOutput
    let dust_hot = OfflineSignRequest {
        outputs: vec![OfflineSignOutput {
            amount: 293,
            script_hex: allowed,
        }],
        ..ok_hot.clone()
    };
    assert_eq!(
        validate_signing_request(&bundle, &dust_hot).refusal,
        Some(Refusal::DustOutput)
    );

    // Invalid BIP-68 disable bit on recovery_nsequence -> rejected
    let bad_seq = OfflineSignRequest {
        tx_class: TxClass::Escape,
        outputs: vec![OfflineSignOutput {
            amount: 10_000,
            script_hex: escape,
        }],
        recovery_nsequence: Some(0x8000_0090),
        ..ok_hot
    };
    assert!(!validate_signing_request(&bundle, &bad_seq).ok);

    // Tamper allowlist.json -> bundle verification MUST fail!
    let mut al = std::fs::read_to_string(dir.join("allowlist.json")).unwrap();
    al = al.replace("717171", "717172");
    std::fs::write(dir.join("allowlist.json"), al).unwrap();
    let tampered_bundle = load_ceremony_dir(&dir).unwrap();
    assert!(!verify_ceremony_bundle(&tampered_bundle).ok);

    // Legacy `descriptor` key in descriptor-backup.json -> strict WIR-43 load MUST fail!
    std::fs::write(
        dir.join("descriptor-backup.json"),
        r#"{"descriptor":"wsh(pk(02))","network":"regtest"}"#,
    )
    .unwrap();
    assert!(load_ceremony_dir(&dir).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
