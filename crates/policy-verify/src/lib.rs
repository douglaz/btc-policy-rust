#![forbid(unsafe_code)]

//! Offline Ceremony & Signing-Request Verifier (`btc-policy-verify-rs`).
//!
//! Parity with `btc-policy-lean`'s `btc-policy-verify`:
//! 1. Verifies the five public files of a sealed ceremony:
//!    - `manifest.json` (ceremony hash, threshold `t`, total guardians `n`, CSV blocks, network)
//!    - `policy.json` (`PolicyConfig` bounds & caps)
//!    - `descriptor-backup.json` (strict `WIR-43` schema: `vault_descriptor` + `network`)
//!    - `allowlist.json` (allowlisted destination `scriptPubKey`s + dedicated `escape_script_hex`)
//!    - `guardian-roster.json` (distinct verified guardian `EnrollmentOffer`s with PoP signatures)
//! 2. Validates offline signing requests against the verified ceremony bundle using the
//!    verified Lean `PolicyCore` + `BtcCodec` FFI (`speculative_step`, `dust_threshold`,
//!    `recovery_sequence_matches_lock`, `SPN-26` fee-before-dust, and destination allowlisting),
//!    producing a deterministic machine-readable JSON verification report.

use policy_crypto::ceremony::{verify_enrollment_offer, EnrollmentOffer};
use policy_ffi::{
    dust_threshold, recovery_sequence_matches_lock, Action, PinVerdict, PolicyConfig, PolicyEngine,
    Refusal, TxClass, TxOut,
};
use policy_operator::{
    seal_ceremony, validate_non_mainnet, verify_descriptor_backup_json, CeremonySpec,
    DescriptorBackup,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyManifest {
    pub schema_revision: u32,
    pub network: String,
    pub threshold: usize,
    pub total_guardians: usize,
    pub user_pubkey_hex: String,
    pub recovery_csv_blocks: u32,
    pub ceremony_hash_hex: String,
    pub allowlist_hash_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationAllowlist {
    pub allowed_scripts_hex: Vec<String>,
    pub escape_script_hex: String,
    #[serde(default)]
    pub vault_change_script_hex: Option<String>,
}

impl DestinationAllowlist {
    pub fn canonical_hash_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"btc-policy-rust-allowlist-v2");
        let mut sorted: Vec<String> = self
            .allowed_scripts_hex
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        sorted.sort();
        for s in sorted {
            h.update(s.as_bytes());
            h.push_sep();
        }
        h.update(self.escape_script_hex.to_ascii_lowercase().as_bytes());
        if let Some(ref vc) = self.vault_change_script_hex {
            h.update(b"|");
            h.update(vc.to_ascii_lowercase().as_bytes());
        }
        hex::encode(h.finalize())
    }
}

trait HashSep {
    fn push_sep(&mut self);
}
impl HashSep for Sha256 {
    fn push_sep(&mut self) {
        self.update(b"\n");
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianRoster {
    pub guardians: Vec<EnrollmentOffer>,
}

/// Complete five-file public ceremony bundle checked offline by `btc-policy-verify-rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicCeremonyBundle {
    pub manifest: CeremonyManifest,
    pub policy: PolicyConfig,
    pub backup: DescriptorBackup,
    pub allowlist: DestinationAllowlist,
    pub roster: GuardianRoster,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub ok: bool,
    pub checks_passed: Vec<String>,
    pub errors: Vec<String>,
    pub refusal: Option<Refusal>,
}

impl VerificationReport {
    fn pass(checks_passed: Vec<String>) -> Self {
        Self {
            ok: true,
            checks_passed,
            errors: Vec::new(),
            refusal: None,
        }
    }

    fn fail(checks_passed: Vec<String>, errors: Vec<String>, refusal: Option<Refusal>) -> Self {
        Self {
            ok: false,
            checks_passed,
            errors,
            refusal,
        }
    }
}

/// Load the 5 public ceremony files from a directory (`manifest.json`, `policy.json`,
/// `descriptor-backup.json`, `allowlist.json`, `guardian-roster.json`).
pub fn load_ceremony_dir(dir: impl AsRef<Path>) -> Result<PublicCeremonyBundle, String> {
    let dir = dir.as_ref();
    let read_f = |name: &str| {
        policy_fed::rev5::read_public_file(&dir.join(name), policy_fed::rev5::MAX_BODY)
            .map_err(|e| format!("read {name}: {e}"))
    };
    let manifest: CeremonyManifest =
        serde_json::from_str(&read_f("manifest.json")?).map_err(|e| format!("manifest.json: {e}"))?;
    let policy: PolicyConfig =
        serde_json::from_str(&read_f("policy.json")?).map_err(|e| format!("policy.json: {e}"))?;
    let backup = verify_descriptor_backup_json(&read_f("descriptor-backup.json")?)
        .map_err(|e| format!("descriptor-backup.json: {e}"))?;
    let allowlist: DestinationAllowlist = serde_json::from_str(&read_f("allowlist.json")?)
        .map_err(|e| format!("allowlist.json: {e}"))?;
    let roster: GuardianRoster = serde_json::from_str(&read_f("guardian-roster.json")?)
        .map_err(|e| format!("guardian-roster.json: {e}"))?;
    Ok(PublicCeremonyBundle {
        manifest,
        policy,
        backup,
        allowlist,
        roster,
    })
}

/// Independently verify all 5 public files of a sealed ceremony offline.
pub fn verify_ceremony_bundle(bundle: &PublicCeremonyBundle) -> VerificationReport {
    let mut passed = Vec::new();
    let mut errors = Vec::new();

    if bundle.manifest.schema_revision != 5 {
        errors.push(format!(
            "unsupported schema_revision {} (expected 5)",
            bundle.manifest.schema_revision
        ));
    } else {
        passed.push("schema_revision == 5".into());
    }

    if let Err(e) = validate_non_mainnet(&bundle.manifest.network) {
        errors.push(format!("manifest network invalid: {e}"));
    } else if !bundle
        .manifest
        .network
        .eq_ignore_ascii_case(&bundle.backup.network)
    {
        errors.push("manifest.network disagrees with descriptor-backup.json network".into());
    } else {
        passed.push("network non-mainnet & matches WIR-43 backup".into());
    }

    if bundle.roster.guardians.len() != bundle.manifest.total_guardians {
        errors.push(format!(
            "guardian roster length {} != manifest.total_guardians {}",
            bundle.roster.guardians.len(),
            bundle.manifest.total_guardians
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut verified_pks = Vec::new();
    for g in &bundle.roster.guardians {
        if !seen_ids.insert(g.node_id) {
            errors.push(format!("duplicate guardian node_id {}", g.node_id));
            continue;
        }
        match verify_enrollment_offer(g) {
            Ok(pk) => verified_pks.push(hex::encode(pk)),
            Err(e) => errors.push(format!("guardian {} PoP invalid: {e}", g.node_id)),
        }
    }
    if errors.is_empty() {
        passed.push(format!("all {} guardian PoP signatures verified", verified_pks.len()));
    }

    // Recompute canonical sealed ceremony & WIR-43 vault_descriptor independently.
    let spec = CeremonySpec {
        network: bundle.manifest.network.clone(),
        threshold: bundle.manifest.threshold,
        user_pubkey_hex: bundle.manifest.user_pubkey_hex.clone(),
        guardian_pubkeys_hex: verified_pks,
        recovery_csv_blocks: bundle.manifest.recovery_csv_blocks,
        policy: bundle.policy,
    };
    match seal_ceremony(&spec) {
        Ok(recomputed) => {
            if recomputed.vault_descriptor != bundle.backup.vault_descriptor {
                errors.push("recomputed vault_descriptor disagrees with descriptor-backup.json".into());
            } else {
                passed.push("WIR-43 vault_descriptor matches recomputed ceremony".into());
            }
            if !recomputed
                .ceremony_hash_hex
                .eq_ignore_ascii_case(&bundle.manifest.ceremony_hash_hex)
            {
                errors.push("recomputed ceremony_hash_hex disagrees with manifest.json".into());
            } else {
                passed.push("ceremony_hash_hex verified".into());
            }
        }
        Err(e) => errors.push(format!("ceremony spec invalid: {e}")),
    }

    // Verify allowlist hash & script syntax
    let al_hash = bundle.allowlist.canonical_hash_hex();
    if !al_hash.eq_ignore_ascii_case(&bundle.manifest.allowlist_hash_hex) {
        errors.push("allowlist_hash_hex disagrees with allowlist.json".into());
    } else {
        passed.push("allowlist_hash_hex verified".into());
    }
    if hex::decode(&bundle.allowlist.escape_script_hex)
        .map(|b| b.is_empty())
        .unwrap_or(true)
    {
        errors.push("escape_script_hex must be valid non-empty hex".into());
    } else {
        passed.push("escape_script_hex well-formed".into());
    }

    if errors.is_empty() {
        VerificationReport::pass(passed)
    } else {
        VerificationReport::fail(passed, errors, Some(Refusal::InvalidShape))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineSignOutput {
    pub amount: u64,
    pub script_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineSignRequest {
    pub txid_hex: String,
    pub tx_class: TxClass,
    pub outputs: Vec<OfflineSignOutput>,
    pub fee: u64,
    pub now: u64,
    #[serde(default)]
    pub recovery_nsequence: Option<u32>,
}

/// Offline validation of a signing request against a verified 5-file ceremony bundle.
/// Enforces SPN-26 fee-before-dust, Core script-specific dust via Lean `BtcCodec`,
/// Hot allowlist / Escape destination binding, optional BIP-68 CSV locktime, and
/// Lean `PolicyEngine::speculative_step`.
pub fn validate_signing_request(
    bundle: &PublicCeremonyBundle,
    req: &OfflineSignRequest,
) -> VerificationReport {
    let mut passed = Vec::new();
    let cer = verify_ceremony_bundle(bundle);
    if !cer.ok {
        return cer;
    }
    passed.push("ceremony bundle verified".into());

    // SPN-26: fee cap BEFORE shape/dust/destination checks
    if req.fee > bundle.policy.max_fee_sats {
        return VerificationReport::fail(
            passed,
            vec![format!(
                "fee {} exceeds max_fee_sats {}",
                req.fee, bundle.policy.max_fee_sats
            )],
            Some(Refusal::FeeCapExceeded),
        );
    }
    passed.push("SPN-26 fee cap OK".into());

    let txid = match hex::decode(&req.txid_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => {
            return VerificationReport::fail(
                passed,
                vec!["txid_hex must be 32 bytes hex".into()],
                Some(Refusal::InvalidShape),
            );
        }
    };

    if req.outputs.is_empty() {
        return VerificationReport::fail(
            passed,
            vec!["outputs must be non-empty".into()],
            Some(Refusal::InvalidShape),
        );
    }

    let mut allowed_set: BTreeSet<String> = bundle
        .allowlist
        .allowed_scripts_hex
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if let Some(ref vc) = bundle.allowlist.vault_change_script_hex {
        allowed_set.insert(vc.to_ascii_lowercase());
    }
    let escape_norm = bundle.allowlist.escape_script_hex.to_ascii_lowercase();

    let mut tx_outs = Vec::with_capacity(req.outputs.len());
    for (idx, o) in req.outputs.iter().enumerate() {
        let spk = match hex::decode(&o.script_hex) {
            Ok(b) => b,
            Err(_) => {
                return VerificationReport::fail(
                    passed,
                    vec![format!("output {idx}: invalid script_hex")],
                    Some(Refusal::InvalidShape),
                );
            }
        };
        let norm_hex = o.script_hex.to_ascii_lowercase();
        match req.tx_class {
            TxClass::Hot => {
                if !allowed_set.is_empty() && !allowed_set.contains(&norm_hex) {
                    return VerificationReport::fail(
                        passed,
                        vec![format!("output {idx}: script not in destination allowlist")],
                        Some(Refusal::InvalidShape),
                    );
                }
            }
            TxClass::Escape => {
                if norm_hex != escape_norm {
                    return VerificationReport::fail(
                        passed,
                        vec![format!("output {idx}: Escape output must pay committed escape_script_hex")],
                        Some(Refusal::InvalidShape),
                    );
                }
            }
            TxClass::Refresh => {
                if let Some(ref vc) = bundle.allowlist.vault_change_script_hex {
                    if !norm_hex.eq_ignore_ascii_case(vc) {
                        return VerificationReport::fail(
                            passed,
                            vec![format!("output {idx}: Refresh output must return to vault script")],
                            Some(Refusal::InvalidShape),
                        );
                    }
                }
            }
        }
        match dust_threshold(&spk) {
            Ok(floor) if o.amount < floor => {
                return VerificationReport::fail(
                    passed,
                    vec![format!(
                        "output {idx}: amount {} below Core dust floor {floor}",
                        o.amount
                    )],
                    Some(Refusal::DustOutput),
                );
            }
            Err(e) => {
                return VerificationReport::fail(
                    passed,
                    vec![format!("Lean dust_threshold FFI error: {e}")],
                    Some(Refusal::InvalidShape),
                );
            }
            Ok(_) => {}
        }
        tx_outs.push(TxOut {
            amount: o.amount,
            script_pubkey: spk,
        });
    }
    passed.push("destination allowlist & Lean Core dust checks OK".into());

    if let Some(nseq) = req.recovery_nsequence {
        match recovery_sequence_matches_lock(bundle.manifest.recovery_csv_blocks, nseq) {
            Ok(true) => passed.push("Lean BIP-68 recovery nSequence OK".into()),
            Ok(false) => {
                return VerificationReport::fail(
                    passed,
                    vec![format!(
                        "recovery nSequence {nseq} does not satisfy csv_blocks {}",
                        bundle.manifest.recovery_csv_blocks
                    )],
                    Some(Refusal::InvalidShape),
                );
            }
            Err(e) => {
                return VerificationReport::fail(
                    passed,
                    vec![format!("Lean recovery lock FFI error: {e}")],
                    Some(Refusal::InvalidShape),
                );
            }
        }
    }

    // Final authoritative check in verified Lean PolicyEngine via speculative_step
    let engine = match PolicyEngine::new(bundle.policy) {
        Ok(e) => e,
        Err(e) => {
            return VerificationReport::fail(
                passed,
                vec![format!("PolicyEngine init failed: {e}")],
                Some(Refusal::InvalidShape),
            );
        }
    };
    match engine.speculative_step(&Action::SignRequest {
        txid,
        tx_class: req.tx_class,
        outputs: tx_outs,
        fee: req.fee,
        verdict: PinVerdict::Normal,
        now: req.now,
    }) {
        Ok(reply) if reply.obs.accepted => {
            passed.push("Lean PolicyCore speculative_step ACCEPTED".into());
            VerificationReport::pass(passed)
        }
        Ok(reply) => VerificationReport::fail(
            passed,
            vec![format!("Lean PolicyCore refused: {:?}", reply.obs.refusal)],
            Some(reply.obs.refusal),
        ),
        Err(e) => VerificationReport::fail(
            passed,
            vec![format!("Lean FFI step error: {e}")],
            Some(Refusal::InvalidShape),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy_crypto::ceremony::create_enrollment_offer;
    use policy_crypto::secp256k1::SecretKey;

    fn sk(v: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = v;
        SecretKey::from_bytes(&b).unwrap()
    }

    fn sample_bundle() -> (PublicCeremonyBundle, String, String) {
        let user_sk = sk(41);
        let g1 = sk(42);
        let g2 = sk(43);
        let g3 = sk(44);
        let offers = vec![
            create_enrollment_offer(1, &g1, &[1u8; 32]).unwrap(),
            create_enrollment_offer(2, &g2, &[2u8; 32]).unwrap(),
            create_enrollment_offer(3, &g3, &[3u8; 32]).unwrap(),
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
        let allowed = hex::encode([vec![0x00, 0x14], vec![0x11u8; 20]].concat());
        let escape = hex::encode([vec![0x00, 0x20], vec![0x22u8; 32]].concat());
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
        (
            PublicCeremonyBundle {
                manifest,
                policy,
                backup: sealed.descriptor_backup(),
                allowlist,
                roster: GuardianRoster { guardians: offers },
            },
            allowed,
            escape,
        )
    }

    #[test]
    fn offline_verifier_checks_ceremony_allowlist_escape_and_spn26() {
        let (bundle, allowed, escape) = sample_bundle();
        let r = verify_ceremony_bundle(&bundle);
        assert!(r.ok, "bundle errors: {:?}", r.errors);

        // Allowed Hot spend -> PASS
        let ok_req = OfflineSignRequest {
            txid_hex: "aa".repeat(32),
            tx_class: TxClass::Hot,
            outputs: vec![OfflineSignOutput {
                amount: 10_000,
                script_hex: allowed.clone(),
            }],
            fee: 500,
            now: 1000,
            recovery_nsequence: None,
        };
        assert!(validate_signing_request(&bundle, &ok_req).ok);

        // Unallowlisted destination -> FAIL
        let unallow = OfflineSignRequest {
            outputs: vec![OfflineSignOutput {
                amount: 10_000,
                script_hex: hex::encode([vec![0x00, 0x14], vec![0x99u8; 20]].concat()),
            }],
            ..ok_req.clone()
        };
        assert!(!validate_signing_request(&bundle, &unallow).ok);

        // Escape to committed escape_script_hex -> PASS; Escape to Hot allowlist -> FAIL
        let esc_ok = OfflineSignRequest {
            tx_class: TxClass::Escape,
            outputs: vec![OfflineSignOutput {
                amount: 10_000,
                script_hex: escape,
            }],
            ..ok_req.clone()
        };
        assert!(validate_signing_request(&bundle, &esc_ok).ok);
        let esc_bad = OfflineSignRequest {
            tx_class: TxClass::Escape,
            outputs: vec![OfflineSignOutput {
                amount: 10_000,
                script_hex: allowed,
            }],
            ..ok_req
        };
        assert!(!validate_signing_request(&bundle, &esc_bad).ok);
    }
}
