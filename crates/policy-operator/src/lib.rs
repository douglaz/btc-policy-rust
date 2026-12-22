#![forbid(unsafe_code)]

//! Protocol v2 Operator Ceremony, WIR-43 Descriptor Backup, Spend/Refresh/Escape Pre-Validation,
//! and Timelocked Recovery Kit (`btc-policy-operator-rs`).
//!
//! Parity targets with `btc-policy-lean`:
//! - Strict V9 mainnet refusal gate on all non-approved networks.
//! - WIR-43 checked `descriptor-backup.json` schema (`vault_descriptor` + `network` strictly).
//! - Deterministic ceremony bundle sealing (`CeremonySpec -> SealedCeremony`).
//! - BIP-68 CSV `nSequence` validation (`recovery_sequence_matches_lock`) matching Lean `PolicyCore`.
//! - Core script-specific dust & fee-cap pre-validation before broadcasting to guardians.

use policy_ffi::{dust_threshold, PolicyConfig, TxOut};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorError {
    MainnetRefused,
    InvalidNetwork(String),
    InvalidCeremony(String),
    InvalidBackup(String),
    InvalidRecoverySequence { required_csv: u32, got_nsequence: u32 },
    FeeExceedsCap { fee: u64, cap: u64 },
    DustOutput { index: usize, amount: u64, floor: u64 },
    Io(String),
    Ffi(String),
}

impl std::fmt::Display for OperatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for OperatorError {}

/// Validate network string and enforce the V9 mainnet refusal gate.
pub fn validate_non_mainnet(network: &str) -> Result<String, OperatorError> {
    let norm = network.trim().to_ascii_lowercase();
    match norm.as_str() {
        "mainnet" | "bitcoin" | "main" => Err(OperatorError::MainnetRefused),
        "regtest" | "signet" | "testnet" | "testnet4" => Ok(norm),
        _ => Err(OperatorError::InvalidNetwork(network.to_string())),
    }
}

/// Ceremony input specification assembled before sealing the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonySpec {
    pub network: String,
    pub threshold: usize,
    pub user_pubkey_hex: String,
    pub guardian_pubkeys_hex: Vec<String>,
    pub recovery_csv_blocks: u32,
    pub policy: PolicyConfig,
}

/// Sealed immutable ceremony artifact persisted at vault setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedCeremony {
    pub network: String,
    pub threshold: usize,
    pub total_guardians: usize,
    pub recovery_csv_blocks: u32,
    pub vault_descriptor: String,
    pub ceremony_hash_hex: String,
    pub policy: PolicyConfig,
}

/// WIR-43 canonical `descriptor-backup.json` schema (`vault_descriptor` + `network` strictly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescriptorBackup {
    pub vault_descriptor: String,
    pub network: String,
}

/// Seal a ceremony specification deterministically and derive its canonical `wsh(...)` descriptor.
pub fn seal_ceremony(spec: &CeremonySpec) -> Result<SealedCeremony, OperatorError> {
    let network = validate_non_mainnet(&spec.network)?;
    let n = spec.guardian_pubkeys_hex.len();
    if spec.threshold == 0 || spec.threshold > n {
        return Err(OperatorError::InvalidCeremony(
            "threshold must satisfy 1 <= t <= n".into(),
        ));
    }
    if spec.recovery_csv_blocks == 0 || spec.recovery_csv_blocks > 65_535 {
        return Err(OperatorError::InvalidCeremony(
            "recovery_csv_blocks must be in 1..=65535".into(),
        ));
    }
    validate_compressed_pubkey(&spec.user_pubkey_hex)?;
    let mut unique_keys = BTreeSet::new();
    unique_keys.insert(spec.user_pubkey_hex.to_ascii_lowercase());
    let mut sorted_guardians = Vec::with_capacity(n);
    for pk in &spec.guardian_pubkeys_hex {
        validate_compressed_pubkey(pk)?;
        let low = pk.to_ascii_lowercase();
        if !unique_keys.insert(low.clone()) {
            return Err(OperatorError::InvalidCeremony(
                "duplicate public key across user/guardians".into(),
            ));
        }
        sorted_guardians.push(low);
    }
    sorted_guardians.sort();

    let guardian_list = sorted_guardians.join(",");
    let vault_descriptor = format!(
        "wsh(or_d(and_v(v:pk({}),multi({},{})),and_v(v:pk({}),older({}))))",
        spec.user_pubkey_hex.to_ascii_lowercase(),
        spec.threshold,
        guardian_list,
        spec.user_pubkey_hex.to_ascii_lowercase(),
        spec.recovery_csv_blocks
    );

    let mut hasher = Sha256::new();
    hasher.update(b"btc-policy-rust-ceremony-v2");
    hasher.update(network.as_bytes());
    hasher.update(vault_descriptor.as_bytes());
    hasher.update(
        serde_json::to_vec(&spec.policy)
            .map_err(|e| OperatorError::InvalidCeremony(e.to_string()))?,
    );
    let ceremony_hash_hex = hex::encode(hasher.finalize());

    Ok(SealedCeremony {
        network,
        threshold: spec.threshold,
        total_guardians: n,
        recovery_csv_blocks: spec.recovery_csv_blocks,
        vault_descriptor,
        ceremony_hash_hex,
        policy: spec.policy,
    })
}

impl SealedCeremony {
    pub fn descriptor_backup(&self) -> DescriptorBackup {
        DescriptorBackup {
            vault_descriptor: self.vault_descriptor.clone(),
            network: self.network.clone(),
        }
    }
}

/// Strictly parse and validate a WIR-43 `descriptor-backup.json` document.
pub fn verify_descriptor_backup_json(raw_json: &str) -> Result<DescriptorBackup, OperatorError> {
    let backup: DescriptorBackup = serde_json::from_str(raw_json)
        .map_err(|e| OperatorError::InvalidBackup(format!("WIR-43 schema violation: {e}")))?;
    validate_non_mainnet(&backup.network)?;
    if !backup.vault_descriptor.starts_with("wsh(") || !backup.vault_descriptor.ends_with(')') {
        return Err(OperatorError::InvalidBackup(
            "vault_descriptor must be a canonical wsh(...) descriptor".into(),
        ));
    }
    Ok(backup)
}

pub fn verify_descriptor_backup_file(path: impl AsRef<Path>) -> Result<DescriptorBackup, OperatorError> {
    let text = std::fs::read_to_string(path).map_err(|e| OperatorError::Io(e.to_string()))?;
    verify_descriptor_backup_json(&text)
}

/// BIP-68 block-based relative locktime check matching Lean `PolicyCore.recoverySequenceMatchesLock`.
pub fn recovery_sequence_matches_lock(csv_blocks: u32, n_sequence: u32) -> bool {
    let disable_bit = (n_sequence >> 31) & 1;
    let type_bit = (n_sequence >> 22) & 1;
    let masked = n_sequence & 0xffff;
    disable_bit == 0 && type_bit == 0 && masked >= csv_blocks
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPlan {
    pub network: String,
    pub vault_descriptor: String,
    pub csv_blocks: u32,
    pub n_sequence: u32,
    pub fee_sats: u64,
    pub total_outflow_sats: u64,
    pub output_count: usize,
}

/// Pre-validate and construct a timelocked Recovery plan against WIR-43 backup,
/// BIP-68 CSV locktime, `--max-child-fee` cap, and Lean Core script-specific dust rules.
pub fn plan_recovery(
    backup: &DescriptorBackup,
    csv_blocks: u32,
    n_sequence: u32,
    outputs: &[TxOut],
    fee_sats: u64,
    max_child_fee_sats: u64,
) -> Result<RecoveryPlan, OperatorError> {
    let network = validate_non_mainnet(&backup.network)?;
    if !recovery_sequence_matches_lock(csv_blocks, n_sequence) {
        return Err(OperatorError::InvalidRecoverySequence {
            required_csv: csv_blocks,
            got_nsequence: n_sequence,
        });
    }
    if fee_sats > max_child_fee_sats {
        return Err(OperatorError::FeeExceedsCap {
            fee: fee_sats,
            cap: max_child_fee_sats,
        });
    }
    if outputs.is_empty() {
        return Err(OperatorError::InvalidCeremony(
            "recovery plan requires at least one output".into(),
        ));
    }
    let mut total_outflow = 0u64;
    for (idx, out) in outputs.iter().enumerate() {
        let floor =
            dust_threshold(&out.script_pubkey).map_err(|e| OperatorError::Ffi(e.to_string()))?;
        if out.amount < floor {
            return Err(OperatorError::DustOutput {
                index: idx,
                amount: out.amount,
                floor,
            });
        }
        total_outflow = total_outflow
            .checked_add(out.amount)
            .ok_or_else(|| OperatorError::InvalidCeremony("outflow overflow".into()))?;
    }
    Ok(RecoveryPlan {
        network,
        vault_descriptor: backup.vault_descriptor.clone(),
        csv_blocks,
        n_sequence,
        fee_sats,
        total_outflow_sats: total_outflow,
        output_count: outputs.len(),
    })
}

/// Operator-side pre-flight check before sending a spend/refresh/escape to guardians (`test-sign`).
pub fn prevalidate_spend_request(
    policy: &PolicyConfig,
    outputs: &[TxOut],
    fee_sats: u64,
) -> Result<u64, OperatorError> {
    // SPN-26 ordering: check fee cap BEFORE dust/shape checks.
    if fee_sats > policy.max_fee_sats {
        return Err(OperatorError::FeeExceedsCap {
            fee: fee_sats,
            cap: policy.max_fee_sats,
        });
    }
    if outputs.is_empty() {
        return Err(OperatorError::InvalidCeremony(
            "spend requires at least one output".into(),
        ));
    }
    let mut outflow = 0u64;
    for (idx, out) in outputs.iter().enumerate() {
        let floor =
            dust_threshold(&out.script_pubkey).map_err(|e| OperatorError::Ffi(e.to_string()))?;
        if out.amount < floor {
            return Err(OperatorError::DustOutput {
                index: idx,
                amount: out.amount,
                floor,
            });
        }
        outflow = outflow
            .checked_add(out.amount)
            .ok_or_else(|| OperatorError::InvalidCeremony("outflow overflow".into()))?;
    }
    Ok(outflow)
}

fn validate_compressed_pubkey(pk_hex: &str) -> Result<(), OperatorError> {
    let bytes = hex::decode(pk_hex)
        .map_err(|_| OperatorError::InvalidCeremony("invalid hex pubkey".into()))?;
    if bytes.len() != 33 || (bytes[0] != 0x02 && bytes[0] != 0x03) {
        return Err(OperatorError::InvalidCeremony(
            "expected 33-byte compressed secp256k1 pubkey".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> PolicyConfig {
        PolicyConfig {
            hot_max_tx: 50_000,
            hot_max_window: 100_000,
            hot_window_secs: 3_600,
            max_fee_sats: 5_000,
            hold_secs: 600,
            duress_delay_secs: 3_600,
            dust_relay_fee: 3_000,
        }
    }

    fn pk(prefix: u8, fill: u8) -> String {
        let mut b = [fill; 33];
        b[0] = prefix;
        hex::encode(b)
    }

    #[test]
    fn ceremony_seal_and_wir43_backup_strict_schema() {
        let spec = CeremonySpec {
            network: "regtest".into(),
            threshold: 2,
            user_pubkey_hex: pk(0x02, 0x10),
            guardian_pubkeys_hex: vec![pk(0x03, 0x30), pk(0x02, 0x20), pk(0x03, 0x40)],
            recovery_csv_blocks: 144,
            policy: sample_policy(),
        };
        let sealed = seal_ceremony(&spec).unwrap();
        assert_eq!(sealed.threshold, 2);
        assert_eq!(sealed.total_guardians, 3);
        assert!(sealed.vault_descriptor.contains("older(144)"));

        let backup = sealed.descriptor_backup();
        let json = serde_json::to_string(&backup).unwrap();
        let parsed = verify_descriptor_backup_json(&json).unwrap();
        assert_eq!(parsed, backup);

        // Legacy `descriptor` key MUST fail WIR-43 schema validation!
        let bad = r#"{"descriptor":"wsh(pk(02))","network":"regtest"}"#;
        assert!(matches!(
            verify_descriptor_backup_json(bad),
            Err(OperatorError::InvalidBackup(_))
        ));

        // V9 mainnet refusal gate!
        let mut main_spec = spec;
        main_spec.network = "mainnet".into();
        assert_eq!(seal_ceremony(&main_spec), Err(OperatorError::MainnetRefused));
    }

    #[test]
    fn recovery_sequence_and_plan_checks() {
        assert!(recovery_sequence_matches_lock(144, 144));
        assert!(recovery_sequence_matches_lock(144, 200));
        assert!(!recovery_sequence_matches_lock(144, 143));
        // Disable bit set (bit 31) -> refused
        assert!(!recovery_sequence_matches_lock(144, 0x8000_0090));
        // Time-based bit set (bit 22) -> refused
        assert!(!recovery_sequence_matches_lock(144, 0x0040_0090));

        let backup = DescriptorBackup {
            vault_descriptor: "wsh(multi(2,02,03))".into(),
            network: "regtest".into(),
        };
        let p2wpkh = {
            let mut s = vec![0x00, 0x14];
            s.extend_from_slice(&[0xaa; 20]);
            s
        };
        // Dust output (293 sats) refused by Lean BtcCodec FFI
        let err = plan_recovery(
            &backup,
            144,
            144,
            &[TxOut {
                amount: 293,
                script_pubkey: p2wpkh.clone(),
            }],
            500,
            2_000,
        )
        .unwrap_err();
        assert!(matches!(err, OperatorError::DustOutput { floor: 294, .. }));

        // Valid 294-sat P2WPKH recovery accepted
        let plan = plan_recovery(
            &backup,
            144,
            144,
            &[TxOut {
                amount: 294,
                script_pubkey: p2wpkh,
            }],
            500,
            2_000,
        )
        .unwrap();
        assert_eq!(plan.total_outflow_sats, 294);
    }
}
