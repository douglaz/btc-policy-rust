#![forbid(unsafe_code)]

//! The Operator's program (`btc-policy-operator-rs`): the ceremony, backup checks, `status` and `watch`,
//! and planning for an Escape child and a Recovery.
//!
//! The dust thresholds and the block-based BIP-68 check are Lean's, through `policy-ffi`.

mod independence;
pub mod recover;
pub mod watch;
pub mod workflow;

use policy_fed::rev5::Health;
use policy_fed::PeerEndpoint;
use policy_ffi::{
    dust_threshold, recovery_sequence_matches_lock as lean_recovery_lock_ok, TxOut,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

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

/// WIR-43 canonical `descriptor-backup.json` schema (`vault_descriptor` + `network` strictly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescriptorBackup {
    pub vault_descriptor: String,
    pub network: String,
}

pub fn verify_descriptor_backup_json(raw_json: &str) -> Result<DescriptorBackup, OperatorError> {
    let backup: DescriptorBackup = serde_json::from_str(raw_json)
        .map_err(|e| OperatorError::InvalidBackup(format!("WIR-43 schema violation: {e}")))?;
    validate_non_mainnet(&backup.network)?;
    policy_btc::descriptor::validate_vault_descriptor(&backup.vault_descriptor)
        .map_err(|e| OperatorError::InvalidBackup(e.to_string()))?;
    Ok(backup)
}

pub fn verify_descriptor_backup_file(path: impl AsRef<Path>) -> Result<DescriptorBackup, OperatorError> {
    let text = std::fs::read_to_string(path).map_err(|e| OperatorError::Io(e.to_string()))?;
    verify_descriptor_backup_json(&text)
}

/// Verified BIP-68 CSV locktime check delegated directly into Lean `PolicyCore`.
pub fn recovery_sequence_matches_lock(csv_blocks: u32, n_sequence: u32) -> Result<bool, OperatorError> {
    lean_recovery_lock_ok(csv_blocks, n_sequence).map_err(|e| OperatorError::Ffi(e.to_string()))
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

pub fn plan_recovery(
    backup: &DescriptorBackup,
    csv_blocks: u32,
    n_sequence: u32,
    outputs: &[TxOut],
    fee_sats: u64,
    max_child_fee_sats: u64,
) -> Result<RecoveryPlan, OperatorError> {
    let network = validate_non_mainnet(&backup.network)?;
    if !recovery_sequence_matches_lock(csv_blocks, n_sequence)? {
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

/// Why Automatic Escape cannot work on this guardian now, or that it does not say.
pub fn escape_warning(health: &Health) -> Option<String> {
    match &health.vault_chain_sync {
        Some(sync) => sync.warning(),
        None => Some(
            "does not report vault_chain_sync: whether Automatic Escape can work is unknown".into(),
        ),
    }
}

/// Poll `/healthz` across all federation guardians.
pub fn federation_status(
    peers: &[PeerEndpoint],
    timeout: Duration,
) -> Vec<(u32, Result<Health, String>)> {
    peers
        .iter()
        .map(|p| (p.peer_id, fetch_healthz(&p.host_port, timeout)))
        .collect()
}

fn fetch_healthz(host_port: &str, timeout: Duration) -> Result<Health, String> {
    let mut stream = TcpStream::connect(host_port).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "GET /healthz HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    let mut raw = String::new();
    let limit = policy_fed::rev5::MAX_BODY;
    stream.take((limit + 1) as u64).read_to_string(&mut raw).map_err(|e| e.to_string())?;
    if raw.len() > limit {
        return Err("health response exceeds bound".into());
    }
    let (_, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    serde_json::from_str(body).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_has_two_fields_and_no_mainnet() {
        let text = |field: &str, network: &str| {
            format!(r#"{{"{field}":"wsh(multi(2,02,03))","network":"{network}"}}"#)
        };
        let backup = verify_descriptor_backup_json(&text("vault_descriptor", "regtest")).unwrap();
        assert_eq!(backup.network, "regtest");
        assert!(matches!(
            verify_descriptor_backup_json(&text("descriptor", "regtest")),
            Err(OperatorError::InvalidBackup(_))
        ));
        assert_eq!(
            verify_descriptor_backup_json(&text("vault_descriptor", "mainnet")),
            Err(OperatorError::MainnetRefused)
        );
    }

    #[test]
    fn lean_verified_recovery_sequence_and_plan_checks() {
        assert!(recovery_sequence_matches_lock(144, 144).unwrap());
        assert!(recovery_sequence_matches_lock(144, 200).unwrap());
        assert!(!recovery_sequence_matches_lock(144, 143).unwrap());
        assert!(!recovery_sequence_matches_lock(144, 0x8000_0090).unwrap());
        assert!(!recovery_sequence_matches_lock(144, 0x0040_0090).unwrap());

        let backup = DescriptorBackup {
            vault_descriptor: "wsh(multi(2,02,03))".into(),
            network: "regtest".into(),
        };
        let p2wpkh = {
            let mut s = vec![0x00, 0x14];
            s.extend_from_slice(&[0xaa; 20]);
            s
        };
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

pub mod rev5;
