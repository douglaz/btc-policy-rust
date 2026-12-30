#![forbid(unsafe_code)]

//! The Operator's program (`btc-policy-operator-rs`): the ceremony, backup checks, `status` and `watch`,
//! planning for an Escape child, a vault's deposit address and coins, and the Recovery of a vault.
//!
//! The dust thresholds are Lean's, through `policy-ffi`.

#[cfg(test)]
#[path = "../../policy-crypto/src/copies.rs"]
mod copies;
pub mod delivery;
pub mod funding;
mod guardian;
mod independence;
mod notice;
mod poll;
mod record;
pub mod recover;
pub mod refresh;
pub mod sign;
pub mod spend;
pub mod status;
pub mod submit;
mod terminal;
pub mod timelock;
pub mod watch;
pub mod workflow;

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorError {
    MainnetRefused,
    InvalidNetwork(String),
    InvalidCeremony(String),
    InvalidBackup(String),
    Io(String),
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
}

pub mod rev5;
