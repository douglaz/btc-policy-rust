#![forbid(unsafe_code)]

//! Strict declarative guardian configuration (`guardian.json`, `#[serde(deny_unknown_fields)]`).
//!
//! Parity with `btc-policy-lean/Node/Config.lean`:
//! - Rejects unknown fields so typos never silently weaken security settings.
//! - Enforces V9 mainnet refusal gate (`regtest` / `signet` / `testnet` / `testnet4` only).
//! - Loads Normal & Duress PINs and master seeds strictly from `0o600`-checked files (`ADR-0032`).
//! - Supports `production` (64 MiB Argon2id) and `test_fast` KDF profiles.

use policy_crypto::custody::{load_strict_secret_file, NodeMasterSeed};
use policy_crypto::{KdfParams, PinSlots};
use policy_fed::PeerEndpoint;
use policy_ffi::PolicyConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KdfProfile {
    Production,
    TestFast,
}

impl KdfProfile {
    pub fn to_params(self) -> KdfParams {
        match self {
            KdfProfile::Production => KdfParams::PRODUCTION,
            KdfProfile::TestFast => KdfParams::TEST_FAST,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardianConfigFile {
    pub node_id: u32,
    pub network: String,
    pub bind: String,
    pub kdf_profile: KdfProfile,
    pub seed_file: PathBuf,
    pub normal_pin_file: PathBuf,
    pub duress_pin_file: PathBuf,
    #[serde(default)]
    pub wal_path: Option<PathBuf>,
    #[serde(default)]
    pub hook_binary: Option<PathBuf>,
    #[serde(default)]
    pub escape_script_hex: Option<String>,
    #[serde(default)]
    pub allowlist_scripts_hex: Vec<String>,
    #[serde(default)]
    pub rpc_host: Option<String>,
    #[serde(default)]
    pub rpc_cookie: Option<PathBuf>,
    #[serde(default)]
    pub peers: Vec<PeerEndpoint>,
    #[serde(default = "default_tick_secs")]
    pub tick_secs: u64,
    pub policy: PolicyConfig,
}

fn default_tick_secs() -> u64 {
    5
}

impl GuardianConfigFile {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read config: {e}"))?;
        let cfg: Self = serde_json::from_str(&raw).map_err(|e| format!("strict config parse: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        let net = self.network.trim().to_ascii_lowercase();
        match net.as_str() {
            "mainnet" | "bitcoin" | "main" => {
                return Err("V9 mainnet refusal: guardian config forbids mainnet".into());
            }
            "regtest" | "signet" | "testnet" | "testnet4" => {}
            _ => return Err(format!("unsupported network: {}", self.network)),
        }
        if self.node_id == 0 {
            return Err("node_id must be >= 1".into());
        }
        if self.policy.hot_max_tx > self.policy.hot_max_window {
            return Err("policy.hot_max_tx must be <= policy.hot_max_window".into());
        }
        if self.policy.max_fee_sats == 0 {
            return Err("policy.max_fee_sats must be > 0".into());
        }
        if self.policy.hold_secs == 0 || self.policy.duress_delay_secs == 0 {
            return Err("hold_secs and duress_delay_secs must be > 0".into());
        }
        if self.tick_secs == 0 {
            return Err("tick_secs must be >= 1".into());
        }
        if let Some(ref esc) = self.escape_script_hex {
            let b = hex::decode(esc).map_err(|_| "invalid escape_script_hex")?;
            if b.is_empty() {
                return Err("escape_script_hex cannot be empty".into());
            }
        }
        for s in &self.allowlist_scripts_hex {
            let b = hex::decode(s).map_err(|_| "invalid allowlist_scripts_hex entry")?;
            if b.is_empty() {
                return Err("allowlist_scripts_hex cannot contain empty script".into());
            }
        }
        let mut peer_ids = BTreeSet::new();
        for p in &self.peers {
            if p.peer_id == self.node_id {
                return Err("peers list must not contain self node_id".into());
            }
            if !peer_ids.insert(p.peer_id) {
                return Err(format!("duplicate peer_id {} in config", p.peer_id));
            }
        }
        Ok(())
    }

    /// Load master seed and enroll Argon2id Normal/Duress PIN slots strictly from `0o600` files.
    pub fn load_custody_secrets(&self) -> Result<(NodeMasterSeed, PinSlots), String> {
        let seed = NodeMasterSeed::load_hex_file(&self.seed_file)
            .map_err(|e| format!("load seed_file: {e}"))?;
        let raw_n = load_strict_secret_file(&self.normal_pin_file)
            .map_err(|e| format!("load normal_pin_file: {e}"))?;
        let raw_d = load_strict_secret_file(&self.duress_pin_file)
            .map_err(|e| format!("load duress_pin_file: {e}"))?;
        let pin_n = Zeroizing::new(trim_secret_newlines(&raw_n));
        let pin_d = Zeroizing::new(trim_secret_newlines(&raw_d));

        // Derive deterministic per-node Argon2id salts from master seed (never reused across slots)
        let salt_n_full = seed.derive_peer_psk_bytes(self.node_id, 0xA001);
        let salt_d_full = seed.derive_peer_psk_bytes(self.node_id, 0xA002);
        let mut salt_n = [0u8; 16];
        let mut salt_d = [0u8; 16];
        salt_n.copy_from_slice(&salt_n_full[..16]);
        salt_d.copy_from_slice(&salt_d_full[..16]);

        let slots = PinSlots::enroll(
            self.kdf_profile.to_params(),
            &pin_n,
            &pin_d,
            salt_n,
            salt_d,
        )
        .map_err(|e| e.to_string())?;
        Ok((seed, slots))
    }
}

fn trim_secret_newlines(raw: &[u8]) -> Vec<u8> {
    let mut end = raw.len();
    while end > 0 && (raw[end - 1] == b'\n' || raw[end - 1] == b'\r') {
        end -= 1;
    }
    raw[..end].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_config_rejects_unknown_fields_and_mainnet() {
        let bad_field = r#"{
            "node_id": 1,
            "network": "regtest",
            "bind": "127.0.0.1:8781",
            "kdf_profile": "test_fast",
            "seed_file": "seed",
            "normal_pin_file": "normal-pin",
            "duress_pin_file": "duress-pin",
            "typo_field": true,
            "policy": {
                "hot_max_tx": 50000, "hot_max_window": 100000, "hot_window_secs": 3600,
                "max_fee_sats": 5000, "hold_secs": 600, "duress_delay_secs": 1800, "dust_relay_fee": 3000
            }
        }"#;
        assert!(serde_json::from_str::<GuardianConfigFile>(bad_field).is_err());

        let mainnet_cfg = GuardianConfigFile {
            node_id: 1,
            network: "mainnet".into(),
            bind: "127.0.0.1:8781".into(),
            kdf_profile: KdfProfile::Production,
            seed_file: PathBuf::from("s"),
            normal_pin_file: PathBuf::from("n"),
            duress_pin_file: PathBuf::from("d"),
            wal_path: None,
            hook_binary: None,
            escape_script_hex: None,
            allowlist_scripts_hex: vec![],
            rpc_host: None,
            rpc_cookie: None,
            peers: vec![],
            tick_secs: 5,
            policy: PolicyConfig {
                hot_max_tx: 50_000,
                hot_max_window: 100_000,
                hot_window_secs: 3_600,
                max_fee_sats: 5_000,
                hold_secs: 600,
                duress_delay_secs: 1_800,
                dust_relay_fee: 3_000,
            },
        };
        assert!(mainnet_cfg.validate().is_err());
    }
}
