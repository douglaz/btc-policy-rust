#![forbid(unsafe_code)]

//! RAM-only key derivation and strict secret-file loading (`ADR-0032` custody parity).
//!
//! Security properties:
//! - Refuses world- or group-readable secret files on Unix (`mode & 0o077 != 0`).
//! - Reads secret seeds and PINs strictly into `Zeroizing<Vec<u8>>` buffers (never CLI argv).
//! - Derives domain-separated guardian signing key, encrypted WAL master key, and per-peer
//!   carrier PSKs from one RAM-only 32-byte master seed via HMAC-SHA256.

use crate::GuardianKey;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodyError {
    InsecureFilePermissions(u32),
    InvalidSeedLength(usize),
    Io(String),
}

impl std::fmt::Display for CustodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CustodyError {}

/// RAM-only 256-bit node master seed (zeroized automatically on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NodeMasterSeed {
    seed: [u8; 32],
}

impl NodeMasterSeed {
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Load a hex-encoded 32-byte seed from a strictly `0o600`-protected file.
    pub fn load_hex_file(path: impl AsRef<Path>) -> Result<Self, CustodyError> {
        let raw = load_strict_secret_file(path)?;
        let trimmed = Zeroizing::new(
            String::from_utf8_lossy(&raw).trim().to_string(),
        );
        let decoded = Zeroizing::new(
            hex::decode(trimmed.as_str()).map_err(|_| CustodyError::InvalidSeedLength(0))?,
        );
        if decoded.len() != 32 {
            return Err(CustodyError::InvalidSeedLength(decoded.len()));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&decoded);
        Ok(Self { seed })
    }

    pub fn derive_guardian_key(&self, node_id: u32) -> GuardianKey {
        GuardianKey::from_bytes(self.derive_domain(b"btc-policy-rust-guardian-sk-v2", node_id))
    }

    pub fn derive_wal_master_bytes(&self, node_id: u32) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.derive_domain(b"btc-policy-rust-wal-master-v2", node_id))
    }

    pub fn derive_peer_psk_bytes(&self, local_id: u32, peer_id: u32) -> Zeroizing<[u8; 32]> {
        let (a, b) = if local_id <= peer_id {
            (local_id, peer_id)
        } else {
            (peer_id, local_id)
        };
        let mut mac = HmacSha256::new_from_slice(&self.seed).expect("32-byte seed");
        mac.update(b"btc-policy-rust-peer-psk-v2");
        mac.update(&a.to_le_bytes());
        mac.update(&b.to_le_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Zeroizing::new(out)
    }

    fn derive_domain(&self, label: &[u8], node_id: u32) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.seed).expect("32-byte seed");
        mac.update(label);
        mac.update(&node_id.to_le_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }
}

/// Read a secret file into zeroized RAM after verifying strict owner-only Unix permissions (`0o600`).
pub fn load_strict_secret_file(path: impl AsRef<Path>) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| CustodyError::Io(e.to_string()))?;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CustodyError::InsecureFilePermissions(mode));
        }
    }
    let data = std::fs::read(path).map_err(|e| CustodyError::Io(e.to_string()))?;
    Ok(Zeroizing::new(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn domain_separation_and_permission_enforcement() {
        let seed = NodeMasterSeed::from_bytes([0x5Cu8; 32]);
        let g1 = seed.derive_guardian_key(1);
        let g2 = seed.derive_guardian_key(2);
        assert_ne!(g1.public_key_compressed(), g2.public_key_compressed());
        assert_eq!(
            *seed.derive_peer_psk_bytes(1, 2),
            *seed.derive_peer_psk_bytes(2, 1)
        );
        assert_ne!(
            *seed.derive_wal_master_bytes(1),
            *seed.derive_peer_psk_bytes(1, 2)
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!("btc-policy-seed-{nanos}.hex"));
            std::fs::write(&path, hex::encode([0x77u8; 32])).unwrap();

            // World-readable file MUST be refused!
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                NodeMasterSeed::load_hex_file(&path),
                Err(CustodyError::InsecureFilePermissions(0o644))
            ));

            // Strict 0o600 succeeds
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let loaded = NodeMasterSeed::load_hex_file(&path).unwrap();
            assert_eq!(
                loaded.derive_guardian_key(1).public_key_compressed(),
                NodeMasterSeed::from_bytes([0x77u8; 32])
                    .derive_guardian_key(1)
                    .public_key_compressed()
            );
            let _ = std::fs::remove_file(&path);
        }
    }
}
