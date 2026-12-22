#![forbid(unsafe_code)]

//! Anti-equivocation partial signature store & silence-safe public metrics (`Node/PartialStore.lean` parity).
//!
//! Security properties:
//! - Records every `(txid -> sighash, receipt)` released by this guardian.
//! - Refuses to sign a conflicting `sighash` for an already-signed `txid` (`EquivocationDetected`),
//!   preventing replay/malleation double-signing attacks.
//! - Public metrics expose ONLY non-secret operational counts (never `armed` or `cutoffAt`).

use crate::SignedReceipt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartialStoreError {
    EquivocationDetected {
        txid_hex: String,
        existing_sighash_hex: String,
        conflicting_sighash_hex: String,
    },
}

impl std::fmt::Display for PartialStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PartialStoreError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPartial {
    pub txid_hex: String,
    pub sighash_hex: String,
    pub receipt: SignedReceipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicMetrics {
    pub total_events: usize,
    pub released_partials: usize,
    pub equivocation_rejections: u64,
    pub allowlist_rejections: u64,
}

#[derive(Default)]
pub struct PartialStore {
    by_txid: HashMap<Vec<u8>, StoredPartial>,
    equivocation_rejections: u64,
    allowlist_rejections: u64,
}

impl PartialStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check that signing `(txid, sighash)` does not equivocate against an earlier released sighash.
    pub fn check_no_equivocation(
        &mut self,
        txid: &[u8],
        sighash: &[u8; 32],
    ) -> Result<(), PartialStoreError> {
        let sh_hex = hex::encode(sighash);
        if let Some(existing) = self.by_txid.get(txid) {
            if !existing.sighash_hex.eq_ignore_ascii_case(&sh_hex) {
                self.equivocation_rejections += 1;
                return Err(PartialStoreError::EquivocationDetected {
                    txid_hex: hex::encode(txid),
                    existing_sighash_hex: existing.sighash_hex.clone(),
                    conflicting_sighash_hex: sh_hex,
                });
            }
        }
        Ok(())
    }

    /// Record a released partial signature receipt (idempotent for identical `(txid, sighash)`).
    pub fn record_released(
        &mut self,
        txid: Vec<u8>,
        sighash: [u8; 32],
        receipt: SignedReceipt,
    ) -> Result<(), PartialStoreError> {
        self.check_no_equivocation(&txid, &sighash)?;
        let txid_hex = hex::encode(&txid);
        let sighash_hex = hex::encode(sighash);
        self.by_txid.entry(txid).or_insert(StoredPartial {
            txid_hex,
            sighash_hex,
            receipt,
        });
        Ok(())
    }

    pub fn get_by_txid_hex(&self, txid_hex: &str) -> Option<StoredPartial> {
        let raw = hex::decode(txid_hex).ok()?;
        self.by_txid.get(&raw).cloned()
    }

    pub fn note_allowlist_rejection(&mut self) {
        self.allowlist_rejections += 1;
    }

    pub fn metrics(&self, total_events: usize) -> PublicMetrics {
        PublicMetrics {
            total_events,
            released_partials: self.by_txid.len(),
            equivocation_rejections: self.equivocation_rejections,
            allowlist_rejections: self.allowlist_rejections,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy_ffi::TxClass;

    #[test]
    fn partial_store_blocks_conflicting_sighash_for_same_txid() {
        let mut store = PartialStore::new();
        let txid = vec![0xAAu8; 32];
        let sh1 = [0x11u8; 32];
        let sh2 = [0x22u8; 32];
        let receipt = SignedReceipt {
            txid_hex: hex::encode(&txid),
            tx_class: TxClass::Hot,
            hot_charge: 10_000,
            authority_tag_hex: "00".repeat(32),
            guardian_pubkey_hex: "02".to_string() + &"11".repeat(32),
            ecdsa_sig_der_hex: "3006020101020101".into(),
        };

        store.record_released(txid.clone(), sh1, receipt.clone()).unwrap();
        // Idempotent repeat for same sighash is fine
        store.record_released(txid.clone(), sh1, receipt.clone()).unwrap();
        // Conflicting sighash for same txid MUST fail!
        let err = store.record_released(txid, sh2, receipt).unwrap_err();
        assert!(matches!(err, PartialStoreError::EquivocationDetected { .. }));
        assert_eq!(store.metrics(3).equivocation_rejections, 1);
    }
}
