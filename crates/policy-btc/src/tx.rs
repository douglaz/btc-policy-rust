#![forbid(unsafe_code)]

//! SegWit (BIP-141) & legacy Bitcoin transaction builder and wire serializer.
//!
//! All consensus-critical sighash digests (BIP-143) and script-specific dust checks (CHN-19)
//! are delegated directly to the verified Lean `BtcCodec` kernel via `policy-ffi`.

use crate::BtcError;
use policy_ffi::{bip143_digest, dust_threshold, TxOut};
use sha2::{Digest, Sha256};

/// BIP-143 SIGHASH_ALL flag.
pub const SIGHASH_ALL: u32 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInput {
    /// Internal byte-order 32-byte previous transaction hash.
    pub prev_txid_le: [u8; 32],
    pub prev_vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

impl TxInput {
    /// Build a SegWit input from a display-order hex txid (reversed internally per Bitcoin wire format).
    pub fn from_display_txid_hex(
        display_txid_hex: &str,
        prev_vout: u32,
        sequence: u32,
    ) -> Result<Self, BtcError> {
        let mut raw = hex::decode(display_txid_hex)
            .map_err(|e| BtcError::Protocol(format!("invalid txid hex: {e}")))?;
        if raw.len() != 32 {
            return Err(BtcError::Protocol("txid must be 32 bytes".into()));
        }
        raw.reverse();
        let mut prev_txid_le = [0u8; 32];
        prev_txid_le.copy_from_slice(&raw);
        Ok(Self {
            prev_txid_le,
            prev_vout,
            script_sig: Vec::new(),
            sequence,
            witness: Vec::new(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinTx {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOut>,
    pub locktime: u32,
}

impl BitcoinTx {
    pub fn new_v2(inputs: Vec<TxInput>, outputs: Vec<TxOut>, locktime: u32) -> Self {
        Self {
            version: 2,
            inputs,
            outputs,
            locktime,
        }
    }

    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// Serialize in legacy (non-witness) format — used for txid calculation and BIP-143 input.
    pub fn serialize_legacy(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        push_compact_size(&mut out, self.inputs.len() as u64);
        for inp in &self.inputs {
            out.extend_from_slice(&inp.prev_txid_le);
            out.extend_from_slice(&inp.prev_vout.to_le_bytes());
            push_var_bytes(&mut out, &inp.script_sig);
            out.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        push_compact_size(&mut out, self.outputs.len() as u64);
        for o in &self.outputs {
            out.extend_from_slice(&o.amount.to_le_bytes());
            push_var_bytes(&mut out, &o.script_pubkey);
        }
        out.extend_from_slice(&self.locktime.to_le_bytes());
        out
    }

    /// Serialize in BIP-141 SegWit wire format when any input has witness items; otherwise legacy.
    pub fn serialize_wire(&self) -> Vec<u8> {
        if !self.has_witness() {
            return self.serialize_legacy();
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(0x00); // BIP-141 marker
        out.push(0x01); // BIP-141 flag
        push_compact_size(&mut out, self.inputs.len() as u64);
        for inp in &self.inputs {
            out.extend_from_slice(&inp.prev_txid_le);
            out.extend_from_slice(&inp.prev_vout.to_le_bytes());
            push_var_bytes(&mut out, &inp.script_sig);
            out.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        push_compact_size(&mut out, self.outputs.len() as u64);
        for o in &self.outputs {
            out.extend_from_slice(&o.amount.to_le_bytes());
            push_var_bytes(&mut out, &o.script_pubkey);
        }
        for inp in &self.inputs {
            push_compact_size(&mut out, inp.witness.len() as u64);
            for item in &inp.witness {
                push_var_bytes(&mut out, item);
            }
        }
        out.extend_from_slice(&self.locktime.to_le_bytes());
        out
    }

    /// Compute internal little-endian 32-byte txid (`SHA256d(legacy_bytes)`).
    pub fn txid_le(&self) -> [u8; 32] {
        let legacy = self.serialize_legacy();
        let h1 = Sha256::digest(&legacy);
        let h2 = Sha256::digest(h1);
        let mut out = [0u8; 32];
        out.copy_from_slice(&h2);
        out
    }

    /// Compute standard Bitcoin display-order hex txid (reversed byte order).
    pub fn txid_display_hex(&self) -> String {
        let mut b = self.txid_le();
        b.reverse();
        hex::encode(b)
    }

    /// Compute total output value with overflow check.
    pub fn total_output_sats(&self) -> Result<u64, BtcError> {
        let mut sum = 0u64;
        for o in &self.outputs {
            sum = sum
                .checked_add(o.amount)
                .ok_or_else(|| BtcError::Protocol("output sum overflow".into()))?;
        }
        Ok(sum)
    }

    /// Compute exact fee = total_input_sats - total_output_sats (refusing negative fees).
    pub fn fee_sats(&self, total_input_sats: u64) -> Result<u64, BtcError> {
        let out_sum = self.total_output_sats()?;
        total_input_sats
            .checked_sub(out_sum)
            .ok_or_else(|| BtcError::Protocol("outputs exceed inputs".into()))
    }

    /// Verify every output meets Bitcoin Core script-specific dust floor via verified Lean `BtcCodec`.
    pub fn validate_outputs_above_dust(&self) -> Result<(), BtcError> {
        if self.outputs.is_empty() {
            return Err(BtcError::Protocol("transaction has no outputs".into()));
        }
        for (i, o) in self.outputs.iter().enumerate() {
            let floor =
                dust_threshold(&o.script_pubkey).map_err(|e| BtcError::Ffi(e.to_string()))?;
            if o.amount < floor {
                return Err(BtcError::Protocol(format!(
                    "output {i} amount {} below Core dust floor {floor}",
                    o.amount
                )));
            }
        }
        Ok(())
    }

    /// Compute verified BIP-143 sighash for input `input_idx` directly in Lean `BtcCodec`.
    pub fn bip143_sighash(
        &self,
        input_idx: u32,
        script_code: &[u8],
        prev_amount_sats: u64,
        hash_type: u32,
    ) -> Result<[u8; 32], BtcError> {
        let raw = self.serialize_legacy();
        bip143_digest(&raw, input_idx, script_code, prev_amount_sats, hash_type)
            .map_err(|e| BtcError::Ffi(e.to_string()))
    }
}

/// The bytes before signing of a transaction with so many inputs that pays these scripts.
pub fn legacy_size(inputs: usize, outputs: &[&[u8]]) -> usize {
    let compact = |count: usize| {
        let mut bytes = Vec::new();
        push_compact_size(&mut bytes, count as u64);
        bytes.len()
    };
    let output = |script: &&[u8]| 8 + compact(script.len()) + script.len();
    let outputs = compact(outputs.len()) + outputs.iter().map(output).sum::<usize>();
    4 + compact(inputs) + inputs * (32 + 4 + 1 + 4) + outputs + 4
}

pub fn push_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

pub fn push_var_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    push_compact_size(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segwit_tx_builder_txid_and_bip143_sighash() {
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend_from_slice(&[0x11; 20]);

        let mut inp = TxInput::from_display_txid_hex(&"aa".repeat(32), 0, 144).unwrap();
        let tx_unsigned = BitcoinTx::new_v2(
            vec![inp.clone()],
            vec![TxOut {
                amount: 99_500,
                script_pubkey: p2wpkh.clone(),
            }],
            0,
        );
        assert_eq!(tx_unsigned.fee_sats(100_000).unwrap(), 500);
        tx_unsigned.validate_outputs_above_dust().unwrap();

        let script_code = vec![0x51]; // minimal witness script for test
        let digest = tx_unsigned
            .bip143_sighash(0, &script_code, 100_000, SIGHASH_ALL)
            .unwrap();
        assert_ne!(digest, [0u8; 32]);

        // Adding witness items preserves legacy txid while switching wire serialization to BIP-141.
        inp.witness = vec![vec![0x30, 0x44], script_code];
        let tx_signed = BitcoinTx::new_v2(
            vec![inp],
            vec![TxOut {
                amount: 99_500,
                script_pubkey: p2wpkh,
            }],
            0,
        );
        assert_eq!(tx_unsigned.txid_le(), tx_signed.txid_le());
        assert!(tx_signed.serialize_wire().len() > tx_signed.serialize_legacy().len());
    }
}

impl BitcoinTx {
    pub fn deserialize_unsigned(bytes: &[u8]) -> Result<Self, BtcError> {
        use crate::psbt::read_compact_size;
        use crate::rev5::error;

        fn take<'a>(
            bytes: &'a [u8],
            offset: &mut usize,
            count: usize,
        ) -> Result<&'a [u8], BtcError> {
            let value = bytes
                .get(*offset..)
                .and_then(|rest| rest.get(..count))
                .ok_or_else(|| error("truncated unsigned transaction"))?;
            *offset += count;
            Ok(value)
        }
        fn fixed<const N: usize>(bytes: &[u8], offset: &mut usize) -> Result<[u8; N], BtcError> {
            Ok(take(bytes, offset, N)?
                .try_into()
                .expect("fixed field width"))
        }
        let mut offset = 0;
        let version = u32::from_le_bytes(fixed(bytes, &mut offset)?);
        let count = read_compact_size(bytes, &mut offset)? as usize;
        if count == 0 || count > bytes.len() / 41 {
            return Err(error("invalid unsigned transaction input count"));
        }
        let mut inputs = Vec::with_capacity(count);
        for _ in 0..count {
            let prev_txid_le = fixed(bytes, &mut offset)?;
            let prev_vout = u32::from_le_bytes(fixed(bytes, &mut offset)?);
            if take(bytes, &mut offset, 1)? != [0] {
                return Err(error("unsigned transaction scriptSig must be empty"));
            }
            let sequence = u32::from_le_bytes(fixed(bytes, &mut offset)?);
            inputs.push(TxInput {
                prev_txid_le,
                prev_vout,
                sequence,
                script_sig: vec![],
                witness: vec![],
            });
        }
        let count = read_compact_size(bytes, &mut offset)? as usize;
        if count > bytes.len() / 9 {
            return Err(error("invalid unsigned transaction output count"));
        }
        let mut outputs = Vec::with_capacity(count);
        for _ in 0..count {
            let amount = u64::from_le_bytes(fixed(bytes, &mut offset)?);
            let length = read_compact_size(bytes, &mut offset)? as usize;
            let script_pubkey = take(bytes, &mut offset, length)?.to_vec();
            outputs.push(TxOut {
                amount,
                script_pubkey,
            });
        }
        let locktime = u32::from_le_bytes(fixed(bytes, &mut offset)?);
        let tx = Self {
            version,
            inputs,
            outputs,
            locktime,
        };
        if tx.serialize_legacy() != bytes {
            return Err(error("unsigned transaction encoding is not canonical"));
        }
        Ok(tx)
    }
}
