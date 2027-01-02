#![forbid(unsafe_code)]

//! Minimal BIP-174 PSBT v0 encoder/decoder for hardware-wallet and Bitcoin Core interoperability.
//!
//! Supports:
//! - Global unsigned transaction (`PSBT_GLOBAL_UNSIGNED_TX = 0x00`)
//! - Per-input `PSBT_IN_NON_WITNESS_UTXO = 0x00`, `PSBT_IN_WITNESS_UTXO = 0x01`,
//!   `PSBT_IN_PARTIAL_SIG = 0x02`,
//!   `PSBT_IN_SIGHASH_TYPE = 0x03`, `PSBT_IN_WITNESS_SCRIPT = 0x05`,
//!   `PSBT_IN_BIP32_DERIVATION = 0x06` and `PSBT_IN_FINAL_SCRIPTWITNESS = 0x08`
//! - Per-output `PSBT_OUT_BIP32_DERIVATION = 0x02`
//! - Strict BIP-174 magic (`psbt\xff`) and duplicate-key rejection.

use crate::tx::{push_compact_size, BitcoinTx};
use crate::BtcError;
use base64::{engine::general_purpose::STANDARD, Engine};
use policy_ffi::TxOut;
use std::collections::{BTreeMap, BTreeSet};

const PSBT_MAGIC: [u8; 5] = [0x70, 0x73, 0x62, 0x74, 0xff];
const PSBT_GLOBAL_UNSIGNED_TX: u8 = 0x00;
const PSBT_IN_NON_WITNESS_UTXO: u8 = 0x00;
const PSBT_IN_WITNESS_UTXO: u8 = 0x01;
const PSBT_IN_PARTIAL_SIG: u8 = 0x02;
const PSBT_IN_SIGHASH_TYPE: u8 = 0x03;
const PSBT_IN_WITNESS_SCRIPT: u8 = 0x05;
const PSBT_IN_BIP32_DERIVATION: u8 = 0x06;
const PSBT_IN_FINAL_SCRIPTWITNESS: u8 = 0x08;
const PSBT_GLOBAL_XPUB: u8 = 0x01;
const PSBT_OUT_BIP32_DERIVATION: u8 = 0x02;

/// A public key -> the fingerprint and the path by which a device finds it (`OPR-94`). These are hints:
/// nothing is derived from them.
pub type Derivations = BTreeMap<Vec<u8>, Vec<u8>>;

/// Whether BIP-174 allows this derivation field.
fn derivation(key: &[u8], value: &[u8]) -> bool {
    value.len() >= 4 && value.len() % 4 == 0 && policy_crypto::rev5::point(&key[1..])
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsbtInput {
    /// The whole transaction that created the coin.
    pub non_witness_utxo: Option<Vec<u8>>,
    pub witness_utxo: Option<TxOut>,
    pub witness_script: Option<Vec<u8>>,
    pub sighash_type: Option<u32>,
    /// Compressed 33-byte pubkey -> DER signature (including sighash byte).
    pub partial_sigs: BTreeMap<[u8; 33], Vec<u8>>,
    pub derivations: Derivations,
    pub final_script_witness: Option<Vec<Vec<u8>>>,
}

/// Whose PSBT is read. The strict readers refuse repeated keys, malformed fields, a finalized input
/// and trailing bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Any,
    /// A request to a guardian, which carries no previous transaction (`SPN-8`).
    Guardian,
    /// An artifact on its way to or from a signer, which can carry the previous transaction of every
    /// input (`OPR-24`, `OPR-73`).
    Artifact,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtV0 {
    pub unsigned_tx_bytes: Vec<u8>,
    pub inputs: Vec<PsbtInput>,
    /// The derivation fields of each output. One that has any claims to be change.
    pub outputs: Vec<Derivations>,
}

impl PsbtV0 {
    pub fn from_unsigned_tx(tx: &BitcoinTx) -> Self {
        Self {
            unsigned_tx_bytes: tx.serialize_legacy(),
            inputs: vec![PsbtInput::default(); tx.inputs.len()],
            outputs: vec![Derivations::new(); tx.outputs.len()],
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&PSBT_MAGIC);

        // Global map
        write_kv(
            &mut out,
            &[PSBT_GLOBAL_UNSIGNED_TX],
            &self.unsigned_tx_bytes,
        );
        out.push(0x00); // end global map

        // Input maps
        for inp in &self.inputs {
            if let Some(ref parent) = inp.non_witness_utxo {
                write_kv(&mut out, &[PSBT_IN_NON_WITNESS_UTXO], parent);
            }
            if let Some(ref utxo) = inp.witness_utxo {
                let mut val = Vec::new();
                val.extend_from_slice(&utxo.amount.to_le_bytes());
                push_compact_size(&mut val, utxo.script_pubkey.len() as u64);
                val.extend_from_slice(&utxo.script_pubkey);
                write_kv(&mut out, &[PSBT_IN_WITNESS_UTXO], &val);
            }
            for (pk, sig) in &inp.partial_sigs {
                let mut key = Vec::with_capacity(34);
                key.push(PSBT_IN_PARTIAL_SIG);
                key.extend_from_slice(pk);
                write_kv(&mut out, &key, sig);
            }
            if let Some(sh) = inp.sighash_type {
                write_kv(&mut out, &[PSBT_IN_SIGHASH_TYPE], &sh.to_le_bytes());
            }
            if let Some(ref ws) = inp.witness_script {
                write_kv(&mut out, &[PSBT_IN_WITNESS_SCRIPT], ws);
            }
            write_derivations(&mut out, PSBT_IN_BIP32_DERIVATION, &inp.derivations);
            if let Some(ref wit) = inp.final_script_witness {
                let mut val = Vec::new();
                push_compact_size(&mut val, wit.len() as u64);
                for item in wit {
                    push_compact_size(&mut val, item.len() as u64);
                    val.extend_from_slice(item);
                }
                write_kv(&mut out, &[PSBT_IN_FINAL_SCRIPTWITNESS], &val);
            }
            out.push(0x00); // end input map
        }

        for fields in &self.outputs {
            write_derivations(&mut out, PSBT_OUT_BIP32_DERIVATION, fields);
            out.push(0x00); // end output map
        }
        out
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, BtcError> {
        Self::decode(bytes, Profile::Any)
    }

    pub(crate) fn deserialize_rev5(bytes: &[u8]) -> Result<Self, BtcError> {
        Self::decode(bytes, Profile::Guardian)
    }

    /// The text form of a PSBT file.
    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.serialize())
    }

    /// Read an artifact that a signer of the vault takes or returns from a PSBT file, in base64 or in the
    /// binary form that some signers write.
    pub fn read_artifact(file: &[u8]) -> Result<Self, BtcError> {
        if file.starts_with(&PSBT_MAGIC) {
            return Self::decode(file, Profile::Artifact);
        }
        let bytes = STANDARD
            .decode(file.trim_ascii())
            .map_err(|_| crate::rev5::error("the file is no PSBT"))?;
        Self::decode(&bytes, Profile::Artifact)
    }

    fn decode(bytes: &[u8], profile: Profile) -> Result<Self, BtcError> {
        let rev5 = profile != Profile::Any;
        if bytes.len() < 6 || bytes[0..5] != PSBT_MAGIC {
            return Err(BtcError::Protocol("invalid PSBT magic".into()));
        }
        let mut cursor = 5usize;

        let mut keys = BTreeSet::new();
        // Parse global map
        let mut unsigned_tx_bytes: Option<Vec<u8>> = None;
        loop {
            let Some((k, v)) = read_kv(bytes, &mut cursor)? else {
                break;
            };
            if rev5 && !keys.insert(k.clone()) {
                return Err(crate::rev5::error("duplicate PSBT global key"));
            }
            if rev5
                && ((k[0] == 0 && k.len() != 1)
                    || (k[0] == 0xfb && (k.len() != 1 || v != [0; 4])))
            {
                return Err(crate::rev5::error("invalid PSBT global field"));
            }
            // `OPR-24`: every command refuses it. It would show a signer keys that nothing here checks.
            if k[0] == PSBT_GLOBAL_XPUB && profile != Profile::Guardian {
                return Err(crate::rev5::error("it has a global extended public key, which no vault's file carries"));
            }
            if k == [PSBT_GLOBAL_UNSIGNED_TX] {
                if unsigned_tx_bytes.is_some() {
                    return Err(BtcError::Protocol(
                        "duplicate PSBT_GLOBAL_UNSIGNED_TX".into(),
                    ));
                }
                unsigned_tx_bytes = Some(v);
            }
        }
        let unsigned_tx_bytes = unsigned_tx_bytes
            .ok_or_else(|| BtcError::Protocol("missing PSBT_GLOBAL_UNSIGNED_TX".into()))?;
        let (in_count, out_count) = if rev5 {
            if unsigned_tx_bytes.len() > 100_000 {
                return Err(crate::rev5::error("unsigned transaction is too large"));
            }
            let tx = BitcoinTx::deserialize_unsigned(&unsigned_tx_bytes)?;
            (tx.inputs.len(), tx.outputs.len())
        } else {
            scan_legacy_tx_counts(&unsigned_tx_bytes)?
        };

        let mut inputs = Vec::with_capacity(in_count);
        for _ in 0..in_count {
            let mut pin = PsbtInput::default();
            keys.clear();
            loop {
                let Some((k, v)) = read_kv(bytes, &mut cursor)? else {
                    break;
                };
                if profile == Profile::Artifact && matches!(k[0], 0x07 | 0x08) {
                    return Err(crate::rev5::error(
                        "a signer finalized it already. Sign the plan again with `finalize` set to false",
                    ));
                }
                let parent = k[0] == PSBT_IN_NON_WITNESS_UTXO && profile == Profile::Guardian;
                if rev5 && (!keys.insert(k.clone()) || parent || matches!(k[0], 0x07 | 0x08)) {
                    return Err(crate::rev5::error(
                        "duplicate PSBT input key or unsupported input field",
                    ));
                }
                if rev5
                    && match k[0] {
                        PSBT_IN_NON_WITNESS_UTXO | PSBT_IN_WITNESS_UTXO => k.len() != 1,
                        PSBT_IN_PARTIAL_SIG => !matches!(k.len(), 34 | 66),
                        PSBT_IN_SIGHASH_TYPE => k.len() != 1 || v.len() != 4,
                        PSBT_IN_WITNESS_SCRIPT => k.len() != 1,
                        PSBT_IN_BIP32_DERIVATION => profile == Profile::Artifact && !derivation(&k, &v),
                        _ => false,
                    }
                {
                    return Err(crate::rev5::error("invalid PSBT input field"));
                }
                match k[0] {
                    PSBT_IN_NON_WITNESS_UTXO if k.len() == 1 => {
                        pin.non_witness_utxo = Some(v);
                    }
                    PSBT_IN_WITNESS_UTXO if k.len() == 1 => {
                        if v.len() < 9 {
                            return Err(BtcError::Protocol("truncated PSBT witness_utxo".into()));
                        }
                        let amount = u64::from_le_bytes(v[0..8].try_into().unwrap());
                        let mut c = 8usize;
                        let spk_len = read_compact_size(&v, &mut c)?;
                        if spk_len != (v.len() - c) as u64 {
                            return Err(BtcError::Protocol(
                                "malformed PSBT witness_utxo script".into(),
                            ));
                        }
                        pin.witness_utxo = Some(TxOut {
                            amount,
                            script_pubkey: v[c..].to_vec(),
                        });
                    }
                    PSBT_IN_PARTIAL_SIG if k.len() == 34 => {
                        let mut pk = [0u8; 33];
                        pk.copy_from_slice(&k[1..34]);
                        if pin.partial_sigs.insert(pk, v).is_some() {
                            return Err(BtcError::Protocol("duplicate PSBT partial sig".into()));
                        }
                    }
                    PSBT_IN_SIGHASH_TYPE if k.len() == 1 && v.len() == 4 => {
                        pin.sighash_type = Some(u32::from_le_bytes(v.try_into().unwrap()));
                    }
                    PSBT_IN_WITNESS_SCRIPT if k.len() == 1 => {
                        pin.witness_script = Some(v);
                    }
                    PSBT_IN_BIP32_DERIVATION if derivation(&k, &v) => {
                        pin.derivations.insert(k[1..].to_vec(), v);
                    }
                    PSBT_IN_FINAL_SCRIPTWITNESS if k.len() == 1 => {
                        let mut c = 0usize;
                        let count = read_compact_size(&v, &mut c)?;
                        if count > (v.len() - c) as u64 {
                            return Err(crate::rev5::error("invalid final witness element count"));
                        }
                        let mut stack = Vec::with_capacity(count as usize);
                        for _ in 0..count {
                            let len = read_compact_size(&v, &mut c)?;
                            if len > (v.len() - c) as u64 {
                                return Err(BtcError::Protocol("truncated final witness".into()));
                            }
                            let len = len as usize;
                            stack.push(v[c..c + len].to_vec());
                            c += len;
                        }
                        pin.final_script_witness = Some(stack);
                    }
                    _ => {}
                }
            }
            inputs.push(pin);
        }

        // Consume output maps
        let mut outputs = vec![Derivations::new(); out_count];
        for fields in &mut outputs {
            keys.clear();
            while let Some((key, value)) = read_kv(bytes, &mut cursor)? {
                let derived = key[0] == PSBT_OUT_BIP32_DERIVATION;
                let valid = derived && derivation(&key, &value);
                if rev5 && (!keys.insert(key.clone()) || (derived && !valid)) {
                    return Err(crate::rev5::error(
                        "duplicate PSBT output key or invalid public derivation",
                    ));
                }
                if valid {
                    fields.insert(key[1..].to_vec(), value);
                }
            }
        }

        if rev5 && cursor != bytes.len() {
            return Err(crate::rev5::error("trailing PSBT data"));
        }
        Ok(Self {
            unsigned_tx_bytes,
            inputs,
            outputs,
        })
    }
}

fn write_derivations(out: &mut Vec<u8>, kind: u8, fields: &Derivations) {
    for (point, value) in fields {
        write_kv(out, &[&[kind], &point[..]].concat(), value);
    }
}

fn write_kv(out: &mut Vec<u8>, key: &[u8], val: &[u8]) {
    push_compact_size(out, key.len() as u64);
    out.extend_from_slice(key);
    push_compact_size(out, val.len() as u64);
    out.extend_from_slice(val);
}

fn read_kv(bytes: &[u8], cursor: &mut usize) -> Result<Option<(Vec<u8>, Vec<u8>)>, BtcError> {
    let klen = read_compact_size(bytes, cursor)?;
    if klen == 0 {
        return Ok(None);
    }
    if klen > (bytes.len() - *cursor) as u64 {
        return Err(BtcError::Protocol("truncated PSBT key".into()));
    }
    let klen = klen as usize;
    let key = bytes[*cursor..*cursor + klen].to_vec();
    *cursor += klen;
    // The type of a field has one spelling too (`WIR-5`), also when nothing here reads that field.
    read_compact_size(&key, &mut 0)?;
    let vlen = read_compact_size(bytes, cursor)?;
    if vlen > (bytes.len() - *cursor) as u64 {
        return Err(BtcError::Protocol("truncated PSBT value".into()));
    }
    let vlen = vlen as usize;
    let val = bytes[*cursor..*cursor + vlen].to_vec();
    *cursor += vlen;
    Ok(Some((key, val)))
}

/// A length, a count or the type of a field. `WIR-5` gives it one spelling, so a longer form than it needs is refused.
pub(crate) fn read_compact_size(bytes: &[u8], cursor: &mut usize) -> Result<u64, BtcError> {
    let truncated = || BtcError::Protocol("truncated compactSize".into());
    let first = *bytes.get(*cursor).ok_or_else(truncated)?;
    *cursor += 1;
    let (width, least) = match first {
        0xfd => (2, 0xfd),
        0xfe => (4, 1 << 16),
        0xff => (8, 1 << 32),
        _ => return Ok(first.into()),
    };
    let mut value = [0; 8];
    value[..width].copy_from_slice(bytes.get(*cursor..*cursor + width).ok_or_else(truncated)?);
    *cursor += width;
    let value = u64::from_le_bytes(value);
    if value < least {
        return Err(BtcError::Protocol("compactSize is longer than it needs to be".into()));
    }
    Ok(value)
}

fn scan_legacy_tx_counts(raw: &[u8]) -> Result<(usize, usize), BtcError> {
    if raw.len() < 10 {
        return Err(BtcError::Protocol("truncated legacy tx in PSBT".into()));
    }
    let mut c = 4usize; // version
    let in_count = read_compact_size(raw, &mut c)?;
    if in_count > ((raw.len() - c) / 41) as u64 {
        return Err(crate::rev5::error("invalid unsigned transaction input count"));
    }
    for _ in 0..in_count {
        c = c
            .checked_add(36)
            .ok_or_else(|| BtcError::Protocol("tx overflow".into()))?; // prevout
        let slen = read_compact_size(raw, &mut c)?;
        let remaining = raw.len() - c;
        if remaining < 4 || slen > (remaining - 4) as u64 {
            return Err(BtcError::Protocol("truncated tx input in PSBT".into()));
        }
        c += slen as usize + 4; // scriptSig + sequence
    }
    let out_count = read_compact_size(raw, &mut c)?;
    if out_count > ((raw.len() - c) / 9) as u64 {
        return Err(crate::rev5::error("invalid unsigned transaction output count"));
    }
    Ok((in_count as usize, out_count as usize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::TxInput;

    #[test]
    fn psbt_v0_roundtrip_with_partial_sigs_and_witness_script() {
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend_from_slice(&[0x33; 20]);
        let inp = TxInput::from_display_txid_hex(&"bb".repeat(32), 0, 0xffff_fffe).unwrap();
        let tx = BitcoinTx::new_v2(
            vec![inp],
            vec![TxOut {
                amount: 20_000,
                script_pubkey: p2wpkh.clone(),
            }],
            0,
        );
        let mut psbt = PsbtV0::from_unsigned_tx(&tx);
        psbt.inputs[0].witness_utxo = Some(TxOut {
            amount: 21_000,
            script_pubkey: p2wpkh,
        });
        psbt.inputs[0].witness_script = Some(vec![0x51, 0xac]);
        psbt.inputs[0].sighash_type = Some(1);
        psbt.inputs[0]
            .partial_sigs
            .insert([0x02u8; 33], vec![0x30, 0x44, 0x01]);

        let raw = psbt.serialize();
        let decoded = PsbtV0::deserialize(&raw).unwrap();
        assert_eq!(decoded, psbt);
    }

    #[test]
    fn a_length_has_only_its_shortest_form() {
        let read = |marker: u8, width: usize, value: u64| {
            let bytes = [&[marker], &value.to_le_bytes()[..width]].concat();
            let mut cursor = 0;
            read_compact_size(&bytes, &mut cursor).ok().filter(|_| cursor == bytes.len())
        };
        for (marker, width, least) in [(0xfd, 2, 0xfd), (0xfe, 4, 1 << 16), (0xff, 8, 1 << 32)] {
            assert_eq!(read(marker, width, least), Some(least));
            assert_eq!(read(marker, width, least - 1), None);
            assert_eq!(read(marker, width - 1, least), None, "a byte is missing");
        }
        assert_eq!(read(0xfc, 0, 0), Some(0xfc));
    }
}
