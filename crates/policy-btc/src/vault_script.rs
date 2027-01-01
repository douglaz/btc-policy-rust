#![forbid(unsafe_code)]

//! The vault's P2WSH script and the witness of its cooperative branch.
//!
//! WitnessScript layout:
//!   OP_IF
//!     <33-byte user_pk> OP_CHECKSIGVERIFY
//!     <OP_t> <33-byte g_1> ... <33-byte g_n> <OP_n> OP_CHECKMULTISIG
//!   OP_ELSE
//!     <relative time lock (CScriptNum)> OP_CHECKSEQUENCEVERIFY OP_VERIFY
//!     <OP_2> <33-byte c_1> <33-byte c_2> <33-byte c_3> <OP_3> OP_CHECKMULTISIG
//!   OP_ENDIF

use crate::BtcError;
use sha2::{Digest, Sha256};

const OP_0: u8 = 0x00;
const OP_1_BASE: u8 = 0x50; // OP_1 = 0x51 .. OP_16 = 0x60
const OP_IF: u8 = 0x63;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_VERIFY: u8 = 0x69;
const OP_DROP: u8 = 0x75;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultScript {
    pub user_pubkey: [u8; 33],
    pub threshold: u8,
    pub guardian_pubkeys: Vec<[u8; 33]>,
    pub witness_script: Vec<u8>,
    pub script_pubkey: Vec<u8>,
}

impl VaultScript {
    pub fn valid_recovery_lock(sequence: u32) -> bool {
        (0x0040_0001..=0x0040_ffff).contains(&sequence)
    }

    /// Compile the revision-five time-based recovery branch in descriptor order.
    pub fn compile_time_recovery(
        user_pubkey: [u8; 33],
        threshold: u8,
        guardian_pubkeys: Vec<[u8; 33]>,
        sequence: u32,
        cold_pubkeys: Vec<[u8; 33]>,
    ) -> Result<Self, BtcError> {
        if !Self::valid_recovery_lock(sequence) {
            return Err(BtcError::Protocol(
                "invalid time-based recovery branch".into(),
            ));
        }
        Self::compile_cold_recovery(
            user_pubkey,
            threshold,
            guardian_pubkeys,
            sequence,
            cold_pubkeys,
        )
    }

    /// The same script for Recovery alone. Revision four also sealed a lock of zero units, and such
    /// a vault stays recoverable (`OPR-78`, `ADR-0030`).
    pub fn compile_cold_recovery(
        user_pubkey: [u8; 33],
        threshold: u8,
        guardian_pubkeys: Vec<[u8; 33]>,
        sequence: u32,
        cold_pubkeys: Vec<[u8; 33]>,
    ) -> Result<Self, BtcError> {
        if !(0x0040_0000..=0x0040_ffff).contains(&sequence) || cold_pubkeys.len() != 3 {
            return Err(BtcError::Protocol(
                "invalid time-based recovery branch".into(),
            ));
        }
        Self::compile_branches(
            user_pubkey,
            threshold,
            guardian_pubkeys,
            sequence,
            2,
            cold_pubkeys,
        )
    }

    fn compile_branches(
        user_pubkey: [u8; 33],
        threshold: u8,
        mut guardian_pubkeys: Vec<[u8; 33]>,
        sequence: u32,
        cold_threshold: u8,
        cold_pubkeys: Vec<[u8; 33]>,
    ) -> Result<Self, BtcError> {
        let n = guardian_pubkeys.len();
        let m = cold_pubkeys.len();
        if threshold == 0 || (threshold as usize) > n || n > 16 {
            return Err(BtcError::Protocol(
                "invalid guardian threshold/count".into(),
            ));
        }
        if cold_threshold == 0 || (cold_threshold as usize) > m || m > 16 {
            return Err(BtcError::Protocol(
                "invalid cold recovery threshold/count".into(),
            ));
        }
        if sequence == 0 {
            return Err(BtcError::Protocol("csv_blocks must be >= 1".into()));
        }
        guardian_pubkeys.sort();
        for w in guardian_pubkeys.windows(2) {
            if w[0] == w[1] {
                return Err(BtcError::Protocol("duplicate guardian pubkey".into()));
            }
        }
        for (index, key) in cold_pubkeys.iter().enumerate() {
            if cold_pubkeys[..index].contains(key) {
                return Err(BtcError::Protocol("duplicate cold recovery pubkey".into()));
            }
        }

        let mut ws = Vec::new();
        ws.push(OP_IF);
        push_data(&mut ws, &user_pubkey);
        ws.push(OP_CHECKSIGVERIFY);
        ws.push(OP_1_BASE + threshold);
        for g in &guardian_pubkeys {
            push_data(&mut ws, g);
        }
        ws.push(OP_1_BASE + (n as u8));
        ws.push(OP_CHECKMULTISIG);
        ws.push(OP_ELSE);
        push_script_num(&mut ws, i64::from(sequence));
        ws.push(OP_CHECKSEQUENCEVERIFY);
        ws.push(if sequence & (1 << 22) == 0 {
            OP_DROP
        } else {
            OP_VERIFY
        });
        ws.push(OP_1_BASE + cold_threshold);
        for c in &cold_pubkeys {
            push_data(&mut ws, c);
        }
        ws.push(OP_1_BASE + (m as u8));
        ws.push(OP_CHECKMULTISIG);
        ws.push(OP_ENDIF);

        let hash = Sha256::digest(&ws);
        let mut spk = Vec::with_capacity(34);
        spk.push(OP_0);
        spk.push(32);
        spk.extend_from_slice(&hash);

        Ok(Self {
            user_pubkey,
            threshold,
            guardian_pubkeys,
            witness_script: ws,
            script_pubkey: spk,
        })
    }

    /// Assemble the SegWit witness stack for the cooperative IF branch (Hot / Escape / Refresh).
    /// `guardian_sigs` maps compressed guardian pubkey -> DER signature bytes (without sighash byte).
    /// Signatures are automatically ordered to match `self.guardian_pubkeys` for `OP_CHECKMULTISIG`.
    pub fn assemble_cooperative_witness(
        &self,
        user_der_sig: &[u8],
        guardian_sigs: &[([u8; 33], Vec<u8>)],
        sighash_type: u8,
    ) -> Result<Vec<Vec<u8>>, BtcError> {
        let mut ordered_g_sigs: Vec<Vec<u8>> = Vec::with_capacity(self.threshold as usize);
        for gpk in &self.guardian_pubkeys {
            if let Some((_, der)) = guardian_sigs.iter().find(|(pk, _)| pk == gpk) {
                let mut sig = der.clone();
                sig.push(sighash_type);
                ordered_g_sigs.push(sig);
                if ordered_g_sigs.len() == self.threshold as usize {
                    break;
                }
            }
        }
        if ordered_g_sigs.len() < self.threshold as usize {
            return Err(BtcError::Protocol(format!(
                "insufficient guardian signatures: need {}, have {}",
                self.threshold,
                ordered_g_sigs.len()
            )));
        }

        let mut user_sig = user_der_sig.to_vec();
        user_sig.push(sighash_type);

        // Stack bottom-to-top consumed by OP_IF <user_pk> OP_CHECKSIGVERIFY <t> <g...> <n> OP_CHECKMULTISIG:
        // Top of stack must be 0x01 (OP_IF true), then user_sig (consumed by OP_CHECKSIGVERIFY),
        // then guardian sigs in pubkey order, with empty dummy vector at the bottom for CHECKMULTISIG bug.
        let mut witness = Vec::with_capacity(ordered_g_sigs.len() + 4);
        witness.push(Vec::new()); // BIP-147 NULLDUMMY for OP_CHECKMULTISIG
        witness.extend(ordered_g_sigs);
        witness.push(user_sig);
        witness.push(vec![0x01]); // take OP_IF branch
        witness.push(self.witness_script.clone());
        Ok(witness)
    }
}

pub(crate) fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    assert!(len <= 75, "vault script pushes <= 75 bytes");
    script.push(len as u8);
    script.extend_from_slice(data);
}

pub(crate) fn push_script_num(script: &mut Vec<u8>, val: i64) {
    if val == 0 {
        script.push(OP_0);
        return;
    }
    if (1..=16).contains(&val) {
        script.push(OP_1_BASE + (val as u8));
        return;
    }
    let neg = val < 0;
    let mut abs = val.unsigned_abs();
    let mut bytes = Vec::new();
    while abs > 0 {
        bytes.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if (bytes[bytes.len() - 1] & 0x80) != 0 {
        bytes.push(if neg { 0x80 } else { 0x00 });
    } else if neg {
        let last = bytes.len() - 1;
        bytes[last] |= 0x80;
    }
    push_data(script, &bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_pk(prefix: u8, fill: u8) -> [u8; 33] {
        let mut b = [fill; 33];
        b[0] = prefix;
        b
    }

    #[test]
    fn a_cooperative_witness_follows_the_script() {
        let user = fake_pk(0x02, 0x01);
        let g1 = fake_pk(0x02, 0x10);
        let g2 = fake_pk(0x03, 0x20);
        let g3 = fake_pk(0x02, 0x30);
        let cold = [0x40, 0x50, 0x60].map(|fill| fake_pk(0x02, fill)).to_vec();
        let compile = |lock| {
            VaultScript::compile_time_recovery(user, 2, vec![g3, g1, g2], lock, cold.clone())
        };
        assert!(compile(144).is_err(), "a lock in blocks");

        let vs = compile(0x0040_0004).unwrap();
        assert_eq!(vs.script_pubkey.len(), 34);
        assert_eq!(vs.script_pubkey[..2], [0x00, 32]);

        // Cooperative witness orders guardian signatures to match sorted pubkeys
        let coop = vs
            .assemble_cooperative_witness(
                &[0x30, 0x06],
                &[(g2, vec![0x30, 0x22]), (g1, vec![0x30, 0x11])],
                0x01,
            )
            .unwrap();
        assert_eq!(coop.len(), 6);
        assert!(coop[0].is_empty()); // NULLDUMMY
        assert_eq!(coop[1], vec![0x30, 0x11, 0x01]); // g1 comes before g2 in sorted order
        assert_eq!(coop[2], vec![0x30, 0x22, 0x01]);
        assert_eq!(coop[3], vec![0x30, 0x06, 0x01]); // user sig
        assert_eq!(coop[4], vec![0x01]); // OP_IF
        assert_eq!(coop[5], vs.witness_script);
    }
}
