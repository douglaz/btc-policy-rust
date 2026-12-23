#![forbid(unsafe_code)]

//! Protocol v2 P2WSH Vault Witness Script compiler, SegWit v0 Bech32 address encoder,
//! and Witness Stack Assembler for both cooperative (IF) and timelocked CSV recovery (ELSE) paths.
//!
//! WitnessScript layout:
//!   OP_IF
//!     <33-byte user_pk> OP_CHECKSIGVERIFY
//!     <OP_t> <33-byte g_1> ... <33-byte g_n> <OP_n> OP_CHECKMULTISIG
//!   OP_ELSE
//!     <csv_blocks (CScriptNum)> OP_CHECKSEQUENCEVERIFY OP_DROP
//!     <33-byte user_pk> OP_CHECKSIG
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
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGVERIFY: u8 = 0xad;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultScript {
    pub user_pubkey: [u8; 33],
    pub threshold: u8,
    pub guardian_pubkeys: Vec<[u8; 33]>,
    pub csv_blocks: u16,
    pub witness_script: Vec<u8>,
    pub script_pubkey: Vec<u8>,
}

impl VaultScript {
    /// Compile a canonical sorted-guardian Protocol v2 vault P2WSH witnessScript.
    pub fn compile(
        user_pubkey: [u8; 33],
        threshold: u8,
        mut guardian_pubkeys: Vec<[u8; 33]>,
        csv_blocks: u16,
    ) -> Result<Self, BtcError> {
        let n = guardian_pubkeys.len();
        if threshold == 0 || (threshold as usize) > n || n > 16 {
            return Err(BtcError::Protocol(
                "vault threshold/guardian count must satisfy 1 <= t <= n <= 16".into(),
            ));
        }
        if csv_blocks == 0 {
            return Err(BtcError::Protocol("csv_blocks must be >= 1".into()));
        }
        guardian_pubkeys.sort();
        for w in guardian_pubkeys.windows(2) {
            if w[0] == w[1] {
                return Err(BtcError::Protocol("duplicate guardian pubkey".into()));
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
        push_script_num(&mut ws, csv_blocks as i64);
        ws.push(OP_CHECKSEQUENCEVERIFY);
        ws.push(OP_DROP);
        push_data(&mut ws, &user_pubkey);
        ws.push(OP_CHECKSIG);
        ws.push(OP_ENDIF);

        // P2WSH scriptPubKey = OP_0 <32-byte SHA256(witnessScript)>
        let hash = Sha256::digest(&ws);
        let mut spk = Vec::with_capacity(34);
        spk.push(OP_0);
        spk.push(32);
        spk.extend_from_slice(&hash);

        Ok(Self {
            user_pubkey,
            threshold,
            guardian_pubkeys,
            csv_blocks,
            witness_script: ws,
            script_pubkey: spk,
        })
    }

    /// Compile a Protocol v2 P2WSH vault script with an `r`-of-`m` cold-key recovery multisig
    /// (e.g., 2-of-3 cold keys after `csv_blocks`, matching `btc-policy-lean` parity):
    ///   OP_IF <user_pk> OP_CHECKSIGVERIFY <t> <g1..gn> <n> OP_CHECKMULTISIG
    ///   OP_ELSE <csv> OP_CHECKSEQUENCEVERIFY OP_DROP <r> <c1..cm> <m> OP_CHECKMULTISIG
    ///   OP_ENDIF
    pub fn compile_with_cold_recovery(
        user_pubkey: [u8; 33],
        threshold: u8,
        guardian_pubkeys: Vec<[u8; 33]>,
        csv_blocks: u16,
        cold_threshold: u8,
        mut cold_pubkeys: Vec<[u8; 33]>,
    ) -> Result<Self, BtcError> {
        cold_pubkeys.sort();
        Self::compile_branches(
            user_pubkey,
            threshold,
            guardian_pubkeys,
            u32::from(csv_blocks),
            cold_threshold,
            cold_pubkeys,
        )
    }

    /// Compile the revision-five time-based recovery branch in descriptor order.
    pub fn compile_time_recovery(
        user_pubkey: [u8; 33],
        threshold: u8,
        guardian_pubkeys: Vec<[u8; 33]>,
        sequence: u32,
        cold_pubkeys: Vec<[u8; 33]>,
    ) -> Result<Self, BtcError> {
        if !(0x0040_0001..=0x0040_ffff).contains(&sequence) || cold_pubkeys.len() != 3 {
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
            csv_blocks: sequence as u16,
            witness_script: ws,
            script_pubkey: spk,
        })
    }

    /// Assemble the SegWit witness stack for an `r`-of-`m` cold-recovery ELSE branch
    /// (e.g., 2-of-3 cold keys).
    pub fn assemble_cold_recovery_witness(
        &self,
        ordered_cold_der_sigs: &[Vec<u8>],
        sighash_type: u8,
    ) -> Vec<Vec<u8>> {
        let mut witness = Vec::with_capacity(ordered_cold_der_sigs.len() + 3);
        witness.push(Vec::new()); // BIP-147 NULLDUMMY for OP_CHECKMULTISIG
        for der in ordered_cold_der_sigs {
            let mut s = der.clone();
            s.push(sighash_type);
            witness.push(s);
        }
        witness.push(Vec::new()); // OP_ELSE
        witness.push(self.witness_script.clone());
        witness
    }

    /// Encode the P2WSH SegWit v0 Bech32 address for `regtest` (`bcrt`), `signet`/`testnet` (`tb`).
    /// Explicitly refuses mainnet (`bc`) per V9 gate.
    pub fn bech32_address(&self, network: &str) -> Result<String, BtcError> {
        let hrp = match network.trim().to_ascii_lowercase().as_str() {
            "regtest" => "bcrt",
            "signet" | "testnet" | "testnet4" => "tb",
            "mainnet" | "bitcoin" => {
                return Err(BtcError::Protocol(
                    "V9 mainnet refusal: refusing to encode mainnet address".into(),
                ))
            }
            other => return Err(BtcError::Protocol(format!("unsupported network: {other}"))),
        };
        bech32_encode_segwit_v0(hrp, &self.script_pubkey[2..34])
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

    /// Assemble the SegWit witness stack for the timelocked ELSE recovery branch.
    pub fn assemble_recovery_witness(&self, user_der_sig: &[u8], sighash_type: u8) -> Vec<Vec<u8>> {
        let mut user_sig = user_der_sig.to_vec();
        user_sig.push(sighash_type);
        vec![
            user_sig,
            Vec::new(), // empty byte vector = false -> take OP_ELSE branch
            self.witness_script.clone(),
        ]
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

// --- BIP-173 Bech32 encoder for SegWit v0 ---

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn convert_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

fn bech32_encode_segwit_v0(hrp: &str, program: &[u8]) -> Result<String, BtcError> {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut data = Vec::with_capacity(1 + program.len() * 8 / 5 + 1);
    data.push(0u8); // witness version 0
    data.extend_from_slice(&convert_8_to_5(program));

    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ 1;
    for i in 0..6 {
        data.push(((polymod >> (5 * (5 - i))) & 31) as u8);
    }

    let mut addr = String::with_capacity(hrp.len() + 1 + data.len());
    addr.push_str(hrp);
    addr.push('1');
    for d in data {
        addr.push(CHARSET[d as usize] as char);
    }
    Ok(addr)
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
    fn vault_script_compile_bech32_and_witness_stacks() {
        let user = fake_pk(0x02, 0x01);
        let g1 = fake_pk(0x02, 0x10);
        let g2 = fake_pk(0x03, 0x20);
        let g3 = fake_pk(0x02, 0x30);

        let vs = VaultScript::compile(user, 2, vec![g3, g1, g2], 144).unwrap();
        assert_eq!(vs.script_pubkey.len(), 34);
        assert_eq!(vs.script_pubkey[0], 0x00);
        assert_eq!(vs.script_pubkey[1], 32);

        let regtest_addr = vs.bech32_address("regtest").unwrap();
        assert!(regtest_addr.starts_with("bcrt1q"));
        assert!(vs.bech32_address("mainnet").is_err());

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

        // Recovery witness takes OP_ELSE branch
        let rec = vs.assemble_recovery_witness(&[0x30, 0x99], 0x01);
        assert_eq!(rec.len(), 3);
        assert_eq!(rec[0], vec![0x30, 0x99, 0x01]);
        assert!(rec[1].is_empty());
        assert_eq!(rec[2], vs.witness_script);
    }
}
