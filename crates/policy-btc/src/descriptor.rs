#![forbid(unsafe_code)]

//! BIP-380 Bitcoin Output Descriptor checksum (`#xxxxxxxx`), strict Protocol v2 descriptor
//! grammar validation, and Base58Check codec (`Verifier/{Descriptor,DescriptorGrammar,Base58}.lean` parity).

use crate::BtcError;
use sha2::{Digest, Sha256};

/// BIP-380 descriptor input character set (positions 0..95).
const INPUT_CHARSET: &str =
    "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
pub(crate) const CHECKSUM_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn desc_polymod(mut c: u64, val: u64) -> u64 {
    let c0 = c >> 35;
    c = ((c & 0x07ff_ffff_ff) << 5) ^ val;
    if (c0 & 1) != 0 {
        c ^= 0xf5de_e519_89;
    }
    if (c0 & 2) != 0 {
        c ^= 0xa9fd_ca33_12;
    }
    if (c0 & 4) != 0 {
        c ^= 0x1bab_10e3_2d;
    }
    if (c0 & 8) != 0 {
        c ^= 0x3706_b167_7a;
    }
    if (c0 & 16) != 0 {
        c ^= 0x644d_626f_fd;
    }
    c
}

/// Compute the exact 8-character BIP-380 checksum for a descriptor string (without `#checksum`).
pub fn descriptor_checksum(desc: &str) -> Result<String, BtcError> {
    let mut c = 1u64;
    let mut cls = 0u64;
    let mut clscount = 0u64;
    for ch in desc.chars() {
        let pos = INPUT_CHARSET
            .find(ch)
            .ok_or_else(|| BtcError::Protocol(format!("invalid descriptor character: {ch:?}")))?
            as u64;
        c = desc_polymod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        clscount += 1;
        if clscount == 3 {
            c = desc_polymod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = desc_polymod(c, cls);
    }
    for _ in 0..8 {
        c = desc_polymod(c, 0);
    }
    c ^= 1;

    let mut out = String::with_capacity(8);
    for j in 0..8 {
        let idx = ((c >> (5 * (7 - j))) & 31) as usize;
        out.push(CHECKSUM_CHARSET[idx] as char);
    }
    Ok(out)
}

/// Append `#<bip380-checksum>` to a descriptor body.
pub fn append_descriptor_checksum(desc_body: &str) -> Result<String, BtcError> {
    let stripped = desc_body.split('#').next().unwrap_or(desc_body);
    let chk = descriptor_checksum(stripped)?;
    Ok(format!("{stripped}#{chk}"))
}

/// Verify an output descriptor's BIP-380 checksum (if present) and strict `wsh(...)` parenthesis balance.
pub fn validate_vault_descriptor(desc: &str) -> Result<(), BtcError> {
    let body = if let Some((b, chk)) = desc.split_once('#') {
        if chk.len() != 8 {
            return Err(BtcError::Protocol("BIP-380 checksum must be 8 chars".into()));
        }
        let expected = descriptor_checksum(b)?;
        if expected != chk {
            return Err(BtcError::Protocol(format!(
                "BIP-380 checksum mismatch: expected {expected}, got {chk}"
            )));
        }
        b
    } else {
        desc
    };

    if !body.starts_with("wsh(") || !body.ends_with(')') {
        return Err(BtcError::Protocol(
            "vault descriptor must be a canonical wsh(...) expression".into(),
        ));
    }
    let mut depth = 0i32;
    for (idx, ch) in body.chars().enumerate() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(BtcError::Protocol("unbalanced ')' in descriptor".into()));
                }
                if depth == 0 && idx + 1 != body.len() {
                    return Err(BtcError::Protocol(
                        "trailing characters after top-level wsh(...)".into(),
                    ));
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(BtcError::Protocol("unclosed '(' in descriptor".into()));
    }
    Ok(())
}

/// Pure-Rust Base58Check encoder (`payload || SHA256d(payload)[..4]`).
pub fn base58check_encode(payload: &[u8]) -> String {
    let h1 = Sha256::digest(payload);
    let h2 = Sha256::digest(h1);
    let mut data = Vec::with_capacity(payload.len() + 4);
    data.extend_from_slice(payload);
    data.extend_from_slice(&h2[..4]);

    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &data {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}

/// Pure-Rust Base58Check decoder verifying the 4-byte SHA256d checksum.
pub fn base58check_decode(s: &str) -> Result<Vec<u8>, BtcError> {
    let leading_ones = s.bytes().take_while(|&b| b == b'1').count();
    let mut bytes: Vec<u8> = Vec::new();
    for b in s.bytes() {
        let val = BASE58_ALPHABET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| BtcError::Protocol("invalid Base58 character".into()))?
            as u32;
        let mut carry = val;
        for slot in &mut bytes {
            carry += (*slot as u32) * 58;
            *slot = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut decoded = vec![0u8; leading_ones];
    decoded.extend(bytes.into_iter().rev());
    if decoded.len() < 4 {
        return Err(BtcError::Protocol("Base58Check payload too short".into()));
    }
    let split = decoded.len() - 4;
    let payload = &decoded[..split];
    let checksum = &decoded[split..];
    let h1 = Sha256::digest(payload);
    let h2 = Sha256::digest(h1);
    if &h2[..4] != checksum {
        return Err(BtcError::Protocol("Base58Check checksum mismatch".into()));
    }
    Ok(payload.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip380_descriptor_checksum_golden_and_validation() {
        // Official Bitcoin Core BIP-380 test vector:
        // wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)#8zl0zxma
        let desc = "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)";
        assert_eq!(descriptor_checksum(desc).unwrap(), "8zl0zxma");

        let wsh = "wsh(multi(2,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5))";
        let with_chk = append_descriptor_checksum(wsh).unwrap();
        validate_vault_descriptor(&with_chk).unwrap();
        let bad_chk = format!("{}a", &with_chk[..with_chk.len() - 1]);
        assert!(validate_vault_descriptor(&bad_chk).is_err());
    }

    #[test]
    fn base58check_roundtrip_and_tamper() {
        let payload = [0x00u8, 0x01, 0x02, 0x03, 0x04, 0xff];
        let enc = base58check_encode(&payload);
        assert!(enc.starts_with('1'));
        assert_eq!(base58check_decode(&enc).unwrap(), payload);
        let mut tampered = enc.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'2' { b'3' } else { b'2' };
        assert!(base58check_decode(&String::from_utf8(tampered).unwrap()).is_err());
    }
}
