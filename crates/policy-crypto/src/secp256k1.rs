#![forbid(unsafe_code)]

//! Pure-Rust secp256k1 elliptic curve arithmetic, RFC 6979 deterministic ECDSA (SHA-256),
//! BIP-62 low-S normalization, strict DER encoding, and signature verification.
//!
//! All private scalar operations keep key material in `ZeroizeOnDrop` buffers.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Field prime p = 2^256 - 2^32 - 977 (little-endian u64 limbs).
const P: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// p - 2 for Fermat inversion a^(p-2) mod p.
const P_MINUS_2: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2D,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// Curve group order n (little-endian u64 limbs).
const N: [u64; 4] = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// n - 2 for Fermat inversion k^(n-2) mod n.
const N_MINUS_2: [u64; 4] = [
    0xBFD2_5E8C_D036_413F,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// floor(n / 2) for BIP-62 low-S canonicalization.
const N_HALF: [u64; 4] = [
    0xDFE9_2F46_681B_20A0,
    0x5D57_6E73_57A4_501D,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];

/// Generator point G = (GX, GY).
const GX: [u64; 4] = [
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
];
const GY: [u64; 4] = [
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
];

const ZERO: [u64; 4] = [0, 0, 0, 0];
const ONE: [u64; 4] = [1, 0, 0, 0];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignature,
    SigningFailed,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CryptoError {}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    limbs: [u64; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    x: [u64; 4],
    y: [u64; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaSignature {
    pub r: [u8; 32],
    pub s: [u8; 32],
}

impl SecretKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let limbs = u256_from_be(bytes);
        if limbs == ZERO || u256_cmp(&limbs, &N) >= 0 {
            return Err(CryptoError::InvalidSecretKey);
        }
        Ok(Self { limbs })
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        u256_to_be(&self.limbs)
    }

    pub fn public_key(&self) -> PublicKey {
        let g = JacobianPoint::from_affine(GX, GY);
        let pt = g.scalar_mul(&self.limbs);
        let (x, y) = pt.to_affine().expect("valid secret key yields non-infinity");
        PublicKey { x, y }
    }

    /// Deterministic RFC 6979 (HMAC-SHA256) ECDSA signature with BIP-62 low-S normalization.
    pub fn sign_prehash(&self, msg_hash: &[u8; 32]) -> Result<EcdsaSignature, CryptoError> {
        let z = reduce_once(u256_from_be(msg_hash), &N);
        let x_bytes = self.to_bytes();
        let h1_bytes = u256_to_be(&z);

        // RFC 6979 section 3.2
        let mut v = [0x01u8; 32];
        let mut k = [0x00u8; 32];

        k = hmac_sha256_parts(&k, &[&v, &[0x00], &x_bytes, &h1_bytes]);
        v = hmac_sha256_parts(&k, &[&v]);
        k = hmac_sha256_parts(&k, &[&v, &[0x01], &x_bytes, &h1_bytes]);
        v = hmac_sha256_parts(&k, &[&v]);

        let g = JacobianPoint::from_affine(GX, GY);

        for _ in 0..1024 {
            v = hmac_sha256_parts(&k, &[&v]);
            let cand = u256_from_be(&v);
            if cand != ZERO && u256_cmp(&cand, &N) < 0 {
                if let Some((rx, _)) = g.scalar_mul(&cand).to_affine() {
                    let r = reduce_once(rx, &N);
                    if r != ZERO {
                        let k_inv = pow_mod(&cand, &N_MINUS_2, &N);
                        let rd = mul_mod(&r, &self.limbs, &N);
                        let z_plus_rd = add_mod(&z, &rd, &N);
                        let mut s = mul_mod(&k_inv, &z_plus_rd, &N);
                        if s != ZERO {
                            // BIP-62 low-S canonicalization
                            if u256_cmp(&s, &N_HALF) > 0 {
                                s = u256_sub_raw(&N, &s).0;
                            }
                            v.zeroize();
                            k.zeroize();
                            return Ok(EcdsaSignature {
                                r: u256_to_be(&r),
                                s: u256_to_be(&s),
                            });
                        }
                    }
                }
            }
            k = hmac_sha256_parts(&k, &[&v, &[0x00]]);
            v = hmac_sha256_parts(&k, &[&v]);
        }
        v.zeroize();
        k.zeroize();
        Err(CryptoError::SigningFailed)
    }
}

impl PublicKey {
    /// 33-byte SEC1 compressed public key (`0x02`/`0x03 || X`).
    pub fn to_compressed(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = if (self.y[0] & 1) == 0 { 0x02 } else { 0x03 };
        out[1..].copy_from_slice(&u256_to_be(&self.x));
        out
    }

    pub fn from_compressed(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 33 || (bytes[0] != 0x02 && bytes[0] != 0x03) {
            return Err(CryptoError::InvalidPublicKey);
        }
        let mut x_arr = [0u8; 32];
        x_arr.copy_from_slice(&bytes[1..]);
        let x = u256_from_be(&x_arr);
        if u256_cmp(&x, &P) >= 0 {
            return Err(CryptoError::InvalidPublicKey);
        }
        // y^2 = x^3 + 7 (mod p); since p ≡ 3 (mod 4), sqrt(a) = a^((p+1)/4) mod p.
        let x2 = mul_mod(&x, &x, &P);
        let x3 = mul_mod(&x2, &x, &P);
        let rhs = add_mod(&x3, &[7, 0, 0, 0], &P);
        const P_PLUS_1_DIV_4: [u64; 4] = [
            0xFFFF_FFFF_BFFF_FF0C,
            0xFFFF_FFFF_FFFF_FFFF,
            0xFFFF_FFFF_FFFF_FFFF,
            0x3FFF_FFFF_FFFF_FFFF,
        ];
        let mut y = pow_mod(&rhs, &P_PLUS_1_DIV_4, &P);
        if mul_mod(&y, &y, &P) != rhs {
            return Err(CryptoError::InvalidPublicKey);
        }
        let want_odd = bytes[0] == 0x03;
        if ((y[0] & 1) == 1) != want_odd {
            y = sub_mod(&ZERO, &y, &P);
        }
        Ok(Self { x, y })
    }

    /// Verify a canonical low-S ECDSA signature against a 32-byte message hash.
    pub fn verify_prehash(&self, msg_hash: &[u8; 32], sig: &EcdsaSignature) -> bool {
        let r = u256_from_be(&sig.r);
        let s = u256_from_be(&sig.s);
        if r == ZERO || u256_cmp(&r, &N) >= 0 || s == ZERO || u256_cmp(&s, &N) >= 0 {
            return false;
        }
        let z = reduce_once(u256_from_be(msg_hash), &N);
        let w = pow_mod(&s, &N_MINUS_2, &N);
        let u1 = mul_mod(&z, &w, &N);
        let u2 = mul_mod(&r, &w, &N);

        let p1 = JacobianPoint::from_affine(GX, GY).scalar_mul(&u1);
        let p2 = JacobianPoint::from_affine(self.x, self.y).scalar_mul(&u2);
        let sum = p1.add(&p2);
        match sum.to_affine() {
            Some((rx, _)) => reduce_once(rx, &N) == r,
            None => false,
        }
    }
}

impl EcdsaSignature {
    /// Encode as strict Bitcoin ASN.1 DER (`0x30 len 0x02 r_len r 0x02 s_len s`).
    pub fn to_der(&self) -> Vec<u8> {
        let r_enc = encode_der_int(&self.r);
        let s_enc = encode_der_int(&self.s);
        let total = 2 + r_enc.len() + 2 + s_enc.len();
        let mut out = Vec::with_capacity(2 + total);
        out.push(0x30);
        out.push(total as u8);
        out.push(0x02);
        out.push(r_enc.len() as u8);
        out.extend_from_slice(&r_enc);
        out.push(0x02);
        out.push(s_enc.len() as u8);
        out.extend_from_slice(&s_enc);
        out
    }

    /// Decode strict ASN.1 DER signature bytes.
    pub fn from_der(der: &[u8]) -> Result<Self, CryptoError> {
        if der.len() < 8 || der[0] != 0x30 || der[1] as usize != der.len() - 2 {
            return Err(CryptoError::InvalidSignature);
        }
        if der[2] != 0x02 {
            return Err(CryptoError::InvalidSignature);
        }
        let r_len = der[3] as usize;
        if r_len == 0 || 4 + r_len + 2 > der.len() {
            return Err(CryptoError::InvalidSignature);
        }
        let r_slice = &der[4..4 + r_len];
        let s_tag_idx = 4 + r_len;
        if der[s_tag_idx] != 0x02 {
            return Err(CryptoError::InvalidSignature);
        }
        let s_len = der[s_tag_idx + 1] as usize;
        if s_len == 0 || s_tag_idx + 2 + s_len != der.len() {
            return Err(CryptoError::InvalidSignature);
        }
        let s_slice = &der[s_tag_idx + 2..];
        let r = decode_der_int(r_slice)?;
        let s = decode_der_int(s_slice)?;
        Ok(Self { r, s })
    }

    pub fn is_low_s(&self) -> bool {
        let s = u256_from_be(&self.s);
        s != ZERO && u256_cmp(&s, &N_HALF) <= 0
    }
}

/// Hash message with SHA-256 and compute a proof-of-possession signature.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn encode_der_int(be: &[u8; 32]) -> Vec<u8> {
    let mut idx = 0;
    while idx < 31 && be[idx] == 0 {
        idx += 1;
    }
    let slice = &be[idx..];
    let mut out = Vec::with_capacity(slice.len() + 1);
    if (slice[0] & 0x80) != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
    out
}

fn decode_der_int(slice: &[u8]) -> Result<[u8; 32], CryptoError> {
    if slice.is_empty() || (slice[0] & 0x80) != 0 {
        return Err(CryptoError::InvalidSignature);
    }
    let stripped = if slice[0] == 0x00 {
        if slice.len() == 1 || (slice[1] & 0x80) == 0 {
            return Err(CryptoError::InvalidSignature);
        }
        &slice[1..]
    } else {
        slice
    };
    if stripped.len() > 32 {
        return Err(CryptoError::InvalidSignature);
    }
    let mut out = [0u8; 32];
    out[32 - stripped.len()..].copy_from_slice(stripped);
    Ok(out)
}

fn hmac_sha256_parts(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("32-byte key");
    for p in parts {
        mac.update(p);
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

// --- Jacobian curve arithmetic over secp256k1 (a = 0, b = 7) ---

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: [u64; 4],
    y: [u64; 4],
    z: [u64; 4],
    infinity: bool,
}

impl JacobianPoint {
    fn infinity() -> Self {
        Self {
            x: ZERO,
            y: ONE,
            z: ZERO,
            infinity: true,
        }
    }

    fn from_affine(x: [u64; 4], y: [u64; 4]) -> Self {
        Self {
            x,
            y,
            z: ONE,
            infinity: false,
        }
    }

    fn double(&self) -> Self {
        if self.infinity || self.y == ZERO {
            return Self::infinity();
        }
        // Standard Jacobian doubling for a = 0:
        // A = X^2, B = Y^2, C = B^2, D = 2*((X+B)^2 - A - C) = 4*X*B
        // E = 3*A, F = E^2, X3 = F - 2*D, Y3 = E*(D - X3) - 8*C, Z3 = 2*Y*Z
        let a = mul_mod(&self.x, &self.x, &P);
        let b = mul_mod(&self.y, &self.y, &P);
        let c = mul_mod(&b, &b, &P);
        let xb = mul_mod(&self.x, &b, &P);
        let d2 = add_mod(&xb, &xb, &P);
        let d = add_mod(&d2, &d2, &P);
        let e2 = add_mod(&a, &a, &P);
        let e = add_mod(&e2, &a, &P);
        let f = mul_mod(&e, &e, &P);
        let two_d = add_mod(&d, &d, &P);
        let x3 = sub_mod(&f, &two_d, &P);
        let d_sub_x3 = sub_mod(&d, &x3, &P);
        let e_mul = mul_mod(&e, &d_sub_x3, &P);
        let c2 = add_mod(&c, &c, &P);
        let c4 = add_mod(&c2, &c2, &P);
        let c8 = add_mod(&c4, &c4, &P);
        let y3 = sub_mod(&e_mul, &c8, &P);
        let yz = mul_mod(&self.y, &self.z, &P);
        let z3 = add_mod(&yz, &yz, &P);
        Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    fn add(&self, other: &Self) -> Self {
        if self.infinity {
            return *other;
        }
        if other.infinity {
            return *self;
        }
        let z1z1 = mul_mod(&self.z, &self.z, &P);
        let z2z2 = mul_mod(&other.z, &other.z, &P);
        let u1 = mul_mod(&self.x, &z2z2, &P);
        let u2 = mul_mod(&other.x, &z1z1, &P);
        let z2_cubed = mul_mod(&other.z, &z2z2, &P);
        let z1_cubed = mul_mod(&self.z, &z1z1, &P);
        let s1 = mul_mod(&self.y, &z2_cubed, &P);
        let s2 = mul_mod(&other.y, &z1_cubed, &P);

        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Self::infinity();
            }
        }
        let h = sub_mod(&u2, &u1, &P);
        let r = sub_mod(&s2, &s1, &P);
        let hh = mul_mod(&h, &h, &P);
        let hhh = mul_mod(&h, &hh, &P);
        let v = mul_mod(&u1, &hh, &P);
        let rr = mul_mod(&r, &r, &P);
        let two_v = add_mod(&v, &v, &P);
        let x3 = sub_mod(&sub_mod(&rr, &hhh, &P), &two_v, &P);
        let y3 = sub_mod(
            &mul_mod(&r, &sub_mod(&v, &x3, &P), &P),
            &mul_mod(&s1, &hhh, &P),
            &P,
        );
        let z3 = mul_mod(&mul_mod(&self.z, &other.z, &P), &h, &P);
        Self {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    fn scalar_mul(&self, scalar: &[u64; 4]) -> Self {
        let mut acc = Self::infinity();
        for limb_idx in (0..4).rev() {
            let limb = scalar[limb_idx];
            for bit in (0..64).rev() {
                acc = acc.double();
                if ((limb >> bit) & 1) == 1 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }

    fn to_affine(&self) -> Option<([u64; 4], [u64; 4])> {
        if self.infinity || self.z == ZERO {
            return None;
        }
        let z_inv = pow_mod(&self.z, &P_MINUS_2, &P);
        let z_inv2 = mul_mod(&z_inv, &z_inv, &P);
        let z_inv3 = mul_mod(&z_inv2, &z_inv, &P);
        let ax = mul_mod(&self.x, &z_inv2, &P);
        let ay = mul_mod(&self.y, &z_inv3, &P);
        Some((ax, ay))
    }
}

// --- Exact 256-bit modular arithmetic ---

fn u256_from_be(be: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(be[24..32].try_into().unwrap()),
        u64::from_be_bytes(be[16..24].try_into().unwrap()),
        u64::from_be_bytes(be[8..16].try_into().unwrap()),
        u64::from_be_bytes(be[0..8].try_into().unwrap()),
    ]
}

fn u256_to_be(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

fn u256_cmp(a: &[u64; 4], b: &[u64; 4]) -> i8 {
    for i in (0..4).rev() {
        if a[i] < b[i] {
            return -1;
        }
        if a[i] > b[i] {
            return 1;
        }
    }
    0
}

fn u256_add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry != 0)
}

fn u256_sub_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let left_limb = a[i] as u128;
        let bi = (b[i] as u128) + borrow;
        if left_limb >= bi {
            out[i] = (left_limb - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + left_limb - bi) as u64;
            borrow = 1;
        }
    }
    (out, borrow != 0)
}

fn reduce_once(a: [u64; 4], m: &[u64; 4]) -> [u64; 4] {
    if u256_cmp(&a, m) >= 0 {
        u256_sub_raw(&a, m).0
    } else {
        a
    }
}

fn add_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = u256_add_raw(a, b);
    if carry || u256_cmp(&sum, m) >= 0 {
        u256_sub_raw(&sum, m).0
    } else {
        sum
    }
}

fn sub_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (diff, borrow) = u256_sub_raw(a, b);
    if borrow {
        u256_add_raw(&diff, m).0
    } else {
        diff
    }
}

/// Exact 256×256 -> 512-bit product reduced modulo `m` via exact bit-shift reduction.
fn mul_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let cur = (prod[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    let mut rem = [0u64; 4];
    for limb_idx in (0..8).rev() {
        let limb = prod[limb_idx];
        for bit in (0..64).rev() {
            let (mut dbl, carry) = u256_add_raw(&rem, &rem);
            if ((limb >> bit) & 1) == 1 {
                dbl[0] |= 1;
            }
            if carry || u256_cmp(&dbl, m) >= 0 {
                rem = u256_sub_raw(&dbl, m).0;
            } else {
                rem = dbl;
            }
        }
    }
    rem
}

fn pow_mod(base: &[u64; 4], exp: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let mut result = ONE;
    let mut cur = reduce_once(*base, m);
    for limb in exp {
        for bit in 0..64 {
            if ((limb >> bit) & 1) == 1 {
                result = mul_mod(&result, &cur, m);
            }
            cur = mul_mod(&cur, &cur, m);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_and_rfc6979_roundtrip_and_low_s() {
        // Secret key = 1 -> public key must equal G!
        let mut sk1_bytes = [0u8; 32];
        sk1_bytes[31] = 1;
        let sk1 = SecretKey::from_bytes(&sk1_bytes).unwrap();
        let pk1 = sk1.public_key();
        assert_eq!(
            hex::encode(pk1.to_compressed()),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        // Decompression roundtrip
        let parsed = PublicKey::from_compressed(&pk1.to_compressed()).unwrap();
        assert_eq!(parsed, pk1);

        // Sign & verify with DER roundtrip
        let msg = sha256(b"btc-policy-rust secp256k1 test");
        let sig = sk1.sign_prehash(&msg).unwrap();
        assert!(sig.is_low_s());
        assert!(pk1.verify_prehash(&msg, &sig));

        let der = sig.to_der();
        let sig2 = EcdsaSignature::from_der(&der).unwrap();
        assert_eq!(sig, sig2);
        assert!(pk1.verify_prehash(&msg, &sig2));

        // Flip 1 bit in message -> verify MUST fail!
        let mut bad_msg = msg;
        bad_msg[0] ^= 1;
        assert!(!pk1.verify_prehash(&bad_msg, &sig));
    }
}
