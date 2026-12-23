#![forbid(unsafe_code)]

//! RAM-only zeroized secret custody and constant-work Argon2id PIN evaluation.
//!
//! Raw PIN bytes and guardian signing keys live strictly in Rust `Zeroizing` buffers and
//! NEVER cross the FFI boundary into the Lean runtime.

pub mod ceremony;
pub mod custody;
pub mod secp256k1;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hmac::{Hmac, Mac};
use policy_ffi::PinVerdict;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Production Argon2id parameters (64 MiB, 3 iterations, 1 lane).
    pub const PRODUCTION: Self = Self {
        m_cost_kib: 65_536,
        t_cost: 3,
        p_cost: 1,
    };

    /// Fast deterministic parameters for unit/integration tests only.
    pub const TEST_FAST: Self = Self {
        m_cost_kib: 1024,
        t_cost: 1,
        p_cost: 1,
    };
}

/// RAM-only enrolled Normal and Duress PIN slots (zeroized automatically on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PinSlots {
    #[zeroize(skip)]
    params: KdfParams,
    normal_salt: [u8; 16],
    duress_salt: [u8; 16],
    normal_digest: [u8; 32],
    duress_digest: [u8; 32],
}

impl PinSlots {
    pub fn enroll(
        params: KdfParams,
        normal_pin: &[u8],
        duress_pin: &[u8],
        normal_salt: [u8; 16],
        duress_salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        if normal_pin.is_empty() || duress_pin.is_empty() || normal_pin.len() > 64 || duress_pin.len() > 64 {
            return Err("PIN length must be 1..=64 bytes");
        }
        let normal_digest = derive_argon2(params, normal_pin, &normal_salt)?;
        let duress_digest = derive_argon2(params, duress_pin, &duress_salt)?;
        Ok(Self {
            params,
            normal_salt,
            duress_salt,
            normal_digest: *normal_digest,
            duress_digest: *duress_digest,
        })
    }

    /// Constant-work evaluation of BOTH slots (Normal and Duress) with constant-time comparison.
    /// Per SPN-16: if both slots match, Duress wins.
    pub fn evaluate(&self, candidate_pin: &[u8]) -> PinVerdict {
        if candidate_pin.is_empty() || candidate_pin.len() > 64 {
            return PinVerdict::Invalid;
        }
        let pin_buf = Zeroizing::new(candidate_pin.to_vec());
        let Ok(cand_normal) = derive_argon2(self.params, &pin_buf, &self.normal_salt) else {
            return PinVerdict::Invalid;
        };
        let Ok(cand_duress) = derive_argon2(self.params, &pin_buf, &self.duress_salt) else {
            return PinVerdict::Invalid;
        };
        let normal_ok: bool = (*cand_normal).ct_eq(&self.normal_digest).into();
        let duress_ok: bool = (*cand_duress).ct_eq(&self.duress_digest).into();
        if duress_ok {
            PinVerdict::Duress
        } else if normal_ok {
            PinVerdict::Normal
        } else {
            PinVerdict::Invalid
        }
    }
}

fn derive_argon2(
    params: KdfParams,
    pin: &[u8],
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| "invalid Argon2id params")?;
    stretch_pin(p, pin, salt).map_err(|_| "Argon2id hashing failed")
}

fn stretch_pin(
    params: Params,
    password: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, argon2::Error> {
    let mut memory = Zeroizing::new(Vec::new());
    let blocks = params.block_count();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| argon2::Error::MemoryTooMuch)?;
    memory.resize(blocks, Block::default());
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = Zeroizing::new([0; 32]);
    argon.hash_password_into_with_memory(password, salt, &mut *output, &mut *memory)?;
    Ok(output)
}

/// RAM-only 256-bit guardian signing key (zeroized automatically on drop).
/// Supports both HMAC authority receipts and real secp256k1 RFC 6979 low-S DER ECDSA signatures.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct GuardianKey {
    secret: [u8; 32],
    ecdsa: secp256k1::SecretKey,
}

impl GuardianKey {
    pub fn from_bytes(secret: [u8; 32]) -> Self {
        let ecdsa = secp256k1::SecretKey::from_bytes(&secret).unwrap_or_else(|_| {
            let derived = secp256k1::sha256(&secret);
            secp256k1::SecretKey::from_bytes(&derived).expect("non-zero sha256 scalar")
        });
        Self { secret, ecdsa }
    }

    pub fn public_key_compressed(&self) -> [u8; 33] {
        self.ecdsa.public_key().to_compressed()
    }

    pub fn secret_key(&self) -> &secp256k1::SecretKey {
        &self.ecdsa
    }

    pub fn sign_ecdsa_der(&self, sighash: &[u8; 32]) -> Result<Vec<u8>, secp256k1::CryptoError> {
        Ok(self.ecdsa.sign_prehash(sighash)?.to_der())
    }

    pub fn sign_authority(&self, txid: &[u8], sighash: &[u8; 32]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("32-byte key");
        mac.update(b"btc-policy-rust-authority-v2");
        mac.update(txid);
        mac.update(sighash);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }
}

pub fn double_sha256(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

pub mod rev5;
