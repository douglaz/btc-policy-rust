use argon2::Params;
use hmac::{Hmac, Mac};
use k256::ecdsa::{
    signature::hazmat::{PrehashSigner, PrehashVerifier},
    Signature, SigningKey, VerifyingKey,
};
use k256::elliptic_curve::{sec1::ToEncodedPoint, PrimeField};
use k256::{ProjectivePoint, Scalar};
use policy_ffi::PinVerdict;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub fn tagged_hash(tag: &str, message: &[u8]) -> [u8; 32] {
    let tag = Sha256::digest(tag);
    let mut hash = Sha256::new();
    hash.update(tag);
    hash.update(tag);
    hash.update(message);
    hash.finalize().into()
}

pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|err| err.to_string())?;
    Ok(bytes)
}

pub struct Key(SigningKey);

impl Key {
    pub fn generate() -> Result<Self, String> {
        loop {
            let bytes = Zeroizing::new(random::<32>()?);
            if let Ok(key) = SigningKey::from_slice(&*bytes) {
                return Ok(Self(key));
            }
        }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes().into())
    }

    pub fn channel_key(&self) -> Result<Self, String> {
        let secret = self.secret_bytes();
        let mut message = Zeroizing::new([0; 33]);
        message[..32].copy_from_slice(&*secret);
        for counter in 0..=256 {
            let len = if counter == 0 { 32 } else { 33 };
            message[32] = (counter as u8).wrapping_sub(1);
            let scalar = Zeroizing::new(tagged_hash("btc-policy/channel-key/v0", &message[..len]));
            if let Ok(key) = SigningKey::from_slice(&*scalar) {
                return Ok(Self(key));
            }
        }
        Err("channel key derivation failed".into())
    }

    pub fn public_key(&self) -> [u8; 33] {
        self.0
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .expect("compressed point")
    }

    pub fn matches_public_key(secret: &[u8; 32], public: &[u8; 33]) -> bool {
        SigningKey::from_slice(secret)
            .is_ok_and(|key| bool::from(Self(key).public_key().ct_eq(public)))
    }

    pub fn sign(&self, digest: &[u8; 32]) -> Result<Vec<u8>, String> {
        Ok(self.sign_low_s(digest)?.to_der().as_bytes().to_vec())
    }

    pub fn sign_compact(&self, digest: &[u8; 32]) -> Result<[u8; 64], String> {
        Ok(self.sign_low_s(digest)?.to_bytes().into())
    }

    fn sign_low_s(&self, digest: &[u8; 32]) -> Result<Signature, String> {
        let sig: Signature = self.0.sign_prehash(digest).map_err(|err| err.to_string())?;
        Ok(sig.normalize_s().unwrap_or(sig))
    }
}

/// Decode a public key in its one wire form: 33 bytes, compressed, with prefix 02 or 03.
/// The SEC1 decoder alone also takes the compact form, whose prefix 05 leaves the parity unsaid.
fn public_key(bytes: &[u8]) -> Option<VerifyingKey> {
    if bytes.len() != 33 || !matches!(bytes[0], 2 | 3) {
        return None;
    }
    VerifyingKey::from_sec1_bytes(bytes).ok()
}

pub fn point(bytes: &[u8]) -> bool {
    public_key(bytes).is_some()
}

pub fn verify(key: &[u8], digest: &[u8; 32], der: &[u8]) -> bool {
    Signature::from_der(der).is_ok_and(|sig| verify_low_s(key, digest, &sig))
}

pub fn verify_compact(key: &[u8], digest: &[u8; 32], compact: &[u8; 64]) -> bool {
    Signature::from_slice(compact).is_ok_and(|sig| verify_low_s(key, digest, &sig))
}

fn verify_low_s(key: &[u8], digest: &[u8; 32], sig: &Signature) -> bool {
    let Some(key) = public_key(key) else {
        return false;
    };
    sig.normalize_s().is_none() && key.verify_prehash(digest, sig).is_ok()
}

pub fn public_child(
    point: &[u8; 33],
    chain: &[u8; 32],
    index: u32,
) -> Option<([u8; 33], [u8; 32])> {
    if index >= 1 << 31 {
        return None;
    }
    let key = public_key(point)?;
    let mut mac = Hmac::<Sha512>::new_from_slice(chain).ok()?;
    mac.update(point);
    mac.update(&index.to_be_bytes());
    let output = mac.finalize().into_bytes();
    let bytes: [u8; 32] = output[..32].try_into().ok()?;
    let scalar = Option::<Scalar>::from(Scalar::from_repr(bytes.into()))?;
    let child = (ProjectivePoint::GENERATOR * scalar + ProjectivePoint::from(*key.as_affine()))
        .to_affine()
        .to_encoded_point(true);
    Some((
        child.as_bytes().try_into().ok()?,
        output[32..].try_into().ok()?,
    ))
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Slot {
    salt: [u8; 16],
    verifier: [u8; 32],
    role_mask: u8,
}

pub struct Pins {
    slots: [Slot; 2],
    weak: bool,
}

fn stretch(weak: bool, password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let (memory, time, lanes) = if weak { (32, 1, 1) } else { (65536, 3, 4) };
    let params = Params::new(memory, time, lanes, Some(32)).map_err(|err| err.to_string())?;
    super::stretch_pin(params, password, salt).map_err(|err| err.to_string())
}

fn pin_message(weak: bool, pin: &[u8], salt: &[u8; 16]) -> Result<Zeroizing<[u8; 48]>, String> {
    let output = stretch(weak, pin, salt)?;
    let mut message = Zeroizing::new([0; 48]);
    message[..16].copy_from_slice(salt);
    message[16..].copy_from_slice(&*output);
    Ok(message)
}

impl Slot {
    fn new(pin: &[u8], role: u8, weak: bool) -> Result<Self, String> {
        let salt = random()?;
        let data = pin_message(weak, pin, &salt)?;
        Ok(Self {
            salt,
            verifier: tagged_hash("btc-policy/pin-verifier/v0", &*data),
            role_mask: tagged_hash("btc-policy/pin-role/v0", &*data)[0] ^ role,
        })
    }
}

impl Pins {
    pub fn enroll(normal: &[u8], duress: &[u8], weak: bool) -> Result<Self, String> {
        if [normal, duress]
            .iter()
            .any(|pin| pin.is_empty() || pin.len() > 64)
            || bool::from(normal.ct_eq(duress))
        {
            return Err("invalid PIN enrollment".into());
        }
        let mut slots = [Slot::new(normal, 0, weak)?, Slot::new(duress, 1, weak)?];
        if random::<1>()?[0] & 1 == 1 {
            slots.swap(0, 1);
        }
        Ok(Self { slots, weak })
    }

    pub fn classify(&self, pin: &[u8]) -> Result<PinVerdict, String> {
        let mut matches = [0u8; 2];
        for slot in &self.slots {
            let data = pin_message(self.weak, pin, &slot.salt)?;
            let verifier = tagged_hash("btc-policy/pin-verifier/v0", &*data);
            let role = tagged_hash("btc-policy/pin-role/v0", &*data)[0] ^ slot.role_mask;
            let valid = verifier.ct_eq(&slot.verifier);
            matches[0] |= (valid & role.ct_eq(&0)).unwrap_u8();
            matches[1] |= (valid & role.ct_eq(&1)).unwrap_u8();
        }
        Ok(match matches {
            [_, 1] => PinVerdict::Duress,
            [1, _] => PinVerdict::Normal,
            _ => PinVerdict::Invalid,
        })
    }

    pub fn matches_verifier(&self, bytes: &[u8; 32]) -> bool {
        bool::from(self.slots[0].verifier.ct_eq(bytes) | self.slots[1].verifier.ct_eq(bytes))
    }

    pub fn carrier(&self, digest: &[u8; 32], salt: &[u8; 32]) -> Result<[u8; 32], String> {
        let data = stretch(self.weak, digest, salt)?;
        Ok(tagged_hash("btc-policy/vault-node/arm-carrier/v0", &*data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_keys_have_one_wire_form() {
        let key = Key::generate().unwrap();
        let good = key.public_key();
        let digest = [7; 32];
        let der = key.sign(&digest).unwrap();
        assert!(point(&good) && verify(&good, &digest, &der));
        // 05 is the SEC1 compact form of the same x coordinate, which the curve library accepts.
        for prefix in [0, 4, 5, 6] {
            let mut other = good;
            other[0] = prefix;
            assert!(!point(&other), "{prefix}");
            assert!(!verify(&other, &digest, &der), "{prefix}");
        }
        assert!(!point(&good[..32]));
    }

    /// The tenth digest of the specification, `WIR-26`. The other nine are in `policy-fed`.
    #[test]
    fn the_channel_key_is_the_published_one() {
        let key = Key(SigningKey::from_slice(&[0x11; 32]).unwrap());
        let scalar = key.channel_key().unwrap().secret_bytes();
        let digits: String = scalar.iter().map(|byte| format!("{byte:02x}")).collect();
        let published = "39d6dee9b0db353e509ef6daa3885eccb21dc01b4b471369b98cd6f3253f20c7";
        assert_eq!(digits, published);
    }
}
