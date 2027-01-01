use argon2::Params;
use hmac::{Hmac, Mac};
use k256::ecdsa::{
    signature::hazmat::{PrehashSigner, PrehashVerifier},
    Signature, SigningKey, VerifyingKey,
};
use k256::elliptic_curve::{sec1::ToEncodedPoint, PrimeField};
use k256::{ProjectivePoint, Scalar};
use policy_ffi::{locked::Locked, PinVerdict};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::wiped;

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
    random_into(&mut bytes)?;
    Ok(bytes)
}

/// Fill the caller's secret buffer in place.
pub fn random_into(bytes: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(bytes).map_err(|err| err.to_string())
}

/// `MAN-16`'s guardian chain code: the SHA-256 of the text `btc-policy/guardian-chain-code/v0`.
pub const GUARDIAN_CHAIN_CODE: [u8; 32] = [
    0xc4, 0xfd, 0x89, 0x4e, 0xbf, 0xf0, 0xae, 0x22, 0x9b, 0xdc, 0xaa, 0x59, 0x8b, 0x9c, 0x70, 0xf9,
    0x1e, 0x67, 0xe3, 0xc9, 0x04, 0xe2, 0x63, 0xf1, 0x66, 0x4b, 0xdf, 0xd0, 0x92, 0x02, 0x5f, 0x7d,
];

/// BIP-32's HMAC for an unhardened child: its left half and its chain code. All its input is public.
pub fn child_mac(chain: &[u8; 32], point: &[u8; 33], index: u32) -> [[u8; 32]; 2] {
    let mut mac = Hmac::<Sha512>::new_from_slice(chain).expect("any key length");
    mac.update(point);
    mac.update(&index.to_be_bytes());
    let output = mac.finalize().into_bytes();
    let half = |half: &[u8]| half.try_into().expect("half of 64 bytes");
    [half(&output[..32]), half(&output[32..])]
}

/// A private key. Its bytes are in locked memory from the draw on, and each use parses them again, so
/// no parsed key outlives the use.
pub struct Key {
    secret: Locked<[u8; 32]>,
    public: [u8; 33],
}

/// The public key of these bytes, if they are a private key at all.
fn public_of(secret: &[u8; 32]) -> Option<[u8; 33]> {
    wiped(|| {
        let key = SigningKey::from_slice(secret).ok()?;
        let point = key.verifying_key().to_encoded_point(true);
        Some(point.as_bytes().try_into().expect("compressed point"))
    })
}

impl Key {
    pub fn generate() -> Result<Self, String> {
        let mut secret = Locked::<[u8; 32]>::new()?;
        loop {
            random_into(&mut *secret)?;
            if let Some(public) = public_of(&secret) {
                return Ok(Self { secret, public });
            }
        }
    }

    /// A guardian's signing key, the `/0/0` child of the parent secret that `draw` gives, and the
    /// parent's public key (`MAN-16`). The parent and the first step's child are wiped before this
    /// returns (`MAN-17`). An invalid child discards everything and draws another parent; no other
    /// child number is ever taken.
    pub fn guardian(
        mut draw: impl FnMut() -> Result<Self, String>,
        mut mac: impl FnMut(&[u8; 32], &[u8; 33], u32) -> [[u8; 32]; 2],
    ) -> Result<(Self, [u8; 33]), String> {
        loop {
            let parent = draw()?;
            let Some((middle, chain)) = parent.child(&GUARDIAN_CHAIN_CODE, &mut mac)? else {
                continue;
            };
            if let Some((signing, _)) = middle.child(&chain, &mut mac)? {
                return Ok((signing, parent.public));
            }
        }
    }

    /// BIP-32's private child of number 0, unhardened, and its chain code. There is none if BIP-32
    /// declares the child invalid.
    pub fn child(
        &self,
        chain: &[u8; 32],
        mut mac: impl FnMut(&[u8; 32], &[u8; 33], u32) -> [[u8; 32]; 2],
    ) -> Result<Option<(Self, [u8; 32])>, String> {
        let [left, chain] = mac(chain, &self.public, 0);
        let Some(tweak) = Option::<Scalar>::from(Scalar::from_repr(left.into())) else {
            return Ok(None);
        };
        let mut secret = Locked::<[u8; 32]>::new()?;
        wiped(|| {
            let own = Option::<Scalar>::from(Scalar::from_repr((*self.secret).into()));
            secret.copy_from_slice(&(own.expect("a private key") + tweak).to_repr());
        });
        Ok(public_of(&secret).map(|public| (Self { secret, public }, chain)))
    }

    /// Read a key from its file text: 64 hexadecimal digits, with white space around them (`OPR-88`).
    /// The digits are the caller's to wipe.
    pub fn from_hex(text: &[u8]) -> Result<Self, String> {
        let mut secret = Locked::<[u8; 32]>::new()?;
        let digits = text.trim_ascii();
        let whole = digits.len() == 64 && digits.iter().all(u8::is_ascii_hexdigit);
        let public = whole.then(|| {
            wiped(|| {
                let digit = |byte: u8| char::from(byte).to_digit(16).unwrap_or(0) as u8;
                for (byte, pair) in secret.iter_mut().zip(digits.chunks(2)) {
                    *byte = digit(pair[0]) << 4 | digit(pair[1]);
                }
            });
            public_of(&secret)
        });
        let public = public.flatten().ok_or("the file does not hold one private key")?;
        Ok(Self { secret, public })
    }

    /// The bytes in their locked memory. A copy is the caller's to wipe.
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn channel_key(&self) -> Result<Self, String> {
        let mut secret = Locked::<[u8; 32]>::new()?;
        for counter in 0..=256 {
            let len = if counter == 0 { 32 } else { 33 };
            wiped(|| {
                let mut message = Zeroizing::new([0; 33]);
                message[..32].copy_from_slice(&*self.secret);
                message[32] = (counter as u8).wrapping_sub(1);
                *secret = tagged_hash("btc-policy/channel-key/v0", &message[..len]);
            });
            if let Some(public) = public_of(&secret) {
                return Ok(Self { secret, public });
            }
        }
        Err("channel key derivation failed".into())
    }

    pub fn public_key(&self) -> [u8; 33] {
        self.public
    }

    pub fn matches_public_key(secret: &[u8; 32], public: &[u8; 33]) -> bool {
        public_of(secret).is_some_and(|own| bool::from(own.ct_eq(public)))
    }

    pub fn sign(&self, digest: &[u8; 32]) -> Result<Vec<u8>, String> {
        Ok(self.sign_low_s(digest)?.to_der().as_bytes().to_vec())
    }

    pub fn sign_compact(&self, digest: &[u8; 32]) -> Result<[u8; 64], String> {
        Ok(self.sign_low_s(digest)?.to_bytes().into())
    }

    fn sign_low_s(&self, digest: &[u8; 32]) -> Result<Signature, String> {
        let sig: Signature = wiped(|| SigningKey::from_slice(&*self.secret)?.sign_prehash(digest))
            .map_err(|err| err.to_string())?;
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
    let [left, chain] = child_mac(chain, point, index);
    let scalar = Option::<Scalar>::from(Scalar::from_repr(left.into()))?;
    let child = (ProjectivePoint::GENERATOR * scalar + ProjectivePoint::from(*key.as_affine()))
        .to_affine()
        .to_encoded_point(true);
    Some((child.as_bytes().try_into().ok()?, chain))
}

#[derive(Default, Zeroize)]
struct Slot {
    salt: [u8; 16],
    verifier: [u8; 32],
    role_mask: u8,
}

pub struct Pins {
    slots: Locked<[Slot; 2]>,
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
    /// Fill this slot in its place.
    fn enroll(&mut self, pin: &[u8], role: u8, weak: bool, salt: [u8; 16]) -> Result<(), String> {
        self.salt = salt;
        wiped(|| {
            let data = pin_message(weak, pin, &self.salt)?;
            self.verifier = tagged_hash("btc-policy/pin-verifier/v0", &*data);
            self.role_mask = tagged_hash("btc-policy/pin-role/v0", &*data)[0] ^ role;
            Ok(())
        })
    }
}

pub enum EnrollmentError {
    /// The PINs or their salts are refused.
    Invalid(&'static str),
    Host(String),
}

impl From<EnrollmentError> for String {
    fn from(error: EnrollmentError) -> Self {
        match error {
            EnrollmentError::Invalid(detail) => detail.into(),
            EnrollmentError::Host(detail) => detail,
        }
    }
}

impl Pins {
    pub fn enroll(normal: &[u8], duress: &[u8], weak: bool) -> Result<Self, String> {
        Self::with_salts(normal, duress, weak, [random()?, random()?], || true).map_err(String::from)
    }

    pub fn enroll_until(
        normal: &[u8],
        duress: &[u8],
        weak: bool,
        deadline: std::time::Instant,
    ) -> Result<Self, EnrollmentError> {
        let salt = || random().map_err(EnrollmentError::Host);
        Self::with_salts(normal, duress, weak, [salt()?, salt()?], || {
            std::time::Instant::now() < deadline
        })
    }

    /// Two equal salts come only from a broken random generator, which also drew the keys (`MAN-21`).
    fn with_salts(
        normal: &[u8],
        duress: &[u8],
        weak: bool,
        salts: [[u8; 16]; 2],
        mut in_time: impl FnMut() -> bool,
    ) -> Result<Self, EnrollmentError> {
        if salts[0] == salts[1] {
            return Err(EnrollmentError::Invalid("the random generator gave one salt twice"));
        }
        if [normal, duress]
            .iter()
            .any(|pin| pin.is_empty() || pin.len() > 64)
        {
            return Err(EnrollmentError::Invalid("a PIN is empty or too long"));
        }
        let mut equal = (normal.len() as u8).ct_eq(&(duress.len() as u8));
        for index in 0..64 {
            let digit = |pin: &[u8]| pin.get(index).copied().unwrap_or(0);
            equal &= digit(normal).ct_eq(&digit(duress));
        }
        if bool::from(equal) {
            return Err(EnrollmentError::Invalid("the Normal and Duress PINs must differ"));
        }
        let mut slots = Locked::<[Slot; 2]>::new().map_err(EnrollmentError::Host)?;
        let first = random::<1>().map_err(EnrollmentError::Host)?[0] & 1;
        for (role, pin) in [(0, normal), (1, duress)] {
            if !in_time() {
                return Err(EnrollmentError::Host("PIN enrollment deadline passed".into()));
            }
            slots[usize::from(role ^ first)]
                .enroll(pin, role, weak, salts[usize::from(role)])
                .map_err(EnrollmentError::Host)?;
        }
        Ok(Self { slots, weak })
    }

    pub fn classify(&self, pin: &[u8]) -> Result<PinVerdict, String> {
        wiped(|| self.compare(pin))
    }

    fn compare(&self, pin: &[u8]) -> Result<PinVerdict, String> {
        let mut matches = [0u8; 2];
        for slot in self.slots.iter() {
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
        wiped(|| {
            let data = stretch(self.weak, digest, salt)?;
            Ok(tagged_hash("btc-policy/vault-node/arm-carrier/v0", &*data))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::copies::copies;

    #[test]
    fn a_key_file_gives_its_key_or_nothing() {
        let key = Key::generate().unwrap();
        let digits = key.secret_bytes().iter().map(|byte| format!("{byte:02x}"));
        let text: String = digits.collect();
        for text in [text.clone(), format!("{text}\n")] {
            let read = Key::from_hex(text.as_bytes()).unwrap();
            assert_eq!(read.public_key(), key.public_key());
        }
        let (short, zero, order) = (&text[1..], "00".repeat(32), "ff".repeat(32));
        for text in [short, "", &zero, &order, &text.replace(&text[..1], "g"), &format!("{text}00")] {
            assert!(Key::from_hex(text.as_bytes()).is_err(), "{} bytes", text.len());
        }
    }

    #[test]
    fn equal_salts_enroll_no_pins() {
        let enroll = |salts| Pins::with_salts(b"1234", b"9876", true, salts, || true);
        assert!(enroll([[1; 16], [2; 16]]).is_ok());
        assert!(matches!(enroll([[1; 16], [1; 16]]), Err(EnrollmentError::Invalid(_))));
    }

    #[test]
    fn pin_enrollment_checks_its_deadline_before_each_hash() {
        let expired = std::time::Instant::now();
        let outcome = Pins::enroll_until(b"1234", b"9876", true, expired);
        assert!(matches!(outcome, Err(EnrollmentError::Host(detail)) if detail == "PIN enrollment deadline passed"));
        let mut checks = 0;
        let outcome = Pins::with_salts(b"1234", b"9876", true, [[1; 16], [2; 16]], || {
            checks += 1;
            checks == 1
        });
        assert_eq!(checks, 2);
        assert!(matches!(outcome, Err(EnrollmentError::Host(detail)) if detail == "PIN enrollment deadline passed"));
    }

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

    /// `MAN-16`, `MAN-17`, `MAN-21`, `STO-11`: no use of a key or of the PIN slots leaves a second copy
    /// in this process, on the stack or in the heap. Each scan follows its use at once, because the
    /// next use would write over the same stack.
    #[test]
    fn each_secret_has_one_copy_and_its_pages_are_locked() {
        #[track_caller]
        fn alone(secret: &[u8; 32]) {
            assert_eq!(copies(secret), [(secret.as_ptr() as usize, true)]);
        }
        /// What a library may leave, so far down that no later call here writes over all of it.
        #[inline(never)]
        fn spill(secret: &[u8; 32]) {
            std::hint::black_box(&mut [*secret; 1000]);
        }
        let key = Key::generate().unwrap();
        alone(&key.secret);
        wiped(|| spill(&key.secret));
        alone(&key.secret);
        let panicked = std::panic::catch_unwind(|| {
            wiped(|| {
                spill(&key.secret);
                panic!("planted");
            })
        });
        assert!(panicked.is_err());
        alone(&key.secret);
        let channel = key.channel_key().unwrap();
        alone(&key.secret);
        alone(&channel.secret);
        key.sign(&[7; 32]).unwrap();
        alone(&key.secret);
        let pins = Pins::enroll(b"1111", b"2222", true).unwrap();
        for slot in pins.slots.iter() {
            alone(&slot.verifier);
        }
        for (pin, verdict) in [(b"1111", PinVerdict::Normal), (b"2222", PinVerdict::Duress)] {
            for slot in pins.slots.iter() {
                assert_eq!(pins.classify(pin), Ok(verdict));
                alone(&slot.verifier);
            }
        }
    }

    fn digits(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// `WIR-33`: from the published parent secret to the guardian's two keys. The public derivation
    /// comes to the same signing key.
    #[test]
    fn a_guardians_keys_are_the_published_ones() {
        let text = "btc-policy/guardian-chain-code/v0";
        assert_eq!(crate::sha256(text.as_bytes()), GUARDIAN_CHAIN_CODE);
        let secret = b"59e2c043559bbbaae31b083dbba234492b8fffe773d3a42f086dbdbd5cf335d0";
        let (signing, parent) = Key::guardian(|| Key::from_hex(secret), child_mac).unwrap();
        let channel = signing.channel_key().unwrap();
        for (bytes, published) in [
            (&parent[..], "0324ad215a4f29dc89510cb2c3a161802fbb37ea1d0bd656dae6facb0dce6e01da"),
            (&*signing.secret, "14031577d7e4fa03385800dede224363ee05b032d7e92a65b8c9691fb01bd8bb"),
            (&signing.public, "03f08b56dc360334574144ab2d439e34e02e4674f226ac27667710b59afa16eea5"),
            (&*channel.secret, "75e4372a5f25b7c519eea7e3ac43e14d735a4d17c22f6bc42076cca7d68d9ace"),
            (&channel.public, "026873ca82f10c22807fbb08ffa06234cff3223d40653c1f83b2ebc9c6d3782c5d"),
        ] {
            assert_eq!(digits(bytes), published);
        }
        let (middle, chain) = public_child(&parent, &GUARDIAN_CHAIN_CODE, 0).unwrap();
        assert_eq!(public_child(&middle, &chain, 0).unwrap().0, signing.public);
    }

    /// `CNF-102`: at either step the HMAC's left half is once the group order, and once what makes the
    /// child key zero.
    #[test]
    fn an_invalid_child_draws_a_new_parent_and_takes_no_other_number() {
        let numbered = |number| Key::from_hex(format!("{number:064x}").as_bytes());
        let mut order: [u8; 32] = (-Scalar::ONE).to_repr().into();
        order[31] += 1;
        for (step, zero) in [(1, false), (1, true), (2, false), (2, true)] {
            // The first parent secret is 1, and each step adds its answer to it.
            let (mut drawn, mut asked, mut own) = (0, 0, Scalar::ONE);
            let draw = || {
                drawn += 1;
                numbered(drawn)
            };
            let (signing, _) = Key::guardian(draw, |chain, point, index| {
                assert_eq!(index, 0);
                asked += 1;
                let mut answer = child_mac(chain, point, index);
                if asked == step {
                    answer[0] = if zero { (-own).to_repr().into() } else { order };
                }
                own += Scalar::from_repr(answer[0].into()).unwrap_or(Scalar::ZERO);
                answer
            })
            .unwrap();
            assert_eq!((drawn, asked), (2, step + 2));
            let (second, _) = Key::guardian(|| numbered(2), child_mac).unwrap();
            assert_eq!(signing.public, second.public);
        }
    }

    /// The tenth digest of the specification, `WIR-26`. The other nine are in `policy-fed`.
    #[test]
    fn the_channel_key_is_the_published_one() {
        let mut key = Key::generate().unwrap();
        *key.secret = [0x11; 32];
        let channel = key.channel_key().unwrap();
        let published = "39d6dee9b0db353e509ef6daa3885eccb21dc01b4b471369b98cd6f3253f20c7";
        assert_eq!(digits(&*channel.secret), published);
    }
}
