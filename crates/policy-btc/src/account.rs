//! The extended public keys above a vault's definite keys (`MAN-47`). All of this is public.

use crate::descriptor::base58check_encode;
use crate::destination::{hash160, version, Extended, Key};
use policy_crypto::rev5::GUARDIAN_CHAIN_CODE;

/// One vault key's extended public key, with the origin by which a device finds it.
#[derive(Clone)]
pub struct Account {
    /// The origin and the key as `MAN-39` renders them.
    pub text: String,
    pub fingerprint: [u8; 4],
    path: Vec<u32>,
    /// The parent, its `/0` child and its `/0/0` child (`MAN-28`).
    pub keys: [[u8; 33]; 3],
}

impl Account {
    /// A person's key: the user's or a recovery key.
    pub fn admit(text: &str, mainnet: bool) -> Result<Self, String> {
        let key = Key::parse(text, mainnet)?;
        let root = key
            .root
            .filter(|_| key.steps.is_empty() && !key.ranged)
            .ok_or("not an extended public key with nothing after it")?;
        let (Some(fingerprint), Some(last)) = (key.origin, key.path.last()) else {
            return Err("its origin needs a fingerprint and a path".into());
        };
        if last >> 31 == 0 {
            return Err("the last step of its origin's path is not hardened".into());
        }
        if usize::from(root.depth) != key.path.len() || root.number != *last {
            return Err("its depth or child number is not that of its origin's path".into());
        }
        Self::derive(key.canonical, fingerprint, key.path, root)
    }

    /// A guardian's key, made from its parent public key alone. The `/0` of its origin is a label.
    pub fn guardian(parent: [u8; 33], mainnet: bool) -> Result<Self, String> {
        let hash = hash160(&parent);
        let payload = [&version(mainnet)[..], &[0; 9], &GUARDIAN_CHAIN_CODE, &parent].concat();
        let text = format!("[{}/0]{}", hex::encode(&hash[..4]), base58check_encode(&payload));
        let root = Extended {
            point: parent,
            chain: GUARDIAN_CHAIN_CODE,
            depth: 0,
            number: 0,
        };
        Self::derive(text, [hash[0], hash[1], hash[2], hash[3]], vec![0], root)
    }

    /// The public key inside an extended key's text.
    pub fn parent_of(text: &str, mainnet: bool) -> Result<[u8; 33], String> {
        Key::parse(text, mainnet).map(|key| key.point)
    }

    fn derive(text: String, fingerprint: [u8; 4], path: Vec<u32>, root: Extended) -> Result<Self, String> {
        let missing = "it has no /0/0 child. Replace the account";
        let middle = root.child(0).ok_or(missing)?;
        let child = middle.child(0).ok_or(missing)?;
        Ok(Self {
            text,
            fingerprint,
            path,
            keys: [root.point, middle.point, child.point],
        })
    }

    /// The vault's own key.
    pub fn definite(&self) -> [u8; 33] {
        self.keys[2]
    }

    /// The definite key's derivation field in a PSBT (`OPR-94`).
    pub fn field(&self) -> (Vec<u8>, Vec<u8>) {
        (self.definite().to_vec(), self.derivation())
    }

    /// The value of the definite key's derivation field in a PSBT (`OPR-94`).
    pub fn derivation(&self) -> Vec<u8> {
        let steps = self.path.iter().chain(&[0, 0]);
        let steps = steps.flat_map(|step| step.to_le_bytes());
        self.fingerprint.into_iter().chain(steps).collect()
    }
}
