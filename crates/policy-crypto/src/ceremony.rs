#![forbid(unsafe_code)]

//! Guardian ceremony enrollment proof-of-possession (PoP), operator endorsement verification,
//! and echo-restore validation (`--enroll` / `--endorse` / echo-restore parity).

use crate::secp256k1::{sha256, CryptoError, EcdsaSignature, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const POP_DOMAIN: &[u8] = b"btc-policy-rust-guardian-pop-v2";
const ECHO_DOMAIN: &[u8] = b"btc-policy-rust-echo-restore-v2";

/// Signed guardian enrollment offer proving possession of the guardian's RAM-only secp256k1 key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentOffer {
    pub node_id: u32,
    pub pubkey_hex: String,
    pub psk_commitment_hex: String,
    pub pop_sig_der_hex: String,
}

/// Sealed per-guardian endorsement issued by the operator after assembling all `n` offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorsementBundle {
    pub node_id: u32,
    pub ceremony_hash_hex: String,
    pub vault_descriptor: String,
    pub expected_pubkey_hex: String,
}

/// Echo-restore attestation proving a restarted/restored guardian holds the exact sealed key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoRestoreAttestation {
    pub node_id: u32,
    pub ceremony_hash_hex: String,
    pub pubkey_hex: String,
    pub echo_sig_der_hex: String,
}

fn pop_digest(node_id: u32, pubkey: &[u8; 33], psk_commitment: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(POP_DOMAIN);
    h.update(node_id.to_le_bytes());
    h.update(pubkey);
    h.update(psk_commitment);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn echo_digest(node_id: u32, ceremony_hash_hex: &str, pubkey: &[u8; 33]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ECHO_DOMAIN);
    h.update(node_id.to_le_bytes());
    h.update(ceremony_hash_hex.as_bytes());
    h.update(pubkey);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Create a signed guardian enrollment offer from a RAM-only `SecretKey` and peer PSK.
pub fn create_enrollment_offer(
    node_id: u32,
    sk: &SecretKey,
    peer_psk_bytes: &[u8; 32],
) -> Result<EnrollmentOffer, CryptoError> {
    let pk = sk.public_key().to_compressed();
    let psk_commit = sha256(peer_psk_bytes);
    let digest = pop_digest(node_id, &pk, &psk_commit);
    let sig = sk.sign_prehash(&digest)?;
    Ok(EnrollmentOffer {
        node_id,
        pubkey_hex: hex::encode(pk),
        psk_commitment_hex: hex::encode(psk_commit),
        pop_sig_der_hex: hex::encode(sig.to_der()),
    })
}

/// Verify a guardian's signed enrollment offer before admitting it into ceremony assembly.
pub fn verify_enrollment_offer(offer: &EnrollmentOffer) -> Result<[u8; 33], CryptoError> {
    let pk_bytes = hex::decode(&offer.pubkey_hex).map_err(|_| CryptoError::InvalidPublicKey)?;
    let pk = PublicKey::from_compressed(&pk_bytes)?;
    let psk_bytes =
        hex::decode(&offer.psk_commitment_hex).map_err(|_| CryptoError::InvalidSignature)?;
    if psk_bytes.len() != 32 {
        return Err(CryptoError::InvalidSignature);
    }
    let mut psk_arr = [0u8; 32];
    psk_arr.copy_from_slice(&psk_bytes);
    let sig_bytes =
        hex::decode(&offer.pop_sig_der_hex).map_err(|_| CryptoError::InvalidSignature)?;
    let sig = EcdsaSignature::from_der(&sig_bytes)?;
    if !sig.is_low_s() {
        return Err(CryptoError::InvalidSignature);
    }
    let pk_arr = pk.to_compressed();
    let digest = pop_digest(offer.node_id, &pk_arr, &psk_arr);
    if !pk.verify_prehash(&digest, &sig) {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(pk_arr)
}

/// Produce an echo-restore attestation proving a guardian restored the exact sealed signing key.
pub fn create_echo_restore(
    bundle: &EndorsementBundle,
    sk: &SecretKey,
) -> Result<EchoRestoreAttestation, CryptoError> {
    let pk = sk.public_key().to_compressed();
    let pk_hex = hex::encode(pk);
    if !pk_hex.eq_ignore_ascii_case(&bundle.expected_pubkey_hex) {
        return Err(CryptoError::InvalidPublicKey);
    }
    let digest = echo_digest(bundle.node_id, &bundle.ceremony_hash_hex, &pk);
    let sig = sk.sign_prehash(&digest)?;
    Ok(EchoRestoreAttestation {
        node_id: bundle.node_id,
        ceremony_hash_hex: bundle.ceremony_hash_hex.clone(),
        pubkey_hex: pk_hex,
        echo_sig_der_hex: hex::encode(sig.to_der()),
    })
}

/// Verify an echo-restore attestation against the sealed endorsement bundle.
pub fn verify_echo_restore(
    bundle: &EndorsementBundle,
    att: &EchoRestoreAttestation,
) -> Result<(), CryptoError> {
    if att.node_id != bundle.node_id
        || att.ceremony_hash_hex != bundle.ceremony_hash_hex
        || !att.pubkey_hex.eq_ignore_ascii_case(&bundle.expected_pubkey_hex)
    {
        return Err(CryptoError::InvalidSignature);
    }
    let pk_bytes = hex::decode(&att.pubkey_hex).map_err(|_| CryptoError::InvalidPublicKey)?;
    let pk = PublicKey::from_compressed(&pk_bytes)?;
    let sig_bytes =
        hex::decode(&att.echo_sig_der_hex).map_err(|_| CryptoError::InvalidSignature)?;
    let sig = EcdsaSignature::from_der(&sig_bytes)?;
    if !sig.is_low_s() {
        return Err(CryptoError::InvalidSignature);
    }
    let digest = echo_digest(att.node_id, &att.ceremony_hash_hex, &pk.to_compressed());
    if !pk.verify_prehash(&digest, &sig) {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_pop_and_echo_restore_roundtrip() {
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 7;
        let sk = SecretKey::from_bytes(&sk_bytes).unwrap();
        let offer = create_enrollment_offer(1, &sk, &[0x99u8; 32]).unwrap();
        let verified_pk = verify_enrollment_offer(&offer).unwrap();
        assert_eq!(hex::encode(verified_pk), offer.pubkey_hex);

        // Tampered node_id breaks PoP verification
        let mut bad_offer = offer.clone();
        bad_offer.node_id = 2;
        assert!(verify_enrollment_offer(&bad_offer).is_err());

        // Echo-restore succeeds for matching key and fails for wrong key
        let bundle = EndorsementBundle {
            node_id: 1,
            ceremony_hash_hex: "deadbeef".into(),
            vault_descriptor: "wsh(...)".into(),
            expected_pubkey_hex: offer.pubkey_hex.clone(),
        };
        let att = create_echo_restore(&bundle, &sk).unwrap();
        verify_echo_restore(&bundle, &att).unwrap();

        let mut wrong_bytes = [0u8; 32];
        wrong_bytes[31] = 8;
        let wrong_sk = SecretKey::from_bytes(&wrong_bytes).unwrap();
        assert!(create_echo_restore(&bundle, &wrong_sk).is_err());
    }
}
