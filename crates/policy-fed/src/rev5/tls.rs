//! F74 certificate binding and TLS 1.3 configuration.

use std::sync::Arc;

use curve25519_dalek::edwards::CompressedEdwardsY;
use der::{asn1::AnyRef, Decode, Reader, SliceReader, Tagged};
use policy_crypto::rev5::{random, tagged_hash, verify_compact, Key};
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring as provider, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme,
};
use x509_parser::asn1_rs::{Any, BitString, Class, Tag};
use x509_parser::{certificate::X509CertificateParser, nom::Parser, prelude::*};
use zeroize::Zeroizing;

const CHANNEL: &str = "btc-policy/tls-channel-binding/v0";
const SETUP: &str = "btc-policy/tls-setup-binding/v0";
const COORDINATOR: &str = "btc-policy/tls-coordinator-binding/v0";
const CERTIFICATE_LEN: usize = 324;
const ED25519_OID: &[u8] = b"\x2b\x65\x70";
const SPKI_PREFIX: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
// DER extension sequence for 2.25.270205548249704595419336065827323936178,
// followed by the 64-byte OCTET STRING value. The default critical flag is omitted.
const EXTENSION: &[u8] =
    b"\xa3\x5c\x30\x5a\x30\x58\x06\x14\x69\x83\x96\xc7\xd9\x85\xc6\xd4\x8a\xc9\xf0\x88\xcc\xc6\xa2\x9b\x8a\xd9\xfb\x32\x04\x40";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Member(u16),
    Coordinator,
    Unbound,
}

fn digest(tag: &str, manifest: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    let mut message = [0; 64];
    message[..32].copy_from_slice(manifest);
    message[32..].copy_from_slice(public);
    tagged_hash(tag, &message)
}

/// A certificate of this key, with the binding extension if there is a proof for it.
fn certificate(key: &Ed25519KeyPair, proof: Option<&[u8; 64]>) -> Vec<u8> {
    const NAME: &[u8] = b"\x30\x1a\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0fbtc-policy-node";
    const ALGORITHM: &[u8] = b"\x30\x05\x06\x03\x2b\x65\x70";

    let mut der = Vec::with_capacity(CERTIFICATE_LEN);
    // The certificate and the TBS sequence, whose lengths differ by the extension.
    let (outer, inner): (&[u8], &[u8]) = match proof {
        Some(_) => (b"\x30\x82\x01\x40", b"\x30\x81\xf3"),
        None => (b"\x30\x81\xe2", b"\x30\x81\x95"),
    };
    der.extend(outer);
    let tbs = der.len();
    der.extend(inner);
    der.extend(b"\xa0\x03\x02\x01\x02\x02\x01\x01"); // v3, serial 1
    der.extend(ALGORITHM);
    der.extend(NAME);
    der.extend(b"\x30\x20\x17\x0d700101000000Z\x18\x0f99991231235959Z");
    der.extend(NAME);
    der.extend(SPKI_PREFIX);
    der.extend(key.public_key().as_ref());
    if let Some(proof) = proof {
        der.extend(EXTENSION);
        der.extend(proof);
    }
    let signature = key.sign(&der[tbs..]);
    der.extend(ALGORITHM);
    der.extend(b"\x03\x41\x00");
    der.extend(signature.as_ref());
    der
}

fn parse(der: &[u8]) -> Option<X509Certificate<'_>> {
    canonical_der_headers(der, 0).ok()?;
    let ([], certificate) = X509CertificateParser::new()
        .with_deep_parse_extensions(false)
        .parse(der)
        .ok()?
    else {
        return None;
    };
    // Check complete consumption inside the outer and TBS sequences as well.
    let ([], outer) = Any::from_der(der).ok()? else {
        return None;
    };
    let (tail, tbs) = Any::from_der(outer.data).ok()?;
    let (tail, _) = Any::from_der(tail).ok()?;
    let ([], signature) = BitString::from_der(tail).ok()? else {
        return None;
    };
    if signature.unused_bits != 0 {
        return None;
    }
    canonical_extension_defaults(tbs.data).ok()?;
    if !real_validity(tbs.data).ok()? {
        return None;
    }
    if outer.class() != Class::Universal
        || tbs.class() != Class::Universal
        || outer.tag() != Tag::Sequence
        || tbs.tag() != Tag::Sequence
        || tbs.data.len() > certificate.tbs_certificate.as_ref().len()
        || !certificate.tbs_certificate.as_ref().ends_with(tbs.data)
    {
        return None;
    }
    Some(certificate)
}

fn canonical_extension_defaults(tbs: &[u8]) -> der::Result<()> {
    let mut fields = SliceReader::new(tbs)?;
    while !fields.is_finished() {
        let field = AnyRef::decode(&mut fields)?;
        if field.tag()
            == (der::Tag::ContextSpecific {
                constructed: true,
                number: der::TagNumber::N3,
            })
        {
            let mut wrapper = SliceReader::new(field.value())?;
            wrapper.sequence(|extensions| {
                while !extensions.is_finished() {
                    extensions.sequence(|extension| {
                        extension.tlv_bytes()?; // extnID
                                                // DER omits the DEFAULT FALSE critical flag.
                        if extension.peek_tag()? == der::Tag::Boolean && !bool::decode(extension)? {
                            return Err(der::ErrorKind::Noncanonical {
                                tag: der::Tag::Boolean,
                            }
                            .into());
                        }
                        extension.tlv_bytes()?; // extnValue
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
            wrapper.finish(())?;
        }
    }
    Ok(())
}

/// Whether both validity fields name a real time in their one admitted form (`WIR-39` step 1). The
/// certificate parser alone also takes offsets, fractions and a year 0.
fn real_validity(tbs: &[u8]) -> der::Result<bool> {
    let mut fields = SliceReader::new(tbs)?;
    let version = der::Tag::ContextSpecific {
        constructed: true,
        number: der::TagNumber::N0,
    };
    // The serial number, the signature algorithm and the issuer come first, after any version.
    let before = if fields.peek_tag()? == version { 4 } else { 3 };
    for _ in 0..before {
        fields.tlv_bytes()?;
    }
    fields.sequence(|validity| {
        let mut real = true;
        for _ in 0..2 {
            let time = AnyRef::decode(validity)?;
            real &= real_time(time.tag(), time.value());
        }
        Ok(real)
    })
}

fn real_time(tag: der::Tag, value: &[u8]) -> bool {
    let width = match tag {
        der::Tag::UtcTime => 2,
        der::Tag::GeneralizedTime => 4,
        _ => return false,
    };
    let Some(digits) = value.strip_suffix(b"Z") else {
        return false;
    };
    if digits.len() != width + 10 || !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let number = |digits: &[u8]| {
        digits
            .iter()
            .fold(0, |sum, digit| sum * 10 + u32::from(digit - b'0'))
    };
    let (year, rest) = digits.split_at(width);
    let year = match number(year) {
        year if width == 4 => year,
        year if year < 50 => 2000 + year,
        year => 1900 + year,
    };
    let part = |index: usize| number(&rest[2 * index..2 * index + 2]);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match part(0) {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(leap),
        _ => return false,
    };
    year > 0 && (1..=days).contains(&part(1)) && part(2) < 24 && part(3) < 60 && part(4) < 60
}

/// Whether 32 bytes are an Ed25519 public key: the canonical encoding of a curve point. A point of
/// small order is no key either, since anyone can sign for it.
pub fn is_public_key(bytes: &[u8; 32]) -> bool {
    CompressedEdwardsY(*bytes)
        .decompress()
        .is_some_and(|point| !point.is_small_order() && point.compress().0 == *bytes)
}

fn ed25519(cert: &X509Certificate<'_>) -> Option<[u8; 32]> {
    let spki = cert.public_key();
    if spki.algorithm.algorithm.as_bytes() != ED25519_OID
        || spki.algorithm.parameters.is_some()
        || spki.subject_public_key.unused_bits != 0
        || spki.raw.len() != SPKI_PREFIX.len() + 32
        || !spki.raw.starts_with(SPKI_PREFIX)
    {
        return None;
    }
    spki.subject_public_key.data.as_ref().try_into().ok()
}

fn canonical_der_headers(bytes: &[u8], depth: usize) -> der::Result<()> {
    if depth > 16 {
        return Err(der::ErrorKind::Overlength.into());
    }
    let mut reader = SliceReader::new(bytes)?;
    while !reader.is_finished() {
        let field = AnyRef::decode(&mut reader)?;
        let value = field.value();
        // The generic decoder checks only headers. These types have one encoding per value.
        let minimal = match field.tag() {
            der::Tag::Boolean => matches!(value, [0] | [0xff]),
            der::Tag::BitString => match value {
                [0] => true,
                [unused @ 0..=7, .., last] => *unused == 0 || (last & ((1u8 << unused) - 1)) == 0,
                _ => false,
            },
            der::Tag::Integer => match value {
                [] => false,
                [first, second, ..] => !matches!((first, second), (0, 0..=0x7f) | (0xff, 0x80..)),
                _ => true,
            },
            der::Tag::ObjectIdentifier => {
                value.last().is_some_and(|byte| byte & 0x80 == 0)
                    && value[0] != 0x80
                    && !value
                        .windows(2)
                        .any(|pair| pair[0] & 0x80 == 0 && pair[1] == 0x80)
            }
            _ => true,
        };
        if !minimal {
            return Err(der::ErrorKind::Noncanonical { tag: field.tag() }.into());
        }
        if field.tag().is_constructed() {
            canonical_der_headers(field.value(), depth + 1)?;
        }
    }
    Ok(())
}

fn binding(der: &[u8]) -> Option<([u8; 32], [u8; 64])> {
    if der.len() != CERTIFICATE_LEN {
        return None;
    }
    let cert = parse(der)?;
    let [ext] = cert.extensions() else {
        return None;
    };
    let suffix = cert.tbs_certificate.as_ref();
    let (fields, proof) = suffix.split_at_checked(suffix.len().checked_sub(64)?)?;
    if cert.version() != X509Version::V3
        || ext.critical
        || !fields.ends_with(EXTENSION)
        || ext.value != proof
    {
        return None;
    }
    Some((ed25519(&cert)?, proof.try_into().ok()?))
}

pub fn classify(
    der: &[u8],
    manifest: &[u8; 32],
    members: &[[u8; 33]],
    coordinator: &[u8; 33],
) -> Caller {
    let Some((public, proof)) = binding(der) else {
        return Caller::Unbound;
    };
    let channel_digest = digest(CHANNEL, manifest, &public);
    if let Some(member) = members
        .iter()
        .position(|key| verify_compact(key, &channel_digest, &proof))
    {
        return Caller::Member(member as u16);
    }
    if verify_compact(coordinator, &digest(COORDINATOR, manifest, &public), &proof) {
        return Caller::Coordinator;
    }
    Caller::Unbound
}

type Identity = Arc<SingleCertAndKey>;

/// A fresh Ed25519 key and its certificate, bound to a sealed key under one tag (`WIR-39`).
fn identity(tag: &str, manifest: &[u8; 32], sealed: &Key) -> Result<Identity, String> {
    let seed = Zeroizing::new(random::<32>()?);
    let proof = sealed.sign_compact(&digest(tag, manifest, &public_key(&seed)?))?;
    identity_of(&seed, Some(&proof))
}

fn key_of(seed: &[u8; 32]) -> Result<Ed25519KeyPair, String> {
    Ed25519KeyPair::from_seed_unchecked(seed).map_err(|err| err.to_string())
}

/// The Ed25519 public key of a seed.
pub fn public_key(seed: &[u8; 32]) -> Result<[u8; 32], String> {
    let key = key_of(seed)?;
    Ok(key.public_key().as_ref().try_into().expect("Ed25519 key"))
}

fn identity_of(seed: &[u8; 32], proof: Option<&[u8; 64]>) -> Result<Identity, String> {
    let der = certificate(&key_of(seed)?, proof);
    // RFC 8410 PKCS#8 wraps the private seed in a nested OCTET STRING.
    let mut pkcs8 =
        Zeroizing::new(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec());
    pkcs8.extend(seed);
    let signing = provider::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8.as_slice()))
        .map_err(|err| err.to_string())?;
    let certified = CertifiedKey::new(vec![der.into()], signing);
    Ok(Arc::new(SingleCertAndKey::from(certified)))
}

/// What dials one pinned server with this identity, or without a certificate.
fn dial(
    identity: Option<&Identity>,
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<Arc<ClientConfig>, String> {
    let client = ClientConfig::builder_with_provider(Arc::new(f74_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| err.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut client = match identity {
        Some(identity) => client.with_client_cert_resolver(identity.clone()),
        None => client.with_no_client_auth(),
    };
    client.enable_sni = false;
    client.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(client))
}

fn dial_members(
    identity: Option<&Identity>,
    manifest: [u8; 32],
    members: &[[u8; 33]],
) -> Result<Vec<Arc<ClientConfig>>, String> {
    let members = members.iter().map(|channel| {
        let channel = *channel;
        dial(identity, Arc::new(PinnedPeer { manifest, channel }))
    });
    members.collect()
}

/// What dials each guardian as the coordinator, whose credential binds the certificate (`WIR-38`). The
/// credential itself is not kept.
pub fn coordinator(
    manifest: [u8; 32],
    credential: &Key,
    members: &[[u8; 33]],
) -> Result<Vec<Arc<ClientConfig>>, String> {
    let identity = identity(COORDINATOR, &manifest, credential)?;
    dial_members(Some(&identity), manifest, members)
}

/// What dials each guardian as a caller without a certificate, whom only a read credential admits
/// (`API-27`).
pub fn unbound(manifest: [u8; 32], members: &[[u8; 33]]) -> Result<Vec<Arc<ClientConfig>>, String> {
    dial_members(None, manifest, members)
}

/// What takes connections under this identity. The caller's certificate is judged after the handshake.
fn listen(identity: Identity) -> Result<Arc<ServerConfig>, String> {
    let mut server = ServerConfig::builder_with_provider(Arc::new(f74_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| err.to_string())?
        .with_client_cert_verifier(Arc::new(OptionalClient))
        .with_cert_resolver(identity);
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(server))
}

/// The escape wallet's end of a routable link, under the key of its seed (`WIR-41`).
pub fn escape_wallet(seed: &[u8; 32]) -> Result<Arc<ServerConfig>, String> {
    listen(identity_of(seed, None)?)
}

/// The initial server identity, before a manifest can bind a certificate.
pub fn setup_listener(seed: &[u8; 32]) -> Result<Arc<ServerConfig>, String> {
    listen(identity_of(seed, None)?)
}

/// One coordinator TLS key for the run, with a separate binding for each guardian (WIR-45).
pub fn setup_coordinator(
    seed: &[u8; 32],
    coordinator: &Key,
    guardian: [u8; 32],
) -> Result<Arc<ClientConfig>, String> {
    let proof = coordinator.sign_compact(&digest(SETUP, &guardian, &public_key(seed)?))?;
    let identity = identity_of(seed, Some(&proof))?;
    dial(Some(&identity), Arc::new(PinnedTlsKey(guardian)))
}

pub fn setup_binds(der: &[u8], guardian: &[u8; 32], coordinator: &[u8; 33]) -> bool {
    binding(der).is_some_and(|(public, proof)| {
        policy_crypto::rev5::verify_compact(coordinator, &digest(SETUP, guardian, &public), &proof)
    })
}

pub struct Transport {
    pub server: Arc<ServerConfig>,
    pub peers: Vec<Arc<ClientConfig>>,
    pub operator: Option<Arc<ClientConfig>>,
}

impl Transport {
    /// `operator` is the Ed25519 key pinned for a routable escape operator.
    pub fn new(
        manifest: [u8; 32],
        channel: &Key,
        peers: &[[u8; 33]],
        operator: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let identity = identity(CHANNEL, &manifest, channel)?;
        Ok(Self {
            server: listen(identity.clone())?,
            peers: dial_members(Some(&identity), manifest, peers)?,
            operator: operator
                .map(|key| dial(Some(&identity), Arc::new(PinnedTlsKey(key))))
                .transpose()?,
        })
    }
}

fn f74_provider() -> CryptoProvider {
    // F74 fixes the suites and key exchange group.
    #[allow(deprecated)]
    let mut chosen = provider::default_provider();
    chosen.cipher_suites = vec![
        provider::cipher_suite::TLS13_AES_256_GCM_SHA384,
        provider::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    chosen.kx_groups = vec![provider::kx_group::X25519];
    chosen
}

// Both directions accept only Ed25519 CertificateVerify signatures.
macro_rules! handshake_signatures {
    () => {
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("F74 requires TLS 1.3".into()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            certificate: &CertificateDer<'_>,
            signature: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            let public = parse(certificate)
                .and_then(|cert| ed25519(&cert))
                .ok_or_else(bad_encoding)?;
            if signature.scheme != SignatureScheme::ED25519 {
                return Err(CertificateError::BadSignature.into());
            }
            signature::UnparsedPublicKey::new(&signature::ED25519, public)
                .verify(message, signature.signature())
                .map_err(|_| CertificateError::BadSignature)?;
            Ok(HandshakeSignatureValid::assertion())
        }
    };
}

#[derive(Debug)]
struct OptionalClient;

impl ClientCertVerifier for OptionalClient {
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // The handshake proves possession; the request layer classifies the certificate.
        only(end_entity, rest)
            .and_then(parse)
            .and_then(|cert| ed25519(&cert))
            .map(|_| ClientCertVerified::assertion())
            .ok_or_else(bad_encoding)
    }

    handshake_signatures!();
}

#[derive(Debug)]
struct PinnedPeer {
    manifest: [u8; 32],
    channel: [u8; 33],
}

impl ServerCertVerifier for PinnedPeer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (public, proof) = only(end_entity, rest)
            .and_then(binding)
            .ok_or_else(bad_encoding)?;
        if verify_compact(
            &self.channel,
            &digest(CHANNEL, &self.manifest, &public),
            &proof,
        ) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    handshake_signatures!();
}

/// A peer whose certificate is pinned by its own TLS key.
#[derive(Debug)]
struct PinnedTlsKey([u8; 32]);

impl ServerCertVerifier for PinnedTlsKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        rest: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let public = only(end_entity, rest)
            .and_then(parse)
            .and_then(|cert| ed25519(&cert))
            .ok_or_else(bad_encoding)?;
        if public == self.0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    handshake_signatures!();
}

/// The leaf of a certificate list that holds nothing else (`WIR-38`). The TLS library itself refuses
/// bytes after the leaf that do not decode as an entry.
fn only<'a>(leaf: &'a CertificateDer<'_>, rest: &[CertificateDer<'_>]) -> Option<&'a [u8]> {
    rest.is_empty().then_some(leaf.as_ref())
}

fn bad_encoding() -> Error {
    CertificateError::BadEncoding.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_verifier_rejects_an_explicit_default_critical_flag() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut cert = certificate(&key, Some(&[0; 64]));
        let extension = cert
            .windows(EXTENSION.len())
            .position(|bytes| bytes == EXTENSION)
            .unwrap();
        let critical = extension + EXTENSION.len() - 2;
        for length in [3, 6, extension + 1, extension + 3, extension + 5] {
            cert[length] += 3;
        }
        cert.splice(critical..critical, [1, 1, 0xff]);
        let verify = |cert: &[u8]| {
            OptionalClient.verify_client_cert(&CertificateDer::from(cert), &[], UnixTime::now())
        };
        assert!(verify(&cert).is_ok());
        cert[critical + 2] = 0;
        assert!(matches!(
            verify(&cert),
            Err(Error::InvalidCertificate(CertificateError::BadEncoding))
        ));
    }

    #[test]
    fn f74_certificate_and_binding_classes() {
        let tls_key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public = tls_key.public_key().as_ref().try_into().unwrap();
        let manifest = [5; 32];
        let member = Key::generate().unwrap();
        let other = Key::generate().unwrap();
        let coordinator = Key::generate().unwrap();
        let point = coordinator.public_key();
        let members = [other.public_key(), member.public_key(), member.public_key()];
        let make = |tag, key: &Key| {
            certificate(
                &tls_key,
                Some(&key.sign_compact(&digest(tag, &manifest, public)).unwrap()),
            )
        };
        let classify = |der: &[u8]| super::classify(der, &manifest, &members, &point);

        let der = make(CHANNEL, &member);
        assert_eq!(der.len(), 324);
        let cert = parse(&der).unwrap();
        assert_eq!(cert.subject().to_string(), "CN=btc-policy-node");
        assert_eq!(cert.issuer(), cert.subject());
        assert_eq!(cert.raw_serial(), [1]);
        assert_eq!(cert.validity().not_before.timestamp(), 0);
        assert_eq!(cert.validity().not_after.timestamp(), 253_402_300_799);
        assert_eq!(binding(&der).unwrap().0, *public);
        signature::UnparsedPublicKey::new(&signature::ED25519, public)
            .verify(
                cert.tbs_certificate.as_ref(),
                cert.signature_value.data.as_ref(),
            )
            .unwrap();
        assert_eq!(classify(&der), Caller::Member(1));
        let mut malformed = der.clone();
        malformed[0] = 0x10; // A certificate sequence must be constructed.
        assert_eq!(classify(&malformed), Caller::Unbound);

        // An object identifier and an integer have one encoding each (`WIR-39` step 1).
        let padded = [0xa0, 3, 2, 1, 2, 2, 1, 1];
        let serial = der.windows(8).position(|bytes| bytes == padded).unwrap() + 5;
        let oid = der
            .windows(ED25519_OID.len())
            .position(|bytes| bytes == ED25519_OID)
            .unwrap();
        assert!(parse(&der).is_some());
        for (at, byte) in [(oid, 0x80), (oid + ED25519_OID.len() - 1, 0xf0)] {
            let mut changed = der.clone();
            changed[at] = byte;
            assert!(parse(&changed).is_none());
        }
        for (value, minimal) in [
            (&[2, 1, 0][..], true),
            (&[2, 2, 0, 0x80], true),
            (&[2, 2, 0, 1], false),
            (&[2, 2, 0xff, 0x80], false),
            (&[2, 0], false),
            (&[6, 0], false),
        ] {
            assert_eq!(
                canonical_der_headers(value, 0).is_ok(),
                minimal,
                "{value:?}"
            );
        }
        assert_eq!(der[serial..serial + 3], [2, 1, 1]);
        assert_eq!(
            classify(&make(COORDINATOR, &coordinator)),
            Caller::Coordinator
        );
        assert_eq!(classify(&make(CHANNEL, &coordinator)), Caller::Unbound);
        assert_eq!(classify(&make(COORDINATOR, &member)), Caller::Unbound);
        assert_eq!(
            super::classify(&der, &[0; 32], &members, &point),
            Caller::Unbound
        );

        for offset in [
            EXTENSION.iter().position(|byte| *byte == 0x69).unwrap(),
            EXTENSION.len(),
        ] {
            let mut changed = der.clone();
            let extension = der
                .windows(EXTENSION.len())
                .position(|bytes| bytes == EXTENSION)
                .unwrap();
            changed[extension + offset] ^= 1;
            assert_eq!(classify(&changed), Caller::Unbound);
        }
        assert_eq!(classify(&der[..323]), Caller::Unbound);
        assert_eq!(classify(&[der.as_slice(), &[0]].concat()), Caller::Unbound);
    }

    /// The digests of `WIR-27` to `WIR-31` and `WIR-42`, over the values that those rules name.
    #[test]
    fn the_program_computes_the_published_digests() {
        use super::super::{wire, Manifest, Member};
        use base64::{engine::general_purpose::STANDARD, Engine};
        use policy_btc::rev5::{hex_bytes, Spend};
        use policy_btc::{psbt::PsbtV0, tx::BitcoinTx, tx::TxInput, vault_script::VaultScript};
        use serde_json::json;

        let wallet = "22".repeat(32);
        let member = |id: u16, signing: &str, channel: &str| {
            json!({"node_id": id, "signing_pubkey": signing, "channel_pubkey": channel,
                "transport_endpoints": [format!("127.0.0.1:{}", 9000 + id)]})
        };
        let second = member(
            1,
            "02531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337",
            "03462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b",
        );
        let manifest = |network: &str| -> Manifest {
            let first = member(
                0,
                "031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
                "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766",
            );
            serde_json::from_value(json!({
                "protocol_version": 5, "network": network, "wallet_id": wallet,
                "vault_descriptor": "", "manifest_hash": "33".repeat(32),
                "coordinator_auth_pubkey":
                    "038a3ba5c99568d26602f4cf8038371da3c86057a96eb1b6a8de1b4f1be723c236",
                "escape_descriptor": "wpkh(escape)", "hot_allowlist": ["wpkh(hot)"],
                "t": 2, "n": 2, "recovery_timelock": 1, "max_msg_bytes": 1_048_576,
                "hot_max_per_tx": 0x1111_1111, "hot_max_per_window": 0x2222_2222,
                "hot_window_secs": 0x3333_3333, "max_derivation_index": 5,
                "escape_feerate_floor": 1, "escape_coverage_pct": 95, "policy_version": 1,
                "refresh_min_interval_secs": 2_592_000, "refresh_max_feerate": 100,
                "nodes": [first, second],
            }))
            .unwrap()
        };
        let endorsed: Member = serde_json::from_value(second.clone()).unwrap();
        let envelope = wire::Envelope {
            msg_type: "partial".into(),
            protocol_version: 5,
            wallet_id: wallet.clone(),
            manifest_hash: "33".repeat(32),
            sender_node_id: 1,
            recipient_node_id: 2,
            payload_b64: "cGFydGlhbA==".into(),
            nonce: "44".repeat(16),
            timestamp: 1_752_000_000,
            channel_sig: String::new(),
        };
        let request = |body: serde_json::Value| -> [u8; 32] {
            let request: wire::Request = serde_json::from_str(&body.to_string()).unwrap();
            request.digest(&[0x11; 32])
        };
        let keys = || {
            (0..3)
                .map(|_| Key::generate().unwrap().public_key())
                .collect()
        };
        let user = Key::generate().unwrap().public_key();
        let vault = VaultScript::compile_time_recovery(user, 2, keys(), 0x0040_0004, keys());
        let input = TxInput::from_display_txid_hex(&wallet, 0, 0xffff_fffd).unwrap();
        let mut psbt = PsbtV0::from_unsigned_tx(&BitcoinTx::new_v2(vec![input], vec![], 0));
        let signature = vec![0x30, 6, 2, 1, 1, 2, 1, 1, 1];
        psbt.inputs[0].partial_sigs.insert(user, signature);
        let spend = Spend::decode(&STANDARD.encode(psbt.serialize()), &vault.unwrap()).unwrap();
        let hash = |text: &str| hex_bytes::<32>(text).unwrap();

        for (name, digest, published) in [
            (
                "manifest on bitcoin",
                manifest("bitcoin").digest().unwrap(),
                "2b08029ab38efa8839c7302a727861d742fd513950250def274f18a7dbe22feb",
            ),
            (
                "manifest on signet",
                manifest("signet").digest().unwrap(),
                "674e8e9df11524cf39b0ad14e7ee1d789d0683b7455f434683c2c1ee5784c6cd",
            ),
            (
                "manifest on regtest",
                manifest("regtest").digest().unwrap(),
                "e7e1906ece91d2198b41e38fb86201d51bbb5a2a0da1d7279162b5d3ca8e7964",
            ),
            (
                "channel endorsement",
                manifest("bitcoin").endorsement_digest(&endorsed).unwrap(),
                "d37eabd71cf3fb223a35694d4a94eb4f2975b1c922dcc7fe6954944813d03312",
            ),
            (
                "channel envelope",
                envelope.digest().unwrap(),
                "362d8741275468c15e8ab3e522cf9e4f1fd132c87814f92066885716fabaead8",
            ),
            (
                "user signatures",
                spend.user_hash(),
                "23a1d6d547854d3b3729083060a4f454fd21ab87a3b1784ffd541bd076cba457",
            ),
            (
                "spend request",
                request(json!({"spend": {
                    "spend": "cHNidP8BSPEND", "escape": "cHNidP8BESCAPE", "pin": "246802",
                    "nonce": "nonce-vector", "expiry": 1_752_500_000, "policy_version": 1,
                }})),
                "a3e5f85d76ae8b001e50f034d699a0b33d4ecb9ea1bb6de9b1073674aa0774fa",
            ),
            (
                "refresh request",
                request(json!({"refresh": {
                    "refresh": "cHNidP8BREFRESH", "nonce": "r-1",
                    "expiry": 1_752_500_000, "policy_version": 1,
                }})),
                "371d32bbd3e5081ec0b13d8633482a879721fab25f97e17b9d8de24966dc43ac",
            ),
            (
                "TLS key of a node",
                super::digest(
                    CHANNEL,
                    &hash("f1c3f7a7075f83131dc31d69cb6d75c819c4114d81446c751d3769d231fedd9c"),
                    &hash("86c329d533c54843354039bb4806ed65d9ba29b4378b2601758e34ea61c634f9"),
                ),
                "c9c529c8fb10392d0dec279715ec4ec82316c6bf427a8f5eb627f1150ed7d3b7",
            ),
        ] {
            assert_eq!(hex::encode(digest), published, "{name}");
        }
    }

    #[test]
    fn published_certificates_get_their_published_class() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/tls_binding.json")).unwrap();
        fn bytes<const N: usize>(value: &serde_json::Value) -> [u8; N] {
            hex::decode(value.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        }
        let manifest = bytes(&vectors["manifest_hash"]);
        let members: Vec<_> = vectors["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(bytes)
            .collect();
        let coordinator = bytes(&vectors["coordinator"]);
        let cases = vectors["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 17);
        for case in cases {
            let der = hex::decode(case["certificate"].as_str().unwrap()).unwrap();
            let leaf = CertificateDer::from(der.as_slice());
            let class = match OptionalClient.verify_client_cert(&leaf, &[], UnixTime::now()) {
                Err(_) => "refused".to_owned(),
                Ok(_) => match super::classify(&der, &manifest, &members, &coordinator) {
                    Caller::Member(id) => format!("member-{id}"),
                    Caller::Coordinator => "coordinator".into(),
                    Caller::Unbound => "unbound".into(),
                },
            };
            assert_eq!(class, case["class"], "{}", case["name"]);
            // A dialler takes the certificate only when it is bound to the member it dialled.
            for (id, channel) in members.iter().enumerate() {
                let peer = PinnedPeer {
                    manifest,
                    channel: *channel,
                };
                let name = ServerName::try_from("127.0.0.1").unwrap();
                let accepted = peer
                    .verify_server_cert(&leaf, &[], &name, &[], UnixTime::now())
                    .is_ok();
                assert_eq!(accepted, class == format!("member-{id}"));
            }
        }
    }

    #[test]
    fn validity_fields_name_real_times_in_one_form() {
        use der::Tag::{GeneralizedTime, UtcTime};
        for (tag, text, real) in [
            (UtcTime, "700101000000Z", true),
            (UtcTime, "491231235959Z", true),
            (UtcTime, "000229000000Z", true),
            (UtcTime, "960229000000Z", true),
            (UtcTime, "970229000000Z", false),
            (UtcTime, "700431000000Z", false),
            (UtcTime, "700100000000Z", false),
            (UtcTime, "700001000000Z", false),
            (UtcTime, "701301000000Z", false),
            (UtcTime, "700101240000Z", false),
            (UtcTime, "700101006000Z", false),
            (UtcTime, "700101000060Z", false),
            (UtcTime, "7001010000Z", false),
            (UtcTime, "700101000000", false),
            (UtcTime, "700101000000+0000", false),
            (UtcTime, "19700101000000Z", false),
            (UtcTime, "70010100000 Z", false),
            (GeneralizedTime, "00010101000000Z", true),
            (GeneralizedTime, "19700101000000Z", true),
            (GeneralizedTime, "20491231235959Z", true),
            (GeneralizedTime, "20000229000000Z", true),
            (GeneralizedTime, "99991231235959Z", true),
            (GeneralizedTime, "00000101000000Z", false),
            (GeneralizedTime, "19000229000000Z", false),
            (GeneralizedTime, "19700101000000.5Z", false),
            (GeneralizedTime, "19700101000000+0000", false),
            (GeneralizedTime, "700101000000Z", false),
            (der::Tag::Utf8String, "19700101000000Z", false),
        ] {
            assert_eq!(real_time(tag, text.as_bytes()), real, "{tag} {text}");
        }

        // The whole certificate, with the generalized field replaced by a text of its own length.
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let der = certificate(&key, Some(&[0; 64]));
        let at = der.windows(8).position(|part| part == b"99991231").unwrap();
        for (year, real) in [("0001", true), ("2049", true), ("0000", false)] {
            let mut changed = der.clone();
            changed[at..at + 4].copy_from_slice(year.as_bytes());
            assert_eq!(parse(&changed).is_some(), real, "{year}");
        }
    }

    #[test]
    fn a_public_key_is_a_canonical_point_of_large_order() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        assert!(is_public_key(&public));
        let sealed: [u8; 32] =
            hex::decode("86c329d533c54843354039bb4806ed65d9ba29b4378b2601758e34ea61c634f9")
                .unwrap()
                .try_into()
                .unwrap();
        assert!(is_public_key(&sealed));
        let mut identity = [0; 32];
        identity[0] = 1;
        // The y coordinate 2 is on no point of the curve.
        let mut absent = [0; 32];
        absent[0] = 2;
        // 2^255 - 19 + 3 is a second spelling of the y coordinate 3.
        let mut spelled = [0xff; 32];
        spelled[0] = 0xf0;
        spelled[31] = 0x7f;
        for bytes in [[0; 32], identity, absent, spelled, [0xff; 32]] {
            assert!(!is_public_key(&bytes), "{bytes:x?}");
        }
    }

    /// Run one handshake in memory. Each side presents the list of certificates it is given.
    fn handshake(client: &[Vec<u8>], server: &[Vec<u8>], pinned: Arc<ClientConfig>) -> bool {
        #[derive(Debug)]
        struct Presents(Option<Arc<CertifiedKey>>);
        impl rustls::client::ResolvesClientCert for Presents {
            fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
                self.0.clone()
            }
            fn has_certs(&self) -> bool {
                self.0.is_some()
            }
        }
        impl rustls::server::ResolvesServerCert for Presents {
            fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
                self.0.clone()
            }
        }
        let presents = |list: &[Vec<u8>]| {
            let mut pkcs8 =
                b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec();
            pkcs8.extend([7; 32]);
            let key = PrivatePkcs8KeyDer::from(pkcs8.as_slice());
            let key = provider::sign::any_eddsa_type(&key).unwrap();
            let list: Vec<_> = list.iter().map(|der| der.clone().into()).collect();
            let some = !list.is_empty();
            Arc::new(Presents(
                some.then(|| Arc::new(CertifiedKey::new(list, key))),
            ))
        };
        let sealed = Key::generate().unwrap();
        let transport = Transport::new([5; 32], &sealed, &[], None).unwrap();
        let mut listener = (*transport.server).clone();
        listener.cert_resolver = presents(server);
        let mut dialler = (*pinned).clone();
        dialler.client_auth_cert_resolver = presents(client);

        let name = ServerName::try_from("127.0.0.1").unwrap();
        let mut dialler = rustls::ClientConnection::new(Arc::new(dialler), name).unwrap();
        let mut listener = rustls::ServerConnection::new(Arc::new(listener)).unwrap();
        while dialler.is_handshaking() || listener.is_handshaking() {
            let mut wire = Vec::new();
            dialler.write_tls(&mut wire).unwrap();
            listener.read_tls(&mut wire.as_slice()).unwrap();
            if listener.process_new_packets().is_err() {
                return false;
            }
            let mut wire = Vec::new();
            listener.write_tls(&mut wire).unwrap();
            dialler.read_tls(&mut wire.as_slice()).unwrap();
            if dialler.process_new_packets().is_err() {
                return false;
            }
        }
        true
    }

    #[test]
    fn setup_dial_accepts_only_the_pairing_key() {
        let seed = [7; 32];
        let peer = key_of(&seed).unwrap();
        let key = Key::generate().unwrap();
        let bound = setup_coordinator(&[5; 32], &key, public_key(&seed).unwrap()).unwrap();
        assert!(handshake(&[], &[certificate(&peer, None)], bound));
        let wrong = setup_coordinator(&[5; 32], &key, public_key(&[8; 32]).unwrap()).unwrap();
        assert!(!handshake(&[], &[certificate(&peer, None)], wrong));
    }

    #[test]
    fn rejects_outer_signature_with_unused_bits() {
        let manifest = [5; 32];
        let tls_key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public = tls_key.public_key().as_ref().try_into().unwrap();
        let member = Key::generate().unwrap();
        let proof = member
            .sign_compact(&digest(CHANNEL, &manifest, public))
            .unwrap();
        let mut leaf = certificate(&tls_key, Some(&proof));
        assert!(parse(&leaf).is_some());
        // The outer signature BIT STRING header is 03 41 00 right before the 64-byte signature.
        let unused_index = leaf.len() - 65;
        assert_eq!(&leaf[unused_index - 2..=unused_index], b"\x03\x41\x00");
        let last = leaf.len() - 1;
        leaf[unused_index] = 1;
        leaf[last] &= 0xfe;
        assert!(parse(&leaf).is_none());
        leaf[last] |= 1;
        assert!(parse(&leaf).is_none());
    }

    #[test]
    fn a_certificate_list_holds_the_leaf_alone_in_both_directions() {
        let manifest = [5; 32];
        let tls_key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let public = tls_key.public_key().as_ref().try_into().unwrap();
        let member = Key::generate().unwrap();
        let proof = member
            .sign_compact(&digest(CHANNEL, &manifest, public))
            .unwrap();
        let leaf = certificate(&tls_key, Some(&proof));
        // One pin on the member's sealed key, and one on the operator's TLS key.
        let transport =
            Transport::new(manifest, &member, &[member.public_key()], Some(*public)).unwrap();
        for pinned in [
            transport.peers[0].clone(),
            transport.operator.clone().unwrap(),
        ] {
            let alone = [leaf.clone()];
            assert!(handshake(&alone, &alone, pinned.clone()));
            assert!(handshake(&[], &alone, pinned.clone()));
            for second in [leaf.clone(), b"junk".to_vec(), leaf[..100].to_vec()] {
                let list = [leaf.clone(), second];
                assert!(!handshake(&list, &alone, pinned.clone()));
                assert!(!handshake(&alone, &list, pinned.clone()));
            }
        }
    }
}
