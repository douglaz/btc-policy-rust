//! F74 certificate binding and TLS 1.3 configuration.

use std::sync::Arc;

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

fn certificate(key: &Ed25519KeyPair, proof: &[u8; 64]) -> Vec<u8> {
    const NAME: &[u8] = b"\x30\x1a\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0fbtc-policy-node";
    const ALGORITHM: &[u8] = b"\x30\x05\x06\x03\x2b\x65\x70";

    let mut der = Vec::with_capacity(CERTIFICATE_LEN);
    der.extend(b"\x30\x82\x01\x40"); // Certificate sequence
    let tbs = der.len();
    der.extend(b"\x30\x81\xf3\xa0\x03\x02\x01\x02\x02\x01\x01"); // TBS sequence, v3, serial 1
    der.extend(ALGORITHM);
    der.extend(NAME);
    der.extend(b"\x30\x20\x17\x0d700101000000Z\x18\x0f99991231235959Z");
    der.extend(NAME);
    der.extend(SPKI_PREFIX);
    der.extend(key.public_key().as_ref());
    der.extend(EXTENSION);
    der.extend(proof);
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
    let ([], _) = BitString::from_der(tail).ok()? else {
        return None;
    };
    canonical_extension_defaults(tbs.data).ok()?;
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
        let seed = Zeroizing::new(random::<32>()?);
        let key =
            Ed25519KeyPair::from_seed_unchecked(seed.as_slice()).map_err(|err| err.to_string())?;
        let public = key.public_key().as_ref().try_into().expect("Ed25519 key");
        let der = certificate(
            &key,
            &channel.sign_compact(&digest(CHANNEL, &manifest, public))?,
        );
        // RFC 8410 PKCS#8 wraps the private seed in a nested OCTET STRING.
        let mut pkcs8 = Zeroizing::new(
            b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20".to_vec(),
        );
        pkcs8.extend(seed.as_slice());
        let signing = provider::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8.as_slice()))
            .map_err(|err| err.to_string())?;
        let identity = Arc::new(SingleCertAndKey::from(CertifiedKey::new(
            vec![der.into()],
            signing,
        )));
        let provider = Arc::new(f74_provider());
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| err.to_string())?
            .with_client_cert_verifier(Arc::new(OptionalClient))
            .with_cert_resolver(identity.clone());
        server.send_tls13_tickets = 0;
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

        let dial = |verifier: Arc<dyn ServerCertVerifier>| {
            let mut client = ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|err| err.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_cert_resolver(identity.clone());
            client.enable_sni = false;
            client.resumption = rustls::client::Resumption::disabled();
            Ok::<_, String>(Arc::new(client))
        };
        let clients = peers
            .iter()
            .map(|channel| {
                dial(Arc::new(PinnedPeer {
                    manifest,
                    channel: *channel,
                }))
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            server: Arc::new(server),
            peers: clients,
            operator: operator
                .map(|key| dial(Arc::new(PinnedOperator(key))))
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
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // The handshake proves possession; the request layer classifies the certificate.
        parse(end_entity)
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
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (public, proof) = binding(end_entity).ok_or_else(bad_encoding)?;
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

/// The escape operator holds no sealed key, so its certificate is pinned by its own TLS key.
#[derive(Debug)]
struct PinnedOperator([u8; 32]);

impl ServerCertVerifier for PinnedOperator {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let public = parse(end_entity)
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

fn bad_encoding() -> Error {
    CertificateError::BadEncoding.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_verifier_rejects_an_explicit_default_critical_flag() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut cert = certificate(&key, &[0; 64]);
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
                &key.sign_compact(&digest(tag, &manifest, public)).unwrap(),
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
}
