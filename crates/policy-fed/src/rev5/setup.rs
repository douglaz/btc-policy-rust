//! Pairing codes and closed setup messages (WIR-45 and WIR-46).

use super::{closed_json, endpoint, CONFIG_LIMIT, MAX_BODY};
use crate::object_only;
use policy_btc::rev5::{hex_bytes, pubkey};
use policy_crypto::{rev5::tagged_hash, sha256};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const PAIR_PATH: &str = "/setup/pair";
pub const ENDORSE_PATH: &str = "/setup/endorse";
pub const PREPARE_PATH: &str = "/setup/prepare";
pub const START_PATH: &str = "/setup/start";

pub const BODY_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

pub fn body_limit(path: &str) -> Option<usize> {
    match path {
        PAIR_PATH | START_PATH => Some(4096),
        PREPARE_PATH => Some(16_384),
        ENDORSE_PATH => Some(MAX_BODY),
        _ => None,
    }
}

/// A validated code. Only its initial display gives the one-time secret as text.
pub struct Pairing {
    pub endpoints: Vec<String>,
    pub tls_key: [u8; 32],
    pub secret: Zeroizing<[u8; 16]>,
}

pub fn endpoint_form(endpoints: &[String]) -> Option<(bool, u16)> {
    let (loopback, port) = endpoint(endpoints.first()?)?;
    endpoints
        .iter()
        .all(|text| endpoint(text).is_some_and(|(form, _)| form == loopback))
        .then_some((loopback, port))
}

impl Pairing {
    pub fn read(line: &str) -> Result<Self, &'static str> {
        const BAD: &str = "invalid pairing code";
        if line.len() > CONFIG_LIMIT {
            return Err(BAD);
        }
        let line = line.trim_matches(|ch: char| ch.is_ascii_whitespace());
        let (prefix, checksum) = line.rsplit_once('/').ok_or(BAD)?;
        let digest = Zeroizing::new(sha256(prefix.as_bytes()));
        let checksum = hex_bytes::<4>(checksum).map_err(|_| BAD)?;
        if !bool::from(digest[..4].ct_eq(&checksum)) {
            return Err("invalid pairing checksum");
        }
        let mut fields = prefix.split('/');
        let (Some("btcpolicy1"), Some(addresses), Some(key), Some(secret), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(BAD);
        };
        let endpoints: Vec<_> = addresses.split(',').map(str::to_owned).collect();
        endpoint_form(&endpoints).ok_or(BAD)?;
        let tls_key = hex_bytes(key).map_err(|_| BAD)?;
        if !super::tls::is_public_key(&tls_key) {
            return Err(BAD);
        }
        Ok(Self {
            endpoints,
            tls_key,
            secret: secret_hex(secret).ok_or(BAD)?,
        })
    }

    pub fn code(&self) -> Zeroizing<String> {
        let secret = SecretText::hex(self.secret.as_ref());
        let mut code = Zeroizing::new(String::with_capacity(
            self.endpoints
                .iter()
                .map(|value| value.len() + 1)
                .sum::<usize>()
                + 120,
        ));
        use std::fmt::Write;
        write!(
            code,
            "btcpolicy1/{}/{}/{}",
            self.endpoints.join(","),
            hex::encode(self.tls_key),
            secret.text()
        )
        .expect("write to a string");
        let digest = Zeroizing::new(sha256(code.as_bytes()));
        write!(code, "/{}", hex::encode(&digest[..4])).expect("write to a string");
        code
    }
}

pub fn check_digest(configuration: &str) -> [u8; 32] {
    tagged_hash("btc-policy/setup-check/v0", configuration.as_bytes())
}

pub fn check_code(digest: &[u8; 32]) -> String {
    const DIGITS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut code = String::with_capacity(19);
    for (group, bytes) in digest[..10].chunks_exact(5).enumerate() {
        let mut bits = 0u64;
        for &byte in bytes {
            bits = (bits << 8) | u64::from(byte);
        }
        for pos in 0..8 {
            if (pos == 0 && group != 0) || pos == 4 {
                code.push('-');
            }
            code.push(DIGITS[((bits >> ((7 - pos) * 5)) & 31) as usize] as char);
        }
    }
    code
}

pub fn attempt_digest(attempt: &[u8; 32]) -> [u8; 32] {
    tagged_hash("btc-policy/setup-attempt/v0", attempt)
}

/// Wire text holding a secret. Never formats its contents for diagnostics.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    pub fn new(text: Zeroizing<String>) -> Self {
        Self(text)
    }

    pub fn text(&self) -> &str {
        &self.0
    }

    pub fn hex(bytes: &[u8]) -> Self {
        let mut text = Zeroizing::new(vec![0; bytes.len() * 2]);
        hex::encode_to_slice(bytes, text.as_mut_slice()).expect("exact hex size");
        Self(Zeroizing::new(
            String::from_utf8(std::mem::take(&mut *text)).expect("hex is ASCII"),
        ))
    }
}

pub fn secret_hex<const N: usize>(text: &str) -> Option<Zeroizing<[u8; N]>> {
    if text.len() != N * 2 || text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    let mut secret = Zeroizing::new([0; N]);
    hex::decode_to_slice(text, secret.as_mut()).ok()?;
    Some(secret)
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(source: D) -> Result<Self, D::Error> {
        // The JSON reader normally unescapes strings into its own reusable scratch buffer.
        // Borrow the encoded string and decode directly into an allocation that is wiped.
        let raw = <&serde_json::value::RawValue>::deserialize(source)?;
        decode_secret(raw.get())
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("invalid secret text"))
    }
}

fn decode_secret(text: &str) -> Option<Zeroizing<String>> {
    let mut rest = text.strip_prefix('"')?.strip_suffix('"')?;
    if rest.bytes().any(|byte| byte < 0x20) {
        return None;
    }
    let mut decoded = Zeroizing::new(String::with_capacity(rest.len()));
    while let Some((plain, escape)) = rest.split_once('\\') {
        decoded.push_str(plain);
        let (kind, tail) = escape.as_bytes().split_first()?;
        rest = std::str::from_utf8(tail).ok()?;
        let escaped = match kind {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let (first, tail) = unicode_escape(rest)?;
                rest = tail;
                let scalar = if (0xd800..=0xdbff).contains(&first) {
                    let (second, tail) = unicode_escape(rest.strip_prefix("\\u")?)?;
                    rest = tail;
                    if !(0xdc00..=0xdfff).contains(&second) {
                        return None;
                    }
                    0x1_0000 + ((u32::from(first) - 0xd800) << 10) + (u32::from(second) - 0xdc00)
                } else {
                    u32::from(first)
                };
                char::from_u32(scalar)?
            }
            _ => return None,
        };
        decoded.push(escaped);
    }
    decoded.push_str(rest);
    Some(decoded)
}

fn unicode_escape(rest: &str) -> Option<(u16, &str)> {
    let (digits, tail) = rest.split_at_checked(4)?;
    digits
        .bytes()
        .all(|digit| digit.is_ascii_hexdigit())
        .then_some(())?;
    Some((u16::from_str_radix(digits, 16).ok()?, tail))
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
        output.serialize_str(self.text())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Pair {
    pub protocol_version: i64,
    pub secret: SecretText,
    pub coordinator_auth_pubkey: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Bundle {
    pub parent_pubkey: String,
    pub signing_pubkey: String,
    pub channel_pubkey: String,
}

impl Bundle {
    pub fn validate(&self) -> bool {
        [
            &self.parent_pubkey,
            &self.signing_pubkey,
            &self.channel_pubkey,
        ]
        .into_iter()
        .all(|text| pubkey(text).is_ok())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Endorse {
    pub configuration: String,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Prepare {
    pub check: String,
    pub attempt: String,
    pub endorsements: Vec<String>,
    pub normal_pin: SecretText,
    pub duress_pin: SecretText,
    #[serde(default, deserialize_with = "credential")]
    pub read_credential: Option<SecretText>,
}

fn credential<'de, D: Deserializer<'de>>(source: D) -> Result<Option<SecretText>, D::Error> {
    SecretText::deserialize(source).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Start {
    pub attempt: String,
}

object_only!(Pair, Bundle, Endorse, Prepare, Start);

pub enum Request {
    Pair(Pair, Zeroizing<[u8; 16]>),
    Endorse(Endorse),
    Prepare(Prepare, [u8; 32], [u8; 32], Option<Zeroizing<[u8; 32]>>),
    Start([u8; 32]),
}

impl Request {
    pub fn decode(path: &str, body: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(body).ok()?;
        match path {
            PAIR_PATH => {
                let pair: Pair = closed_json(text).ok()?;
                let secret = secret_hex(pair.secret.text())?;
                hex_bytes::<33>(&pair.coordinator_auth_pubkey).ok()?;
                Some(Self::Pair(pair, secret))
            }
            ENDORSE_PATH => {
                let request: Endorse = closed_json(text).ok()?;
                (request.configuration.len() <= CONFIG_LIMIT).then_some(Self::Endorse(request))
            }
            PREPARE_PATH => {
                let request: Prepare = closed_json(text).ok()?;
                let check = hex_bytes(&request.check).ok()?;
                let attempt = hex_bytes(&request.attempt).ok()?;
                let read = request
                    .read_credential
                    .as_ref()
                    .map(|value| secret_hex(value.text()).ok_or(()))
                    .transpose()
                    .ok()?;
                Some(Self::Prepare(request, check, attempt, read))
            }
            START_PATH => {
                let request: Start = closed_json(text).ok()?;
                Some(Self::Start(hex_bytes(&request.attempt).ok()?))
            }
            _ => None,
        }
    }
}

macro_rules! wire_serializer {
    ($($name:ident),+ $(,)?) => {$(
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, output: S) -> Result<S::Ok, S::Error> {
                Self::serialize(self, output)
            }
        }
    )+};
}

wire_serializer!(Pair, Bundle, Endorse, Start);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn the_published_codes_bindings_and_attempt_reproduce() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../testdata/setup.json")).unwrap();
        for row in vectors["codes"]["accepted"].as_array().unwrap() {
            let code = Pairing::read(row["code"].as_str().unwrap()).unwrap();
            assert_eq!(json!(code.endpoints), row["endpoints"]);
            assert_eq!(json!(hex::encode(code.tls_key)), row["tls_key"]);
            assert!(code.secret.as_ref() == hex::decode(row["secret"].as_str().unwrap()).unwrap());
            assert_eq!(code.code().as_str(), row["code"].as_str().unwrap());
        }
        for row in vectors["codes"]["refused"].as_array().unwrap() {
            assert!(
                Pairing::read(row["code"].as_str().unwrap()).is_err(),
                "{}",
                row["name"]
            );
        }
        let binding = &vectors["binding"];
        let coordinator = hex_bytes(binding["coordinator"].as_str().unwrap()).unwrap();
        let guardian = hex_bytes(binding["guardian_tls_key"].as_str().unwrap()).unwrap();
        for row in binding["cases"].as_array().unwrap() {
            let der = hex::decode(row["certificate"].as_str().unwrap()).unwrap();
            assert_eq!(
                json!(super::super::tls::setup_binds(
                    &der,
                    &guardian,
                    &coordinator
                )),
                row["bound"],
                "{}",
                row["name"]
            );
        }
        let attempt = hex_bytes(vectors["attempt"].as_str().unwrap()).unwrap();
        assert_eq!(
            json!(hex::encode(attempt_digest(&attempt))),
            vectors["setup_attempt"]
        );
    }

    #[test]
    fn pin_text_is_decoded_without_retaining_the_encoded_secret() {
        let text: SecretText = serde_json::from_str(r#""a\r\u00e9\ud83d\udd11\\\"""#).unwrap();
        assert!(text.text() == "a\ré🔑\\\"");
        for bad in [
            r#""\ud83d!""#,
            r#""\ud83d\u0041""#,
            r#""\udd11""#,
            r#""\u00+1""#,
        ] {
            assert!(serde_json::from_str::<SecretText>(bad).is_err());
        }
    }
}
