use super::{canonical_der, frame, MAX_BODY, REVISION};
use crate::object_only;
use base64::{engine::general_purpose::STANDARD, Engine};
use policy_btc::rev5::hex_bytes;
use policy_crypto::rev5::{random, tagged_hash, Key};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const OUTER_OVERHEAD: usize = 511;
pub const PARTIAL_LENGTH: usize = 562;

fn pad<T: Serialize>(value: &T, size: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    serde_json::to_writer(&mut *bytes, value).map_err(|_| "serialization failed")?;
    if bytes.len() > size {
        return Err("encoded object exceeds padding size");
    }
    bytes.resize(size, b' ');
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Spend(SpendFields),
    Refresh(RefreshFields),
}

object_only!(SpendFields, RefreshFields);

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct SpendFields {
    #[serde(deserialize_with = "unescaped")]
    spend: String,
    #[serde(deserialize_with = "unescaped")]
    escape: String,
    #[serde(default)]
    pin: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    expiry: u64,
    #[serde(default)]
    policy_version: u32,
    #[serde(default)]
    coord_sig: String,
}

impl Drop for SpendFields {
    fn drop(&mut self) {
        self.pin.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct RefreshFields {
    #[serde(deserialize_with = "unescaped")]
    refresh: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    expiry: u64,
    #[serde(default)]
    policy_version: u32,
    #[serde(default)]
    coord_sig: String,
}

/// The text of a PSBT. `WIR-5` allows it no JSON escape, and the parser lends only a text without one.
fn unescaped<'de, D: serde::Deserializer<'de>>(source: D) -> Result<String, D::Error> {
    <&str>::deserialize(source).map(str::to_owned)
}

fn canonical_base64(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() % 4 != 0 {
        return false;
    }
    let data = value.trim_end_matches('=').as_bytes();
    let pad = bytes.len() - data.len();
    let sextet = |byte| match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let low = data.last().copied().and_then(sextet).unwrap_or(0);
    pad <= 2
        && data.iter().copied().all(|byte| sextet(byte).is_some())
        && (pad == 0 || low & (if pad == 1 { 3 } else { 15 }) == 0)
}

impl Request {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let request: Self = serde_json::from_slice(bytes).map_err(|_| "MALFORMED_PAYLOAD")?;
        if request.pin().len() > 64
            || request.nonce().len() > 64
            || request.signature().len() > 144
            || !canonical_base64(request.primary())
            || request
                .escape()
                .is_some_and(|escape| !canonical_base64(escape))
        {
            return Err("MALFORMED_PAYLOAD");
        }
        Ok(request)
    }

    pub fn primary(&self) -> &str {
        match self {
            Self::Spend(fields) => &fields.spend,
            Self::Refresh(fields) => &fields.refresh,
        }
    }

    pub fn escape(&self) -> Option<&str> {
        match self {
            Self::Spend(fields) => Some(&fields.escape),
            Self::Refresh(_) => None,
        }
    }

    pub fn pin(&self) -> &str {
        match self {
            Self::Spend(fields) => &fields.pin,
            Self::Refresh(_) => "",
        }
    }

    pub fn nonce(&self) -> &str {
        match self {
            Self::Spend(fields) => &fields.nonce,
            Self::Refresh(fields) => &fields.nonce,
        }
    }

    pub fn expiry(&self) -> u64 {
        match self {
            Self::Spend(fields) => fields.expiry,
            Self::Refresh(fields) => fields.expiry,
        }
    }

    pub fn policy_version(&self) -> u32 {
        match self {
            Self::Spend(fields) => fields.policy_version,
            Self::Refresh(fields) => fields.policy_version,
        }
    }

    pub fn signature(&self) -> &str {
        match self {
            Self::Spend(fields) => &fields.coord_sig,
            Self::Refresh(fields) => &fields.coord_sig,
        }
    }

    pub fn digest(&self, wallet: &[u8; 32]) -> [u8; 32] {
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            65 + self.primary().len()
                + self.escape().map_or(0, str::len)
                + self.pin().len()
                + self.nonce().len(),
        ));
        bytes.extend(wallet);
        bytes.extend(REVISION.to_le_bytes());
        bytes.push(if self.escape().is_some() { 1 } else { 2 });
        frame(&mut bytes, self.primary().as_bytes());
        if let Some(escape) = self.escape() {
            frame(&mut bytes, escape.as_bytes());
            frame(&mut bytes, self.pin().as_bytes());
        }
        frame(&mut bytes, self.nonce().as_bytes());
        bytes.extend(self.expiry().to_le_bytes());
        bytes.extend(self.policy_version().to_le_bytes());
        tagged_hash("btc-policy/coord-request/v0", &bytes)
    }

    /// The canonical JSON in one allocation, with room for `room` more bytes (`NCH-43`).
    fn canonical(&self, room: usize) -> Zeroizing<Vec<u8>> {
        let kind = match self {
            Self::Spend(_) => "spend",
            Self::Refresh(_) => "refresh",
        };
        let prefix = format!("{{\"{kind}\":{{\"{kind}\":\"{}", self.primary());
        let pair = self
            .escape()
            .map(|escape| format!("\",\"escape\":\"{escape}\",\"pin\":\""));
        let middle = "\",\"nonce\":\"";
        let tail = format!(
            "\",\"expiry\":{},\"policy_version\":{},\"coord_sig\":\"",
            self.expiry(),
            self.policy_version()
        );
        let end = "\"}}";
        let fixed = prefix.len()
            + pair.as_ref().map_or(0, String::len)
            + middle.len()
            + tail.len()
            + end.len();
        // Six bytes hold any one escaped byte, so the PIN never moves to a second allocation.
        let secret = 6 * (self.pin().len() + self.nonce().len()) + self.signature().len();
        let mut result = Zeroizing::new(Vec::with_capacity(fixed + secret.max(room)));
        result.extend_from_slice(prefix.as_bytes());
        if let Some(pair) = pair {
            result.extend_from_slice(pair.as_bytes());
            write_escaped(&mut result, self.pin());
        }
        result.extend_from_slice(middle.as_bytes());
        write_escaped(&mut result, self.nonce());
        result.extend_from_slice(tail.as_bytes());
        // Authentication requires lowercase hex. Escaping here also permits canonical rejection
        // of malformed coordinator signatures received from another implementation.
        result.extend_from_slice(self.signature().as_bytes());
        result.extend_from_slice(end.as_bytes());
        result
    }

    /// The same request without its PIN, nonce and signature, whose room `NCH-43` fixes.
    fn shell(primary: &str, escape: Option<&str>, expiry: u64, policy_version: u32) -> usize {
        let (primary, nonce, coord_sig) = (primary.to_owned(), String::new(), String::new());
        let shell = match escape {
            Some(escape) => Self::Spend(SpendFields {
                spend: primary,
                escape: escape.to_owned(),
                pin: String::new(),
                nonce,
                expiry,
                policy_version,
                coord_sig,
            }),
            None => Self::Refresh(RefreshFields {
                refresh: primary,
                nonce,
                expiry,
                policy_version,
                coord_sig,
            }),
        };
        shell.canonical(0).len()
    }

    pub fn padded(&self, bound: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let shell = Self::shell("", self.escape().map(|_| ""), self.expiry(), self.policy_version());
        let room = extra(self.escape().is_some());
        let size = shell + self.primary().len() + self.escape().map_or(0, str::len) + room;
        if enveloped(size) > bound {
            return Err("OVERSIZED_BODY");
        }
        let mut result = self.canonical(room);
        if result.len() > size {
            return Err("MALFORMED_PAYLOAD");
        }
        result.resize(size, b' ');
        Ok(result)
    }

    /// Whether the largest request with members of these base64 lengths fits a guardian's body limit and
    /// the sealed envelope: the longest PIN with every byte escaped, the longest expiry and signature
    /// (`OPR-46`).
    pub fn largest_fits(
        primary: usize,
        escape: Option<usize>,
        policy_version: u32,
        bound: usize,
    ) -> bool {
        let shell = Self::shell("", escape.map(|_| ""), u64::MAX, policy_version);
        let shell = shell + primary + escape.unwrap_or(0);
        let pin = if escape.is_some() { 6 * 64 } else { 0 };
        shell + pin + 64 + 144 <= MAX_BODY && enveloped(shell + extra(escape.is_some())) <= bound
    }

    /// A Spend under this PIN, not signed yet. The PIN moves here and is wiped with the request.
    pub fn spend(
        spend: String,
        escape: String,
        mut pin: Zeroizing<String>,
        expiry: u64,
        policy_version: u32,
    ) -> Self {
        Self::Spend(SpendFields {
            spend,
            escape,
            pin: std::mem::take(&mut *pin),
            nonce: String::new(),
            expiry,
            policy_version,
            coord_sig: String::new(),
        })
    }

    pub fn refresh(refresh: String, expiry: u64, policy_version: u32) -> Self {
        Self::Refresh(RefreshFields {
            refresh,
            nonce: String::new(),
            expiry,
            policy_version,
            coord_sig: String::new(),
        })
    }

    /// Give the request one fresh nonce and the coordinator's signature over all of it (`WIR-21`).
    pub fn authenticate(mut self, wallet: &[u8; 32], credential: &Key) -> Result<Self, String> {
        let fresh = hex::encode(random::<32>()?);
        match &mut self {
            Self::Spend(fields) => fields.nonce = fresh,
            Self::Refresh(fields) => fields.nonce = fresh,
        }
        let signed = hex::encode(credential.sign(&self.digest(wallet))?);
        match &mut self {
            Self::Spend(fields) => fields.coord_sig = signed,
            Self::Refresh(fields) => fields.coord_sig = signed,
        }
        Ok(self)
    }

    /// The body of the finished request. It must fit a guardian as `largest_fits` counts (`OPR-46`).
    pub fn body(&self, bound: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let body = self.canonical(0);
        if body.len() > MAX_BODY || self.padded(bound).is_err() {
            return Err("the request is larger than a guardian takes".into());
        }
        Ok(body)
    }
}

/// Every refusal code of a guardian (`API-13`).
const REFUSALS: [&str; 22] = [
    "WRONG_DESCRIPTOR",
    "UNKNOWN_INPUT",
    "DEST_NOT_ALLOWED",
    "CHANGE_NOT_DERIVABLE",
    "FEE_EXCEEDS_CAP",
    "BAD_SIGHASH",
    "USER_SIG_INVALID",
    "COMMITMENT_EXPIRED",
    "PSBT_INCONSISTENT",
    "BAD_PIN",
    "FRAUD_SUSPECTED",
    "COORD_AUTH_INVALID",
    "NONCE_REPLAYED",
    "COORD_NONCE_CAPACITY",
    "CANDIDATE_CAPACITY",
    "EXPIRY_TOO_SHORT",
    "REFRESH_TOO_SOON",
    "REFRESH_FEE_EXCEEDS_CAP",
    "REFRESH_SUBORDINATED",
    "HOT_BUDGET_EXCEEDED",
    "HOT_VELOCITY_EXCEEDED",
    "HISTORY_CAPACITY",
];

/// A guardian's answer to `/sign`. It borrows from the reply, which can hold an echo of the PIN, and
/// the reader takes nothing else out of it (`API-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer<'a> {
    Accepted(&'a str),
    /// One of the closed codes, in this program's own copy.
    Refused(&'static str),
}

/// The names and values of one JSON object, as their raw text. The caller has checked that `text` is JSON.
/// Nothing if it is no object, or if a name has an escape.
fn members(text: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let inner = text.trim_ascii().strip_prefix(b"{")?.strip_suffix(b"}")?;
    let (mut found, mut from, mut colon) = (Vec::new(), 0, None);
    let (mut depth, mut quoted, mut escaped) = (0, false, false);
    for (at, byte) in inner.iter().chain(b",").enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => quoted = !quoted,
            _ if quoted => {}
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b':' if depth == 0 => colon = Some(at),
            b',' if depth == 0 => {
                let Some(colon) = colon.take() else {
                    break;
                };
                let name = inner[from..colon].trim_ascii();
                if name.contains(&b'\\') {
                    return None;
                }
                found.push((name, inner[colon + 1..at].trim_ascii()));
                from = at + 1;
            }
            _ => {}
        }
    }
    Some(found)
}

/// The value of a name with its quotes. Nothing if it is there twice.
fn member<'a>(members: &[(&[u8], &'a [u8])], name: &str) -> Option<Option<&'a [u8]>> {
    let mut found = members.iter().filter(|(known, _)| *known == name.as_bytes());
    let value = found.next().map(|(_, value)| *value);
    found.next().is_none().then_some(value)
}

/// The text at this name in an object. A text with an escape is no answer of a guardian.
fn text_at<'a>(object: &'a [u8], name: &str) -> Option<&'a str> {
    let text = member(&members(object)?, name)??;
    let text = text.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    std::str::from_utf8(text).ok().filter(|text| !text.contains('\\'))
}

/// Reads the body of a `200` reply to `/sign`. The parser only checks it: it would decode a text with an
/// escape, and quote one in the wrong place, in memory that nobody wipes (`OPR-8`).
pub fn answer(body: &[u8]) -> Option<Answer<'_>> {
    serde_json::from_str::<serde::de::IgnoredAny>(std::str::from_utf8(body).ok()?).ok()?;
    let reply = members(body)?;
    match (member(&reply, r#""accepted""#)?, member(&reply, r#""refusal""#)?) {
        (Some(accepted), None) => text_at(accepted, r#""commitment_id""#).map(Answer::Accepted),
        (None, Some(refusal)) => {
            let code = text_at(refusal, r#""code""#)?;
            let known = REFUSALS.iter().find(|known| **known == code)?;
            Some(Answer::Refused(known))
        }
        _ => None,
    }
}

/// The room of a payload for its PIN, nonce and signature (`NCH-43`).
fn extra(spend: bool) -> usize {
    if spend {
        912
    } else {
        528
    }
}

/// The bytes of the envelope around a payload of this size.
fn enveloped(payload: usize) -> usize {
    OUTER_OVERHEAD + 4 * payload.div_ceil(3)
}

fn write_escaped(output: &mut Vec<u8>, text: &str) {
    for byte in text.bytes() {
        match byte {
            0..=31 => {
                const HEX: &[u8] = b"0123456789abcdef";
                output.extend([
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(byte >> 4) as usize],
                    HEX[(byte & 15) as usize],
                ]);
            }
            b'\\' | b'"' => output.extend([b'\\', byte]),
            _ => output.push(byte),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub msg_type: String,
    pub protocol_version: u32,
    pub wallet_id: String,
    pub manifest_hash: String,
    pub sender_node_id: u16,
    pub recipient_node_id: u16,
    pub payload_b64: String,
    pub nonce: String,
    pub timestamp: u64,
    pub channel_sig: String,
}

impl Drop for Envelope {
    fn drop(&mut self) {
        self.payload_b64.zeroize();
    }
}

impl Envelope {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let value: Self = serde_json::from_slice(bytes).map_err(|_| "MALFORMED_JSON")?;
        value.ids()?;
        if value
            .msg_type
            .bytes()
            .any(|byte| byte < 32 || byte == b'"' || byte == b'\\')
            || value
                .payload_b64
                .bytes()
                .any(|byte| byte < 32 || byte == b'"' || byte == b'\\')
            || value
                .channel_sig
                .bytes()
                .any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
            || value.channel_sig.len() % 2 != 0
            || pad(&value, OUTER_OVERHEAD + value.payload_b64.len())
                .map_or(true, |canonical| canonical.as_slice() != bytes)
        {
            return Err("MALFORMED_JSON");
        }
        Ok(value)
    }

    fn ids(&self) -> Result<([u8; 32], [u8; 32], [u8; 16]), &'static str> {
        let malformed = |_| "MALFORMED_JSON";
        Ok((
            hex_bytes(&self.wallet_id).map_err(malformed)?,
            hex_bytes(&self.manifest_hash).map_err(malformed)?,
            hex_bytes(&self.nonce).map_err(malformed)?,
        ))
    }

    pub fn digest(&self) -> Result<[u8; 32], &'static str> {
        let (wallet, manifest, nonce) = self.ids()?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            110 + self.msg_type.len() + self.payload_b64.len(),
        ));
        frame(&mut bytes, self.msg_type.as_bytes());
        bytes.extend(self.protocol_version.to_le_bytes());
        bytes.extend(wallet);
        bytes.extend(manifest);
        bytes.extend(self.sender_node_id.to_le_bytes());
        bytes.extend(self.recipient_node_id.to_le_bytes());
        frame(&mut bytes, self.payload_b64.as_bytes());
        frame(&mut bytes, &nonce);
        bytes.extend(self.timestamp.to_le_bytes());
        Ok(tagged_hash("btc-policy/channel-envelope/v0", &bytes))
    }

    pub fn sign(&mut self, key: &Key) -> Result<Zeroizing<Vec<u8>>, String> {
        self.channel_sig = hex::encode(key.sign(&self.digest()?)?);
        Ok(pad(self, OUTER_OVERHEAD + self.payload_b64.len())?)
    }

    pub fn payload(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        STANDARD
            .decode(&self.payload_b64)
            .map(Zeroizing::new)
            .map_err(|_| "MALFORMED_PAYLOAD")
    }

    pub fn signature(&self) -> Result<Vec<u8>, &'static str> {
        canonical_der(&self.channel_sig).map_err(|_| "BAD_CHANNEL_SIG")
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Partial {
    pub commitment_id: String,
    pub wallet_id: String,
    pub txid: String,
    pub input: u32,
    pub signer_node_id: u16,
    pub sighash_type: u32,
    /// The sender's hint. The receiver uses the class of its own candidate (`NCH-23`).
    pub spend_purpose: String,
    pub user_sig_hash: String,
    pub partial_sig: String,
}

impl Partial {
    pub fn parse(payload: &[u8]) -> Result<Self, &'static str> {
        let value: Self = serde_json::from_slice(payload).map_err(|_| "MALFORMED_PAYLOAD")?;
        let valid_ids = [
            &value.commitment_id,
            &value.wallet_id,
            &value.txid,
            &value.user_sig_hash,
        ]
        .iter()
        .all(|value| hex_bytes::<32>(value).is_ok());
        if !valid_ids
            || value
                .partial_sig
                .bytes()
                .any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
            || value.partial_sig.len() % 2 != 0
            || value.padded()?.as_slice() != payload
        {
            return Err("MALFORMED_PAYLOAD");
        }
        Ok(value)
    }

    pub fn padded(&self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        pad(self, PARTIAL_LENGTH).map_err(|_| "MALFORMED_PAYLOAD")
    }
}

pub fn carrier_signature(der: &[u8]) -> [u8; 32] {
    tagged_hash("btc-policy/vault-node/arm-signature/v0", der)
}

pub fn stale_claim(tag: &[u8; 32]) -> [u8; 32] {
    tagged_hash("btc-policy/outer-stale-claim/v0", tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_envelope_match_revision_five_preimages() {
        let request = Request::parse(br#"{"spend":{"spend":"YQ==","escape":"Yg==","pin":"123","nonce":"n","expiry":600,"policy_version":1,"coord_sig":""}}"#).unwrap();
        assert_eq!(
            hex::encode(request.digest(&[1; 32])),
            "50be167694f273f7282a740529be2387b315d01493988fb7a4f21765ea98af7b"
        );
        let padded = request.padded(2048).unwrap();
        assert_eq!(padded.len(), 1021);
        assert!(padded.ends_with(&[b' '; 908]));
        assert!(request
            .padded(OUTER_OVERHEAD + 4 * padded.len().div_ceil(3) - 1)
            .is_err());

        let key = Key::generate().unwrap();
        let mut frame = Envelope {
            msg_type: "request".into(),
            protocol_version: REVISION,
            wallet_id: hex::encode([1; 32]),
            manifest_hash: hex::encode([2; 32]),
            sender_node_id: 1,
            recipient_node_id: 3,
            payload_b64: "YQ==".into(),
            nonce: hex::encode([3; 16]),
            timestamp: 600,
            channel_sig: String::new(),
        };
        assert_eq!(
            hex::encode(frame.digest().unwrap()),
            "e9dbea03e1c808fcb8c9bc4f62de3a4833112ba54549addefc8a65e950b65d97"
        );
        let mut signed = frame.sign(&key).unwrap();
        assert_eq!(signed.len(), 515);
        let envelope = Envelope::parse(&signed).unwrap();
        assert!(policy_crypto::rev5::verify(
            &key.public_key(),
            &envelope.digest().unwrap(),
            &envelope.signature().unwrap()
        ));
        *signed.last_mut().unwrap() = b'\n';
        assert!(matches!(Envelope::parse(&signed), Err("MALFORMED_JSON")));
        // A member name or type outside the vocabulary never leaks an internal reason.
        frame.msg_type = "x".repeat(100);
        let oversize = serde_json::to_vec(&frame).unwrap();
        assert!(matches!(Envelope::parse(&oversize), Err("MALFORMED_JSON")));
    }

    /// The longest request of `OPR-46` is counted as it is written, and one byte over a limit is refused.
    #[test]
    fn the_largest_request_is_counted_before_there_is_a_pin() {
        let credential = Key::generate().unwrap();
        let send = |text: usize, bound: usize| {
            let pin = Zeroizing::new("\u{1}".repeat(64));
            let (hot, sweep) = ("A".repeat(text), "B".repeat(text));
            let request = Request::spend(hot, sweep, pin, u64::MAX, 7);
            request.authenticate(&[1; 32], &credential).unwrap().body(bound)
        };
        let body = send(1000, MAX_BODY).unwrap();
        // The guardian reads back what was signed, and no two requests share a nonce.
        let request = Request::parse(&body).unwrap();
        let signature = canonical_der(request.signature()).unwrap();
        let point = credential.public_key();
        assert!(policy_crypto::rev5::verify(&point, &request.digest(&[1; 32]), &signature));
        let again = Request::parse(&send(1000, MAX_BODY).unwrap()).unwrap();
        assert_ne!(request.nonce(), again.nonce());

        let most = MAX_BODY - (body.len() - 2000) - (144 - request.signature().len());
        for (over, fits) in [(0, true), (8, false)] {
            assert_eq!(Request::largest_fits(most / 2 + over, Some(most / 2), 7, 1 << 24), fits);
        }
        let envelope = enveloped(Request::shell("", Some(""), u64::MAX, 7) + 2000 + extra(true));
        assert!(Request::largest_fits(1000, Some(1000), 7, envelope));
        assert!(!Request::largest_fits(1000, Some(1000), 7, envelope - 1));
        assert!(send(1000, envelope).is_ok() && send(1000, envelope - 1).is_err());

        let refresh = Request::refresh("YQ==".into(), 600, 7);
        let refresh = refresh.authenticate(&[1; 32], &credential).unwrap().body(MAX_BODY).unwrap();
        assert!(matches!(Request::parse(&refresh), Ok(Request::Refresh(_))));
    }

    #[test]
    fn an_answer_is_one_of_the_closed_kinds() {
        let id = "ab".repeat(32);
        let accepted = format!(r#"{{"accepted":{{"first_seen":true,"commitment_id":"{id}","x":[1]}}}}"#);
        assert_eq!(answer(accepted.as_bytes()), Some(Answer::Accepted(&id)));
        let refused = br#" {"refusal":{"code":"BAD_PIN","check":"1234","detail":"\u0031"}} "#;
        assert_eq!(answer(refused), Some(Answer::Refused("BAD_PIN")));
        let nested = br#"{ "x" : [{"code":"}\"]"},","] , "refusal" : { "y" : {"code":1}, "code" : "BAD_PIN" } }"#;
        assert_eq!(answer(nested), Some(Answer::Refused("BAD_PIN")));
        for other in [
            r#"{"refusal":{"code":"1234"}}"#,
            r#"{"refusal":["BAD_PIN"]}"#,
            r#"{"refusal":{"code":"BAD_PIN","code":"BAD_PIN"}}"#,
            r#"{"refusal":{"code":"BAD_PIN"},"accepted":{"commitment_id":"x"}}"#,
            r#"{"accepted":{}}"#,
            r#"{"accepted":{"commitment_id":"\u0031"}}"#,
            r#"{"accepted":{"commitment_id":"x"}}{}"#,
            r#"{"accepted":{"commitment_id":"x"},"accepted":{"commitment_id":"x"}}"#,
            r#"{"accepted":{"commitment_id":"x"},"\u0061ccepted":{}}"#,
            r#"{"accepted":{"commitment_id":"x","\u0063":1}}"#,
            r#"{"accepted":{"commitment_id":["x"]}}"#,
            r#"{"accepted":{"commitment_id":7}}"#,
            r#"{"x":{"accepted":{"commitment_id":"x"}}}"#,
            r#"{"x":"\",\"accepted\":{}"}"#,
            r#"{"accepted":{"commitment_id":"x"},}"#,
            r#""accepted""#,
            "{}",
            "",
        ] {
            assert_eq!(answer(other.as_bytes()), None, "{other}");
        }
        assert_eq!(answer(b"{\"\xff\":0,\"refusal\":{\"code\":\"BAD_PIN\"}}"), None, "not UTF-8");
    }

    #[test]
    fn a_request_is_an_object_at_every_level() {
        for body in [
            r#"{"refresh":{"refresh":"YQ==","nonce":"n"}}"#,
            r#"{"refresh":["YQ==","n",600,1,""]}"#,
            r#"{"spend":["YQ==","Yg==","123","n",600,1,""]}"#,
            r#"["refresh",{"refresh":"YQ==","nonce":"n"}]"#,
        ] {
            let object = body.starts_with(r#"{"refresh":{"#);
            assert_eq!(Request::parse(body.as_bytes()).is_ok(), object, "{body}");
        }
        // `WIR-5`: only a PSBT has one spelling.
        for (body, taken) in [
            (r#"{"refresh":{"refresh":"Y\u0051==","nonce":"n"}}"#, false),
            (r#"{"refresh":{"refresh":"YQ==","nonce":"\u006e"}}"#, true),
            (r#"{"spend":{"spend":"YW\/v","escape":"Yg=="}}"#, false),
            (r#"{"spend":{"spend":"YW/v","escape":"Yg=\u003d"}}"#, false),
            (r#"{"spend":{"spend":"YW/v","escape":"Yg==","pin":"\u0031"}}"#, true),
        ] {
            assert_eq!(Request::parse(body.as_bytes()).is_ok(), taken, "{body}");
        }
    }

    #[test]
    fn partial_width_and_carrier_tags_match_revision_five() {
        let partial = Partial {
            commitment_id: "11".repeat(32),
            wallet_id: "22".repeat(32),
            txid: "33".repeat(32),
            input: 10,
            signer_node_id: 4,
            sighash_type: 1,
            spend_purpose: "escape".into(),
            user_sig_hash: "44".repeat(32),
            partial_sig: "3006020101020102".into(),
        };
        let bytes = partial.padded().unwrap();
        assert_eq!(bytes.len(), 562);
        assert_eq!(OUTER_OVERHEAD + STANDARD.encode(&*bytes).len(), 1263);
        assert_eq!(
            Partial::parse(&bytes).unwrap().partial_sig,
            partial.partial_sig
        );
        assert!(Partial::parse(&bytes[..561]).is_err());
        let hinted = Partial {
            spend_purpose: "sweeps".into(),
            ..partial.clone()
        };
        assert!(Partial::parse(&hinted.padded().unwrap()).is_ok());
        assert_eq!(
            hex::encode(tagged_hash(
                "btc-policy/vault-node/arm-carrier/v0",
                &[10; 32]
            )),
            "ffcb3c49490e1c829bfd5f6f6a20b9ee76bb4b95b14b6024c067ef8b92f14648"
        );
        assert_eq!(
            hex::encode(carrier_signature(
                &hex::decode(&partial.partial_sig).unwrap()
            )),
            "98c8faf81da0d070c2711f9f30cc2157fbae0cc50bec52a78b3ae07fc9f0e72a"
        );
        assert_eq!(
            hex::encode(stale_claim(&[5; 32])),
            "58c69ae4594c2991032f86327680d67ec729feff5f26debba7643786912f01d7"
        );
    }
}
