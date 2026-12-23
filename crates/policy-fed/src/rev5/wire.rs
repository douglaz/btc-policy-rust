use super::{canonical_der, frame, REVISION};
use crate::object_only;
use base64::{engine::general_purpose::STANDARD, Engine};
use policy_btc::rev5::hex_bytes;
use policy_crypto::rev5::{tagged_hash, Key};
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
    spend: String,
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

    pub fn padded(&self, bound: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let (kind, extra) = match self {
            Self::Spend(_) => ("spend", 912),
            Self::Refresh(_) => ("refresh", 528),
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
        let size = prefix.len()
            + pair.as_ref().map_or(0, String::len)
            + middle.len()
            + tail.len()
            + end.len()
            + extra;
        if OUTER_OVERHEAD + 4 * size.div_ceil(3) > bound {
            return Err("OVERSIZED_BODY");
        }
        let mut result = Zeroizing::new(Vec::with_capacity(size));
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
        if result.len() > size {
            return Err("MALFORMED_PAYLOAD");
        }
        result.resize(size, b' ');
        Ok(result)
    }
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
