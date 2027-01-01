use super::artifact::{
    artifact_json, read_artifact, read_public_file, trimmed, MANIFEST_LIMIT, MAX_INTEGER,
};
use super::{frame, tls, REVISION};
use crate::object_only;
use policy_btc::rev5::{destination, hex_bytes, pubkey, Destination, Vault};
use policy_crypto::rev5::{tagged_hash, verify};
use policy_crypto::sha256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const ARTIFACT_NAMES: [&str; 5] = [
    "manifest.json",
    "descriptor.txt",
    "wallet-id.txt",
    "manifest-hash.txt",
    "coordinator-auth.pubkey",
];

#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Member {
    pub node_id: u16,
    pub signing_pubkey: String,
    pub channel_pubkey: String,
    pub transport_endpoints: Vec<String>,
    #[serde(default)]
    pub channel_endorsement: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Manifest {
    pub protocol_version: u32,
    pub network: String,
    pub wallet_id: String,
    pub vault_descriptor: String,
    pub manifest_hash: String,
    pub coordinator_auth_pubkey: String,
    pub escape_descriptor: String,
    pub hot_allowlist: Vec<String>,
    pub t: u8,
    pub n: u8,
    pub recovery_timelock: u32,
    pub max_msg_bytes: usize,
    pub hot_max_per_tx: u64,
    pub hot_max_per_window: u64,
    pub hot_window_secs: u64,
    pub max_derivation_index: u32,
    pub escape_feerate_floor: u64,
    pub escape_coverage_pct: u8,
    pub policy_version: u32,
    pub refresh_min_interval_secs: u64,
    pub refresh_max_feerate: u64,
    pub nodes: Vec<Member>,
}

object_only!(
    Member,
    Manifest,
    GuardianConfig,
    ChainBackend,
    ReadAuth,
    EscapeOperator,
    PinBudget,
    ChannelConfig,
    ConfigMember,
);

pub struct CheckedManifest {
    pub vault: Vault,
    pub wallet: [u8; 32],
    pub hash: [u8; 32],
    pub coordinator: [u8; 33],
    pub loopback: bool,
    pub signing_keys: Vec<[u8; 33]>,
    pub channel_keys: Vec<[u8; 33]>,
    pub escape: BTreeSet<Vec<u8>>,
    pub hot: BTreeSet<Vec<u8>>,
}

fn endpoints(output: &mut Vec<u8>, endpoints: &[String]) {
    output.extend((endpoints.len() as u32).to_le_bytes());
    for endpoint in endpoints {
        frame(output, endpoint.as_bytes());
    }
}

pub fn endpoint(text: &str) -> Option<(bool, u16)> {
    if text.parse::<SocketAddr>().is_ok() {
        let socket = socket_address(text)?;
        if socket.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return Some((true, socket.port()));
        }
        let ip = socket.ip().to_canonical();
        return (!ip.is_loopback() && !ip.is_unspecified()).then_some((false, socket.port()));
    }
    let (host, port) = text.rsplit_once(':')?;
    let port_number = port.parse::<u16>().ok()?;
    let labels: Vec<_> = host.split('.').collect();
    let last = labels.last()?;
    let numeric = |label: &str| label.bytes().all(|byte| byte.is_ascii_digit());
    if host.len() > 253
        || *last == "localhost"
        || numeric(last)
        || !labels.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        || labels.iter().all(|label| {
            numeric(label)
                || label.strip_prefix("0x").is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        })
        || port_number == 0
        || port_number.to_string() != port
    {
        return None;
    }
    Some((false, port_number))
}

/// An IP literal and a nonzero port, in the one text `WIR-14` admits.
pub fn socket_address(text: &str) -> Option<SocketAddr> {
    text.parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.port() != 0 && !text.contains('%') && addr.to_string() == text)
}

pub fn routable_listen_addr(text: &str, port: u16) -> Option<SocketAddr> {
    let addr = socket_address(text)?;
    (addr.port() == port && (addr.ip().is_unspecified() || endpoint(text) == Some((false, port))))
        .then_some(addr)
}

pub fn quote(value: &str) -> String {
    serde_json::to_string(value).expect("serialize string")
}

pub fn array<T: Serialize>(items: &[T]) -> String {
    let elements: Vec<_> = items
        .iter()
        .map(|item| serde_json::to_string(item).expect("serialize element"))
        .collect();
    format!("[{}]", elements.join(", "))
}

pub fn object(fields: &[(&str, String)], indent: &str) -> String {
    let members: Vec<_> = fields
        .iter()
        .map(|(name, value)| format!("{indent}  {}: {value}", quote(name)))
        .collect();
    format!("{{\n{}\n{indent}}}", members.join(",\n"))
}

impl Manifest {
    fn network_code(&self) -> Result<u8, String> {
        match self.network.as_str() {
            "bitcoin" => Ok(1),
            "signet" => Ok(2),
            "regtest" => Ok(3),
            _ => Err("invalid vault network".into()),
        }
    }

    pub fn digest(&self) -> Result<[u8; 32], String> {
        let mut bytes = hex_bytes::<32>(&self.wallet_id)?.to_vec();
        bytes.extend(self.protocol_version.to_le_bytes());
        bytes.extend(pubkey(&self.coordinator_auth_pubkey)?);
        bytes.extend((self.max_msg_bytes as u64).to_le_bytes());
        for number in [
            self.hot_max_per_tx,
            self.hot_max_per_window,
            self.hot_window_secs,
        ] {
            bytes.extend(number.to_le_bytes());
        }
        bytes.extend((self.hot_allowlist.len() as u32).to_le_bytes());
        for descriptor in &self.hot_allowlist {
            frame(&mut bytes, descriptor.as_bytes());
        }
        frame(&mut bytes, self.escape_descriptor.as_bytes());
        bytes.extend(self.max_derivation_index.to_le_bytes());
        bytes.extend(self.escape_feerate_floor.to_le_bytes());
        bytes.push(self.escape_coverage_pct);
        bytes.push(self.network_code()?);
        bytes.extend(self.policy_version.to_le_bytes());
        bytes.extend(self.refresh_min_interval_secs.to_le_bytes());
        bytes.extend(self.refresh_max_feerate.to_le_bytes());
        bytes.extend((self.nodes.len() as u32).to_le_bytes());
        for member in &self.nodes {
            bytes.extend(member.node_id.to_le_bytes());
            bytes.extend(pubkey(&member.signing_pubkey)?);
            bytes.extend(pubkey(&member.channel_pubkey)?);
            endpoints(&mut bytes, &member.transport_endpoints);
        }
        Ok(tagged_hash("btc-policy/manifest/v0", &bytes))
    }

    pub fn endorsement_digest(&self, member: &Member) -> Result<[u8; 32], String> {
        let mut bytes = hex_bytes::<32>(&self.wallet_id)?.to_vec();
        bytes.extend(hex_bytes::<32>(&self.manifest_hash)?);
        bytes.extend(member.node_id.to_le_bytes());
        bytes.extend(pubkey(&member.channel_pubkey)?);
        bytes.extend(self.protocol_version.to_le_bytes());
        endpoints(&mut bytes, &member.transport_endpoints);
        Ok(tagged_hash("btc-policy/channel-endorsement/v0", &bytes))
    }

    pub fn validate(&self, endorsed: bool) -> Result<CheckedManifest, String> {
        // The narrower fields cannot reach the bound. A guardian's TOML has no other check on it.
        if [
            self.max_msg_bytes as u64,
            self.hot_max_per_tx,
            self.hot_max_per_window,
            self.hot_window_secs,
            self.escape_feerate_floor,
            self.refresh_min_interval_secs,
            self.refresh_max_feerate,
        ]
        .iter()
        .any(|number| *number > MAX_INTEGER)
        {
            return Err("sealed integer is above 2^53 - 1".into());
        }
        let vault = Vault::parse(&self.vault_descriptor)?;
        let wallet = sha256(self.vault_descriptor.as_bytes());
        if self.protocol_version != REVISION
            || self.wallet_id != hex::encode(wallet)
            || self.t != vault.script.threshold
            || usize::from(self.n) != self.nodes.len()
            || self.nodes.len() != vault.script.guardian_pubkeys.len()
            || self.recovery_timelock != vault.recovery_lock
        {
            return Err("manifest revision, wallet or vault claims mismatch".into());
        }
        let hash = self.digest()?;
        if self.manifest_hash != hex::encode(hash) {
            return Err("manifest hash mismatch".into());
        }
        if self.max_msg_bytes < 511
            || self.hot_max_per_tx == 0
            || self.hot_max_per_tx > self.hot_max_per_window
            || self.hot_window_secs == 0
            || self.refresh_min_interval_secs == 0
            || self.refresh_max_feerate == 0
            || !(51..=100).contains(&self.escape_coverage_pct)
            || (self.escape_coverage_pct == 100 && self.escape_feerate_floor != 0)
        {
            return Err("manifest policy range".into());
        }
        let coordinator = pubkey(&self.coordinator_auth_pubkey)?;
        let mut roles: BTreeSet<_> = vault
            .script
            .guardian_pubkeys
            .iter()
            .copied()
            .chain(vault.recovery_keys.iter().copied())
            .chain([vault.script.user_pubkey])
            .collect();
        if !roles.insert(coordinator) {
            return Err("coordinator key shares a vault role".into());
        }
        let mut all_endpoints = BTreeSet::new();
        let mut form = None;
        let mut channel_keys = Vec::new();
        for (index, member) in self.nodes.iter().enumerate() {
            let signing = pubkey(&member.signing_pubkey)?;
            let channel = pubkey(&member.channel_pubkey)?;
            if usize::from(member.node_id) != index
                || vault.script.guardian_pubkeys[index] != signing
                || channel == coordinator
                || channel_keys.contains(&channel)
                || member.transport_endpoints.is_empty()
            {
                return Err("manifest member mismatch".into());
            }
            channel_keys.push(channel);
            for address in &member.transport_endpoints {
                let invalid = || format!("node-endpoint:{index}");
                let (is_loopback, _) = endpoint(address).ok_or_else(invalid)?;
                let canonical = address
                    .parse::<SocketAddr>()
                    .map(|socket| {
                        SocketAddr::new(socket.ip().to_canonical(), socket.port()).to_string()
                    })
                    .unwrap_or_else(|_| address.clone());
                if form
                    .replace(is_loopback)
                    .is_some_and(|prior| prior != is_loopback)
                    || !all_endpoints.insert(canonical)
                {
                    return Err(invalid());
                }
            }
            if endorsed {
                let der = canonical_der(&member.channel_endorsement)?;
                if !verify(&signing, &self.endorsement_digest(member)?, &der) {
                    return Err("invalid channel endorsement".into());
                }
            }
        }
        if !self.hot_allowlist.windows(2).all(|pair| pair[0] < pair[1])
            || self.hot_allowlist.contains(&self.escape_descriptor)
        {
            return Err("noncanonical Hot allowlist".into());
        }
        let derive =
            |text: &str| destination(text, self.network == "bitcoin", self.max_derivation_index);
        let escape = derive(&self.escape_descriptor)?;
        let mut hot = BTreeSet::new();
        for descriptor in &self.hot_allowlist {
            let candidate = derive(descriptor)?;
            if overlaps(&escape, &candidate) {
                return Err("Hot and Escape destination roles overlap".into());
            }
            hot.extend(candidate.scripts);
        }
        if !escape.ranged_cosigners || !roles.is_disjoint(&escape.keys) {
            return Err("Escape destination shares a vault key".into());
        }
        let signing_keys = vault.script.guardian_pubkeys.clone();
        Ok(CheckedManifest {
            vault,
            wallet,
            hash,
            coordinator,
            loopback: form.ok_or("missing member endpoints")?,
            signing_keys,
            channel_keys,
            escape: escape.scripts,
            hot,
        })
    }

    pub fn json(&self) -> String {
        let nodes: Vec<_> = self
            .nodes
            .iter()
            .map(|member| {
                let mut fields = vec![
                    ("node_id", member.node_id.to_string()),
                    ("signing_pubkey", quote(&member.signing_pubkey)),
                    ("channel_pubkey", quote(&member.channel_pubkey)),
                    ("transport_endpoints", array(&member.transport_endpoints)),
                ];
                if !member.channel_endorsement.is_empty() {
                    fields.push(("channel_endorsement", quote(&member.channel_endorsement)));
                }
                object(&fields, "    ")
            })
            .collect();
        let fields = [
            ("protocol_version", self.protocol_version.to_string()),
            ("network", quote(&self.network)),
            ("wallet_id", quote(&self.wallet_id)),
            ("vault_descriptor", quote(&self.vault_descriptor)),
            ("manifest_hash", quote(&self.manifest_hash)),
            (
                "coordinator_auth_pubkey",
                quote(&self.coordinator_auth_pubkey),
            ),
            ("escape_descriptor", quote(&self.escape_descriptor)),
            ("hot_allowlist", array(&self.hot_allowlist)),
            ("t", self.t.to_string()),
            ("n", self.n.to_string()),
            ("recovery_timelock", self.recovery_timelock.to_string()),
            ("max_msg_bytes", self.max_msg_bytes.to_string()),
            ("hot_max_per_tx", self.hot_max_per_tx.to_string()),
            ("hot_max_per_window", self.hot_max_per_window.to_string()),
            ("hot_window_secs", self.hot_window_secs.to_string()),
            (
                "max_derivation_index",
                self.max_derivation_index.to_string(),
            ),
            (
                "escape_feerate_floor",
                self.escape_feerate_floor.to_string(),
            ),
            ("escape_coverage_pct", self.escape_coverage_pct.to_string()),
            ("policy_version", self.policy_version.to_string()),
            (
                "refresh_min_interval_secs",
                self.refresh_min_interval_secs.to_string(),
            ),
            ("refresh_max_feerate", self.refresh_max_feerate.to_string()),
            ("nodes", format!("[\n    {}\n  ]", nodes.join(",\n    "))),
        ];
        format!("{}\n", object(&fields, ""))
    }

    pub fn artifacts(&self) -> Vec<(String, String)> {
        let files = [
            self.json(),
            format!("{}\n", self.vault_descriptor),
            format!("{}\n", self.wallet_id),
            format!("{}\n", self.manifest_hash),
            format!("{}\n", self.coordinator_auth_pubkey),
        ];
        ARTIFACT_NAMES
            .into_iter()
            .map(str::to_owned)
            .zip(files)
            .collect()
    }
}

fn overlaps(left: &Destination, right: &Destination) -> bool {
    !left.keys.is_disjoint(&right.keys)
        || !left.scripts.is_disjoint(&right.scripts)
        || !left.origins.is_disjoint(&right.origins)
}

pub fn canonical_der(text: &str) -> Result<Vec<u8>, String> {
    if text.len() > 144 || text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err("invalid signature encoding".into());
    }
    hex::decode(text).map_err(|_| "invalid signature encoding".into())
}

pub fn read_manifest(path: &Path) -> Result<Manifest, String> {
    #[derive(Deserialize)]
    struct Envelope {
        protocol_version: u64,
    }
    let text = read_public_file(path, MANIFEST_LIMIT)?;
    // Before anything that another revision may hold (`OPR-11`): the other members are passed over.
    let envelope = serde_json::from_str(&text).ok().filter(|_| text.trim_start().starts_with('{'));
    if let Some(Envelope { protocol_version }) = envelope {
        if protocol_version != u64::from(REVISION) {
            return Err(format!("the vault is of revision {protocol_version}, and only {REVISION} is taken here"));
        }
    }
    let manifest: Manifest = artifact_json(&text)?;
    manifest.validate(true)?;
    Ok(manifest)
}

pub fn read_ceremony(directory: &Path) -> Result<Manifest, String> {
    let manifest = read_manifest(&directory.join("manifest.json"))
        .map_err(|err| format!("manifest.json: {err}"))?;
    for (name, value) in manifest.artifacts().into_iter().skip(1) {
        let sibling = read_artifact(directory, &name)?;
        if trimmed(&sibling) != trimmed(&value) {
            return Err(format!("{name} does not match the sealed manifest"));
        }
    }
    Ok(manifest)
}

pub const RPC_PLACEHOLDER: &str = "REPLACE-ON-THE-GUARDIAN:base64-of-rpcuser:rpcpassword";
pub const READ_PLACEHOLDER: &str = "REPLACE-ON-THE-GUARDIAN:64-hex-read-credential";
pub const OPERATOR_PLACEHOLDER: &str =
    "REPLACE-ON-THE-GUARDIAN:64-hex-shared-with-the-escape-wallet";

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct GuardianConfig {
    pub protocol_version: u32,
    pub network: String,
    pub policy_version: u32,
    pub descriptor: String,
    pub escape_descriptor: String,
    pub allowlist: Vec<String>,
    pub coordinator_auth_pubkey: String,
    pub max_derivation_index: u32,
    pub hot_max_per_tx: u64,
    pub hot_max_per_window: u64,
    pub hot_window_secs: u64,
    pub refresh_min_interval_secs: u64,
    pub refresh_max_feerate: u64,
    pub escape_coverage_pct: u8,
    pub escape_feerate_floor: u64,
    pub hold_secs: u64,
    pub max_commitment_age_secs: u64,
    pub combine_slack_secs: Option<u64>,
    pub duress_delay_secs: u64,
    pub epsilon_secs: Option<u64>,
    pub delivery_horizon_secs: Option<u64>,
    pub listen_port: u16,
    pub listen_addr: Option<String>,
    #[serde(default)]
    pub pin_attempt_budget: PinBudget,
    pub chain_backend: ChainBackend,
    pub read_auth: Option<ReadAuth>,
    pub escape_operator: Option<EscapeOperator>,
    pub channel: ChannelConfig,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ChainBackend {
    pub rpc_addr: String,
    pub auth: String,
}

impl Drop for ChainBackend {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.auth.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ReadAuth {
    pub bearer_hex: String,
}

impl Drop for ReadAuth {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bearer_hex.zeroize();
    }
}

impl Drop for EscapeOperator {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.credential_hex.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct EscapeOperator {
    pub recipient: u32,
    pub endpoint: String,
    pub credential_hex: String,
    pub tls_pubkey_hex: Option<String>,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(remote = "Self", default, deny_unknown_fields)]
pub struct PinBudget {
    pub max_attempts: usize,
    pub window_secs: u64,
    pub backoff_schedule: Vec<u64>,
    pub lockout_secs: u64,
}

impl Default for PinBudget {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            window_secs: 3600,
            backoff_schedule: vec![0],
            lockout_secs: 900,
        }
    }
}

impl PinBudget {
    pub fn valid(&self) -> bool {
        (1..=1024).contains(&self.max_attempts)
            && self.window_secs > 0
            && self.lockout_secs > 0
            && !self.backoff_schedule.is_empty()
    }
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ChannelConfig {
    pub node_id: u16,
    pub expected_manifest_hash: String,
    pub max_msg_bytes: usize,
    pub nodes: Vec<ConfigMember>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ConfigMember {
    pub node_id: u16,
    pub signing_pubkey: String,
    pub channel_pubkey: String,
    pub channel_endorsement: String,
    pub endpoints: Vec<String>,
}

/// The values of a configuration that the manifest hash does not cover and that the guardian binds to
/// the template it endorsed (`MAN-30`, `MAN-36`): the six timing values of `MAN-7` and the PIN attempt
/// budget.
#[derive(PartialEq)]
pub struct LocalValues {
    timing: [(&'static str, u64); 6],
    budget: PinBudget,
}

/// The one line that shows these values to the Operator.
impl std::fmt::Display for LocalValues {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (name, value) in self.timing {
            write!(out, "{name} {value}, ")?;
        }
        write!(
            out,
            "max_attempts {}, window_secs {}, backoff_schedule {:?}, lockout_secs {}",
            self.budget.max_attempts,
            self.budget.window_secs,
            self.budget.backoff_schedule,
            self.budget.lockout_secs
        )
    }
}

/// The escape operator this node may hand a below-relay-fee Escape to.
pub struct OperatorLink {
    pub recipient: u32,
    pub endpoint: String,
    pub credential: Zeroizing<[u8; 32]>,
    /// Present exactly on a routable link.
    pub tls_key: Option<[u8; 32]>,
}

impl GuardianConfig {
    pub fn local_values(&self) -> LocalValues {
        LocalValues {
            timing: [
                ("hold_secs", self.hold_secs),
                ("max_commitment_age_secs", self.max_commitment_age_secs),
                ("combine_slack_secs", self.combine_slack()),
                ("duress_delay_secs", self.duress_delay_secs),
                ("epsilon_secs", self.epsilon()),
                ("delivery_horizon_secs", self.delivery_horizon()),
            ],
            budget: self.pin_attempt_budget.clone(),
        }
    }

    pub fn combine_slack(&self) -> u64 {
        self.combine_slack_secs.unwrap_or(180)
    }

    pub fn epsilon(&self) -> u64 {
        self.epsilon_secs.unwrap_or(60)
    }

    pub fn delivery_horizon(&self) -> u64 {
        self.delivery_horizon_secs.unwrap_or(60)
    }

    /// Check the public part of an `[escape_operator]` table and return its pinned TLS key. The
    /// ceremony checks this much of a template, whose credential is still a placeholder.
    pub(super) fn operator_key(
        &self,
        table: &EscapeOperator,
    ) -> Result<Option<[u8; 32]>, &'static str> {
        // The child of an Escape needs escape keys online, which `DOM-11` forbids for real money.
        if self.network == "bitcoin" {
            return Err("escape_operator is for test networks only");
        }
        let (loopback, _) =
            endpoint(&table.endpoint).ok_or("escape_operator endpoint is not a pinned form")?;
        let key = table
            .tls_pubkey_hex
            .as_deref()
            .map(hex_bytes)
            .transpose()
            .map_err(|_| "escape_operator tls_pubkey_hex must be 64 lowercase hex characters")?;
        if key.is_some() == loopback {
            return Err("escape_operator needs tls_pubkey_hex exactly on a routable endpoint");
        }
        if key.is_some_and(|key| !tls::is_public_key(&key)) {
            return Err("escape_operator tls_pubkey_hex is not an Ed25519 public key");
        }
        if self.delivery_horizon() >= self.combine_slack() {
            return Err("escape_operator needs delivery_horizon_secs below combine_slack_secs");
        }
        Ok(key)
    }

    /// Check the whole `[escape_operator]` table before the node starts.
    pub fn operator_link(&self) -> Result<Option<OperatorLink>, &'static str> {
        let Some(table) = &self.escape_operator else {
            return Ok(None);
        };
        let credential = hex_bytes(&table.credential_hex)
            .map(Zeroizing::new)
            .map_err(|_| "escape_operator credential_hex must be 64 lowercase hex characters")?;
        if self.read_auth.as_ref().is_some_and(|auth| {
            bool::from(
                auth.bearer_hex
                    .as_bytes()
                    .ct_eq(table.credential_hex.as_bytes()),
            )
        }) {
            return Err("read credential repeats the escape operator credential");
        }
        self.operator_template(credential)
    }

    /// The link of the table's public part under a credential that is held elsewhere, as the escape wallet
    /// holds it (`OPR-91`).
    pub fn operator_template(
        &self,
        credential: Zeroizing<[u8; 32]>,
    ) -> Result<Option<OperatorLink>, &'static str> {
        let Some(table) = &self.escape_operator else {
            return Ok(None);
        };
        Ok(Some(OperatorLink {
            recipient: table.recipient,
            endpoint: table.endpoint.clone(),
            credential,
            tls_key: self.operator_key(table)?,
        }))
    }

    /// The chain backend's address, which must be written in its one form.
    pub fn backend(&self) -> Result<SocketAddr, &'static str> {
        socket_address(&self.chain_backend.rpc_addr)
            .ok_or("chain backend address must be a canonical IP literal and port")
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(text).map_err(|_| "invalid guardian TOML")?;
        let age = cfg.max_commitment_age_secs;
        let slack = cfg.combine_slack();
        for (holds, rule) in [
            (
                cfg.pin_attempt_budget.valid(),
                "pin_attempt_budget is out of range",
            ),
            (
                cfg.allowlist.contains(&cfg.escape_descriptor),
                "allowlist lacks the escape descriptor",
            ),
            (
                cfg.hold_secs < age,
                "hold_secs must be below max_commitment_age_secs",
            ),
            (
                age <= cfg.hot_window_secs,
                "max_commitment_age_secs must not exceed hot_window_secs",
            ),
            (slack >= 20, "combine_slack_secs must be at least 20"),
            (
                cfg.hold_secs.saturating_add(slack) <= age,
                "hold_secs and combine_slack_secs together must not exceed max_commitment_age_secs",
            ),
            (
                cfg.epsilon() <= age,
                "epsilon_secs must not exceed max_commitment_age_secs",
            ),
            (
                (1..=age).contains(&cfg.duress_delay_secs),
                "duress_delay_secs must be at least 1 and must not exceed max_commitment_age_secs",
            ),
            (
                (1..age).contains(&cfg.delivery_horizon()),
                "delivery_horizon_secs must be at least 1 and below max_commitment_age_secs",
            ),
        ] {
            if !holds {
                return Err(rule.into());
            }
        }
        Ok(cfg)
    }

    pub fn manifest(&self) -> Result<Manifest, String> {
        let vault = Vault::parse(&self.descriptor)?;
        let mut hot_allowlist: Vec<_> = self
            .allowlist
            .iter()
            .filter(|desc| *desc != &self.escape_descriptor)
            .cloned()
            .collect();
        hot_allowlist.sort();
        hot_allowlist.dedup();
        Ok(Manifest {
            protocol_version: self.protocol_version,
            network: self.network.clone(),
            wallet_id: hex::encode(sha256(self.descriptor.as_bytes())),
            vault_descriptor: self.descriptor.clone(),
            manifest_hash: self.channel.expected_manifest_hash.clone(),
            coordinator_auth_pubkey: self.coordinator_auth_pubkey.clone(),
            escape_descriptor: self.escape_descriptor.clone(),
            hot_allowlist,
            t: vault.script.threshold,
            n: vault.script.guardian_pubkeys.len() as u8,
            recovery_timelock: vault.recovery_lock,
            max_msg_bytes: self.channel.max_msg_bytes,
            hot_max_per_tx: self.hot_max_per_tx,
            hot_max_per_window: self.hot_max_per_window,
            hot_window_secs: self.hot_window_secs,
            max_derivation_index: self.max_derivation_index,
            escape_feerate_floor: self.escape_feerate_floor,
            escape_coverage_pct: self.escape_coverage_pct,
            policy_version: self.policy_version,
            refresh_min_interval_secs: self.refresh_min_interval_secs,
            refresh_max_feerate: self.refresh_max_feerate,
            nodes: self
                .channel
                .nodes
                .iter()
                .map(|member| Member {
                    node_id: member.node_id,
                    signing_pubkey: member.signing_pubkey.clone(),
                    channel_pubkey: member.channel_pubkey.clone(),
                    transport_endpoints: member.endpoints.clone(),
                    channel_endorsement: member.channel_endorsement.clone(),
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn a_socket_address_has_one_text() {
        for text in [
            "0.0.0.0:1",
            "127.0.0.1:65535",
            "[::1]:18443",
            "[2001:db8::1]:8332",
        ] {
            assert_eq!(socket_address(text).unwrap().to_string(), text);
        }
        for text in [
            "",
            "localhost:1",
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:01",
            "127.0.0.1:65536",
            "127.0.0.1:1 ",
            "[::1]:0",
            "[0::1]:1",
            "[2001:DB8::1]:1",
            "[fe80::1%2]:1",
            "[::ffff:7f00:1]:1",
        ] {
            assert_eq!(socket_address(text), None, "{text:?}");
        }
    }

    #[test]
    fn f74_endpoint_forms_are_canonical() {
        for (address, expected) in [
            ("127.0.0.1:1", Some((true, 1))),
            ("192.0.2.1:443", Some((false, 443))),
            ("[2001:db8::1]:443", Some((false, 443))),
            ("[2001::1:0:0:1:1]:443", Some((false, 443))),
            ("[::ffff:192.0.2.1]:443", Some((false, 443))),
            ("guardian-1.example:65535", Some((false, 65535))),
            ("127.0.0.2:443", None),
            ("0.0.0.0:443", None),
            ("192.00.2.1:443", None),
            ("[2001:DB8::1]:443", None),
            ("[2001:0:0:1::1:1]:443", None),
            ("[::ffff:c000:201]:443", None),
            ("[::ffff:127.0.0.1]:443", None),
            ("[::ffff:0.0.0.0]:443", None),
            ("[::1]:443", None),
            ("[::]:443", None),
            ("[fe80::1%2]:443", None),
            ("guardian.localhost:443", None),
            ("Guardian.example:443", None),
            ("guardian.example.:443", None),
            ("guardian.42:443", None),
            ("0x7f.0.0.0x1:443", None),
            ("guardian.example:0", None),
            ("guardian.example:0443", None),
            ("guardian.example:65536", None),
        ] {
            assert_eq!(endpoint(address), expected, "{address}");
        }
    }
}
