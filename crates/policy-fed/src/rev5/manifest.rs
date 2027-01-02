use super::artifact::{
    artifact_json, read_artifact, read_public_file, trimmed, MANIFEST_LIMIT, MAX_INTEGER,
};
use super::{frame, tls, REVISION};
use crate::object_only;
use policy_btc::rev5::{destination, escape_weakness, hex_bytes, pubkey, x_only, Destination, Vault};
use policy_crypto::rev5::{tagged_hash, verify};
use policy_crypto::sha256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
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
            _ => Err("network must be bitcoin, signet or regtest".into()),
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
        for (valid, reason) in [
            (self.max_msg_bytes >= 511, "max_msg_bytes must be at least 511"),
            (self.hot_max_per_tx > 0, "hot_max_per_tx must be positive"),
            (self.hot_max_per_window > 0, "hot_max_per_window must be positive"),
            (self.hot_max_per_tx <= self.hot_max_per_window, "hot_max_per_tx exceeds hot_max_per_window"),
            (self.hot_window_secs > 0, "hot_window_secs must be positive"),
            (self.refresh_min_interval_secs > 0, "refresh_min_interval_secs must be positive"),
            (self.refresh_max_feerate > 0, "refresh_max_feerate must be positive"),
            ((51..=100).contains(&self.escape_coverage_pct), "escape_coverage_pct must be from 51 through 100"),
            (self.escape_coverage_pct != 100 || self.escape_feerate_floor == 0, "full Escape coverage requires a zero fee floor"),
        ] {
            if !valid {
                return Err(reason.into());
            }
        }
        let coordinator = pubkey(&self.coordinator_auth_pubkey)?;
        let mut roles: BTreeSet<_> = vault
            .script
            .guardian_pubkeys
            .iter()
            .copied()
            .chain(vault.recovery_keys.iter().copied())
            .chain([vault.script.user_pubkey])
            .map(|key| x_only(&key))
            .collect();
        if !roles.insert(x_only(&coordinator)) {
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
        for (valid, reason) in [
            (escape.ranged, "every escape key must be a ranged extended public key with an origin"),
            (escape.apart, "two escape cosigners share a public key or a master fingerprint"),
            (roles.is_disjoint(&escape.keys), "Escape destination shares a vault key"),
        ] {
            if !valid {
                return Err(reason.into());
            }
        }
        if self.network == "bitcoin" {
            admit_escape(&self.escape_descriptor)?;
        }
        if endorsed {
            self.verify_endorsements()?;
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

    /// Complete the endorsed phase for sealed values that have passed the shared unsigned checks.
    pub fn verify_endorsements(&self) -> Result<(), String> {
        if self.manifest_hash != hex::encode(self.digest()?) {
            return Err("manifest hash mismatch".into());
        }
        for member in &self.nodes {
            let der = canonical_der(&member.channel_endorsement)?;
            let signing = pubkey(&member.signing_pubkey)?;
            if !verify(&signing, &self.endorsement_digest(member)?, &der) {
                return Err(format!("invalid channel endorsement of member {}", member.node_id));
            }
        }
        Ok(())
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

/// The default of `epsilon_secs`.
pub const EPSILON: u64 = 60;

/// `MAN-51`: the escape wallets that mainnet refuses.
pub fn admit_escape(descriptor: &str) -> Result<(), String> {
    escape_weakness(descriptor, true)?
        .map_or(Ok(()), |found| Err(format!("mainnet refuses this escape wallet: {found}")))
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

#[derive(Clone, Deserialize)]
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
    pub pin_attempt_budget: PinBudget,
    #[serde(default)]
    pub read_auth: bool,
    pub escape_operator: Option<EscapeOperator>,
    pub channel: ChannelConfig,
}

#[derive(Clone, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct EscapeOperator {
    pub recipient: u32,
    pub endpoint: String,
    pub tls_pubkey_hex: Option<String>,
}

#[derive(Clone, Deserialize)]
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

#[derive(Clone, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ChannelConfig {
    pub expected_manifest_hash: String,
    pub max_msg_bytes: usize,
    pub nodes: Vec<ConfigMember>,
}

#[derive(Clone, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ConfigMember {
    pub node_id: u16,
    pub signing_pubkey: String,
    pub channel_pubkey: String,
    pub channel_endorsement: String,
    pub endpoints: Vec<String>,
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
    pub fn combine_slack(&self) -> u64 {
        self.combine_slack_secs.unwrap_or(180)
    }

    pub fn epsilon(&self) -> u64 {
        self.epsilon_secs.unwrap_or(EPSILON)
    }

    pub fn delivery_horizon(&self) -> u64 {
        self.delivery_horizon_secs.unwrap_or(60)
    }

    /// Check the public part of an `[escape_operator]` table and return its pinned TLS key. The
    /// public configuration contains no credential.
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

    /// Pair the public link with the credential held by this guardian or escape wallet.
    pub fn operator_link(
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

    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > super::CONFIG_LIMIT {
            return Err("configuration exceeds its size limit".into());
        }
        let parsed: toml::Table = toml::from_str(text).map_err(|_| "invalid configuration TOML")?;
        if let Some(revision) = parsed.get("protocol_version").and_then(toml::Value::as_integer) {
            if revision != i64::from(REVISION) {
                return Err(format!("unsupported protocol_version {revision}, expected {REVISION}"));
            }
        }

        for key in [
            "node_key_salt", "node_key_ops", "node_key_mem_kib", "pin_normal_hash",
            "pin_duress_hash", "pin_slots",
        ] {
            if parsed.contains_key(key) {
                return Err(format!("retired configuration key {key}"));
            }
        }
        let cfg: Self = parsed.try_into().map_err(|_| "invalid configuration fields")?;
        if text.contains('\\') || cfg.render() != text {
            return Err("configuration is not in its canonical text".into());
        }
        let age = cfg.max_commitment_age_secs;
        let slack = cfg.combine_slack();
        let budget = &cfg.pin_attempt_budget;
        if [
            cfg.hold_secs, age, slack, cfg.duress_delay_secs, cfg.epsilon(),
            cfg.delivery_horizon(), budget.window_secs, budget.lockout_secs,
        ].iter().chain(&budget.backoff_schedule).any(|number| *number > MAX_INTEGER) {
            return Err("configuration integer is above 2^53 - 1".into());
        }
        if let Some(table) = &cfg.escape_operator {
            cfg.operator_key(table)?;
        }
        if cfg.read_auth && cfg.channel.nodes.first()
            .and_then(|node| node.endpoints.first())
            .and_then(|address| endpoint(address))
            .is_some_and(|(loopback, _)| loopback)
        {
            return Err("read_auth needs routable endpoints".into());
        }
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
