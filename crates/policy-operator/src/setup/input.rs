//! Translate the public setup input and the returned bundles into a vault configuration.

use policy_btc::account::Account;
use policy_btc::rev5::{canonical_destination, pubkey, vault_descriptor, Vault};
use policy_crypto::sha256;
use policy_fed::object_only;
use policy_fed::rev5::{
    admit_escape, check_configuration, check_policy, closed_json, compare_accounts, object, quote, render_policy,
    setup::{Bundle, SecretText},
    size_limit, ChannelConfig, ConfigMember, EscapeOperator, GuardianConfig, Manifest, Member,
    PinBudget, EPSILON, REVISION, WALLET_POLICY,
};
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct Spec {
    pub(super) network: String,
    /// The option of `MAN-47`. The two members below it take the place of the two after them.
    #[serde(default)]
    wallet_policy: bool,
    #[serde(default, deserialize_with = "present")]
    user_xpub: Option<String>,
    #[serde(default, deserialize_with = "present")]
    recovery_xpubs: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    user_pubkey: Option<String>,
    #[serde(default, deserialize_with = "present")]
    recovery_pubkeys: Option<Vec<String>>,
    /// The extended keys in the order of the descriptor, and none without the option.
    #[serde(skip)]
    pub(super) accounts: Vec<Account>,
    pub(super) recovery_timelock: u32,
    pub(super) coordinator_auth_pubkey: String,
    escape_descriptor: String,
    hot_allowlist: Vec<String>,
    policy: SpecPolicy,
    pub(super) guardians: Vec<SecretText>,
    #[serde(skip)]
    pub(super) members: Vec<Guardian>,
    #[serde(default, deserialize_with = "present")]
    escape_operator: Option<Operator>,
    #[serde(default)]
    pub(super) read_auth: bool,
    #[serde(default)]
    pin_attempt_budget: PinBudget,
}

/// The standard wait of `MAN-27`: what the configuration gets for the Hold or the duress delay when the input leaves it out.
fn standard_wait() -> u64 {
    21_600
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct SpecPolicy {
    max_msg_bytes: usize,
    hot_max_per_tx: u64,
    hot_max_per_window: u64,
    hot_window_secs: u64,
    max_derivation_index: u32,
    escape_feerate_floor: u64,
    escape_coverage_pct: u8,
    policy_version: u32,
    refresh_min_interval_secs: u64,
    refresh_max_feerate: u64,
    #[serde(default = "standard_wait")]
    hold_secs: u64,
    max_commitment_age_secs: u64,
    #[serde(default, deserialize_with = "present")]
    combine_slack_secs: Option<u64>,
    #[serde(default = "standard_wait")]
    duress_delay_secs: u64,
    #[serde(default, deserialize_with = "present")]
    epsilon_secs: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    delivery_horizon_secs: Option<u64>,
}

pub(super) struct Guardian {
    pub(super) place: usize,
    pub(super) bundle: Bundle,
    pub(super) endpoints: Vec<String>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Operator {
    recipient: u32,
    endpoint: String,
    #[serde(default, deserialize_with = "present")]
    tls_pubkey_hex: Option<String>,
}

/// A missing field gets its default. A present field must have the declared type.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    source: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(source).map(Some)
}

object_only!(Spec, SpecPolicy, Operator);

impl Spec {
    pub(super) fn read(text: &str) -> Result<Self, String> {
        let mut spec: Self = closed_json(text)
            .map_err(|_| "invalid setup input: check WIR-14 fields and JSON types")?;
        if !matches!(spec.network.as_str(), "bitcoin" | "signet" | "regtest") {
            return Err("network must be bitcoin, signet or regtest".into());
        }

        let canonical = |text: &str| canonical_destination(text, spec.network == "bitcoin");
        spec.escape_descriptor = canonical(&spec.escape_descriptor)?;
        spec.hot_allowlist = spec
            .hot_allowlist
            .iter()
            .map(|text| canonical(text))
            .collect::<Result<_, _>>()?;
        if spec.hot_allowlist.contains(&spec.escape_descriptor) {
            return Err("the Hot allowlist repeats the escape descriptor".into());
        }
        spec.hot_allowlist.sort();
        spec.hot_allowlist.dedup();
        spec.option()?;
        if spec.network == "bitcoin" {
            admit_escape(&spec.escape_descriptor)?;
        }
        Ok(spec)
    }

    /// `MAN-29`: with a Hold below the duress delay a payment made with the Duress PIN can end the quiet time early.
    pub(super) fn short_hold(&self) -> Option<String> {
        let policy = &self.policy;
        let (hold, delay) = (policy.hold_secs, policy.duress_delay_secs);
        let clock = |secs: u64| format!("{} h {:02} min {:02} s", secs / 3_600, secs / 60 % 60, secs % 60);
        (hold < delay).then(|| {
            format!(
                "WARNING: hold_secs {hold} ({}) is below duress_delay_secs {delay} ({}). A payment made with the \
                 Duress PIN can end the quiet time before the whole delay has run. What remains of it is {}.\n\
                 Type yes to go on:\n",
                clock(hold),
                clock(delay),
                clock(hold.saturating_sub(policy.epsilon_secs.unwrap_or(EPSILON)))
            )
        })
    }

    /// `MAN-47`: the option is taken whole or not at all. With it, the definite keys are derived here.
    fn option(&mut self) -> Result<(), String> {
        let (taken, mainnet) = (self.wallet_policy, self.network == "bitcoin");
        let members = [
            ("user_xpub", self.user_xpub.is_some(), taken),
            ("recovery_xpubs", self.recovery_xpubs.is_some(), taken),
            ("user_pubkey", self.user_pubkey.is_some(), !taken),
            ("recovery_pubkeys", self.recovery_pubkeys.is_some(), !taken),
        ];
        for (name, given, wanted) in members {
            if given != wanted {
                let fault = if given { "refuses" } else { "requires" };
                return Err(format!("wallet_policy {taken} {fault} {name}"));
            }
        }
        let (Some(user), Some(recovery)) = (&self.user_xpub, &self.recovery_xpubs) else {
            return Ok(());
        };
        if recovery.len() != 3 {
            return Err("recovery_xpubs must have three keys".into());
        }
        let admit = |name: String, text: &str| {
            Account::admit(text, mainnet).map_err(|reason| format!("{name}: {reason}"))
        };
        let user = admit("user_xpub".into(), user)?;
        let recovery = recovery
            .iter()
            .enumerate()
            .map(|(index, text)| admit(format!("recovery_xpubs {index}"), text));
        let recovery = recovery.collect::<Result<Vec<_>, _>>()?;
        self.user_pubkey = Some(hex::encode(user.definite()));
        self.recovery_pubkeys = Some(
            recovery
                .iter()
                .map(|key| hex::encode(key.definite()))
                .collect(),
        );
        self.accounts.push(user);
        self.accounts.extend(recovery);
        Ok(())
    }

    pub(super) fn sort_members(&mut self) -> Result<(), String> {
        self.members
            .sort_by(|a, b| a.bundle.signing_pubkey.cmp(&b.bundle.signing_pubkey));
        let mut accounts = Vec::new();
        for member in &self.members {
            let named = |reason: String| format!("guardian {} parent key: {reason}", member.place);
            let parent = pubkey(&member.bundle.parent_pubkey).map_err(named)?;
            let account = Account::guardian(parent, self.network == "bitcoin").map_err(named)?;
            if hex::encode(account.definite()) != member.bundle.signing_pubkey {
                return Err(named(
                    "its /0/0 child differs from the guardian's signing key".into(),
                ));
            }
            if self.wallet_policy {
                accounts.push(account);
            }
        }
        if self.wallet_policy {
            self.accounts.splice(1..1, accounts);
        }
        Ok(())
    }

    /// The wallet policy file that this ceremony seals, checked as every reader checks it.
    pub(super) fn wallet_policy(
        &self,
        manifest: &Manifest,
    ) -> Result<Option<(String, String)>, String> {
        if !self.wallet_policy {
            return Ok(None);
        }
        let vault = Vault::parse(&manifest.vault_descriptor)?;
        let text = render_policy(&vault, &self.accounts);
        check_policy(&text, &vault, manifest.network == "bitcoin")
            .and_then(|accounts| compare_accounts(manifest, &accounts))
            .map_err(|reason| format!("{WALLET_POLICY}: {reason}"))?;
        if size_limit(WALLET_POLICY).is_some_and(|limit| text.len() > limit) {
            return Err(format!("{WALLET_POLICY} would exceed its size limit"));
        }
        Ok(Some((WALLET_POLICY.into(), text)))
    }

    pub(super) fn manifest(&self) -> Result<Manifest, String> {
        let policy = &self.policy;
        let keys: Vec<_> = self
            .members
            .iter()
            .map(|member| member.bundle.signing_pubkey.clone())
            .collect();
        let n = u8::try_from(keys.len()).map_err(|_| "too many guardians")?;
        let t = n.div_ceil(2);
        let descriptor = vault_descriptor(
            self.user_pubkey.as_deref().unwrap_or_default(),
            t,
            &keys,
            self.recovery_timelock,
            self.recovery_pubkeys.as_deref().unwrap_or_default(),
        )?;
        let nodes = self
            .members
            .iter()
            .enumerate()
            .map(|(index, member)| Member {
                node_id: index as u16,
                signing_pubkey: member.bundle.signing_pubkey.clone(),
                channel_pubkey: member.bundle.channel_pubkey.clone(),
                transport_endpoints: member.endpoints.clone(),
                channel_endorsement: String::new(),
            })
            .collect();
        let mut manifest = Manifest {
            protocol_version: REVISION,
            network: self.network.clone(),
            wallet_id: hex::encode(sha256(descriptor.as_bytes())),
            vault_descriptor: descriptor,
            manifest_hash: String::new(),
            coordinator_auth_pubkey: self.coordinator_auth_pubkey.clone(),
            escape_descriptor: self.escape_descriptor.clone(),
            hot_allowlist: self.hot_allowlist.clone(),
            t,
            n,
            recovery_timelock: self.recovery_timelock,
            max_msg_bytes: policy.max_msg_bytes,
            hot_max_per_tx: policy.hot_max_per_tx,
            hot_max_per_window: policy.hot_max_per_window,
            hot_window_secs: policy.hot_window_secs,
            max_derivation_index: policy.max_derivation_index,
            escape_feerate_floor: policy.escape_feerate_floor,
            escape_coverage_pct: policy.escape_coverage_pct,
            policy_version: policy.policy_version,
            refresh_min_interval_secs: policy.refresh_min_interval_secs,
            refresh_max_feerate: policy.refresh_max_feerate,
            nodes,
        };
        manifest.manifest_hash = hex::encode(manifest.digest()?);
        Ok(manifest)
    }

    pub(super) fn config(&self, manifest: &Manifest) -> GuardianConfig {
        let policy = &self.policy;
        let mut allowlist = manifest.hot_allowlist.clone();
        allowlist.push(manifest.escape_descriptor.clone());
        GuardianConfig {
            protocol_version: manifest.protocol_version,
            network: manifest.network.clone(),
            policy_version: manifest.policy_version,
            descriptor: manifest.vault_descriptor.clone(),
            escape_descriptor: manifest.escape_descriptor.clone(),
            allowlist,
            coordinator_auth_pubkey: manifest.coordinator_auth_pubkey.clone(),
            max_derivation_index: manifest.max_derivation_index,
            hot_max_per_tx: manifest.hot_max_per_tx,
            hot_max_per_window: manifest.hot_max_per_window,
            hot_window_secs: manifest.hot_window_secs,
            refresh_min_interval_secs: manifest.refresh_min_interval_secs,
            refresh_max_feerate: manifest.refresh_max_feerate,
            escape_coverage_pct: manifest.escape_coverage_pct,
            escape_feerate_floor: manifest.escape_feerate_floor,
            hold_secs: policy.hold_secs,
            max_commitment_age_secs: policy.max_commitment_age_secs,
            combine_slack_secs: policy.combine_slack_secs,
            duress_delay_secs: policy.duress_delay_secs,
            epsilon_secs: policy.epsilon_secs,
            delivery_horizon_secs: policy.delivery_horizon_secs,
            pin_attempt_budget: self.pin_attempt_budget.clone(),
            read_auth: self.read_auth,
            escape_operator: self
                .escape_operator
                .as_ref()
                .map(|operator| EscapeOperator {
                    recipient: operator.recipient,
                    endpoint: operator.endpoint.clone(),
                    tls_pubkey_hex: operator.tls_pubkey_hex.clone(),
                }),
            channel: ChannelConfig {
                expected_manifest_hash: manifest.manifest_hash.clone(),
                max_msg_bytes: manifest.max_msg_bytes,
                nodes: manifest
                    .nodes
                    .iter()
                    .map(|member| ConfigMember {
                        node_id: member.node_id,
                        signing_pubkey: member.signing_pubkey.clone(),
                        channel_pubkey: member.channel_pubkey.clone(),
                        channel_endorsement: member.channel_endorsement.clone(),
                        endpoints: member.transport_endpoints.clone(),
                    })
                    .collect(),
            },
        }
    }
}

pub(super) fn sealed_files(
    manifest: &Manifest,
    config: &GuardianConfig,
    wallet_policy: Option<(String, String)>,
) -> Result<Vec<(String, String)>, String> {
    let text = config.render();
    check_configuration(&text, manifest, true)?;
    let mut files = manifest.artifacts();
    files.push(("configuration.toml".into(), text));
    let backup = object(
        &[
            ("vault_descriptor", quote(&manifest.vault_descriptor)),
            ("network", quote(&manifest.network)),
        ],
        "",
    );
    files.push(("descriptor-backup.json".into(), format!("{backup}\n")));
    files.extend(wallet_policy);
    let hashes: Vec<_> = files
        .iter()
        .map(|(name, body)| (name.as_str(), quote(&hex::encode(sha256(body.as_bytes())))))
        .collect();
    let index = object(
        &[
            ("generation", quote(&manifest.manifest_hash)),
            ("files", object(&hashes, "  ")),
        ],
        "",
    );
    files.push(("backup-index.json".into(), format!("{index}\n")));
    Ok(files)
}
