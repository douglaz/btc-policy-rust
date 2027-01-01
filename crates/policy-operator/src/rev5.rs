use crate::independence;
use crate::timelock::{advice, Timelock};
use policy_btc::account::Account;
use policy_btc::rev5::{canonical_destination, pubkey, vault_descriptor, Vault};
use policy_crypto::rev5::{random, Key};
use policy_crypto::sha256;
use policy_fed::object_only;
use policy_fed::rev5::{
    artifact_json, check_policy, check_template, compare_accounts, endpoint, object, quote, read_artifact, read_ceremony,
    read_public_file, render_policy, size_limit, trimmed, verify_policy, ChainBackend, ChannelConfig, ConfigMember,
    EscapeOperator, GuardianConfig, Manifest, Member, PinBudget, ReadAuth, ARTIFACT_NAMES,
    CONFIG_LIMIT, OPERATOR_PLACEHOLDER, READ_PLACEHOLDER, REVISION, RPC_PLACEHOLDER, WALLET_POLICY,
};
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Spec {
    network: String,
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
    accounts: Vec<Account>,
    recovery_timelock: u32,
    coordinator_auth_pubkey: String,
    escape_descriptor: String,
    hot_allowlist: Vec<String>,
    policy: SpecPolicy,
    guardians: Vec<Guardian>,
    #[serde(default, deserialize_with = "present")]
    escape_operator: Option<Operator>,
    #[serde(default)]
    read_auth: bool,
    #[serde(default)]
    pin_attempt_budget: PinBudget,
}

/// The standard wait of `MAN-27`: what a template gets for the Hold or the duress delay when the input leaves it out.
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

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Guardian {
    /// The place in the ceremony input, by which a refusal names it.
    #[serde(skip)]
    place: usize,
    signing_pubkey: String,
    #[serde(default, deserialize_with = "present")]
    parent_pubkey: Option<String>,
    channel_pubkey: String,
    endpoints: Vec<String>,
    chain_backend: String,
    #[serde(default, deserialize_with = "present")]
    listen_addr: Option<String>,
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

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct Backup {
    pub(crate) vault_descriptor: String,
    pub(crate) network: String,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Index {
    generation: String,
    files: BTreeMap<String, String>,
}

object_only!(Spec, SpecPolicy, Guardian, Operator, Backup, Index);

/// Make a new file with this text. If it cannot be written whole, it does not stay.
pub(crate) fn create_file(path: &Path, text: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| err.to_string())?;
    // The umask may have taken bits from the mode above.
    let written = file
        .set_permissions(Permissions::from_mode(0o600))
        .and_then(|()| file.write_all(text.as_bytes()))
        .and_then(|()| file.sync_all());
    written.map_err(|err| match std::fs::remove_file(path) {
        Ok(()) => format!("{err}. The unfinished file was removed"),
        Err(_) => format!("{err}. An unfinished file is left"),
    })
}

/// Write to a standard stream, checked and flushed (`OPR-4`). The library's own streams call a write to a
/// descriptor that takes none a success. A plain file does not.
fn tell(stream: impl AsFd, text: &str) -> Result<(), String> {
    let written = stream.as_fd().try_clone_to_owned().and_then(|own| {
        let mut own = fs::File::from(own);
        own.write_all(text.as_bytes())?;
        own.flush()
    });
    written.map_err(|error| format!("the output cannot be written: {error}"))
}

/// Make a new file that holds 32 secret bytes in hexadecimal (`OPR-16`).
pub(crate) fn create_secret(path: &Path, secret: &[u8; 32]) -> Result<(), String> {
    let mut text = Zeroizing::new([b'\n'; 65]);
    hex::encode_to_slice(secret, &mut text[..64]).map_err(|err| err.to_string())?;
    create_file(path, std::str::from_utf8(&*text).expect("hexadecimal digits"))
}

pub fn key_new(path: &Path) -> Result<(), String> {
    let key = Key::generate()?;
    create_secret(path, key.secret_bytes())?;
    let line = format!("pubkey {}\n", hex::encode(key.public_key()));
    tell(std::io::stdout(), &line).map_err(|error| format!("{error}. The key file was written"))
}

/// What the decoder wanted, without the text that it found. A person can paste a private key anywhere in the
/// ceremony input, and no refusal may repeat it.
fn without_input(reason: String) -> String {
    match reason.rsplit_once(", expected ") {
        Some((_, wanted)) => format!("expected {wanted}"),
        None => reason,
    }
}

impl Spec {
    fn read(text: &str) -> Result<Self, String> {
        let mut spec: Self = artifact_json(text).map_err(without_input)?;
        for (place, guardian) in spec.guardians.iter_mut().enumerate() {
            guardian.place = place;
        }
        spec.guardians
            .sort_by(|first, second| first.signing_pubkey.cmp(&second.signing_pubkey));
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
        Ok(spec)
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
        let members = members.map(|(name, given, wanted)| (name.to_owned(), given, wanted));
        let parents = self.guardians.iter().map(|member| {
            (format!("guardians {}: parent_pubkey", member.place), member.parent_pubkey.is_some(), taken)
        });
        for (name, given, wanted) in members.into_iter().chain(parents) {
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
        let recovery = recovery.iter().enumerate().map(|(index, text)| admit(format!("recovery_xpubs {index}"), text));
        let recovery = recovery.collect::<Result<Vec<_>, _>>()?;
        self.user_pubkey = Some(hex::encode(user.definite()));
        self.recovery_pubkeys = Some(recovery.iter().map(|key| hex::encode(key.definite())).collect());
        self.accounts.push(user);
        for member in &self.guardians {
            let named = |reason: String| format!("guardians {}: parent_pubkey: {reason}", member.place);
            let parent = pubkey(member.parent_pubkey.as_deref().unwrap_or_default()).map_err(named)?;
            let account = Account::guardian(parent, mainnet).map_err(named)?;
            if hex::encode(account.definite()) != member.signing_pubkey {
                return Err(named("its /0/0 child is not the signing_pubkey".into()));
            }
            self.accounts.push(account);
        }
        self.accounts.extend(recovery);
        Ok(())
    }

    /// The wallet policy file that this ceremony seals, checked as every reader checks it.
    fn wallet_policy(&self, manifest: &Manifest) -> Result<Option<(String, String)>, String> {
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

    fn manifest(&self, endorsements: Vec<String>) -> Result<Manifest, String> {
        let policy = &self.policy;
        let keys: Vec<_> = self
            .guardians
            .iter()
            .map(|member| member.signing_pubkey.clone())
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
            .guardians
            .iter()
            .zip(endorsements)
            .enumerate()
            .map(|(index, (member, endorsement))| Member {
                node_id: index as u16,
                signing_pubkey: member.signing_pubkey.clone(),
                channel_pubkey: member.channel_pubkey.clone(),
                transport_endpoints: member.endpoints.clone(),
                channel_endorsement: endorsement,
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

    /// The configuration template of one node.
    fn config(&self, manifest: &Manifest, index: usize) -> Result<GuardianConfig, String> {
        let guardian = &self.guardians[index];
        let policy = &self.policy;
        let (_, listen_port) = guardian
            .endpoints
            .first()
            .and_then(|entry| endpoint(entry))
            .ok_or("guardian has no valid first endpoint")?;
        let mut allowlist = manifest.hot_allowlist.clone();
        allowlist.push(manifest.escape_descriptor.clone());
        Ok(GuardianConfig {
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
            listen_port,
            listen_addr: guardian.listen_addr.clone(),
            pin_attempt_budget: self.pin_attempt_budget.clone(),
            chain_backend: ChainBackend {
                rpc_addr: guardian.chain_backend.clone(),
                auth: RPC_PLACEHOLDER.into(),
            },
            read_auth: self.read_auth.then(|| ReadAuth {
                bearer_hex: READ_PLACEHOLDER.into(),
            }),
            escape_operator: self
                .escape_operator
                .as_ref()
                .map(|operator| EscapeOperator {
                    recipient: operator.recipient,
                    endpoint: operator.endpoint.clone(),
                    credential_hex: OPERATOR_PLACEHOLDER.into(),
                    tls_pubkey_hex: operator.tls_pubkey_hex.clone(),
                }),
            channel: ChannelConfig {
                node_id: index as u16,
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
        })
    }

    /// Render and check every template (`MAN-35`).
    fn templates(
        &self,
        manifest: &Manifest,
        extension: &str,
    ) -> Result<Vec<(String, String)>, String> {
        (0..self.guardians.len())
            .map(|index| {
                let name = format!("node-{index}.{extension}");
                let text = self.config(manifest, index)?.render();
                check_template(&text, manifest, index as u16)
                    .map_err(|err| format!("{name}: {err}"))?;
                Ok((name, text))
            })
            .collect()
    }
}

/// Whether a filesystem keeps no modes: that of FAT and exFAT media (`MAN-40`).
fn modeless(directory: &Path) -> Result<bool, String> {
    let found = rustix::fs::statfs(directory).map_err(|err| err.to_string())?;
    Ok([0x4d44, 0x2011_bab0].contains(&(found.f_type as u64)))
}

/// `MAN-40`: nobody else may be able to replace what the ceremony writes. Returns whether the folder can
/// not tell, which the owner has to accept with the flag that is `allowed`.
fn public_namespace(directory: &Path, allowed: bool) -> Result<bool, String> {
    let metadata = directory.metadata().map_err(|err| err.to_string())?;
    if !metadata.is_dir() {
        return Err("the parent of the ceremony's files is no folder".into());
    }
    let own = metadata.uid() == rustix::process::geteuid().as_raw();
    judge_namespace(metadata.permissions().mode(), own, modeless(directory)?, allowed)
}

fn judge_namespace(mode: u32, own: bool, modeless: bool, allowed: bool) -> Result<bool, String> {
    if modeless && !allowed {
        return Err("this filesystem keeps no modes, so anybody who can write to it could replace the \
             ceremony's files. --allow-shared-parent accepts that"
            .into());
    }
    if !modeless && !own {
        return Err("the folder of the ceremony's files belongs to another user, who could replace them".into());
    }
    if !modeless && mode & 0o022 != 0 {
        return Err("ceremony directory must have an owner-controlled namespace".into());
    }
    Ok(modeless)
}

/// The warning, and the line for the audit record (`OPS-35`).
fn tell_shared(shared: bool) -> Result<(), String> {
    if shared {
        tell(
            std::io::stderr(),
            "WARNING: this filesystem keeps no modes, so anybody who can write to it can replace the ceremony's files\n",
        )?;
        tell(std::io::stdout(), "override: --allow-shared-parent\n")?;
    }
    Ok(())
}

/// Create a folder with these files, owner-only whatever the umask (`MAN-32`). Nothing is created
/// when a file is over its size limit (`MAN-33`).
pub(crate) fn publish(directory: &Path, files: Vec<(String, String)>) -> Result<fs::File, String> {
    for (name, text) in &files {
        if size_limit(name).is_some_and(|limit| text.len() > limit) {
            return Err(format!("{name} would exceed its size limit"));
        }
    }
    DirBuilder::new()
        .mode(0o700)
        .create(directory)
        .map_err(|err| err.to_string())?;
    // A filesystem without modes refuses this one, and `public_namespace` has judged that already.
    if let Err(error) = fs::set_permissions(directory, Permissions::from_mode(0o700)) {
        if !modeless(directory)? {
            return Err(error.to_string());
        }
    }
    for (name, text) in files {
        create_file(&directory.join(name), &text)?;
    }
    let header = fs::File::open(directory).map_err(|err| err.to_string())?;
    header.sync_all().map_err(|err| err.to_string())?;
    Ok(header)
}

/// Write the assembly folder of a ceremony input. `confirm` takes the Operator's confirmation of the
/// recovery timelock, and nothing is written before it.
pub fn assemble(
    path: &Path,
    out: &Path,
    allow_shared: bool,
    confirm: impl FnOnce(&Timelock) -> Result<(), String>,
) -> Result<(), String> {
    let shared = public_namespace(
        out.parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
        allow_shared,
    )?;
    let text = read_public_file(path, CONFIG_LIMIT)?;
    let spec = Spec::read(&text)?;
    let manifest = spec.manifest(vec![String::new(); spec.guardians.len()])?;
    // This check names the two roles that collide. The shared validator then refuses the same
    // collisions in every phase.
    let independence = independence::report(&manifest, &spec.accounts)?;
    manifest.validate(false)?;
    spec.wallet_policy(&manifest)?;
    let mut files = manifest.artifacts();
    files.push(("independence.txt".into(), independence));
    files.extend(spec.templates(&manifest, "unsigned.toml")?);
    files.push(("ceremony.json".into(), text));
    let lock = Timelock::new(&manifest.network, manifest.recovery_timelock);
    if out.symlink_metadata().is_ok() {
        return Err(format!("{} exists already", out.display()));
    }
    confirm(&lock)?;
    files.extend(lock.record());
    tell_shared(shared)?;
    publish(out, files)?;
    let report = format!(
        "manifest_hash {}\nwallet_id {}\nassembled {} unsigned templates in {}\n{}{}",
        manifest.manifest_hash,
        manifest.wallet_id,
        manifest.n,
        out.display(),
        advice(&spec.config(&manifest, 0)?),
        lock.describe()
    );
    tell(std::io::stdout(), &report).map_err(|error| format!("{error}. The files were written"))
}

pub fn seal(assembly: &Path, allow_shared: bool) -> Result<(), String> {
    let shared = public_namespace(assembly, allow_shared)?;
    let spec = Spec::read(&read_artifact(assembly, "ceremony.json")?)?;
    let endorsements = (0..spec.guardians.len())
        .map(|index| {
            read_artifact(assembly, &format!("endorsement-{index}.txt"))
                .map(|text| trimmed(&text).to_owned())
        })
        .collect::<Result<_, _>>()?;
    let manifest = spec.manifest(endorsements)?;
    manifest.validate(true)?;
    let mut files = manifest.artifacts();
    files.extend(spec.templates(&manifest, "toml")?);
    let backup = object(
        &[
            ("vault_descriptor", quote(&manifest.vault_descriptor)),
            ("network", quote(&manifest.network)),
        ],
        "",
    );
    files.push(("descriptor-backup.json".into(), format!("{backup}\n")));
    files.extend(spec.wallet_policy(&manifest)?);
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
    let count = files.len();
    let out = assembly.join("sealed");
    if out.symlink_metadata().is_ok() {
        return Err("sealed directory already exists".into());
    }
    tell_shared(shared)?;
    let stage = assembly.join(format!(".sealed-staging-{}", hex::encode(random::<16>()?)));
    publish(&stage, files)?;
    check_backup(&stage, None)?;
    fs::rename(&stage, &out).map_err(|err| err.to_string())?;
    fs::File::open(assembly)
        .and_then(|file| file.sync_all())
        .map_err(|err| err.to_string())?;
    let report = format!(
        "manifest_hash {}\nsealed {count} public files in {}\n",
        manifest.manifest_hash,
        out.display()
    );
    tell(std::io::stdout(), &report).map_err(|error| format!("{error}. The files were written"))
}

/// The end of most refusals of a backup (`OPR-92`).
const AGAIN: &str = "Fix: restore this file from another copy of the same sealed set";

/// The offline part of `backup verify` in the order of `OPR-92`. The first failure names the file and the fix.
/// `generation` is the manifest hash that the caller expects.
pub fn check_backup(directory: &Path, generation: Option<&str>) -> Result<Manifest, String> {
    let name = "backup-index.json";
    let read = |name: &str| read_artifact(directory, name).map_err(|reason| format!("{reason}. {AGAIN}"));
    let index: Index = artifact_json(&read(name)?).map_err(|reason| format!("{name}: {reason}. {AGAIN}"))?;
    let wrong = |reason: String| Err(format!("{name}: {reason}. {AGAIN}"));
    // The federation size fixes the file names, and the index is judged before the set is loaded.
    let templates = index
        .files
        .keys()
        .filter(|name| name.starts_with("node-"))
        .count();
    let required: BTreeSet<_> = ARTIFACT_NAMES
        .into_iter()
        .chain(["descriptor-backup.json"])
        .map(str::to_owned)
        .chain((0..templates.max(1)).map(|id| format!("node-{id}.toml")))
        .collect();
    if let Some(missing) = required.iter().find(|name| !index.files.contains_key(*name)) {
        return wrong(format!("it is missing {missing}"));
    }
    // So no name of the index leaves the folder.
    if let Some(other) = index.files.keys().find(|name| !required.contains(*name) && *name != WALLET_POLICY) {
        return wrong(format!("it names an unknown file: {other:?}"));
    }
    for (name, expected) in &index.files {
        if hex::encode(sha256(read(name)?.as_bytes())) != *expected {
            return Err(format!("{name}: its hash is not the one in backup-index.json. {AGAIN}"));
        }
    }
    let unread = |error: std::io::Error| format!("the folder cannot be listed: {error}. Fix: copy the sealed set again");
    for entry in fs::read_dir(directory).map_err(unread)? {
        let name = entry.map_err(unread)?.file_name();
        let known = name
            .to_str()
            .is_some_and(|name| name == "backup-index.json" || index.files.contains_key(name));
        if !known {
            return Err(format!(
                "{name:?}: it is not a file of the sealed set. Fix: move it out of this folder. If it is a secret, \
                 replace that secret"
            ));
        }
    }
    let manifest = read_ceremony(directory)
        .map_err(|reason| format!("{reason}. Fix: restore every file from one copy of the sealed set"))?;
    if templates != usize::from(manifest.n) {
        return wrong("it does not name one template per node".into());
    }
    let hash = &manifest.manifest_hash;
    if index.generation != *hash {
        return Err(format!(
            "{name}: its generation is not the hash of the manifest, {hash}. Fix: restore every file from one copy \
             of the sealed set"
        ));
    }
    if generation.is_some_and(|expected| expected != hash) {
        return Err(format!(
            "manifest.json: this is the backup of generation {hash}, and not of the one that --expect-generation \
             names. Fix: find the backup of the vault that you use"
        ));
    }
    let name = "descriptor-backup.json";
    let backup: Backup = artifact_json(&read(name)?).map_err(|reason| format!("{name}: {reason}. {AGAIN}"))?;
    if backup.vault_descriptor != manifest.vault_descriptor || backup.network != manifest.network {
        return Err(format!("{name}: its descriptor or network differs from the manifest. {AGAIN}"));
    }
    for id in 0..u16::from(manifest.n) {
        let name = format!("node-{id}.toml");
        check_template(&read(&name)?, &manifest, id).map_err(|reason| {
            format!(
                "{name}: {reason}. {AGAIN}. If this copy was filled in on a guardian, it holds that host's \
                 credentials: remove it from every backup and replace them"
            )
        })?;
    }
    // Every index of the escape and Hot descriptors was derived when the set was read.
    verify_policy(directory, &manifest).map_err(|reason| format!("{reason}. {AGAIN}"))?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy_btc::descriptor::base58check_encode;
    use serde_json::json;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::path::PathBuf;

    #[test]
    fn optional_ceremony_fields_reject_null() {
        fn rejects<T: serde::de::DeserializeOwned>(mut object: serde_json::Value, fields: &[&str]) {
            assert!(serde_json::from_value::<T>(object.clone()).is_ok());
            for field in fields {
                object[*field] = serde_json::Value::Null;
                let error = serde_json::from_str::<T>(&object.to_string())
                    .err()
                    .unwrap();
                assert!(
                    error.to_string().contains("invalid type: null"),
                    "{field}: {error}"
                );
                object.as_object_mut().unwrap().remove(*field);
            }
        }
        rejects::<Guardian>(
            json!({"signing_pubkey":"", "channel_pubkey":"", "endpoints":[], "chain_backend":""}),
            &["listen_addr"],
        );
        rejects::<Operator>(json!({"recipient":1, "endpoint":""}), &["tls_pubkey_hex"]);
        let policy = json!({
            "max_msg_bytes": 1, "hot_max_per_tx": 1, "hot_max_per_window": 1,
            "hot_window_secs": 1, "max_derivation_index": 1, "escape_feerate_floor": 1,
            "escape_coverage_pct": 1, "policy_version": 1, "refresh_min_interval_secs": 1,
            "refresh_max_feerate": 1, "hold_secs": 1, "max_commitment_age_secs": 1,
            "duress_delay_secs": 1
        });
        rejects::<SpecPolicy>(
            policy.clone(),
            &[
                "hold_secs",
                "duress_delay_secs",
                "combine_slack_secs",
                "epsilon_secs",
                "delivery_horizon_secs",
            ],
        );
        rejects::<Spec>(
            json!({
                "network": "", "user_pubkey": "", "recovery_pubkeys": [], "recovery_timelock": 1,
                "coordinator_auth_pubkey": "", "escape_descriptor": "", "hot_allowlist": [],
                "policy": policy, "guardians": []
            }),
            &["escape_operator", "read_auth", "pin_attempt_budget"],
        );
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn create() -> Self {
            let root = std::env::temp_dir().join(format!(
                "rev5-ceremony-{}",
                hex::encode(random::<16>().unwrap())
            ));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Change one sealed file at a time, read the set with the change, then put the file back.
    fn check_artifact_forms(sealed: &Path, spec: &Path) {
        let read = |name: &str, change: &dyn Fn(&Path, &str), backup: bool| {
            let path = sealed.join(name);
            let text = fs::read_to_string(&path).unwrap();
            change(&path, &text);
            let result = if backup {
                check_backup(sealed, None)
            } else {
                read_ceremony(sealed)
            };
            fs::remove_file(&path).unwrap();
            fs::write(&path, text).unwrap();
            result.err().unwrap_or_default()
        };
        let padded = |path: &Path, text: &str| {
            fs::write(path, format!(" \x0b{text}\n ")).unwrap();
        };
        assert_eq!(read("wallet-id.txt", &padded, false), "");

        let target = sealed.with_file_name("elsewhere");
        let linked = |path: &Path, text: &str| {
            fs::write(&target, text).unwrap();
            fs::remove_file(path).unwrap();
            std::os::unix::fs::symlink(&target, path).unwrap();
        };
        // Opening a FIFO without a writer would hang here.
        let fifo = |path: &Path, _: &str| {
            use rustix::fs::{mkfifoat, Mode, CWD};
            fs::remove_file(path).unwrap();
            mkfifoat(CWD, path, Mode::RUSR | Mode::WUSR).unwrap();
        };
        for (name, change, backup) in [
            ("wallet-id.txt", &linked as &dyn Fn(&Path, &str), false),
            ("wallet-id.txt", &fifo, false),
            ("backup-index.json", &fifo, true),
            ("descriptor-backup.json", &fifo, true),
        ] {
            let found = read(name, change, backup);
            assert!(found.starts_with(&format!("{name}: artifact must be a regular file")), "{found}");
            assert_eq!(found.contains("Fix: "), backup, "{found}");
        }

        let values = |text: &str| {
            let object: serde_json::Value = serde_json::from_str(text).unwrap();
            let values: Vec<_> = object.as_object().unwrap().values().cloned().collect();
            json!(values)
        };
        let array = |path: &Path, text: &str| fs::write(path, values(text).to_string()).unwrap();
        assert!(read("manifest.json", &array, false).contains("expected an object"));
        assert!(read("backup-index.json", &array, true).contains("expected an object"));
        let text = fs::read_to_string(sealed.join("descriptor-backup.json")).unwrap();
        assert!(serde_json::from_str::<Backup>(&text).is_ok());
        assert!(serde_json::from_value::<Backup>(values(&text)).is_err());
        let twice = |path: &Path, text: &str| {
            let name = "\"descriptor-backup.json\":";
            fs::write(
                path,
                text.replacen(name, &format!("{name}\"00\",{name}"), 1),
            )
            .unwrap();
        };
        assert!(read("backup-index.json", &twice, true).contains("duplicate name"));
        check_backup(sealed, None).unwrap();

        let mut listed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(spec).unwrap()).unwrap();
        listed["guardians"][0] = values(&listed["guardians"][0].to_string());
        fs::write(spec, listed.to_string()).unwrap();
        let refused = assemble(spec, &sealed.with_file_name("other"), false, |_| Ok(())).unwrap_err();
        assert!(refused.contains("expected an object"));
    }

    #[test]
    fn only_a_filesystem_without_modes_can_be_accepted_with_the_flag() {
        for allowed in [false, true] {
            assert_eq!(judge_namespace(0o40755, true, false, allowed), Ok(false));
            judge_namespace(0o40775, true, false, allowed).unwrap_err();
            assert!(judge_namespace(0o40755, false, false, allowed).unwrap_err().contains("another user"));
        }
        // Such a filesystem shows whatever modes it was mounted with.
        for mode in [0o40700, 0o40777] {
            assert!(judge_namespace(mode, false, true, false).unwrap_err().contains("--allow-shared-parent"));
            assert_eq!(judge_namespace(mode, false, true, true), Ok(true));
        }
    }

    #[test]
    fn a_file_over_its_limit_stops_the_whole_set() {
        let root = Scratch::create();
        for (name, limit) in [
            ("manifest.json", 131_072),
            ("node-0.unsigned.toml", 262_144),
            ("node-0.toml", 262_144),
            ("ceremony.json", 262_144),
            ("descriptor.txt", 16_384),
            ("wallet-id.txt", 256),
        ] {
            let folder = root.0.join(name);
            let set = |size: usize| {
                vec![
                    ("other".to_owned(), String::new()),
                    (name.to_owned(), "x".repeat(size)),
                ]
            };
            let refused = publish(&folder, set(limit + 1)).unwrap_err();
            assert_eq!(refused, format!("{name} would exceed its size limit"));
            assert!(!folder.exists());
            publish(&folder, set(limit)).unwrap();
        }
    }

    #[test]
    fn ceremony_binds_endorsements_and_backup_even_if_the_index_is_rewritten() {
        let root = Scratch::create();
        let assembly = root.0.join("assembly");
        let keys: Vec<_> = (0..3).map(|_| Key::generate().unwrap()).collect();
        let point = |key: &Key| hex::encode(key.public_key());
        let distinct = || point(&Key::generate().unwrap());
        let socket = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).to_string();
        let mut xpub = vec![4, 53, 135, 207];
        xpub.extend([0; 9]);
        xpub.extend([19; 32]);
        xpub.extend(Key::generate().unwrap().public_key());
        let escape = format!("wpkh([1234abcd]{}/*)", base58check_encode(&xpub));
        let guardians: Vec<_> = keys.iter().enumerate().map(|(index, key)| json!({
            "signing_pubkey": point(key), "channel_pubkey": point(&key.channel_key().unwrap()),
            "endpoints": [socket(10000 + index as u16)], "chain_backend": socket(10003),
        })).collect();
        let spec = json!({
            "network": "regtest", "user_pubkey": distinct(), "coordinator_auth_pubkey": distinct(),
            "recovery_pubkeys": [distinct(), distinct(), distinct()], "recovery_timelock": 0x0040_0004,
            "escape_descriptor": escape, "hot_allowlist": [format!("wpkh({})", distinct())], "guardians": guardians,
            "policy": {
                "max_msg_bytes": 1048576, "hot_max_per_tx": 100, "hot_max_per_window": 200,
                "hot_window_secs": 3600, "max_derivation_index": 2, "escape_feerate_floor": 1,
                "escape_coverage_pct": 95, "policy_version": 1, "refresh_min_interval_secs": 3600,
                "refresh_max_feerate": 100, "hold_secs": 15, "max_commitment_age_secs": 600,
                "duress_delay_secs": 1
            }
        });
        let path = root.0.join("spec.json");
        fs::write(&path, spec.to_string()).unwrap();
        assemble(&path, &assembly, false, |_| Ok(())).unwrap();
        let manifest: Manifest =
            serde_json::from_str(&fs::read_to_string(assembly.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(
            manifest.manifest_hash,
            hex::encode(manifest.digest().unwrap())
        );
        for member in &manifest.nodes {
            let key = keys
                .iter()
                .find(|key| point(key) == member.signing_pubkey)
                .unwrap();
            let sig = key
                .sign(&manifest.endorsement_digest(member).unwrap())
                .unwrap();
            fs::write(
                assembly.join(format!("endorsement-{}.txt", member.node_id)),
                format!("{}\n", hex::encode(sig)),
            )
            .unwrap();
        }
        seal(&assembly, false).unwrap();
        let sealed = assembly.join("sealed");
        let mut manifest = check_backup(&sealed, None).unwrap();
        let original = manifest.json();
        check_artifact_forms(&sealed, &path);
        manifest.hot_max_per_tx += 1;
        assert!(manifest.validate(true).is_err());
        fs::write(sealed.join("manifest.json"), manifest.json()).unwrap();
        assert!(read_ceremony(&sealed).is_err());
        fs::write(sealed.join("manifest.json"), original).unwrap();

        let backup =
            json!({"vault_descriptor": manifest.vault_descriptor, "network": "signet"}).to_string();
        fs::write(sealed.join("descriptor-backup.json"), &backup).unwrap();
        let index = sealed.join("backup-index.json");
        let mut data: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&index).unwrap()).unwrap();
        data["files"]["descriptor-backup.json"] = json!(hex::encode(sha256(backup.as_bytes())));
        fs::write(index, data.to_string()).unwrap();
        assert!(check_backup(&sealed, None)
            .err()
            .unwrap()
            .starts_with("descriptor-backup.json: its descriptor or network differs"));
    }
}
