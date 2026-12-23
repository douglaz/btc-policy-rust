use policy_btc::rev5::{canonical_destination, vault_descriptor};
use policy_crypto::rev5::{random, Key};
use policy_crypto::secp256k1::sha256;
use policy_fed::object_only;
use policy_fed::rev5::{
    array, endpoint, object, quote, read_ceremony, read_public_file, routable_listen_addr, trimmed,
    unique_map, GuardianConfig, Manifest, Member, PinBudget, ARTIFACT_NAMES, OPERATOR_PLACEHOLDER,
    READ_PLACEHOLDER, REVISION, RPC_PLACEHOLDER,
};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Spec {
    network: String,
    user_pubkey: String,
    recovery_pubkeys: Vec<String>,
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
    hold_secs: u64,
    max_commitment_age_secs: u64,
    #[serde(default, deserialize_with = "present")]
    combine_slack_secs: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    duress_delay_secs: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    epsilon_secs: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    delivery_horizon_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Guardian {
    signing_pubkey: String,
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
struct Backup {
    vault_descriptor: String,
    network: String,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Index {
    generation: String,
    #[serde(deserialize_with = "unique_map")]
    files: BTreeMap<String, String>,
}

object_only!(Spec, SpecPolicy, Guardian, Operator, Backup, Index);

fn create_file(path: &Path, text: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| err.to_string())?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|err| err.to_string())
}

pub fn key_new(path: &Path) -> Result<(), String> {
    let key = Key::generate()?;
    let mut text = Zeroizing::new([b'\n'; 65]);
    hex::encode_to_slice(&*key.secret_bytes(), &mut text[..64]).map_err(|err| err.to_string())?;
    create_file(path, std::str::from_utf8(&*text).expect("hexadecimal key"))?;
    println!("pubkey {}", hex::encode(key.public_key()));
    Ok(())
}

impl Spec {
    fn read(text: &str) -> Result<Self, String> {
        let mut spec: Self = serde_json::from_str(text).map_err(|err| err.to_string())?;
        spec.guardians
            .sort_by(|first, second| first.signing_pubkey.cmp(&second.signing_pubkey));
        let canonical = |text: &str| canonical_destination(text, spec.network == "bitcoin");
        spec.escape_descriptor = canonical(&spec.escape_descriptor)?;
        spec.hot_allowlist = spec
            .hot_allowlist
            .iter()
            .map(|text| canonical(text))
            .collect::<Result<_, _>>()?;
        spec.hot_allowlist
            .retain(|text| text != &spec.escape_descriptor);
        spec.hot_allowlist.sort();
        spec.hot_allowlist.dedup();
        Ok(spec)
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
            &self.user_pubkey,
            t,
            &keys,
            self.recovery_timelock,
            &self.recovery_pubkeys,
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

    fn template(&self, manifest: &Manifest, index: usize) -> Result<String, String> {
        let guardian = &self.guardians[index];
        let (loopback, port) = guardian
            .endpoints
            .first()
            .and_then(|entry| endpoint(entry))
            .ok_or("guardian has no valid first endpoint")?;
        if loopback && (self.read_auth || guardian.listen_addr.is_some()) {
            return Err("listen_addr and read_auth need routable endpoints".into());
        }
        if guardian
            .listen_addr
            .as_deref()
            .is_some_and(|addr| routable_listen_addr(addr, port).is_none())
        {
            return Err(
                "listen_addr must name a permitted bind address with the listen port".into(),
            );
        }
        let mut config = String::from("# btc-policy-node configuration template. It holds no secret.\n# Replace each REPLACE-ON-THE-GUARDIAN value on the guardian.\n");
        let mut line = |key: &str, value: String| {
            config.push_str(key);
            config.push_str(" = ");
            config.push_str(&value);
            config.push('\n');
        };
        let mut allowlist = manifest.hot_allowlist.clone();
        allowlist.push(manifest.escape_descriptor.clone());
        for (key, value) in [
            ("protocol_version", REVISION.to_string()),
            ("network", quote(&manifest.network)),
            ("policy_version", manifest.policy_version.to_string()),
            ("descriptor", quote(&manifest.vault_descriptor)),
            ("escape_descriptor", quote(&manifest.escape_descriptor)),
            ("allowlist", array(&allowlist)),
            (
                "coordinator_auth_pubkey",
                quote(&manifest.coordinator_auth_pubkey),
            ),
            (
                "max_derivation_index",
                manifest.max_derivation_index.to_string(),
            ),
            ("hot_max_per_tx", manifest.hot_max_per_tx.to_string()),
            (
                "hot_max_per_window",
                manifest.hot_max_per_window.to_string(),
            ),
            ("hot_window_secs", manifest.hot_window_secs.to_string()),
            (
                "refresh_min_interval_secs",
                manifest.refresh_min_interval_secs.to_string(),
            ),
            (
                "refresh_max_feerate",
                manifest.refresh_max_feerate.to_string(),
            ),
            (
                "escape_coverage_pct",
                manifest.escape_coverage_pct.to_string(),
            ),
            (
                "escape_feerate_floor",
                manifest.escape_feerate_floor.to_string(),
            ),
            ("hold_secs", self.policy.hold_secs.to_string()),
            (
                "max_commitment_age_secs",
                self.policy.max_commitment_age_secs.to_string(),
            ),
        ] {
            line(key, value);
        }
        for (key, value) in [
            ("combine_slack_secs", self.policy.combine_slack_secs),
            ("duress_delay_secs", self.policy.duress_delay_secs),
            ("epsilon_secs", self.policy.epsilon_secs),
            ("delivery_horizon_secs", self.policy.delivery_horizon_secs),
        ] {
            if let Some(number) = value {
                line(key, number.to_string());
            }
        }
        line("listen_port", port.to_string());
        if let Some(address) = &guardian.listen_addr {
            line("listen_addr", quote(address));
        }
        let budget = &self.pin_attempt_budget;
        config.push_str(&format!(
            "\n[pin_attempt_budget]\nmax_attempts = {}\nwindow_secs = {}\nbackoff_schedule = {}\nlockout_secs = {}\n",
            budget.max_attempts, budget.window_secs, array(&budget.backoff_schedule), budget.lockout_secs
        ));
        config.push_str(&format!(
            "\n[chain_backend]\nrpc_addr = {}\nauth = {}\n",
            quote(&guardian.chain_backend),
            quote(RPC_PLACEHOLDER)
        ));
        if self.read_auth {
            config.push_str(&format!(
                "\n[read_auth]\nbearer_hex = {}\n",
                quote(READ_PLACEHOLDER)
            ));
        }
        if let Some(operator) = &self.escape_operator {
            config.push_str(&format!(
                "\n[escape_operator]\nrecipient = {}\nendpoint = {}\ncredential_hex = {}\n",
                operator.recipient,
                quote(&operator.endpoint),
                quote(OPERATOR_PLACEHOLDER)
            ));
            if let Some(key) = &operator.tls_pubkey_hex {
                config.push_str(&format!("tls_pubkey_hex = {}\n", quote(key)));
            }
        }
        config.push_str(&format!(
            "\n[channel]\nnode_id = {index}\nexpected_manifest_hash = {}\nmax_msg_bytes = {}\n",
            quote(&manifest.manifest_hash),
            manifest.max_msg_bytes
        ));
        for member in &manifest.nodes {
            config.push_str(&format!(
                "\n[[channel.nodes]]\nnode_id = {}\nsigning_pubkey = {}\nchannel_pubkey = {}\nchannel_endorsement = {}\nendpoints = {}\n",
                member.node_id, quote(&member.signing_pubkey), quote(&member.channel_pubkey),
                quote(&member.channel_endorsement), array(&member.transport_endpoints)
            ));
        }
        GuardianConfig::parse(&config)?;
        Ok(config)
    }

    fn templates(
        &self,
        manifest: &Manifest,
        unsigned: bool,
    ) -> Result<Vec<(String, String)>, String> {
        let extension = if unsigned { "unsigned.toml" } else { "toml" };
        (0..self.guardians.len())
            .map(|index| {
                Ok((
                    format!("node-{index}.{extension}"),
                    self.template(manifest, index)?,
                ))
            })
            .collect()
    }
}

fn public_namespace(directory: &Path) -> Result<(), String> {
    let metadata = directory.metadata().map_err(|err| err.to_string())?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o022 != 0 {
        return Err("ceremony directory must have an owner-controlled namespace".into());
    }
    Ok(())
}

fn publish(directory: &Path, files: Vec<(String, String)>) -> Result<fs::File, String> {
    DirBuilder::new()
        .mode(0o700)
        .create(directory)
        .map_err(|err| err.to_string())?;
    for (name, text) in files {
        create_file(&directory.join(name), &text)?;
    }
    let header = fs::File::open(directory).map_err(|err| err.to_string())?;
    header.sync_all().map_err(|err| err.to_string())?;
    Ok(header)
}

pub fn assemble(path: &Path, out: &Path) -> Result<(), String> {
    public_namespace(
        out.parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    let text = read_public_file(path)?;
    let spec = Spec::read(&text)?;
    let manifest = spec.manifest(vec![String::new(); spec.guardians.len()])?;
    manifest.validate(false)?;
    let mut files = manifest.artifacts();
    files.extend(spec.templates(&manifest, true)?);
    files.push(("ceremony.json".into(), text));
    publish(out, files)?;
    println!(
        "manifest_hash {}\nwallet_id {}\nassembled {} unsigned templates in {}",
        manifest.manifest_hash,
        manifest.wallet_id,
        manifest.n,
        out.display()
    );
    Ok(())
}

pub fn seal(assembly: &Path) -> Result<(), String> {
    public_namespace(assembly)?;
    let spec = Spec::read(&read_public_file(&assembly.join("ceremony.json"))?)?;
    let endorsements = (0..spec.guardians.len())
        .map(|index| {
            read_public_file(&assembly.join(format!("endorsement-{index}.txt")))
                .map(|text| trimmed(&text).to_owned())
        })
        .collect::<Result<_, _>>()?;
    let manifest = spec.manifest(endorsements)?;
    manifest.validate(true)?;
    let mut files = manifest.artifacts();
    files.extend(spec.templates(&manifest, false)?);
    let backup = object(
        &[
            ("vault_descriptor", quote(&manifest.vault_descriptor)),
            ("network", quote(&manifest.network)),
        ],
        "",
    );
    files.push(("descriptor-backup.json".into(), format!("{backup}\n")));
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
    let stage = assembly.join(format!(".sealed-staging-{}", hex::encode(random::<16>()?)));
    publish(&stage, files)?;
    check_backup(&stage)?;
    fs::rename(&stage, &out).map_err(|err| err.to_string())?;
    fs::File::open(assembly)
        .and_then(|file| file.sync_all())
        .map_err(|err| err.to_string())?;
    println!(
        "manifest_hash {}\nsealed {count} public files in {}",
        manifest.manifest_hash,
        out.display()
    );
    Ok(())
}

pub fn check_backup(directory: &Path) -> Result<Manifest, String> {
    let index: Index =
        serde_json::from_str(&read_public_file(&directory.join("backup-index.json"))?)
            .map_err(|err| err.to_string())?;
    let manifest = read_ceremony(directory)?;
    if index.generation != manifest.manifest_hash {
        return Err("backup index generation differs from the sealed manifest".into());
    }
    for name in ARTIFACT_NAMES.into_iter().chain(["descriptor-backup.json"]) {
        if !index.files.contains_key(name) {
            return Err(format!("backup index is missing {name}"));
        }
    }
    for (name, expected) in &index.files {
        if name.starts_with('.') || name.contains('/') || name == "backup-index.json" {
            return Err("invalid backup index name".into());
        }
        let text = read_public_file(&directory.join(name))?;
        if hex::encode(sha256(text.as_bytes())) != *expected {
            return Err(format!("backup file hash mismatch: {name}"));
        }
    }
    for entry in fs::read_dir(directory).map_err(|err| err.to_string())? {
        let entry = entry.map_err(|err| err.to_string())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or("invalid backup file name")?;
        if !entry.file_type().map_err(|err| err.to_string())?.is_file()
            || (name != "backup-index.json" && !index.files.contains_key(name))
        {
            return Err("unexpected backup directory entry".into());
        }
    }
    let backup: Backup = serde_json::from_str(&read_public_file(
        &directory.join("descriptor-backup.json"),
    )?)
    .map_err(|err| err.to_string())?;
    if backup.vault_descriptor != manifest.vault_descriptor || backup.network != manifest.network {
        return Err("descriptor backup differs from the sealed vault descriptor or network".into());
    }
    for id in 0..manifest.n {
        let name = format!("node-{id}.toml");
        if !index.files.contains_key(&name) {
            return Err(format!("backup index is missing {name}"));
        }
        let cfg = GuardianConfig::parse(&read_public_file(&directory.join(name))?)?;
        if cfg.channel.node_id != u16::from(id)
            || cfg.manifest()?.json() != manifest.json()
            || !cfg.is_public_template()
        {
            return Err("backup template differs from the seal or holds credentials".into());
        }
    }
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
            "refresh_max_feerate": 1, "hold_secs": 1, "max_commitment_age_secs": 1
        });
        rejects::<SpecPolicy>(
            policy.clone(),
            &[
                "combine_slack_secs",
                "duress_delay_secs",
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
                check_backup(sealed)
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
            assert_eq!(
                read(name, change, backup),
                "artifact must be a regular file"
            );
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
        check_backup(sealed).unwrap();

        let mut listed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(spec).unwrap()).unwrap();
        listed["guardians"][0] = values(&listed["guardians"][0].to_string());
        fs::write(spec, listed.to_string()).unwrap();
        let refused = assemble(spec, &sealed.with_file_name("other")).unwrap_err();
        assert!(refused.contains("expected an object"));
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
                "refresh_max_feerate": 100, "hold_secs": 15, "max_commitment_age_secs": 600
            }
        });
        let path = root.0.join("spec.json");
        fs::write(&path, spec.to_string()).unwrap();
        assemble(&path, &assembly).unwrap();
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
        seal(&assembly).unwrap();
        let sealed = assembly.join("sealed");
        let mut manifest = check_backup(&sealed).unwrap();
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
        assert!(check_backup(&sealed)
            .err()
            .unwrap()
            .contains("backup differs"));
    }
}
