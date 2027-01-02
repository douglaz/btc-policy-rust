//! The vault as a BIP-388 wallet policy, for the devices that sign for it (`MAN-47`, `MAN-48`). The file
//! is public and no authority: the sealed descriptor decides.

use super::{artifact_json, read_artifact, Manifest};
use crate::object_only;
use policy_btc::account::Account;
use policy_btc::rev5::{key_trails, pubkey, x_only, Vault};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::io::ErrorKind;
use std::ops::Range;
use std::path::Path;

pub const WALLET_POLICY: &str = "wallet-policy.json";

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct Policy {
    /// The comparison with the canonical bytes judges it.
    #[serde(rename = "descriptor_template")]
    _template: String,
    keys: Vec<String>,
}

object_only!(Policy);

/// The vault's definite keys in the order of its descriptor.
fn definite(vault: &Vault) -> Vec<[u8; 33]> {
    let user = std::iter::once(&vault.script.user_pubkey);
    let keys = user.chain(&vault.script.guardian_pubkeys).chain(&vault.recovery_keys);
    keys.copied().collect()
}

/// The canonical bytes of the file. `accounts` are in the order of the descriptor. No text needs an escape.
pub fn render_policy(vault: &Vault, accounts: &[Account]) -> String {
    let list = |range: Range<usize>| {
        let places: Vec<_> = range.map(|index| format!("@{index}/**")).collect();
        places.join(",")
    };
    let recovery = 1 + vault.script.guardian_pubkeys.len();
    let keys: Vec<_> = accounts.iter().map(|account| format!("\"{}\"", account.text)).collect();
    format!(
        "{{\"descriptor_template\":\"wsh(or_i(and_v(v:pk({}),multi({},{})),and_v(v:older({}),multi(2,{}))))\",\
         \"keys\":[{}]}}",
        list(0..1),
        vault.script.threshold,
        list(1..recovery),
        vault.recovery_lock,
        list(recovery..recovery + vault.recovery_keys.len()),
        keys.join(",")
    )
}

/// `MAN-48`'s check of the file's text against the sealed descriptor.
pub fn check_policy(text: &str, vault: &Vault, mainnet: bool) -> Result<Vec<Account>, String> {
    let policy: Policy = artifact_json(text)?;
    let vault_keys = definite(vault);
    if policy.keys.len() != vault_keys.len() {
        return Err(format!("it has {} keys and the vault {}", policy.keys.len(), vault_keys.len()));
    }
    let guardians = 1..=vault.script.guardian_pubkeys.len();
    let read = |(index, (text, definite)): (usize, (&String, &[u8; 33]))| {
        let made = if guardians.contains(&index) {
            Account::parent_of(text, mainnet).and_then(|parent| Account::guardian(parent, mainnet))
        } else {
            Account::admit(text, mainnet)
        };
        let account = made.map_err(|reason| format!("key {index}: {reason}"))?;
        if account.text != *text {
            return Err(format!("key {index} is not written as the ceremony writes it"));
        }
        if account.definite() != *definite {
            return Err(format!("the /0/0 child of key {index} is not the vault's key at that place"));
        }
        Ok(account)
    };
    let accounts = policy.keys.iter().zip(&vault_keys).enumerate().map(read);
    let accounts = accounts.collect::<Result<Vec<_>, String>>()?;
    if render_policy(vault, &accounts) != text {
        return Err("its bytes are not the canonical ones".into());
    }
    Ok(accounts)
}

/// What `MAN-28` compares with the option of `MAN-47`, and the lines of its record. A fingerprint that a
/// recovery key does not hold may be the Hot wallet's too, and is recorded.
pub fn compare_accounts(manifest: &Manifest, accounts: &[Account]) -> Result<String, String> {
    let guardians = accounts.len().saturating_sub(4);
    let role = |index: usize| match index {
        0 => "user".to_owned(),
        index if index <= guardians => format!("node {}", index - 1),
        index => format!("recovery {}", index - guardians - 1),
    };
    let mut report = "\nextended keys of the vault\n".to_owned();
    let (mut keys, mut origins) = (BTreeMap::new(), BTreeMap::new());
    for (index, account) in accounts.iter().enumerate() {
        let role = role(index);
        let fingerprint = hex::encode(account.fingerprint);
        writeln!(report, "  {role} {}\n    master fingerprint {fingerprint}", account.text)
            .expect("write to a string");
        for (place, key) in ["parent", "child /0", "child /0/0"].into_iter().zip(account.keys) {
            writeln!(report, "    {place} {}", hex::encode(key)).expect("write to a string");
            if let Some(other) = keys.insert(x_only(&key), role.clone()) {
                return Err(format!("{role} shares a public key with {other}"));
            }
        }
        if let Some(other) = origins.insert(account.fingerprint, role.clone()) {
            return Err(format!("{role} shares a master fingerprint with {other}"));
        }
    }
    if let Some(role) = keys.get(&x_only(&pubkey(&manifest.coordinator_auth_pubkey)?)) {
        return Err(format!("the coordinator auth key is a public key of {role}"));
    }
    let hot = manifest.hot_allowlist.iter().enumerate();
    let wallets = hot.map(|(index, text)| (format!("hot {index} key"), text));
    for (wallet, descriptor) in wallets.chain([("escape cosigner".into(), &manifest.escape_descriptor)]) {
        let trails = key_trails(descriptor, manifest.network == "bitcoin", manifest.max_derivation_index)?;
        for (index, trail) in trails.iter().enumerate() {
            if let Some(role) = trail.keys.iter().find_map(|(_, key)| keys.get(&x_only(key))) {
                return Err(format!("{wallet} {index} shares a public key with {role}"));
            }
            let Some(role) = trail.origin.and_then(|origin| origins.get(&origin)) else {
                continue;
            };
            let shared = format!("{role} shares a master fingerprint with {wallet} {index}");
            if wallet.starts_with("escape") || role.starts_with("recovery") {
                return Err(shared);
            }
            writeln!(report, "  {shared}. That is allowed").expect("write to a string");
        }
    }
    Ok(report)
}

/// Whether the set's index names the file. A set without an index names nothing.
fn indexed(directory: &Path) -> Result<bool, String> {
    #[derive(Deserialize)]
    struct Index {
        files: BTreeMap<String, String>,
    }
    let name = "backup-index.json";
    if directory.join(name).symlink_metadata().is_err_and(|error| error.kind() == ErrorKind::NotFound) {
        return Ok(false);
    }
    let index: Index = artifact_json(&read_artifact(directory, name)?).map_err(|reason| format!("{name}: {reason}"))?;
    Ok(index.files.contains_key(WALLET_POLICY))
}

/// The file of a sealed set, checked against the set's descriptor. Nothing if the set has none. The index must
/// name the file exactly when it is there (`CNF-187`). `cold` is Recovery's reader: only a file that the index
/// names and the set has lost stops it.
pub fn read_policy(directory: &Path, vault: &Vault, mainnet: bool, cold: bool) -> Result<Option<Vec<Account>>, String> {
    let there = directory.join(WALLET_POLICY).symlink_metadata();
    let there = !there.is_err_and(|error| error.kind() == ErrorKind::NotFound);
    match indexed(directory) {
        Ok(true) if !there => {
            return Err(format!("{WALLET_POLICY}: missing from the sealed set. Restore it from another copy of the set"));
        }
        Ok(false) if there && !cold => return Err(format!("{WALLET_POLICY}: backup-index.json does not name it")),
        Err(reason) if !cold => return Err(reason),
        _ if !there => return Ok(None),
        _ => (),
    }
    let accounts = check_policy(&read_artifact(directory, WALLET_POLICY)?, vault, mainnet);
    accounts.map(Some).map_err(|reason| format!("{WALLET_POLICY}: {reason}"))
}

/// The whole check of a set's file: `MAN-48`'s, and `MAN-28`'s comparisons.
pub fn verify_policy(directory: &Path, manifest: &Manifest) -> Result<(), String> {
    let vault = Vault::parse(&manifest.vault_descriptor)?;
    if let Some(accounts) = read_policy(directory, &vault, manifest.network == "bitcoin", false)? {
        compare_accounts(manifest, &accounts).map_err(|reason| format!("{WALLET_POLICY}: {reason}"))?;
    }
    Ok(())
}
