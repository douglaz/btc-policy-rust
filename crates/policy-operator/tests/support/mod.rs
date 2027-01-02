//! Build public artifacts for tests of already configured or offline vaults.

#![allow(dead_code)]

#[path = "../../src/setup/input.rs"]
mod input;

use policy_btc::descriptor::{base58check_decode, base58check_encode};
use policy_crypto::rev5::{child_mac, Key};
use policy_fed::rev5::{setup::Bundle, GuardianConfig, Manifest};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

pub fn sample() -> Value {
    let mut input: Value = serde_json::from_str(include_str!("../data/setup.json")).unwrap();
    input["network"] = json!("regtest");
    input["read_auth"] = json!(false);
    input["guardians"] = json!([]);
    input["policy"]["max_derivation_index"] = json!(1);
    input.as_object_mut().unwrap().remove("escape_operator");
    input
}

/// The descriptor with the same extended keys in mainnet's spelling.
pub fn on_mainnet(descriptor: &str) -> String {
    let mut parts = descriptor.split("tpub");
    let head = parts.next().unwrap().to_owned();
    parts.fold(head, |text, part| {
        let (key, rest) = part.split_once('/').unwrap();
        let mut bytes = base58check_decode(&format!("tpub{key}")).unwrap();
        bytes[..4].copy_from_slice(&[4, 136, 178, 30]);
        format!("{text}{}/{rest}", base58check_encode(&bytes))
    })
}

/// The same input for mainnet, with the lock that it asks of an escape wallet (`MAN-51`).
pub fn mainnet(spec: &mut Value) {
    let keys = spec["escape_descriptor"].as_str().unwrap().replace("wsh(sortedmulti(", "");
    let keys = on_mainnet(keys.trim_end_matches("))"));
    spec["escape_descriptor"] = json!(format!("wsh(and_v(v:older(2016),multi({keys})))"));
    for descriptor in spec["hot_allowlist"].as_array_mut().unwrap() {
        *descriptor = json!(on_mainnet(descriptor.as_str().unwrap()));
    }
    spec["network"] = json!("bitcoin");
}

pub fn validate_input(text: &str) -> Result<(), String> {
    input::Spec::read(text).map(|_| ())
}

pub fn member() -> (Key, [u8; 33]) {
    Key::guardian(Key::generate, child_mac).unwrap()
}

pub fn bundle(key: &Key, parent: [u8; 33]) -> Bundle {
    Bundle {
        parent_pubkey: hex::encode(parent),
        signing_pubkey: hex::encode(key.public_key()),
        channel_pubkey: hex::encode(key.channel_key().unwrap().public_key()),
    }
}

pub fn unsigned(
    spec: &Value,
    bundles: Vec<(Bundle, Vec<String>)>,
) -> Result<(Manifest, GuardianConfig), String> {
    let mut spec = with_members(spec, bundles)?;
    spec.sort_members()?;
    let manifest = spec.manifest()?;
    let config = spec.config(&manifest);
    Ok((manifest, config))
}

fn with_members(spec: &Value, bundles: Vec<(Bundle, Vec<String>)>) -> Result<input::Spec, String> {
    let mut spec = input::Spec::read(&spec.to_string())?;
    spec.members = bundles
        .into_iter()
        .enumerate()
        .map(|(place, (bundle, endpoints))| input::Guardian {
            bundle,
            endpoints,
            place,
        })
        .collect();
    Ok(spec)
}

pub fn endorse(manifest: &mut Manifest, config: &mut GuardianConfig, keys: &[&Key]) {
    for (index, key) in keys.iter().enumerate() {
        let node = &manifest.nodes[index];
        assert_eq!(hex::encode(key.public_key()), node.signing_pubkey);
        let digest = manifest.endorsement_digest(node).unwrap();
        let signature = hex::encode(key.sign(&digest).unwrap());
        manifest.nodes[index].channel_endorsement = signature.clone();
        config.channel.nodes[index].channel_endorsement = signature;
    }
}

pub fn sealed(
    folder: &Path,
    spec: &Value,
    bundles: Vec<(Bundle, Vec<String>)>,
    keys: &[&Key],
) -> Result<Manifest, String> {
    let mut spec = with_members(spec, bundles)?;
    spec.sort_members()?;
    let mut manifest = spec.manifest()?;
    let mut config = spec.config(&manifest);
    endorse(&mut manifest, &mut config, keys);
    let policy = spec.wallet_policy(&manifest)?;
    let files = input::sealed_files(&manifest, &config, policy)?;
    fs::create_dir_all(folder).unwrap();
    for (name, text) in files {
        fs::write(folder.join(name), text).unwrap();
    }
    Ok(manifest)
}
